// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

// Package audit keeps the durable record of what web UI users did: logins,
// searches, exports, downloads, NAT lookups, evidence packages and setting
// changes. Events are appended to one JSON Lines file per day,
// <dir>/YYYY-MM-DD.jsonl, and chained like the traffic logs: every event
// carries the SHA-256 of the previous one, so deleting, reordering or
// changing an event breaks the chain at that point (see Verify).
package audit

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// Genesis is the previous hash of the very first event.
var Genesis = strings.Repeat("0", 64)

const (
	recentSize = 500
	ext        = ".jsonl"
	dayLayout  = "2006-01-02"
	maxLine    = 64 << 10
)

var fileRe = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}\.jsonl$`)

// Event is one audit record.
type Event struct {
	Seq    uint64 `json:"seq"`
	Time   string `json:"time"` // RFC 3339 with nanoseconds, UTC offset of the server
	User   string `json:"user"`
	Role   string `json:"role,omitempty"`
	IP     string `json:"ip"`
	Action string `json:"action"`
	Detail string `json:"detail,omitempty"`
	Prev   string `json:"prev"`
	Hash   string `json:"hash"`
}

// payload is what the hash covers: every field but the hash itself.
func (e *Event) payload() []byte {
	c := *e
	c.Hash = ""
	b, _ := json.Marshal(&c)
	return b
}

func (e *Event) sum() string {
	h := sha256.Sum256(e.payload())
	return hex.EncodeToString(h[:])
}

// Log appends events. With an empty directory it keeps them in memory only
// (tests, or a directory that could not be created).
type Log struct {
	dir string
	now func() time.Time

	mu      sync.Mutex
	seq     uint64
	last    string
	day     string
	f       *os.File
	recent  []Event // ring buffer
	next    int
	full    bool
	lastErr error
}

// Open opens the log in dir, creating it if needed, and continues the chain
// of the newest file.
func Open(dir string) (*Log, error) {
	l := &Log{dir: dir, now: time.Now, last: Genesis, recent: make([]Event, recentSize)}
	if dir == "" {
		return l, nil
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	files, err := listFiles(dir)
	if err != nil {
		return nil, err
	}
	// Continue after the newest valid event, and load the latest events of
	// the newest files (at most a month of them) into the ring.
	var tail []Event
	for i := len(files) - 1; i >= 0 && i >= len(files)-31 && len(tail) < recentSize; i-- {
		events, _, err := readFile(filepath.Join(dir, files[i]))
		if err != nil {
			return nil, err
		}
		tail = append(events, tail...)
	}
	if n := len(tail); n > 0 {
		l.seq, l.last = tail[n-1].Seq, tail[n-1].Hash
		for _, e := range tail[max(0, n-recentSize):] {
			l.push(e)
		}
	}
	return l, nil
}

// Memory returns a log that keeps events in memory only.
func Memory() *Log {
	l, _ := Open("")
	return l
}

// Dir returns the directory, "" for a memory-only log.
func (l *Log) Dir() string { return l.dir }

func listFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if e.Type().IsRegular() && fileRe.MatchString(e.Name()) {
			out = append(out, e.Name())
		}
	}
	slices.Sort(out)
	return out, nil
}

// readFile returns the events of a file that parse, and the lines that do
// not (1-based line numbers).
func readFile(path string) ([]Event, []int, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	var events []Event
	var bad []int
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 4096), maxLine)
	for n := 1; sc.Scan(); n++ {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var e Event
		if err := json.Unmarshal(line, &e); err != nil || e.Hash == "" {
			bad = append(bad, n)
			continue
		}
		events = append(events, e)
	}
	if err := sc.Err(); err != nil {
		return events, bad, err
	}
	return events, bad, nil
}

func (l *Log) push(e Event) {
	l.recent[l.next] = e
	l.next = (l.next + 1) % len(l.recent)
	if l.next == 0 {
		l.full = true
	}
}

// Record appends an event and returns it. A write error is logged and kept
// for Err; the event is still kept in memory.
func (l *Log) Record(user, role, ip, action, detail string) Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.seq++
	e := Event{
		Seq: l.seq, Time: now.Format(time.RFC3339Nano),
		User: user, Role: role, IP: ip, Action: action, Detail: detail, Prev: l.last,
	}
	e.Hash = e.sum()
	l.last = e.Hash
	l.push(e)
	if l.dir != "" {
		if err := l.write(&e, now.Format(dayLayout)); err != nil {
			if l.lastErr == nil {
				log.Printf("Warning: cannot write the audit log in %s: %v", l.dir, err)
			}
			l.lastErr = err
		} else {
			l.lastErr = nil
		}
	}
	return e
}

func (l *Log) write(e *Event, day string) error {
	if l.f == nil || l.day != day {
		if l.f != nil {
			l.f.Close()
			l.f = nil
		}
		path := filepath.Join(l.dir, day+ext)
		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
		if err != nil {
			return err
		}
		// A crash may have left a partial last line; start on a new one.
		if st, err := f.Stat(); err == nil && st.Size() > 0 {
			if last, err := lastByte(path); err == nil && last != '\n' {
				f.Write([]byte{'\n'})
			}
		}
		l.f, l.day = f, day
	}
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if _, err := l.f.Write(append(b, '\n')); err != nil {
		return err
	}
	return l.f.Sync()
}

func lastByte(path string) (byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	if _, err := f.Seek(-1, io.SeekEnd); err != nil {
		return 0, err
	}
	var b [1]byte
	_, err = f.Read(b[:])
	return b[0], err
}

// Err returns the last write error, nil once a write succeeds again.
func (l *Log) Err() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.lastErr
}

// Close closes the current file.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	err := l.f.Close()
	l.f = nil
	return err
}

// Recent returns up to n of the latest events, newest first.
func (l *Log) Recent(n int) []Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	count := l.next
	if l.full {
		count = len(l.recent)
	}
	// n may come from a request: it is used only once it is known to be
	// below the number of events in the buffer.
	size := count
	if n < count {
		size = max(n, 0)
	}
	out := make([]Event, 0, size)
	for i := 1; i <= size; i++ {
		out = append(out, l.recent[(l.next-i+len(l.recent))%len(l.recent)])
	}
	return out
}

// Query selects events.
type Query struct {
	From, To time.Time // days, inclusive
	User     string    // exact, case insensitive
	Action   string    // exact
	Text     string    // substring of the detail, the IP or the user, case insensitive
	Offset   int
	Limit    int
}

func (q *Query) match(e *Event) bool {
	if q.User != "" && !strings.EqualFold(e.User, q.User) {
		return false
	}
	if q.Action != "" && e.Action != q.Action {
		return false
	}
	if q.Text != "" {
		t := strings.ToLower(q.Text)
		if !strings.Contains(strings.ToLower(e.Detail), t) && !strings.Contains(e.IP, t) &&
			!strings.Contains(strings.ToLower(e.User), t) {
			return false
		}
	}
	return true
}

// Search returns the matching events of the days in [From, To], newest
// first, the page [Offset, Offset+Limit) of them and their total number. A
// memory-only log searches its recent events.
func (l *Log) Search(q Query) ([]Event, int, error) {
	if q.Limit <= 0 {
		q.Limit = 100
	}
	var page []Event
	total := 0
	add := func(events []Event) {
		for i := len(events) - 1; i >= 0; i-- {
			e := &events[i]
			if !q.match(e) {
				continue
			}
			if total >= q.Offset && len(page) < q.Limit {
				page = append(page, *e)
			}
			total++
		}
	}
	if l.dir == "" {
		recent := l.Recent(recentSize)
		slices.Reverse(recent)
		add(recent)
		return page, total, nil
	}
	from, to := q.From.Format(dayLayout), q.To.Format(dayLayout)
	files, err := listFiles(l.dir)
	if err != nil {
		return nil, 0, err
	}
	for i := len(files) - 1; i >= 0; i-- {
		day := strings.TrimSuffix(files[i], ext)
		if day < from || day > to {
			continue
		}
		events, _, err := readFile(filepath.Join(l.dir, files[i]))
		if err != nil {
			return page, total, err
		}
		add(events)
	}
	return page, total, nil
}

// Each calls fn for every event of the days in [from, to], oldest first.
func (l *Log) Each(from, to time.Time, fn func(*Event) error) error {
	files, err := listFiles(l.dir)
	if err != nil || l.dir == "" {
		return err
	}
	f, t := from.Format(dayLayout), to.Format(dayLayout)
	for _, name := range files {
		day := strings.TrimSuffix(name, ext)
		if day < f || day > t {
			continue
		}
		events, _, err := readFile(filepath.Join(l.dir, name))
		if err != nil {
			return err
		}
		for i := range events {
			if err := fn(&events[i]); err != nil {
				return err
			}
		}
	}
	return nil
}

// Result is the outcome of Verify.
type Result struct {
	Files  int    `json:"files"`
	Events int    `json:"events"`
	OK     bool   `json:"ok"`
	Error  string `json:"error,omitempty"`
	First  string `json:"first,omitempty"` // time of the first event
	Last   string `json:"last,omitempty"`  // time of the last event
}

// Verify checks the whole chain in dir: every event's hash, its link to the
// previous event and the sequence numbers. It reports the first break.
func Verify(dir string) (Result, error) {
	var r Result
	files, err := listFiles(dir)
	if err != nil {
		return r, err
	}
	prev, seq := Genesis, uint64(0)
	for _, name := range files {
		events, bad, err := readFile(filepath.Join(dir, name))
		if err != nil {
			return r, err
		}
		r.Files++
		if len(bad) > 0 {
			r.Error = fmt.Sprintf("%s, satır %d: okunamayan kayıt", name, bad[0])
			return r, nil
		}
		for i := range events {
			e := &events[i]
			switch {
			case e.Hash != e.sum():
				r.Error = fmt.Sprintf("%s, kayıt %d: içerik değiştirilmiş (özet tutmuyor)", name, e.Seq)
			case e.Prev != prev:
				r.Error = fmt.Sprintf("%s, kayıt %d: önceki kayda bağlı değil (kayıt silinmiş veya eklenmiş)", name, e.Seq)
			case e.Seq != seq+1:
				r.Error = fmt.Sprintf("%s, kayıt %d: sıra numarası %d olmalıydı", name, e.Seq, seq+1)
			}
			if r.Error != "" {
				return r, nil
			}
			if r.First == "" {
				r.First = e.Time
			}
			r.Last = e.Time
			prev, seq = e.Hash, e.Seq
			r.Events++
		}
	}
	r.OK = true
	return r, nil
}
