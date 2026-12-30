// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

// Package writer writes records to hourly CSV files
// (<logDir>/YYYY/MM/DD/HH.log), maintains the hash chain across files and
// writes the .meta sidecar when an hour is closed. Flow records and DHCP
// lease records are written by separate writers into separate directories,
// each with its own chain.
package writer

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"sync"
	"time"

	"github.com/alptekinsunnetci/netio.logger/internal/chain"
	"github.com/alptekinsunnetci/netio.logger/internal/metrics"
	"github.com/alptekinsunnetci/netio.logger/internal/models"
)

const (
	// stateFile keeps the head of the hash chain between restarts.
	stateFile = ".chain_state.json"
	// flushInterval bounds how long a record may sit in the write buffer.
	flushInterval = time.Second
	bufferSize    = 256 * 1024
	queueSize     = 20000
)

// relPathRe matches the path of an hourly log file relative to the log dir.
var relPathRe = regexp.MustCompile(`^\d{4}/\d{2}/\d{2}/\d{2}\.log$`)

type state struct {
	LastHash string `json:"last_hash"`
	LastFile string `json:"last_file"` // relative to the log dir, slash separated
	Updated  int64  `json:"updated"`
}

// Record is a record type a Writer writes: P is *R and writes one CSV line.
type Record[R any] interface {
	*R
	AppendCSV(b []byte) []byte
}

// LogWriter writes flow records.
type LogWriter = Writer[models.FlowRecord, *models.FlowRecord]

// Writer serialises records into hourly files. All file handling happens on
// a single goroutine; Write only enqueues.
type Writer[R any, P Record[R]] struct {
	logDir   string
	systemID string
	header   string
	records  chan R
	now      func() time.Time

	// OnClosed is called with the path of every completed hourly file.
	// It must not block. Set it before Start.
	OnClosed func(path string)

	// OnRecover, if set, is called by Recover before it checks the first
	// file and after every file, with the files checked so far and the
	// total. It must not block.
	OnRecover func(done, total int)

	// Owned by the run goroutine (and by Recover before Start).
	file     *os.File
	out      *bufio.Writer
	path     string
	hour     time.Time
	start    chain.Hash
	chain    *chain.Chain
	head     chain.Hash
	line     []byte
	errCount int
	lastErr  time.Time
	resumeAt time.Time

	mu     sync.Mutex
	active string

	stopOnce sync.Once
	stop     chan struct{}
	done     chan struct{}
}

// New creates a flow record writer. Call Recover and then Start.
func New(logDir, systemID string) *LogWriter {
	return NewWriter[models.FlowRecord](logDir, systemID, models.CSVHeader, queueSize)
}

// NewWriter creates a writer whose files start with header. Call Recover
// and then Start.
func NewWriter[R any, P Record[R]](logDir, systemID, header string, queue int) *Writer[R, P] {
	return &Writer[R, P]{
		logDir:   filepath.Clean(logDir),
		systemID: systemID,
		header:   header,
		records:  make(chan R, queue),
		now:      time.Now,
		stop:     make(chan struct{}),
		done:     make(chan struct{}),
	}
}

// Write enqueues a record. It blocks when the queue is full.
func (w *Writer[R, P]) Write(r R) {
	w.records <- r
}

// PathFor returns the log file path for the hour containing t.
func (w *Writer[R, P]) PathFor(t time.Time) string {
	return filepath.Join(w.logDir, t.Format("2006"), t.Format("01"), t.Format("02"), fmt.Sprintf("%02d.log", t.Hour()))
}

// InUse reports whether path is the file currently being written, or the
// file of the current hour. Such files must not be signed or archived.
func (w *Writer[R, P]) InUse(path string) bool {
	path = filepath.Clean(path)
	w.mu.Lock()
	active := w.active
	w.mu.Unlock()
	return path == active || path == w.PathFor(w.now())
}

// Active returns the file currently being written, or "".
func (w *Writer[R, P]) Active() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.active
}

func (w *Writer[R, P]) setActive(path string) {
	w.mu.Lock()
	w.active = path
	w.mu.Unlock()
}

// ListLogFiles returns the hourly log files below logDir, oldest first.
func ListLogFiles(logDir string) ([]string, error) {
	var files []string
	err := filepath.WalkDir(logDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(logDir, path)
		if err != nil {
			return nil
		}
		if relPathRe.MatchString(filepath.ToSlash(rel)) {
			files = append(files, path)
		}
		return nil
	})
	sort.Strings(files)
	return files, err
}

func (w *Writer[R, P]) rel(path string) string {
	rel, err := filepath.Rel(w.logDir, path)
	if err != nil {
		return filepath.ToSlash(path)
	}
	return filepath.ToSlash(rel)
}

// Recover restores the head of the hash chain and repairs the .meta files of
// hourly files left behind by a crash or a shutdown. It must be called before
// Start. Files of past hours are left in place for the finalizer to sign and
// archive.
func (w *Writer[R, P]) Recover() error {
	st, err := w.loadState()
	if err != nil {
		log.Printf("Warning: cannot read chain state, starting a new chain: %v", err)
	}
	head, lastFile := chain.Hash{}, ""
	if st != nil {
		if h, err := chain.ParseHash(st.LastHash); err == nil {
			head, lastFile = h, st.LastFile
		}
	}

	files, err := ListLogFiles(w.logDir)
	if err != nil {
		return fmt.Errorf("listing log files: %w", err)
	}
	w.resumeAt = w.now()
	current := w.PathFor(w.resumeAt)
	// Every file is read in full, which takes a while when many hours are
	// waiting (a long TSA outage, or a migration from an old release): say
	// so, and report progress, so that the wait does not look like a hang.
	began, lastReport := time.Now(), time.Now()
	if len(files) > 1 {
		log.Printf("Recovery: checking %d hourly file(s) in %s", len(files), w.logDir)
	}
	progress := func(done int) {
		if w.OnRecover != nil {
			w.OnRecover(done, len(files))
		}
		if done < len(files) && time.Since(lastReport) >= 15*time.Second {
			log.Printf("Recovery: %d of %d hourly files checked", done, len(files))
			lastReport = time.Now()
		}
	}
	progress(0)
	for i, path := range files {
		if i > 0 {
			progress(i)
		}
		if path == current {
			continue // reopened by Start
		}
		rel := w.rel(path)
		start, meta := head, w.readMeta(path)
		if meta != nil {
			if s, err := meta.Start(); err == nil {
				start = s
			}
		}
		c, err := chain.ScanFile(path, start)
		if err != nil {
			log.Printf("Recovery: cannot read %s: %v", path, err)
			continue
		}
		if meta == nil || !meta.Verifiable() || meta.HourHash != c.Sum().String() || meta.Records != c.Count() {
			if err := w.writeMeta(path, start, c); err != nil {
				log.Printf("Recovery: cannot write meta for %s: %v", path, err)
				continue
			}
			log.Printf("Recovery: rebuilt meta for %s (%d records)", path, c.Count())
		}
		if lastFile == "" || rel >= lastFile {
			head, lastFile = c.Sum(), rel
		}
	}
	progress(len(files))
	if took := time.Since(began); took >= 5*time.Second {
		log.Printf("Recovery: checked %d hourly file(s) in %s", len(files), took.Round(time.Second))
	}
	w.head = head
	if lastFile != "" {
		return w.saveState(lastFile)
	}
	return nil
}

// Start opens the current hour's file if it already exists (restart within
// the same hour) and starts the writer goroutine.
func (w *Writer[R, P]) Start() {
	t := w.resumeAt
	if t.IsZero() {
		t = w.now()
	}
	// Use the hour Recover skipped, even if the clock has moved on since;
	// the first tick then closes and finalizes it normally.
	if _, err := os.Stat(w.PathFor(t)); err == nil {
		if err := w.open(t); err != nil {
			log.Printf("ERROR: cannot reopen %s: %v", w.PathFor(t), err)
		}
	}
	go w.run()
}

// Stop writes all queued records, closes the current file (without handing
// it to OnClosed, since the hour is not over) and waits for the writer to
// finish. The collector must be stopped first.
func (w *Writer[R, P]) Stop() {
	w.stopOnce.Do(func() { close(w.stop) })
	<-w.done
}

func (w *Writer[R, P]) run() {
	defer close(w.done)
	ticker := time.NewTicker(flushInterval)
	defer ticker.Stop()
	for {
		select {
		case r := <-w.records:
			w.handle(r)
		case <-ticker.C:
			w.tick()
		case <-w.stop:
			for {
				select {
				case r := <-w.records:
					w.handle(r)
				default:
					w.close(false)
					return
				}
			}
		}
	}
}

func hourOf(t time.Time) time.Time {
	return time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), 0, 0, 0, t.Location())
}

func (w *Writer[R, P]) handle(r R) {
	now := w.now()
	if w.file == nil || !hourOf(now).Equal(w.hour) {
		w.close(true)
		if err := w.open(now); err != nil {
			w.writeError("open", err)
			return
		}
	}
	w.line = P(&r).AppendCSV(w.line[:0])
	w.chain.Add(w.line)
	w.line = append(w.line, '\n')
	if _, err := w.out.Write(w.line); err != nil {
		w.writeError("write", err)
	}
}

// tick flushes the buffer and closes the file once its hour is over, so that
// it is signed promptly even when no further traffic arrives.
func (w *Writer[R, P]) tick() {
	if w.file == nil {
		return
	}
	if !hourOf(w.now()).Equal(w.hour) {
		w.close(true)
		return
	}
	if w.out.Buffered() > 0 {
		if err := w.out.Flush(); err != nil {
			w.writeError("flush", err)
		}
	}
}

func (w *Writer[R, P]) writeError(op string, err error) {
	metrics.WriteErrors.Inc()
	w.errCount++
	if time.Since(w.lastErr) >= 10*time.Second {
		log.Printf("ERROR: log %s failed for %s (%d errors): %v", op, w.path, w.errCount, err)
		w.lastErr = time.Now()
		w.errCount = 0
	}
}

func (w *Writer[R, P]) open(now time.Time) error {
	path := w.PathFor(now)
	w.setActive(path)
	fail := func(err error) error {
		w.setActive("")
		return err
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return fail(err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o640)
	if err != nil {
		return fail(err)
	}
	// abort closes the file after a failure and reports a failed close too:
	// it can mean that data written so far did not reach the disk.
	abort := func(err error) error {
		return fail(errors.Join(err, f.Close()))
	}
	st, err := f.Stat()
	if err != nil {
		return abort(err)
	}

	start := w.head
	var c *chain.Chain
	if st.Size() == 0 {
		if _, err := f.WriteString(w.header + "\n"); err != nil {
			return abort(err)
		}
		c = chain.New(start)
	} else {
		// Restart within the same hour: continue the chain of the existing file.
		if meta := w.readMeta(path); meta != nil {
			if s, err := meta.Start(); err == nil {
				start = s
			}
		}
		c, err = chain.ScanFile(path, start)
		if err != nil {
			return abort(err)
		}
		// A crash may have left a partial last line; terminate it so the next
		// record starts on its own line. The chain already includes it.
		last := make([]byte, 1)
		if _, err := f.ReadAt(last, st.Size()-1); err == nil && last[0] != '\n' {
			if _, err := f.WriteString("\n"); err != nil {
				return abort(err)
			}
		}
		log.Printf("Resuming %s (%d records)", path, c.Count())
	}

	w.file, w.path, w.hour = f, path, hourOf(now)
	w.start, w.chain = start, c
	if w.out == nil {
		w.out = bufio.NewWriterSize(f, bufferSize)
	} else {
		w.out.Reset(f)
	}
	return nil
}

// close flushes and closes the current file, writes its .meta and advances
// the chain head. When finalize is true the file is handed to OnClosed.
func (w *Writer[R, P]) close(finalize bool) {
	if w.file == nil {
		return
	}
	if err := w.out.Flush(); err != nil {
		w.writeError("flush", err)
	}
	if err := w.file.Sync(); err != nil {
		w.writeError("sync", err)
	}
	if err := w.file.Close(); err != nil {
		w.writeError("close", err)
	}
	path := w.path
	if err := w.writeMeta(path, w.start, w.chain); err != nil {
		log.Printf("ERROR: cannot write meta for %s: %v", path, err)
	}
	w.head = w.chain.Sum()
	if err := w.saveState(w.rel(path)); err != nil {
		log.Printf("ERROR: cannot save chain state: %v", err)
	}
	log.Printf("Closed %s (%d records, hour hash %s)", path, w.chain.Count(), w.head)

	w.file, w.path, w.chain = nil, "", nil
	w.setActive("")
	if finalize && w.OnClosed != nil {
		w.OnClosed(path)
	}
}

func (w *Writer[R, P]) readMeta(logPath string) *chain.Meta {
	m, err := chain.ReadMeta(logPath + ".meta")
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			log.Printf("Warning: ignoring unreadable meta %s.meta: %v", logPath, err)
		}
		return nil
	}
	return m
}

func (w *Writer[R, P]) writeMeta(logPath string, start chain.Hash, c *chain.Chain) error {
	return chain.WriteMeta(logPath+".meta", &chain.Meta{
		Version:   chain.MetaVersion,
		Algorithm: chain.Algorithm,
		SystemID:  w.systemID,
		File:      filepath.Base(logPath),
		PrevHash:  start.String(),
		HourHash:  c.Sum().String(),
		Records:   c.Count(),
		Timestamp: w.now().Unix(),
	})
}

func (w *Writer[R, P]) loadState() (*state, error) {
	data, err := os.ReadFile(filepath.Join(w.logDir, stateFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var st state
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

func (w *Writer[R, P]) saveState(lastFile string) error {
	if err := os.MkdirAll(w.logDir, 0o750); err != nil {
		return err
	}
	data, err := json.Marshal(state{LastHash: w.head.String(), LastFile: lastFile, Updated: w.now().Unix()})
	if err != nil {
		return err
	}
	return chain.WriteFileAtomic(filepath.Join(w.logDir, stateFile), data, 0o600)
}
