// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

// Package credit tracks a prepaid timestamp account (TÜBİTAK Zamane sells
// stamps in packages). Every stamp taken is counted per day; an
// administrator records each purchase or the balance shown by the provider,
// and from the daily use the remaining credit and the day it runs out are
// estimated, so it can be topped up before files wait unsigned.
package credit

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"
)

// keepDays is how many days of daily use are kept; averageDays how many of
// them the average is taken over.
const (
	keepDays    = 90
	averageDays = 30
	maxHistory  = 50
)

// Entry is a change of the balance made by an administrator.
type Entry struct {
	Time   time.Time `json:"time"`
	User   string    `json:"user"`
	Kind   string    `json:"kind"` // "add" (purchase) or "set" (balance from the provider)
	Amount int64     `json:"amount"`
	Note   string    `json:"note,omitempty"`
}

type state struct {
	Balance *int64           `json:"balance,omitempty"` // nil until an administrator enters one
	Basis   int64            `json:"basis,omitempty"`   // balance right after the last purchase or setting
	Total   int64            `json:"total"`             // stamps counted since tracking began
	Since   time.Time        `json:"since,omitzero"`
	Days    map[string]int64 `json:"days"` // YYYY-MM-DD → stamps
	History []Entry          `json:"history"`
}

// Tracker counts stamps and keeps the balance in a JSON file.
type Tracker struct {
	path string
	now  func() time.Time

	mu      sync.Mutex
	st      state
	saveErr error
}

// Open loads the tracker kept in path; a missing file starts an empty one.
func Open(path string, now func() time.Time) (*Tracker, error) {
	if now == nil {
		now = time.Now
	}
	t := &Tracker{path: path, now: now, st: state{Days: map[string]int64{}}}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return t, nil
	}
	if err != nil {
		return t, err
	}
	if err := json.Unmarshal(data, &t.st); err != nil {
		return t, fmt.Errorf("%s: %w", path, err)
	}
	if t.st.Days == nil {
		t.st.Days = map[string]int64{}
	}
	return t, nil
}

// Use counts n stamps taken now.
func (t *Tracker) Use(n int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	if t.st.Since.IsZero() {
		t.st.Since = now
	}
	t.st.Total += n
	t.st.Days[now.Format(time.DateOnly)] += n
	if t.st.Balance != nil {
		b := *t.st.Balance - n
		t.st.Balance = &b
	}
	t.prune(now)
	t.save()
}

// Add records a purchase of amount stamps; with no balance entered yet it
// becomes the balance.
func (t *Tracker) Add(user string, amount int64, note string) error {
	if amount <= 0 || amount > 100_000_000 {
		return errors.New("yüklenen kredi 1 ile 100.000.000 arasında olmalı")
	}
	return t.change(Entry{User: user, Kind: "add", Amount: amount, Note: note})
}

// Set records the balance the provider shows.
func (t *Tracker) Set(user string, balance int64, note string) error {
	if balance < 0 || balance > 100_000_000 {
		return errors.New("kalan kredi 0 ile 100.000.000 arasında olmalı")
	}
	return t.change(Entry{User: user, Kind: "set", Amount: balance, Note: note})
}

func (t *Tracker) change(e Entry) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	e.Time = t.now()
	b := e.Amount
	if e.Kind == "add" && t.st.Balance != nil {
		b += max(*t.st.Balance, 0)
	}
	t.st.Balance, t.st.Basis = &b, b
	if t.st.Since.IsZero() {
		t.st.Since = e.Time
	}
	t.st.History = append(t.st.History, e)
	if len(t.st.History) > maxHistory {
		t.st.History = slices.Clone(t.st.History[len(t.st.History)-maxHistory:])
	}
	t.save()
	return t.saveErr
}

func (t *Tracker) prune(now time.Time) {
	oldest := now.AddDate(0, 0, -keepDays).Format(time.DateOnly)
	maps.DeleteFunc(t.st.Days, func(day string, _ int64) bool { return day < oldest })
}

// save writes the state; the caller holds mu. An error is kept for Status
// and cleared by the next successful save.
func (t *Tracker) save() {
	data, err := json.MarshalIndent(&t.st, "", "  ")
	if err == nil {
		err = writeFileAtomic(t.path, append(data, '\n'))
	}
	t.saveErr = err
}

func writeFileAtomic(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".credit-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}

// Day is the use of one day.
type Day struct {
	Day    string `json:"day"`
	Stamps int64  `json:"stamps"`
}

// Status is the tracker's state and the estimates made from it.
type Status struct {
	Tracking  bool    `json:"tracking"` // a balance was entered
	Balance   int64   `json:"balance"`
	Basis     int64   `json:"basis"`
	Total     int64   `json:"total"`
	Since     string  `json:"since,omitempty"`
	Today     int64   `json:"today"`
	PerDay    float64 `json:"per_day"`             // average over the last averageDays days (fewer when tracking is newer)
	DaysLeft  float64 `json:"days_left,omitempty"` // at PerDay
	RunsOut   string  `json:"runs_out,omitempty"`  // date, at PerDay
	Low       bool    `json:"low"`
	Exhausted bool    `json:"exhausted"`
	Days      []Day   `json:"days"` // the last averageDays days, oldest first
	History   []Entry `json:"history"`
	SaveError string  `json:"save_error,omitempty"`
}

// Status returns the balance and the estimates. The balance is low when it
// lasts less than a week at the current use or is under a tenth of the last
// purchase or setting.
func (t *Tracker) Status() Status {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	st := Status{Total: t.st.Total, Basis: t.st.Basis, Days: []Day{}, History: slices.Clone(t.st.History)}
	if st.History == nil {
		st.History = []Entry{}
	}
	slices.Reverse(st.History)
	if !t.st.Since.IsZero() {
		st.Since = t.st.Since.Format(time.RFC3339)
	}
	if t.saveErr != nil {
		st.SaveError = t.saveErr.Error()
	}
	st.Today = t.st.Days[now.Format(time.DateOnly)]

	// The average runs from the start of tracking or averageDays days ago,
	// whichever is later, to the start of today, so a morning does not
	// count as a day. While there is less than a day of data before today,
	// it runs to now instead.
	today := startOfDay(now)
	from := today.AddDate(0, 0, -averageDays)
	if t.st.Since.After(from) {
		from = t.st.Since
	}
	var before int64
	for i := averageDays; i >= 1; i-- {
		key := today.AddDate(0, 0, -i).Format(time.DateOnly)
		n := t.st.Days[key]
		st.Days = append(st.Days, Day{Day: key, Stamps: n})
		before += n
	}
	st.Days = append(st.Days, Day{Day: today.Format(time.DateOnly), Stamps: st.Today})
	switch {
	case t.st.Since.IsZero():
	case today.Sub(from) >= 24*time.Hour:
		st.PerDay = float64(before) / today.Sub(from).Hours() * 24
	case now.Sub(from) >= time.Hour:
		st.PerDay = float64(before+st.Today) / now.Sub(from).Hours() * 24
	}

	if t.st.Balance == nil {
		return st
	}
	st.Tracking = true
	st.Balance = *t.st.Balance
	st.Exhausted = st.Balance <= 0
	if st.PerDay > 0 && st.Balance > 0 {
		st.DaysLeft = float64(st.Balance) / st.PerDay
		st.RunsOut = now.Add(time.Duration(st.DaysLeft * 24 * float64(time.Hour))).Format(time.DateOnly)
	}
	st.Low = st.Exhausted || (st.PerDay > 0 && st.DaysLeft < 7) || (st.Basis > 0 && st.Balance*10 < st.Basis)
	return st
}

func startOfDay(t time.Time) time.Time {
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, t.Location())
}
