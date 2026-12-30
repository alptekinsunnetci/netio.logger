// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package notify

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"
	"sync"
	"time"
)

// Alert is a problem as the status page shows it. Key stays the same while
// the problem lasts, even when the message changes (counts, sizes).
type Alert struct {
	Key     string
	Level   string // error, warn or info; info is not notified
	Message string
}

// confirmChecks is how many checks in a row a problem must be seen, and
// then missing, before it is notified as started or resolved, so that a
// problem that clears itself within a minute does not page anyone.
const confirmChecks = 2

// Monitor checks Alerts every Interval and notifies the Channels.
type Monitor struct {
	SystemID string
	Channels []Channel
	Alerts   func() []Alert
	Repeat   time.Duration // repeat an unresolved alert this often; 0 = once
	Interval time.Duration // default one minute
	Now      func() time.Time

	mu       sync.Mutex
	tracked  map[string]*tracked
	channels []ChannelStatus
	lastRun  time.Time
}

type tracked struct {
	Alert
	since    time.Time
	seen     int // consecutive checks present
	missing  int // consecutive checks absent
	notified bool
	lastSent time.Time
}

// ChannelStatus is the delivery state of one channel.
type ChannelStatus struct {
	Name        string    `json:"name"`
	LastSent    time.Time `json:"last_sent,omitzero"`
	LastError   string    `json:"last_error,omitempty"`
	LastErrorAt time.Time `json:"last_error_at,omitzero"`
}

// Status is what the status page shows about notifications.
type Status struct {
	Enabled   bool            `json:"enabled"`
	Channels  []ChannelStatus `json:"channels"`
	Active    []Item          `json:"active"` // notified and not resolved
	LastCheck time.Time       `json:"last_check,omitzero"`
	RepeatSec float64         `json:"repeat_sec"`
}

func (m *Monitor) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

// Run checks until ctx is done.
func (m *Monitor) Run(ctx context.Context) {
	if len(m.Channels) == 0 {
		return
	}
	interval := m.Interval
	if interval <= 0 {
		interval = time.Minute
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.Check(ctx)
		}
	}
}

// Check compares the current alerts with the tracked ones and sends one
// notification with everything that started, repeats or was resolved.
func (m *Monitor) Check(ctx context.Context) {
	now := m.now()
	current := map[string]Alert{}
	for _, a := range m.Alerts() {
		if a.Level == "error" || a.Level == "warn" {
			current[a.Key] = a
		}
	}

	m.mu.Lock()
	if m.tracked == nil {
		m.tracked = map[string]*tracked{}
	}
	m.lastRun = now
	var items []Item
	var fired, resolved []string
	repeated := map[string]time.Time{}
	for key, a := range current {
		t := m.tracked[key]
		if t == nil {
			t = &tracked{since: now}
			m.tracked[key] = t
		}
		t.Alert, t.missing = a, 0
		t.seen++
		switch {
		case !t.notified && t.seen >= confirmChecks:
			t.notified, t.lastSent = true, now
			fired = append(fired, key)
			items = append(items, Item{Key: key, Level: a.Level, State: "firing", Message: a.Message, Since: t.since})
		case t.notified && m.Repeat > 0 && now.Sub(t.lastSent) >= m.Repeat:
			repeated[key] = t.lastSent
			t.lastSent = now
			items = append(items, Item{Key: key, Level: a.Level, State: "repeat", Message: a.Message, Since: t.since})
		}
	}
	for key, t := range m.tracked {
		if _, ok := current[key]; ok {
			continue
		}
		t.seen = 0
		t.missing++
		switch {
		case !t.notified:
			delete(m.tracked, key) // cleared before it was notified
		case t.missing >= confirmChecks:
			resolved = append(resolved, key)
			items = append(items, Item{Key: key, Level: t.Level, State: "resolved", Message: t.Message, Since: t.since})
		}
	}
	m.mu.Unlock()
	if len(items) == 0 {
		return
	}

	err := m.send(ctx, m.message(now, items, false))
	m.mu.Lock()
	defer m.mu.Unlock()
	if err != nil {
		// Nothing was delivered: try again at the next check.
		for _, key := range fired {
			if t := m.tracked[key]; t != nil {
				t.notified = false
			}
		}
		for key, last := range repeated {
			if t := m.tracked[key]; t != nil {
				t.lastSent = last
			}
		}
		return
	}
	for _, key := range resolved {
		delete(m.tracked, key)
	}
}

// Test sends a test notification to every channel.
func (m *Monitor) Test(ctx context.Context, user string) error {
	if len(m.Channels) == 0 {
		return errors.New("bildirim kanalı yapılandırılmamış")
	}
	now := m.now()
	msg := &Message{
		SystemID: m.SystemID, Time: now, Test: true, Items: []Item{},
		Subject: fmt.Sprintf("[netio.logger %s] Test bildirimi", m.SystemID),
		Text: fmt.Sprintf("Bu bir test bildirimidir. %s kullanıcısı tarafından %s tarihinde web arayüzünden gönderildi.\n\nBu mesajı aldıysanız bildirim kanalı çalışıyor.",
			user, now.Format("02.01.2006 15:04:05")),
	}
	return m.sendAll(ctx, msg)
}

// send delivers to every channel; it fails only when no channel took it.
func (m *Monitor) send(ctx context.Context, msg *Message) error {
	err := m.sendAll(ctx, msg)
	var all *allFailed
	if errors.As(err, &all) {
		return err
	}
	return nil
}

type allFailed struct{ error }

// sendAll delivers to every channel and returns the errors of those that
// failed, wrapped in allFailed when none succeeded.
func (m *Monitor) sendAll(ctx context.Context, msg *Message) error {
	var errs []error
	for _, c := range m.Channels {
		err := c.Send(ctx, msg)
		m.record(c.Name(), msg.Time, err)
		if err != nil {
			log.Printf("Notification via %s failed: %v", c.Name(), err)
			errs = append(errs, fmt.Errorf("%s: %w", c.Name(), err))
		}
	}
	if len(errs) == 0 {
		return nil
	}
	if len(errs) == len(m.Channels) {
		return &allFailed{errors.Join(errs...)}
	}
	return errors.Join(errs...)
}

func (m *Monitor) record(name string, at time.Time, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	i := slices.IndexFunc(m.channels, func(c ChannelStatus) bool { return c.Name == name })
	if i < 0 {
		m.channels = append(m.channels, ChannelStatus{Name: name})
		i = len(m.channels) - 1
	}
	if err != nil {
		m.channels[i].LastError, m.channels[i].LastErrorAt = err.Error(), at
	} else {
		m.channels[i].LastSent, m.channels[i].LastError = at, ""
	}
}

// Status returns the channels and the alerts notified and not resolved.
func (m *Monitor) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := Status{Enabled: len(m.Channels) > 0, LastCheck: m.lastRun, RepeatSec: m.Repeat.Seconds(), Channels: []ChannelStatus{}, Active: []Item{}}
	for _, c := range m.Channels {
		cs := ChannelStatus{Name: c.Name()}
		if i := slices.IndexFunc(m.channels, func(x ChannelStatus) bool { return x.Name == c.Name() }); i >= 0 {
			cs = m.channels[i]
		}
		st.Channels = append(st.Channels, cs)
	}
	for key, t := range m.tracked {
		if t.notified {
			st.Active = append(st.Active, Item{Key: key, Level: t.Level, State: "firing", Message: t.Message, Since: t.since})
		}
	}
	slices.SortFunc(st.Active, func(a, b Item) int { return a.Since.Compare(b.Since) })
	return st
}

var stateLabels = map[string]string{"repeat": "SÜRÜYOR", "resolved": "ÇÖZÜLDÜ"}

func label(it Item) string {
	if l, ok := stateLabels[it.State]; ok {
		return l
	}
	if it.Level == "error" {
		return "HATA"
	}
	return "UYARI"
}

// message builds the notification: new problems first (errors before
// warnings), then those that last, then the resolved ones.
func (m *Monitor) message(now time.Time, items []Item, test bool) *Message {
	order := map[string]int{"firing": 0, "repeat": 1, "resolved": 2}
	slices.SortStableFunc(items, func(a, b Item) int {
		if c := cmp.Compare(order[a.State], order[b.State]); c != 0 {
			return c
		}
		if a.Level != b.Level {
			if a.Level == "error" {
				return -1
			}
			return 1
		}
		return a.Since.Compare(b.Since)
	})
	prefix := fmt.Sprintf("[netio.logger %s] ", m.SystemID)
	var subject string
	if len(items) == 1 {
		msg := []rune(items[0].Message)
		if len(msg) > 90 {
			msg = append(msg[:89], '…')
		}
		subject = prefix + label(items[0]) + ": " + string(msg)
	} else {
		count := map[string]int{}
		for _, it := range items {
			count[it.State]++
		}
		var parts []string
		if n := count["firing"]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d yeni sorun", n))
		}
		if n := count["repeat"]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d sorun sürüyor", n))
		}
		if n := count["resolved"]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d sorun çözüldü", n))
		}
		subject = prefix + strings.Join(parts, ", ")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "netio.logger, sistem %s, %s\n", m.SystemID, now.Format("02.01.2006 15:04:05"))
	for _, it := range items {
		fmt.Fprintf(&b, "\n[%s] %s\n", label(it), it.Message)
		switch it.State {
		case "resolved":
			fmt.Fprintf(&b, "  Başlangıç %s, süre %s\n", it.Since.Format("02.01.2006 15:04"), human(now.Sub(it.Since)))
		default:
			fmt.Fprintf(&b, "  Başlangıç %s\n", it.Since.Format("02.01.2006 15:04"))
		}
	}
	if m.Repeat > 0 {
		fmt.Fprintf(&b, "\nSüren sorunlar %s bir yeniden bildirilir. Ayrıntılar web arayüzünün Durum sayfasındadır.\n", human(m.Repeat)+"de")
	} else {
		b.WriteString("\nAyrıntılar web arayüzünün Durum sayfasındadır.\n")
	}
	return &Message{SystemID: m.SystemID, Time: now, Subject: subject, Text: b.String(), Items: items, Test: test}
}

// human formats a duration in Turkish: "3 saat 5 dakika", "2 gün".
func human(d time.Duration) string {
	d = d.Round(time.Minute)
	days := int(d / (24 * time.Hour))
	hours := int(d % (24 * time.Hour) / time.Hour)
	mins := int(d % time.Hour / time.Minute)
	var parts []string
	if days > 0 {
		parts = append(parts, fmt.Sprintf("%d gün", days))
	}
	if hours > 0 {
		parts = append(parts, fmt.Sprintf("%d saat", hours))
	}
	if mins > 0 && days == 0 {
		parts = append(parts, fmt.Sprintf("%d dakika", mins))
	}
	if len(parts) == 0 {
		return "1 dakikadan kısa"
	}
	return strings.Join(parts, " ")
}
