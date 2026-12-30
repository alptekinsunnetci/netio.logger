// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package notify

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type fakeChannel struct {
	name string
	fail error
	got  []*Message
}

func (f *fakeChannel) Name() string { return f.name }
func (f *fakeChannel) Send(_ context.Context, m *Message) error {
	if f.fail != nil {
		return f.fail
	}
	f.got = append(f.got, m)
	return nil
}

func TestMonitor(t *testing.T) {
	now := time.Date(2026, 3, 6, 10, 0, 0, 0, time.Local)
	var alerts []Alert
	ch := &fakeChannel{name: "test"}
	m := &Monitor{SystemID: "sys", Channels: []Channel{ch}, Repeat: time.Hour,
		Alerts: func() []Alert { return alerts }, Now: func() time.Time { return now }}
	step := func() {
		m.Check(context.Background())
		now = now.Add(time.Minute)
	}

	disk := Alert{Key: "disk", Level: "warn", Message: "Arşiv diskinde yer azalıyor: 4 GB boş."}
	alerts = []Alert{disk, {Key: "https", Level: "info", Message: "HTTPS yok"}}
	step()
	if len(ch.got) != 0 {
		t.Fatal("notified after one check")
	}
	// A problem that clears before it is confirmed is never notified.
	alerts = []Alert{{Key: "blip", Level: "error", Message: "x"}}
	step()
	alerts = nil
	step()
	step()
	if len(ch.got) != 0 {
		t.Fatalf("blip notified: %+v", ch.got[0])
	}

	alerts = []Alert{disk}
	step()
	step()
	if len(ch.got) != 1 || ch.got[0].Items[0].State != "firing" ||
		!strings.Contains(ch.got[0].Subject, "[netio.logger sys] UYARI: Arşiv diskinde") {
		t.Fatalf("firing: %+v", ch.got)
	}
	since := ch.got[0].Items[0].Since

	// The message changes, the key does not: no new notification until
	// the repeat interval.
	alerts = []Alert{{Key: "disk", Level: "warn", Message: "Arşiv diskinde yer azalıyor: 3 GB boş."}}
	for range 30 {
		step()
	}
	if len(ch.got) != 1 {
		t.Fatalf("repeated too early: %d", len(ch.got))
	}
	for range 31 {
		step()
	}
	if len(ch.got) != 2 || ch.got[1].Items[0].State != "repeat" || !strings.Contains(ch.got[1].Text, "3 GB") {
		t.Fatalf("repeat: %+v", ch.got)
	}
	if st := m.Status(); len(st.Active) != 1 || st.Channels[0].LastSent.IsZero() {
		t.Fatalf("status: %+v", st)
	}

	// Two new problems and a resolution in one message.
	alerts = []Alert{{Key: "tsa", Level: "error", Message: "Zaman damgası alınamıyor"}, {Key: "silent:192.0.2.1", Level: "warn", Message: "sessiz"}}
	step()
	step()
	if len(ch.got) != 3 {
		t.Fatalf("combined: %d", len(ch.got))
	}
	msg := ch.got[2]
	if len(msg.Items) != 3 || msg.Items[0].Key != "tsa" || msg.Items[1].Key != "silent:192.0.2.1" ||
		msg.Items[2].State != "resolved" || !msg.Items[2].Since.Equal(since) ||
		msg.Subject != "[netio.logger sys] 2 yeni sorun, 1 sorun çözüldü" || !strings.Contains(msg.Text, "[ÇÖZÜLDÜ]") {
		t.Fatalf("combined message: %+v\n%s", msg, msg.Text)
	}

	// Delivery fails everywhere: the next check tries again.
	ch.fail = errors.New("down")
	alerts = append(alerts, Alert{Key: "archive", Level: "error", Message: "Arşivleme başarısız"})
	step()
	step()
	if st := m.Status(); st.Channels[0].LastError != "down" {
		t.Fatalf("error not recorded: %+v", st.Channels)
	}
	ch.fail = nil
	step()
	if len(ch.got) != 4 || ch.got[3].Items[0].Key != "archive" {
		t.Fatalf("retry: %+v", ch.got[3:])
	}

	if err := m.Test(context.Background(), "admin"); err != nil || !ch.got[4].Test {
		t.Fatalf("test: %v", err)
	}
	if err := (&Monitor{}).Test(context.Background(), "admin"); err == nil {
		t.Error("test without channels succeeded")
	}
}

func TestWebhook(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Content-Type") != "application/json" {
			w.WriteHeader(400)
		}
		json.NewDecoder(r.Body).Decode(&got)
	}))
	defer srv.Close()
	m := &Message{SystemID: "sys", Subject: "konu", Text: "metin", Items: []Item{{Key: "k", Level: "warn", State: "firing", Message: "m"}}}
	if err := (&Webhook{URL: srv.URL}).Send(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	if got["text"] != "konu\n\nmetin" || got["system_id"] != "sys" || got["subject"] != "konu" ||
		got["alerts"].([]any)[0].(map[string]any)["key"] != "k" {
		t.Fatalf("payload: %v", got)
	}
}

func TestTelegramHidesToken(t *testing.T) {
	const token = "123456:ABCdefGHIjklMNOpqrSTUvwxYZ012345678"
	var body map[string]any
	var path string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		json.NewDecoder(r.Body).Decode(&body)
		if body["chat_id"] == "bad" {
			http.Error(w, `{"ok":false,"description":"chat not found"}`, 400)
		}
	}))
	tg := &Telegram{Token: token, Chat: "-100123", API: srv.URL}
	if err := tg.Send(context.Background(), &Message{Subject: "s", Text: "t"}); err != nil {
		t.Fatal(err)
	}
	if path != "/bot"+token+"/sendMessage" || body["chat_id"] != "-100123" || body["text"] != "s\n\nt" {
		t.Fatalf("request: %s %v", path, body)
	}
	tg.Chat = "bad"
	if err := tg.Send(context.Background(), &Message{}); err == nil || !strings.Contains(err.Error(), "chat not found") {
		t.Fatalf("API error: %v", err)
	}
	srv.Close()
	err := tg.Send(context.Background(), &Message{})
	if err == nil || strings.Contains(err.Error(), token) || !strings.Contains(err.Error(), "***") {
		t.Fatalf("token in error: %v", err)
	}
}

// fakeSMTP is just enough of an SMTP server for one plain-text session.
func fakeSMTP(t *testing.T) (addr string, result chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	result = make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		var log strings.Builder
		say := func(s string) { io.WriteString(c, s+"\r\n") }
		say("220 test ESMTP")
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				result <- log.String()
				return
			}
			line = strings.TrimRight(line, "\r\n")
			cmd := strings.ToUpper(strings.SplitN(line, " ", 2)[0])
			switch cmd {
			case "EHLO":
				say("250-test")
				say("250 AUTH PLAIN")
			case "AUTH":
				log.WriteString(line + "\n")
				say("235 ok")
			case "MAIL", "RCPT":
				log.WriteString(line + "\n")
				say("250 ok")
			case "DATA":
				say("354 go")
				for {
					l, _ := r.ReadString('\n')
					if l == ".\r\n" {
						break
					}
					log.WriteString(l)
				}
				say("250 queued")
			case "QUIT":
				say("221 bye")
				result <- log.String()
				return
			default:
				say("250 ok")
			}
		}
	}()
	return ln.Addr().String(), result
}

func TestEmail(t *testing.T) {
	addr, result := fakeSMTP(t)
	host, port, _ := net.SplitHostPort(addr)
	e := &Email{Host: host, User: "u", Pass: "p", From: "netio@example.com",
		To: []string{"noc@example.com", "ops@example.com"}, TLS: "none"}
	e.Port = mustAtoi(port)
	m := &Message{Time: time.Date(2026, 3, 6, 10, 0, 0, 0, time.UTC), Subject: "[netio.logger sys] HATA: Zaman damgası", Text: "satır 1\n.nokta"}
	if err := e.Send(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	got := <-result
	auth := base64.StdEncoding.EncodeToString([]byte("\x00u\x00p"))
	for _, want := range []string{
		"AUTH PLAIN " + auth, "MAIL FROM:<netio@example.com>", "RCPT TO:<noc@example.com>", "RCPT TO:<ops@example.com>",
		"Subject: =?utf-8?q?", "Content-Type: text/plain; charset=utf-8", "satır 1\r\n..nokta\r\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}

	// STARTTLS is required by default.
	addr, _ = fakeSMTP(t)
	host, port, _ = net.SplitHostPort(addr)
	e = &Email{Host: host, Port: mustAtoi(port), From: "a@example.com", To: []string{"b@example.com"}, TLS: "starttls"}
	if err := e.Send(context.Background(), m); err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Fatalf("no STARTTLS: %v", err)
	}
}

func mustAtoi(s string) int {
	n := 0
	for _, c := range s {
		n = n*10 + int(c-'0')
	}
	return n
}
