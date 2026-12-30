// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

// Package notify sends alerts by e-mail (SMTP), to a webhook (JSON with a
// "text" field, which Slack, Mattermost, Rocket.Chat and Teams accept) and to
// Telegram. A Monitor polls the problems the status page shows and notifies
// when one starts, repeats it while it lasts and notifies again when it is
// resolved.
package notify

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"strconv"
	"strings"
	"time"

	"github.com/alptekinsunnetci/netio.logger/internal/config"
)

const sendTimeout = 20 * time.Second

// Item is one alert in a notification.
type Item struct {
	Key     string    `json:"key"`
	Level   string    `json:"level"` // error or warn
	State   string    `json:"state"` // firing, repeat or resolved
	Message string    `json:"message"`
	Since   time.Time `json:"since"`
}

// Message is one notification.
type Message struct {
	SystemID string    `json:"system_id"`
	Time     time.Time `json:"time"`
	Subject  string    `json:"subject"`
	Text     string    `json:"text"`
	Items    []Item    `json:"alerts"`
	Test     bool      `json:"test,omitempty"`
}

// Channel delivers notifications.
type Channel interface {
	Name() string
	Send(ctx context.Context, m *Message) error
}

// Channels returns the channels configured in cfg; none when alerts are
// off. cfg's SMTP password must be resolved.
func Channels(cfg *config.Config) []Channel {
	var out []Channel
	if to := cfg.AlertRecipients(); len(to) > 0 {
		out = append(out, &Email{
			Host: cfg.SMTPHost, Port: cfg.SMTPPort, User: cfg.SMTPUser, Pass: cfg.SMTPPass,
			From: cfg.SMTPFrom, To: to, TLS: cfg.SMTPTLS,
		})
	}
	if cfg.AlertWebhookURL != "" {
		out = append(out, &Webhook{URL: cfg.AlertWebhookURL})
	}
	if cfg.TelegramToken != "" {
		out = append(out, &Telegram{Token: cfg.TelegramToken, Chat: cfg.TelegramChat})
	}
	return out
}

// ---------------------------------------------------------------------------
// E-mail
// ---------------------------------------------------------------------------

// Email sends through an SMTP server. TLS is starttls (the default; port
// 587), tls (implicit, port 465) or none (a relay on a trusted network).
type Email struct {
	Host string
	Port int
	User string
	Pass string
	From string
	To   []string
	TLS  string
	// Config overrides the TLS settings (tests).
	Config *tls.Config
}

func (e *Email) Name() string { return "e-posta" }

func (e *Email) Send(ctx context.Context, m *Message) error {
	ctx, cancel := context.WithTimeout(ctx, sendTimeout)
	defer cancel()
	addr := net.JoinHostPort(e.Host, strconv.Itoa(e.Port))
	tlsConf := e.Config
	if tlsConf == nil {
		tlsConf = &tls.Config{ServerName: e.Host, MinVersion: tls.VersionTLS12}
	}
	var conn net.Conn
	var err error
	d := &net.Dialer{}
	if e.TLS == "tls" {
		conn, err = (&tls.Dialer{NetDialer: d, Config: tlsConf}).DialContext(ctx, "tcp", addr)
	} else {
		conn, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}
	c, err := smtp.NewClient(conn, e.Host)
	if err != nil {
		return err
	}
	defer c.Close()
	if e.TLS == "" || e.TLS == "starttls" {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return errors.New("SMTP server does not offer STARTTLS (set SMTP_TLS=none only for a relay on a trusted network)")
		}
		if err := c.StartTLS(tlsConf); err != nil {
			return err
		}
	}
	if e.User != "" {
		if ok, _ := c.Extension("AUTH"); !ok {
			return errors.New("SMTP server does not offer AUTH; leave SMTP_USER empty for a relay without authentication")
		}
		if err := c.Auth(&plainAuth{user: e.User, pass: e.Pass}); err != nil {
			return err
		}
	}
	if err := c.Mail(e.From); err != nil {
		return err
	}
	for _, to := range e.To {
		if err := c.Rcpt(to); err != nil {
			return err
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(e.compose(m)); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

func (e *Email) compose(m *Message) []byte {
	var b bytes.Buffer
	h := func(k, v string) { fmt.Fprintf(&b, "%s: %s\r\n", k, v) }
	h("From", (&mail.Address{Name: "netio.logger", Address: e.From}).String())
	h("To", strings.Join(e.To, ", "))
	h("Subject", mime.QEncoding.Encode("utf-8", m.Subject))
	h("Date", m.Time.Format(time.RFC1123Z))
	h("MIME-Version", "1.0")
	h("Content-Type", "text/plain; charset=utf-8")
	h("Content-Transfer-Encoding", "8bit")
	h("Auto-Submitted", "auto-generated")
	b.WriteString("\r\n")
	// The DATA writer of net/smtp escapes lines starting with a dot.
	for _, line := range strings.Split(m.Text, "\n") {
		b.WriteString(line + "\r\n")
	}
	return b.Bytes()
}

// plainAuth is smtp.PlainAuth without its refusal of unencrypted
// connections to other hosts: the TLS policy is SMTP_TLS, and with none the
// administrator chose a relay on a trusted network.
type plainAuth struct{ user, pass string }

func (a *plainAuth) Start(*smtp.ServerInfo) (string, []byte, error) {
	return "PLAIN", []byte("\x00" + a.user + "\x00" + a.pass), nil
}

func (a *plainAuth) Next(_ []byte, more bool) ([]byte, error) {
	if more {
		return nil, errors.New("unexpected server challenge")
	}
	return nil, nil
}

// ---------------------------------------------------------------------------
// Webhook and Telegram
// ---------------------------------------------------------------------------

var httpClient = &http.Client{Timeout: sendTimeout}

// Webhook posts the message as JSON.
type Webhook struct {
	URL    string
	Client *http.Client
}

func (h *Webhook) Name() string { return "webhook" }

func (h *Webhook) Send(ctx context.Context, m *Message) error {
	body, err := json.Marshal(struct {
		*Message
		Text string `json:"text"`
	}{m, m.Subject + "\n\n" + m.Text})
	if err != nil {
		return err
	}
	return post(ctx, h.Client, h.URL, body, "")
}

// Telegram sends through a bot to a chat.
type Telegram struct {
	Token  string
	Chat   string
	API    string // https://api.telegram.org unless set (tests)
	Client *http.Client
}

func (t *Telegram) Name() string { return "Telegram" }

func (t *Telegram) Send(ctx context.Context, m *Message) error {
	api := t.API
	if api == "" {
		api = "https://api.telegram.org"
	}
	text := m.Subject + "\n\n" + m.Text
	if r := []rune(text); len(r) > 4000 {
		text = string(r[:3999]) + "…"
	}
	body, err := json.Marshal(map[string]any{"chat_id": t.Chat, "text": text, "disable_web_page_preview": true})
	if err != nil {
		return err
	}
	return post(ctx, t.Client, api+"/bot"+t.Token+"/sendMessage", body, t.Token)
}

// post sends JSON and expects a 2xx answer. secret is removed from errors:
// the Telegram token is part of the URL, which net/http errors quote.
func post(ctx context.Context, client *http.Client, url string, body []byte, secret string) error {
	if client == nil {
		client = httpClient
	}
	redact := func(err error) error {
		if secret == "" || err == nil {
			return err
		}
		return errors.New(strings.ReplaceAll(err.Error(), secret, "***"))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return redact(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "netio.logger")
	resp, err := client.Do(req)
	if err != nil {
		return redact(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		return redact(fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(msg))))
	}
	return nil
}
