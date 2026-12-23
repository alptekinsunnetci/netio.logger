// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

// Package webauth protects the web UI. Browsers sign in through a login form
// and get a server-side session; scripts can keep using HTTP Basic
// authentication. Repeated failures from one address are slowed down.
package webauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// CookieName is the session cookie. LoginPath is where Login must be
// mounted; it is always reachable without a session.
const (
	CookieName = "netio_session"
	LoginPath  = "/api/login"
)

// BackgroundHeader marks requests the UI makes on its own, such as the
// status page's auto refresh. They do not count as activity, so a page left
// open still logs out after the idle timeout.
const BackgroundHeader = "X-Netio-Background"

const (
	DefaultIdleTimeout = 30 * time.Minute
	DefaultMaxAge      = 12 * time.Hour

	maxSessions   = 1000
	maxTracked    = 10000
	freeFailures  = 5                // failures before the first lockout
	firstLockout  = 30 * time.Second // doubled for every further failure
	maxLockout    = 15 * time.Minute
	forgetFailure = time.Hour
)

// Method tells how a request was authenticated.
type Method string

const (
	MethodSession Method = "session"
	MethodBasic   Method = "basic"
)

// Options configures Auth.
type Options struct {
	User, Pass  string
	Secure      bool          // set the Secure flag on the cookie (HTTPS)
	IdleTimeout time.Duration // session ends after this long without requests
	MaxAge      time.Duration // session ends this long after login
	// Public reports paths served without authentication, such as the login
	// page and its assets.
	Public func(path string) bool
	// Audit, if set, receives login, logout and failed authentication events.
	Audit func(r *http.Request, user, action, detail string)
	Now   func() time.Time
}

// Auth authenticates requests.
type Auth struct {
	opts               Options
	wantUser, wantPass [sha256.Size]byte

	mu       sync.Mutex
	sessions map[[sha256.Size]byte]*session // keyed by the token's digest
	failures map[string]*failure            // keyed by clientKey
}

type session struct {
	user          string
	created, seen time.Time
}

type failure struct {
	count       int // failures since the last success
	last, until time.Time
	reported    bool // the current lockout has been written to the audit log
}

// New returns an Auth for the given options.
func New(o Options) *Auth {
	if o.IdleTimeout <= 0 {
		o.IdleTimeout = DefaultIdleTimeout
	}
	if o.MaxAge <= 0 {
		o.MaxAge = DefaultMaxAge
	}
	if o.Public == nil {
		o.Public = func(string) bool { return false }
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Auth{
		opts:     o,
		wantUser: sha256.Sum256([]byte(o.User)),
		wantPass: sha256.Sum256([]byte(o.Pass)),
		sessions: make(map[[sha256.Size]byte]*session),
		failures: make(map[string]*failure),
	}
}

type ctxKey struct{}

type identity struct {
	user   string
	method Method
}

// User returns the authenticated user of a request, or "".
func User(r *http.Request) string {
	id, _ := r.Context().Value(ctxKey{}).(identity)
	return id.user
}

// MethodOf returns how the request was authenticated, or "".
func MethodOf(r *http.Request) Method {
	id, _ := r.Context().Value(ctxKey{}).(identity)
	return id.method
}

// Wrap requires authentication for every path that is not public. Page
// requests without a session are redirected to /login; API requests get 401.
func (a *Auth) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == LoginPath || a.opts.Public(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		if user, ok := a.sessionUser(r); ok {
			next.ServeHTTP(w, withIdentity(r, user, MethodSession))
			return
		}
		if user, pass, ok := r.BasicAuth(); ok {
			ok, wait, first := a.check(clientKey(r), user, pass)
			if wait > 0 {
				if first {
					a.audit(r, user, "auth_blocked", "basic")
				}
				tooMany(w, wait)
				return
			}
			if !ok {
				a.audit(r, user, "auth_failed", "basic")
				a.unauthorized(w, r)
				return
			}
			next.ServeHTTP(w, withIdentity(r, user, MethodBasic))
			return
		}
		a.unauthorized(w, r)
	})
}

func withIdentity(r *http.Request, user string, m Method) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), ctxKey{}, identity{user, m}))
}

// unauthorized redirects pages to the login form. API clients get 401; the
// Basic challenge is only sent to clients other than the web UI, whose
// requests carry X-Requested-With, so that browsers do not show their own
// password dialog.
func (a *Auth) unauthorized(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		if r.Header.Get("X-Requested-With") == "" {
			w.Header().Set("WWW-Authenticate", `Basic realm="netio.logger", charset="UTF-8"`)
		}
		writeError(w, http.StatusUnauthorized, "Oturum açmanız gerekiyor")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeError(w, http.StatusUnauthorized, "Oturum açmanız gerekiyor")
		return
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// valid compares the credentials as SHA-256 digests in constant time, so
// neither their content nor their length leaks through timing. An empty
// password never authenticates.
func (a *Auth) valid(user, pass string) bool {
	gotUser := sha256.Sum256([]byte(user))
	gotPass := sha256.Sum256([]byte(pass))
	userOK := subtle.ConstantTimeCompare(gotUser[:], a.wantUser[:])
	passOK := subtle.ConstantTimeCompare(gotPass[:], a.wantPass[:])
	return a.opts.Pass != "" && userOK&passOK == 1
}

// Login handles POST LoginPath with a JSON body {"username","password"}.
func (a *Auth) Login(w http.ResponseWriter, r *http.Request) {
	if !SameOrigin(r) {
		writeError(w, http.StatusForbidden, "Geçersiz istek kaynağı")
		return
	}
	if ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); ct != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "Content-Type application/json olmalı")
		return
	}
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "Geçersiz istek")
		return
	}
	ok, wait, first := a.check(clientKey(r), body.Username, body.Password)
	if wait > 0 {
		if first {
			a.audit(r, body.Username, "login_blocked", "")
		}
		tooMany(w, wait)
		return
	}
	if !ok {
		a.audit(r, body.Username, "login_failed", "")
		writeError(w, http.StatusUnauthorized, "Kullanıcı adı veya şifre hatalı")
		return
	}
	token, err := a.newSession(body.Username)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Oturum oluşturulamadı")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: CookieName, Value: token, Path: "/",
		HttpOnly: true, Secure: a.opts.Secure, SameSite: http.SameSiteLaxMode,
	})
	a.audit(r, body.Username, "login", "")
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"user": body.Username})
}

// Logout handles POST /api/logout.
func (a *Auth) Logout(w http.ResponseWriter, r *http.Request) {
	if !SameOrigin(r) {
		writeError(w, http.StatusForbidden, "Geçersiz istek kaynağı")
		return
	}
	if c, err := r.Cookie(CookieName); err == nil {
		key := sha256.Sum256([]byte(c.Value))
		a.mu.Lock()
		delete(a.sessions, key)
		a.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{
		Name: CookieName, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: a.opts.Secure, SameSite: http.SameSiteLaxMode,
	})
	a.audit(r, User(r), "logout", "")
	w.WriteHeader(http.StatusNoContent)
}

// SessionInfo describes the session of a request, for the UI.
type SessionInfo struct {
	User      string    `json:"user"`
	Method    Method    `json:"method"`
	ExpiresAt time.Time `json:"expires_at,omitzero"`
}

// Info returns the session details of an authenticated request.
func (a *Auth) Info(r *http.Request) SessionInfo {
	info := SessionInfo{User: User(r), Method: MethodOf(r)}
	if info.Method != MethodSession {
		return info
	}
	if c, err := r.Cookie(CookieName); err == nil {
		key := sha256.Sum256([]byte(c.Value))
		a.mu.Lock()
		if s, ok := a.sessions[key]; ok {
			info.ExpiresAt = minTime(s.seen.Add(a.opts.IdleTimeout), s.created.Add(a.opts.MaxAge))
		}
		a.mu.Unlock()
	}
	return info
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func (a *Auth) newSession(user string) (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(b[:])
	now := a.opts.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.sessions) >= maxSessions {
		a.expireSessions(now)
		for len(a.sessions) >= maxSessions { // drop the least recently used
			var oldest [sha256.Size]byte
			var at time.Time
			for k, s := range a.sessions {
				if at.IsZero() || s.seen.Before(at) {
					oldest, at = k, s.seen
				}
			}
			delete(a.sessions, oldest)
		}
	}
	a.sessions[sha256.Sum256([]byte(token))] = &session{user: user, created: now, seen: now}
	return token, nil
}

func (a *Auth) sessionUser(r *http.Request) (string, bool) {
	c, err := r.Cookie(CookieName)
	if err != nil || c.Value == "" {
		return "", false
	}
	key := sha256.Sum256([]byte(c.Value))
	now := a.opts.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	s, ok := a.sessions[key]
	if !ok {
		return "", false
	}
	if a.expired(s, now) {
		delete(a.sessions, key)
		return "", false
	}
	if r.Header.Get(BackgroundHeader) == "" {
		s.seen = now
	}
	return s.user, true
}

func (a *Auth) expired(s *session, now time.Time) bool {
	return now.Sub(s.seen) >= a.opts.IdleTimeout || now.Sub(s.created) >= a.opts.MaxAge
}

func (a *Auth) expireSessions(now time.Time) {
	for k, s := range a.sessions {
		if a.expired(s, now) {
			delete(a.sessions, k)
		}
	}
}

// check verifies credentials sent by the client identified by key. While the
// client is locked out the password is not checked and wait tells how long
// it still has to wait; first is true for the first refused attempt of a
// lockout, so that only that one is audited.
//
// The lockout test, the password check and the bookkeeping happen under one
// lock, so parallel requests get no more guesses than sequential ones. The
// check itself is two SHA-256 digests, cheap enough to hold the lock for.
func (a *Auth) check(key, user, pass string) (ok bool, wait time.Duration, first bool) {
	now := a.opts.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	f := a.failures[key]
	if f != nil && now.Sub(f.last) >= forgetFailure && !f.until.After(now) {
		delete(a.failures, key)
		f = nil
	}
	if f != nil {
		if wait := f.until.Sub(now); wait > 0 {
			first = !f.reported
			f.reported = true
			return false, wait, first
		}
	}
	if a.valid(user, pass) {
		delete(a.failures, key)
		return true, 0, false
	}
	if f == nil {
		a.makeRoom(now)
		f = &failure{}
		a.failures[key] = f
	}
	f.count++
	f.last = now
	if f.count >= freeFailures {
		lock := maxLockout
		if shift := f.count - freeFailures; shift < 10 {
			lock = min(firstLockout<<shift, maxLockout)
		}
		f.until = now.Add(lock)
		f.reported = false
	}
	return false, 0, false
}

// makeRoom keeps the failure table bounded. Entries that are not locked out
// go first; dropping one at most gives its client its free attempts back.
// Locked entries go only when every entry is locked, the one that ends
// soonest first, so a flood of new addresses cannot lift a lockout. Called
// with a.mu held.
func (a *Auth) makeRoom(now time.Time) {
	if len(a.failures) < maxTracked {
		return
	}
	for k, f := range a.failures {
		if !f.until.After(now) {
			delete(a.failures, k)
		}
	}
	for len(a.failures) >= maxTracked {
		var soonest string
		var soonestAt time.Time
		for k, f := range a.failures {
			if soonest == "" || f.until.Before(soonestAt) {
				soonest, soonestAt = k, f.until
			}
		}
		delete(a.failures, soonest)
	}
}

func (a *Auth) audit(r *http.Request, user, action, detail string) {
	if a.opts.Audit != nil {
		a.opts.Audit(r, user, action, detail)
	}
}

func tooMany(w http.ResponseWriter, wait time.Duration) {
	secs := int(wait.Round(time.Second) / time.Second)
	if secs < 1 {
		secs = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	writeError(w, http.StatusTooManyRequests,
		"Çok fazla hatalı deneme. "+strconv.Itoa(secs)+" saniye sonra tekrar deneyin")
}

func writeError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// clientKey identifies the peer for the lockout. IPv6 clients are grouped
// by their /64 prefix, since a single host usually controls a whole /64.
// X-Forwarded-For is not trusted.
func clientKey(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	addr = addr.Unmap()
	if addr.Is6() {
		prefix, _ := addr.WithZone("").Prefix(64)
		return prefix.String()
	}
	return addr.String()
}

// SameOrigin rejects cross-site requests (CSRF). Browsers send Origin and
// Sec-Fetch-Site on POST requests; requests without them (e.g. curl) are
// allowed.
func SameOrigin(r *http.Request) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
		return false
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	return err == nil && u.Host == r.Host
}
