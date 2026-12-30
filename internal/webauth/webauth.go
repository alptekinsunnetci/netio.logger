// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

// Package webauth protects the web UI. Browsers sign in through a login form
// and get a server-side session; scripts can keep using HTTP Basic
// authentication. Repeated failures from one address are slowed down.
//
// There is one built-in administrator (WEB_USER / WEB_PASS) and, through a
// UserStore, any number of further accounts with a role. The role is looked
// up on every request, so changing, disabling or deleting an account takes
// effect at once, also for its open sessions.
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
	maxBasicCache = 1000
	basicCacheTTL = 5 * time.Minute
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

// RoleAdmin is the role of the built-in user. Other roles come from the
// UserStore.
const RoleAdmin = "admin"

// builtinFP is the fingerprint of the built-in user, whose credentials only
// change with a restart.
const builtinFP = "\x00builtin"

// UserStore holds the accounts besides the built-in administrator. Verify
// is slow (a password hash); Role is cheap. Both return a fingerprint that
// changes whenever the account's password, role or state changes; sessions
// and cached Basic credentials are bound to it.
type UserStore interface {
	Verify(name, pass string) (role, fingerprint string, ok bool)
	Role(name string) (role, fingerprint string, ok bool)
}

// Options configures Auth.
type Options struct {
	User, Pass  string        // the built-in administrator
	Users       UserStore     // further accounts; nil for none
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
	sessions map[[sha256.Size]byte]*session    // keyed by the token's digest
	failures map[string]*failure               // keyed by clientKey
	basic    map[[sha256.Size]byte]*cachedCred // verified Basic credentials, keyed by their digest
}

type session struct {
	user, fp      string
	created, seen time.Time
}

// cachedCred spares scripts that use Basic authentication a password hash
// per request.
type cachedCred struct {
	user, fp string
	until    time.Time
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
		basic:    make(map[[sha256.Size]byte]*cachedCred),
	}
}

type ctxKey struct{}

type identity struct {
	user, role string
	method     Method
}

// User returns the authenticated user of a request, or "".
func User(r *http.Request) string {
	id, _ := r.Context().Value(ctxKey{}).(identity)
	return id.user
}

// Role returns the role of the authenticated user of a request, or "".
func Role(r *http.Request) string {
	id, _ := r.Context().Value(ctxKey{}).(identity)
	return id.role
}

// IsAdmin reports whether the request comes from an administrator.
func IsAdmin(r *http.Request) bool { return Role(r) == RoleAdmin }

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
		if user, role, ok := a.sessionUser(r); ok {
			next.ServeHTTP(w, withIdentity(r, user, role, MethodSession))
			return
		}
		if user, pass, ok := r.BasicAuth(); ok {
			if role, ok := a.cachedBasic(user, pass); ok {
				next.ServeHTTP(w, withIdentity(r, user, role, MethodBasic))
				return
			}
			role, fp, ok, wait, first := a.check(clientKey(r), user, pass)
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
			a.cacheBasic(user, pass, fp)
			next.ServeHTTP(w, withIdentity(r, user, role, MethodBasic))
			return
		}
		a.unauthorized(w, r)
	})
}

func withIdentity(r *http.Request, user, role string, m Method) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), ctxKey{}, identity{user, role, m}))
}

// resolve returns the current role of an account whose credentials were
// verified with fingerprint fp, and false if the account was changed since.
func (a *Auth) resolve(user, fp string) (string, bool) {
	if fp == builtinFP {
		return RoleAdmin, user == a.opts.User
	}
	if a.opts.Users == nil {
		return "", false
	}
	role, cur, ok := a.opts.Users.Role(user)
	if !ok || subtle.ConstantTimeCompare([]byte(cur), []byte(fp)) != 1 {
		return "", false
	}
	return role, true
}

func basicKey(user, pass string) [sha256.Size]byte {
	return sha256.Sum256([]byte(user + "\x00" + pass))
}

func (a *Auth) cachedBasic(user, pass string) (string, bool) {
	key := basicKey(user, pass)
	now := a.opts.Now()
	a.mu.Lock()
	c, ok := a.basic[key]
	if ok && !now.Before(c.until) {
		delete(a.basic, key)
		ok = false
	}
	a.mu.Unlock()
	if !ok || c.user != user {
		return "", false
	}
	role, ok := a.resolve(user, c.fp)
	if !ok {
		a.mu.Lock()
		delete(a.basic, key)
		a.mu.Unlock()
	}
	return role, ok
}

func (a *Auth) cacheBasic(user, pass, fp string) {
	now := a.opts.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.basic) >= maxBasicCache {
		for k, c := range a.basic {
			if !now.Before(c.until) || len(a.basic) >= maxBasicCache {
				delete(a.basic, k)
			}
		}
	}
	a.basic[basicKey(user, pass)] = &cachedCred{user: user, fp: fp, until: now.Add(basicCacheTTL)}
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

// valid compares the credentials with the built-in user's as SHA-256
// digests in constant time, so neither their content nor their length leaks
// through timing. An empty password never authenticates.
func (a *Auth) valid(user, pass string) bool {
	gotUser := sha256.Sum256([]byte(user))
	gotPass := sha256.Sum256([]byte(pass))
	userOK := subtle.ConstantTimeCompare(gotUser[:], a.wantUser[:])
	passOK := subtle.ConstantTimeCompare(gotPass[:], a.wantPass[:])
	return a.opts.Pass != "" && userOK&passOK == 1
}

// verify checks credentials against the built-in user and the store. Wrong
// credentials always cost one password hash, whether the account exists or
// not.
func (a *Auth) verify(user, pass string) (role, fp string, ok bool) {
	if a.valid(user, pass) {
		return RoleAdmin, builtinFP, true
	}
	if a.opts.Users == nil {
		return "", "", false
	}
	return a.opts.Users.Verify(user, pass)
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
	role, fp, ok, wait, first := a.check(clientKey(r), body.Username, body.Password)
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
	token, err := a.newSession(body.Username, fp)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Oturum oluşturulamadı")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: CookieName, Value: token, Path: "/",
		HttpOnly: true, Secure: a.opts.Secure, SameSite: http.SameSiteLaxMode,
	})
	a.audit(r, body.Username, "login", "role="+role)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"user": body.Username, "role": role})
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
	Role      string    `json:"role"`
	Builtin   bool      `json:"builtin"` // the WEB_USER account, whose password is set in the configuration
	Method    Method    `json:"method"`
	ExpiresAt time.Time `json:"expires_at,omitzero"`
}

// Info returns the session details of an authenticated request.
func (a *Auth) Info(r *http.Request) SessionInfo {
	info := SessionInfo{User: User(r), Role: Role(r), Method: MethodOf(r), Builtin: User(r) == a.opts.User}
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

func (a *Auth) newSession(user, fp string) (string, error) {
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
	a.sessions[sha256.Sum256([]byte(token))] = &session{user: user, fp: fp, created: now, seen: now}
	return token, nil
}

func (a *Auth) sessionUser(r *http.Request) (user, role string, ok bool) {
	c, err := r.Cookie(CookieName)
	if err != nil || c.Value == "" {
		return "", "", false
	}
	key := sha256.Sum256([]byte(c.Value))
	now := a.opts.Now()
	a.mu.Lock()
	s, ok := a.sessions[key]
	if ok && a.expired(s, now) {
		delete(a.sessions, key)
		ok = false
	}
	var fp string
	if ok {
		user, fp = s.user, s.fp
	}
	a.mu.Unlock()
	if !ok {
		return "", "", false
	}
	// The account may have been changed or deleted since the login.
	if role, ok = a.resolve(user, fp); !ok {
		a.mu.Lock()
		delete(a.sessions, key)
		a.mu.Unlock()
		return "", "", false
	}
	if r.Header.Get(BackgroundHeader) == "" {
		a.mu.Lock()
		if s, ok := a.sessions[key]; ok {
			s.seen = now
		}
		a.mu.Unlock()
	}
	return user, role, true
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
// Every attempt is counted as a failure, under the lock, before the password
// is checked, and the count is cleared only if it turns out right; so
// parallel requests get no more guesses than sequential ones, while the slow
// password hash runs without holding the lock.
func (a *Auth) check(key, user, pass string) (role, fp string, ok bool, wait time.Duration, first bool) {
	now := a.opts.Now()
	a.mu.Lock()
	f := a.failures[key]
	if f != nil && now.Sub(f.last) >= forgetFailure && !f.until.After(now) {
		delete(a.failures, key)
		f = nil
	}
	if f != nil {
		if wait := f.until.Sub(now); wait > 0 {
			first = !f.reported
			f.reported = true
			a.mu.Unlock()
			return "", "", false, wait, first
		}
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
	a.mu.Unlock()

	role, fp, ok = a.verify(user, pass)
	if ok {
		a.mu.Lock()
		if a.failures[key] == f {
			delete(a.failures, key)
		}
		a.mu.Unlock()
	}
	return role, fp, ok, 0, false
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
