// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package webauth

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time      { return c.t }
func (c *clock) add(d time.Duration) { c.t = c.t.Add(d) }
func newClock() *clock               { return &clock{time.Date(2026, 3, 6, 12, 0, 0, 0, time.UTC)} }
func okHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(User(r) + "/" + string(MethodOf(r)))) })
}
func publicPath(p string) bool                  { return p == "/login" || strings.HasPrefix(p, "/assets/") }
func request(method, path string) *http.Request { return httptest.NewRequest(method, path, nil) }

func newAuth(c *clock, events *[]string) (*Auth, http.Handler) {
	a := New(Options{
		User: "admin", Pass: "s3cret", Public: publicPath, Now: c.now,
		Audit: func(r *http.Request, user, action, detail string) {
			if events != nil {
				*events = append(*events, action+":"+user)
			}
		},
	})
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/login", a.Login)
	mux.HandleFunc("POST /api/logout", a.Logout)
	mux.Handle("/", okHandler())
	return a, a.Wrap(mux)
}

func login(h http.Handler, user, pass, ip string) *httptest.ResponseRecorder {
	body, _ := json.Marshal(map[string]string{"username": user, "password": pass})
	req := httptest.NewRequest("POST", "/api/login", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	if ip != "" {
		req.RemoteAddr = ip + ":40000"
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func sessionCookie(t *testing.T, rec *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	for _, c := range rec.Result().Cookies() {
		if c.Name == CookieName {
			return c
		}
	}
	t.Fatalf("no session cookie (status %d, body %s)", rec.Code, rec.Body)
	return nil
}

func serve(h http.Handler, req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestUnauthenticated(t *testing.T) {
	_, h := newAuth(newClock(), nil)

	rec := serve(h, request("GET", "/"))
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login" {
		t.Fatalf("page: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if c := serve(h, request("GET", "/login")).Code; c != http.StatusOK {
		t.Fatalf("login page is public: %d", c)
	}
	if c := serve(h, request("GET", "/assets/app.css")).Code; c != http.StatusOK {
		t.Fatalf("assets are public: %d", c)
	}

	rec = serve(h, request("GET", "/api/logs"))
	if rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") == "" {
		t.Fatalf("api from a script: %d, challenge %q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}
	req := request("GET", "/api/logs")
	req.Header.Set("X-Requested-With", "fetch")
	rec = serve(h, req)
	if rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") != "" {
		t.Fatalf("api from the UI must not trigger the browser dialog: %d %q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}
}

func TestSessionLifecycle(t *testing.T) {
	c := newClock()
	var events []string
	a, h := newAuth(c, &events)

	if rec := login(h, "admin", "wrong", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong password: %d", rec.Code)
	}
	rec := login(h, "admin", "s3cret", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("login: %d %s", rec.Code, rec.Body)
	}
	cookie := sessionCookie(t, rec)
	if !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode || cookie.Path != "/" {
		t.Fatalf("cookie flags: %+v", cookie)
	}

	get := func() *httptest.ResponseRecorder {
		req := request("GET", "/")
		req.AddCookie(cookie)
		return serve(h, req)
	}
	if rec := get(); rec.Code != http.StatusOK || rec.Body.String() != "admin/session" {
		t.Fatalf("with session: %d %q", rec.Code, rec.Body)
	}

	// Activity keeps the session alive; the absolute limit still applies.
	for i := 0; i < 30; i++ {
		c.add(25 * time.Minute)
		if rec := get(); rec.Code != http.StatusOK && c.t.Sub(newClock().t) < DefaultMaxAge {
			t.Fatalf("active session ended after %v", c.t.Sub(newClock().t))
		}
	}
	if rec := get(); rec.Code != http.StatusSeeOther {
		t.Fatalf("session older than MaxAge: %d", rec.Code)
	}

	// Idle timeout.
	cookie = sessionCookie(t, login(h, "admin", "s3cret", ""))
	c.add(DefaultIdleTimeout + time.Second)
	if rec := get(); rec.Code != http.StatusSeeOther {
		t.Fatalf("idle session: %d", rec.Code)
	}

	// Requests the UI makes on its own do not keep the session alive.
	cookie = sessionCookie(t, login(h, "admin", "s3cret", ""))
	background := func() int {
		req := request("GET", "/")
		req.AddCookie(cookie)
		req.Header.Set(BackgroundHeader, "1")
		return serve(h, req).Code
	}
	c.add(20 * time.Minute)
	if code := background(); code != http.StatusOK {
		t.Fatalf("background request in a live session: %d", code)
	}
	c.add(DefaultIdleTimeout - 20*time.Minute)
	if code := background(); code != http.StatusSeeOther {
		t.Fatalf("background requests kept the session alive: %d", code)
	}

	// Logout.
	cookie = sessionCookie(t, login(h, "admin", "s3cret", ""))
	req := request("POST", "/api/logout")
	req.AddCookie(cookie)
	if rec := serve(h, req); rec.Code != http.StatusNoContent {
		t.Fatalf("logout: %d", rec.Code)
	}
	if rec := get(); rec.Code != http.StatusSeeOther {
		t.Fatalf("after logout: %d", rec.Code)
	}
	if len(a.sessions) != 0 {
		t.Fatalf("%d sessions left", len(a.sessions))
	}

	want := "login_failed:admin login:admin login:admin login:admin login:admin logout:admin"
	if got := strings.Join(events, " "); got != want {
		t.Fatalf("audit events:\n got %s\nwant %s", got, want)
	}
}

func TestBasicAuth(t *testing.T) {
	_, h := newAuth(newClock(), nil)
	req := request("GET", "/api/logs")
	req.SetBasicAuth("admin", "s3cret")
	if rec := serve(h, req); rec.Code != http.StatusOK || rec.Body.String() != "admin/basic" {
		t.Fatalf("basic: %d %q", rec.Code, rec.Body)
	}
	req = request("GET", "/api/logs")
	req.SetBasicAuth("admin", "nope")
	if rec := serve(h, req); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong basic password: %d", rec.Code)
	}
}

func TestEmptyPasswordNeverAuthenticates(t *testing.T) {
	a := New(Options{User: "admin", Pass: ""})
	h := a.Wrap(okHandler())
	req := request("GET", "/api/x")
	req.SetBasicAuth("admin", "")
	if rec := serve(h, req); rec.Code != http.StatusUnauthorized {
		t.Fatalf("empty password: %d", rec.Code)
	}
}

func TestLockout(t *testing.T) {
	c := newClock()
	_, h := newAuth(c, nil)
	for i := 0; i < freeFailures; i++ {
		if rec := login(h, "admin", "x", "192.0.2.1"); rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: %d", i+1, rec.Code)
		}
	}
	rec := login(h, "admin", "s3cret", "192.0.2.1")
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "30" {
		t.Fatalf("locked: %d retry-after %q", rec.Code, rec.Header().Get("Retry-After"))
	}
	// Other addresses are not affected.
	if rec := login(h, "admin", "s3cret", "192.0.2.2"); rec.Code != http.StatusOK {
		t.Fatalf("other address: %d", rec.Code)
	}
	// Basic authentication is locked too.
	req := request("GET", "/api/logs")
	req.RemoteAddr = "192.0.2.1:1"
	req.SetBasicAuth("admin", "s3cret")
	if rec := serve(h, req); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("basic while locked: %d", rec.Code)
	}

	// Each further failure doubles the wait.
	c.add(31 * time.Second)
	login(h, "admin", "x", "192.0.2.1")
	if rec := login(h, "admin", "s3cret", "192.0.2.1"); rec.Header().Get("Retry-After") != "60" {
		t.Fatalf("second lockout: %d %q", rec.Code, rec.Header().Get("Retry-After"))
	}
	c.add(61 * time.Second)
	if rec := login(h, "admin", "s3cret", "192.0.2.1"); rec.Code != http.StatusOK {
		t.Fatalf("after the lockout: %d", rec.Code)
	}
	// A success resets the counter.
	if rec := login(h, "admin", "x", "192.0.2.1"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("after reset: %d", rec.Code)
	}
}

func TestLoginRejectsCrossSite(t *testing.T) {
	_, h := newAuth(newClock(), nil)
	req := httptest.NewRequest("POST", "/api/login", strings.NewReader(`{"username":"admin","password":"s3cret"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://evil.example")
	if rec := serve(h, req); rec.Code != http.StatusForbidden {
		t.Fatalf("cross-site login: %d", rec.Code)
	}
	req = httptest.NewRequest("POST", "/api/login", strings.NewReader(`username=admin&password=s3cret`))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if rec := serve(h, req); rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("form login: %d", rec.Code)
	}
}

func TestSessionLimit(t *testing.T) {
	c := newClock()
	a, h := newAuth(c, nil)
	for i := 0; i < maxSessions+5; i++ {
		c.add(time.Second)
		login(h, "admin", "s3cret", "")
	}
	if len(a.sessions) != maxSessions {
		t.Fatalf("%d sessions, want %d", len(a.sessions), maxSessions)
	}
}

// Parallel guesses get no more attempts than sequential ones.
func TestLockoutParallel(t *testing.T) {
	_, h := newAuth(newClock(), nil)
	const n = 40
	codes := make(chan int, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes <- login(h, "admin", "x", "192.0.2.7").Code
		}()
	}
	wg.Wait()
	close(codes)
	count := map[int]int{}
	for c := range codes {
		count[c]++
	}
	if count[http.StatusUnauthorized] != freeFailures || count[http.StatusTooManyRequests] != n-freeFailures {
		t.Fatalf("status counts: %v", count)
	}
}

// Correct parallel requests are never locked out.
func TestParallelBasicAuth(t *testing.T) {
	_, h := newAuth(newClock(), nil)
	var wg sync.WaitGroup
	var bad atomic.Int32
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := request("GET", "/api/x")
			req.RemoteAddr = "192.0.2.8:1"
			req.SetBasicAuth("admin", "s3cret")
			if serve(h, req).Code != http.StatusOK {
				bad.Add(1)
			}
		}()
	}
	wg.Wait()
	if bad.Load() != 0 {
		t.Fatalf("%d correct requests refused", bad.Load())
	}
}

func TestLockoutIPv6Prefix(t *testing.T) {
	_, h := newAuth(newClock(), nil)
	try := func(addr, pass string) int {
		body, _ := json.Marshal(map[string]string{"username": "admin", "password": pass})
		req := httptest.NewRequest("POST", "/api/login", strings.NewReader(string(body)))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "[" + addr + "]:40000"
		return serve(h, req).Code
	}
	for i := 1; i <= freeFailures; i++ {
		if c := try(fmt.Sprintf("2001:db8:0:5::%x", i), "x"); c != http.StatusUnauthorized {
			t.Fatalf("attempt %d: %d", i, c)
		}
	}
	if c := try("2001:db8:0:5:ffff::1", "s3cret"); c != http.StatusTooManyRequests {
		t.Fatalf("same /64: %d", c)
	}
	if c := try("2001:db8:0:6::1", "s3cret"); c != http.StatusOK {
		t.Fatalf("other /64: %d", c)
	}
}

func TestLockoutAuditedOnce(t *testing.T) {
	var events []string
	_, h := newAuth(newClock(), &events)
	for i := 0; i < freeFailures+5; i++ {
		login(h, "admin", "x", "192.0.2.9")
	}
	blocked := 0
	for _, e := range events {
		if strings.HasPrefix(e, "login_blocked:") {
			blocked++
		}
	}
	if blocked != 1 {
		t.Fatalf("login_blocked events: %d (%v)", blocked, events)
	}
}

// Filling the failure table from many addresses does not lift a lockout.
func TestFailureTableBounded(t *testing.T) {
	c := newClock()
	a, _ := newAuth(c, nil)
	for i := 0; i < freeFailures; i++ {
		a.check("192.0.2.10", "admin", "x")
	}
	for i := 0; i < maxTracked+100; i++ {
		a.check(fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255), "admin", "x")
	}
	if len(a.failures) > maxTracked {
		t.Fatalf("table has %d entries", len(a.failures))
	}
	if _, _, _, wait, _ := a.check("192.0.2.10", "admin", "s3cret"); wait <= 0 {
		t.Fatal("lockout lifted by the flood")
	}
}

func TestClientKey(t *testing.T) {
	for addr, want := range map[string]string{
		"192.0.2.1:5":              "192.0.2.1",
		"[::ffff:192.0.2.1]:5":     "192.0.2.1",
		"[2001:db8:1:2:3:4:5:6]:5": "2001:db8:1:2::/64",
		"[fe80::1%eth0]:5":         "fe80::/64",
		"pipe":                     "pipe",
	} {
		req := request("GET", "/")
		req.RemoteAddr = addr
		if got := clientKey(req); got != want {
			t.Errorf("clientKey(%q) = %q, want %q", addr, got, want)
		}
	}
}
