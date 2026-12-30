// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package webauth

import (
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
)

// fakeStore is a UserStore with plain-text passwords that counts the
// (normally slow) Verify calls.
type fakeStore struct {
	mu       sync.Mutex
	accounts map[string][2]string // name -> password, role
	version  int
	verifies atomic.Int32
}

func (f *fakeStore) set(name, pass, role string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if pass == "" {
		delete(f.accounts, name)
	} else {
		f.accounts[name] = [2]string{pass, role}
	}
	f.version++
}

func (f *fakeStore) fp(name string) string {
	a := f.accounts[name]
	return a[0] + "|" + a[1]
}

func (f *fakeStore) Verify(name, pass string) (string, string, bool) {
	f.verifies.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	a, ok := f.accounts[name]
	if !ok || a[0] != pass {
		return "", "", false
	}
	return a[1], f.fp(name), true
}

func (f *fakeStore) Role(name string) (string, string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a, ok := f.accounts[name]
	if !ok {
		return "", "", false
	}
	return a[1], f.fp(name), true
}

func newStoreAuth(c *clock) (*fakeStore, http.Handler) {
	store := &fakeStore{accounts: map[string][2]string{"ayse": {"op-pass-123", "operator"}}}
	a := New(Options{User: "admin", Pass: "s3cret", Users: store, Public: publicPath, Now: c.now})
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/login", a.Login)
	mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(User(r) + "/" + Role(r)))
	}))
	return store, a.Wrap(mux)
}

func TestStoreUsersAndRoles(t *testing.T) {
	c := newClock()
	store, h := newStoreAuth(c)

	ck := sessionCookie(t, login(h, "ayse", "op-pass-123", ""))
	req := request("GET", "/api/x")
	req.AddCookie(ck)
	if rec := serve(h, req); rec.Body.String() != "ayse/operator" {
		t.Fatalf("operator session: %d %s", rec.Code, rec.Body)
	}
	admin := sessionCookie(t, login(h, "admin", "s3cret", ""))
	req = request("GET", "/api/x")
	req.AddCookie(admin)
	if rec := serve(h, req); rec.Body.String() != "admin/admin" {
		t.Fatalf("built-in: %s", rec.Body)
	}

	// Any change of the account (role, password, deletion) ends its sessions.
	store.set("ayse", "op-pass-123", "admin")
	req = request("GET", "/api/x")
	req.AddCookie(ck)
	if rec := serve(h, req); rec.Code != http.StatusUnauthorized {
		t.Fatalf("session survived a change of the account: %d %s", rec.Code, rec.Body)
	}
	ck = sessionCookie(t, login(h, "ayse", "op-pass-123", ""))
	store.set("ayse", "", "")
	req = request("GET", "/api/x")
	req.AddCookie(ck)
	if rec := serve(h, req); rec.Code != http.StatusUnauthorized {
		t.Fatalf("session of a deleted account: %d", rec.Code)
	}
}

func TestBasicCache(t *testing.T) {
	c := newClock()
	store, h := newStoreAuth(c)
	basic := func() *http.Request {
		req := request("GET", "/api/x")
		req.SetBasicAuth("ayse", "op-pass-123")
		return req
	}
	for i := 0; i < 5; i++ {
		if rec := serve(h, basic()); rec.Body.String() != "ayse/operator" {
			t.Fatalf("basic: %d %s", rec.Code, rec.Body)
		}
	}
	if n := store.verifies.Load(); n != 1 {
		t.Fatalf("%d password checks for 5 requests, want 1", n)
	}
	c.add(basicCacheTTL)
	serve(h, basic())
	if n := store.verifies.Load(); n != 2 {
		t.Fatalf("cache did not expire: %d", n)
	}
	store.set("ayse", "new-pass-456", "operator")
	if rec := serve(h, basic()); rec.Code != http.StatusUnauthorized {
		t.Fatalf("old password still works from the cache: %d", rec.Code)
	}
}

// Parallel wrong guesses are counted before the slow check: no more get
// through than one client could try one after the other.
func TestParallelGuesses(t *testing.T) {
	c := newClock()
	store, h := newStoreAuth(c)
	var wg sync.WaitGroup
	var unauthorized atomic.Int32
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := request("GET", "/api/x")
			req.SetBasicAuth("ayse", "guess")
			if serve(h, req).Code == http.StatusUnauthorized {
				unauthorized.Add(1)
			}
		}()
	}
	wg.Wait()
	if n := store.verifies.Load(); n > freeFailures {
		t.Fatalf("%d passwords checked, at most %d allowed", n, freeFailures)
	}
	if n := unauthorized.Load(); n > freeFailures {
		t.Fatalf("%d guesses answered, want at most %d", n, freeFailures)
	}
}
