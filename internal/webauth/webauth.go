// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

// Package webauth protects the web UI with HTTP Basic authentication.
package webauth

import (
	"crypto/sha256"
	"crypto/subtle"
	"net/http"
)

// BasicAuth requires the given credentials. Both values are compared as
// SHA-256 digests in constant time, so neither their content nor their length
// leaks through timing. An empty password never authenticates.
func BasicAuth(next http.Handler, username, password string) http.Handler {
	wantUser := sha256.Sum256([]byte(username))
	wantPass := sha256.Sum256([]byte(password))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		gotUser := sha256.Sum256([]byte(user))
		gotPass := sha256.Sum256([]byte(pass))
		userOK := subtle.ConstantTimeCompare(gotUser[:], wantUser[:])
		passOK := subtle.ConstantTimeCompare(gotPass[:], wantPass[:])
		if !ok || password == "" || userOK&passOK != 1 {
			w.Header().Set("WWW-Authenticate", `Basic realm="netio.logger", charset="UTF-8"`)
			http.Error(w, "Yetkisiz erişim", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}
