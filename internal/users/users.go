// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

// Package users keeps the web UI accounts besides the built-in administrator
// (WEB_USER / WEB_PASS). Passwords are stored as PBKDF2-SHA256 hashes in a
// JSON file that only the service account can read.
package users

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Roles. Operators search, export, look up NAT users, download archives and
// build evidence packages; administrators also manage users, settings and
// read the audit log.
const (
	RoleAdmin    = "admin"
	RoleOperator = "operator"
)

// ValidRole reports whether role is known.
func ValidRole(role string) bool { return role == RoleAdmin || role == RoleOperator }

// DefaultFile is the store's file name in the service's working directory.
const DefaultFile = "users.json"

// Iterations is the PBKDF2 cost of new hashes (the OWASP recommendation
// for PBKDF2-HMAC-SHA256). Tests lower it.
var Iterations = 600_000

const (
	saltSize       = 16
	keySize        = 32
	MinPasswordLen = 10
	maxPasswordLen = 256
)

var nameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$`)

// User is one account. Hash is never sent to clients.
type User struct {
	Name            string    `json:"name"`
	Role            string    `json:"role"`
	Hash            string    `json:"hash,omitempty"`
	Disabled        bool      `json:"disabled,omitempty"`
	Created         time.Time `json:"created"`
	Updated         time.Time `json:"updated"`
	PasswordChanged time.Time `json:"password_changed"`
}

// Store is the set of accounts, saved to a file on every change.
type Store struct {
	path    string
	builtin string // the WEB_USER name, which the store must not shadow
	now     func() time.Time

	mu    sync.RWMutex
	users map[string]*User
}

// Open loads the store at path; a missing file is an empty store.
func Open(path, builtin string) (*Store, error) {
	s := &Store{path: path, builtin: builtin, now: time.Now, users: map[string]*User{}}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	var file struct {
		Users []*User `json:"users"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for _, u := range file.Users {
		if u == nil || !nameRe.MatchString(u.Name) || !ValidRole(u.Role) {
			continue
		}
		s.users[strings.ToLower(u.Name)] = u
	}
	return s, nil
}

func (s *Store) key(name string) string { return strings.ToLower(name) }

// IsBuiltin reports whether name is the built-in administrator.
func (s *Store) IsBuiltin(name string) bool {
	return s.builtin != "" && strings.EqualFold(name, s.builtin)
}

// List returns the accounts without their hashes, sorted by name.
func (s *Store) List() []User {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]User, 0, len(s.users))
	for _, u := range s.users {
		c := *u
		c.Hash = ""
		out = append(out, c)
	}
	slices.SortFunc(out, func(a, b User) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// Role returns the role of an enabled account, and a fingerprint that
// changes whenever its password, role or state changes, so that sessions
// and cached credentials of an account end when it is changed.
func (s *Store) Role(name string) (role, fingerprint string, ok bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	u := s.users[s.key(name)]
	if u == nil || u.Disabled {
		return "", "", false
	}
	return u.Role, u.Role + "|" + u.Hash, true
}

// dummyHash is checked for unknown names, so that the time a failed login
// takes does not tell whether the account exists.
var dummyHash = sync.OnceValue(func() string {
	h, _ := hashPassword("not a password, only spends time")
	return h
})

// Verify checks a password. It always takes the time of one PBKDF2 run.
func (s *Store) Verify(name, pass string) (role, fingerprint string, ok bool) {
	s.mu.RLock()
	u := s.users[s.key(name)]
	var hash, r string
	disabled := true
	if u != nil {
		hash, r, disabled = u.Hash, u.Role, u.Disabled
	}
	s.mu.RUnlock()
	if u == nil {
		checkPassword(dummyHash(), pass)
		return "", "", false
	}
	if !checkPassword(hash, pass) || disabled {
		return "", "", false
	}
	return r, r + "|" + hash, true
}

// ErrExists and ErrNotFound are returned by Add, Update and Delete.
var (
	ErrExists   = errors.New("bu adla bir kullanıcı zaten var")
	ErrNotFound = errors.New("kullanıcı bulunamadı")
	ErrBuiltin  = errors.New("yerleşik yönetici hesabı arayüzden değiştirilemez; WEB_USER / WEB_PASS ayarlarını kullanın")
	// ErrSave wraps errors writing the file; the others are the caller's.
	ErrSave = errors.New("saving the user store")
)

// CheckName validates an account name.
func CheckName(name string) error {
	if !nameRe.MatchString(name) {
		return errors.New("kullanıcı adı 1-64 karakter olmalı; harf, rakam ve . _ @ - içerebilir")
	}
	return nil
}

// CheckPassword validates a new password.
func CheckPassword(pass string) error {
	n := utf8.RuneCountInString(pass)
	if n < MinPasswordLen {
		return fmt.Errorf("şifre en az %d karakter olmalı", MinPasswordLen)
	}
	if len(pass) > maxPasswordLen {
		return errors.New("şifre çok uzun")
	}
	return nil
}

// Add creates an account.
func (s *Store) Add(name, role, pass string) error {
	if err := CheckName(name); err != nil {
		return err
	}
	if s.IsBuiltin(name) {
		return ErrExists
	}
	if !ValidRole(role) {
		return errors.New("geçersiz rol")
	}
	if err := CheckPassword(pass); err != nil {
		return err
	}
	hash, err := hashPassword(pass)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.users[s.key(name)]; ok {
		return ErrExists
	}
	now := s.now().UTC()
	s.users[s.key(name)] = &User{Name: name, Role: role, Hash: hash, Created: now, Updated: now, PasswordChanged: now}
	if err := s.saveLocked(); err != nil {
		delete(s.users, s.key(name))
		return err
	}
	return nil
}

// Change describes an update; nil fields are left alone.
type Change struct {
	Role     *string
	Password *string
	Disabled *bool
}

// Update changes an account.
func (s *Store) Update(name string, c Change) error {
	if s.IsBuiltin(name) {
		return ErrBuiltin
	}
	var hash string
	if c.Password != nil {
		if err := CheckPassword(*c.Password); err != nil {
			return err
		}
		var err error
		if hash, err = hashPassword(*c.Password); err != nil {
			return err
		}
	}
	if c.Role != nil && !ValidRole(*c.Role) {
		return errors.New("geçersiz rol")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	u := s.users[s.key(name)]
	if u == nil {
		return ErrNotFound
	}
	old := *u
	now := s.now().UTC()
	if c.Role != nil {
		u.Role = *c.Role
	}
	if c.Disabled != nil {
		u.Disabled = *c.Disabled
	}
	if hash != "" {
		u.Hash, u.PasswordChanged = hash, now
	}
	u.Updated = now
	if err := s.saveLocked(); err != nil {
		*u = old
		return err
	}
	return nil
}

// Delete removes an account.
func (s *Store) Delete(name string) error {
	if s.IsBuiltin(name) {
		return ErrBuiltin
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	u := s.users[s.key(name)]
	if u == nil {
		return ErrNotFound
	}
	delete(s.users, s.key(name))
	if err := s.saveLocked(); err != nil {
		s.users[s.key(name)] = u
		return err
	}
	return nil
}

func (s *Store) saveLocked() error {
	list := make([]*User, 0, len(s.users))
	for _, u := range s.users {
		list = append(list, u)
	}
	slices.SortFunc(list, func(a, b *User) int { return strings.Compare(a.Name, b.Name) })
	data, err := json.MarshalIndent(map[string]any{"users": list}, "", "  ")
	if err == nil {
		err = writeFileAtomic(s.path, append(data, '\n'))
	}
	if err != nil {
		return fmt.Errorf("%w %s: %v", ErrSave, s.path, err)
	}
	return nil
}

// writeFileAtomic replaces path. CreateTemp makes the file 0600.
func writeFileAtomic(path string, data []byte) (err error) {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			tmp.Close()
			os.Remove(tmp.Name())
		}
	}()
	if _, err = tmp.Write(data); err != nil {
		return err
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// hashPassword returns "pbkdf2-sha256$<iterations>$<salt>$<key>" with
// base64 (raw, standard alphabet) salt and key.
func hashPassword(pass string) (string, error) {
	salt := make([]byte, saltSize)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key, err := pbkdf2.Key(sha256.New, pass, salt, Iterations, keySize)
	if err != nil {
		return "", err
	}
	enc := base64.RawStdEncoding
	return "pbkdf2-sha256$" + strconv.Itoa(Iterations) + "$" + enc.EncodeToString(salt) + "$" + enc.EncodeToString(key), nil
}

func checkPassword(hash, pass string) bool {
	parts := strings.Split(hash, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha256" {
		return false
	}
	iter, err := strconv.Atoi(parts[1])
	if err != nil || iter < 1 || iter > 10_000_000 {
		return false
	}
	enc := base64.RawStdEncoding
	salt, err1 := enc.DecodeString(parts[2])
	want, err2 := enc.DecodeString(parts[3])
	if err1 != nil || err2 != nil || len(want) == 0 {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, pass, salt, iter, len(want))
	return err == nil && subtle.ConstantTimeCompare(got, want) == 1
}
