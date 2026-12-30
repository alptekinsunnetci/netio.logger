// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package users

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func init() { Iterations = 1000 }

func TestStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	s, err := Open(path, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Add("ayse", RoleOperator, "uzun-bir-sifre"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []struct{ name, role, pass string }{
		{"ayse", RoleOperator, "uzun-bir-sifre"},  // exists
		{"AYSE", RoleOperator, "uzun-bir-sifre"},  // names are case insensitive
		{"admin", RoleOperator, "uzun-bir-sifre"}, // built-in
		{"x y", RoleOperator, "uzun-bir-sifre"},
		{"mehmet", "root", "uzun-bir-sifre"},
		{"mehmet", RoleOperator, "kisa"},
	} {
		if err := s.Add(bad.name, bad.role, bad.pass); err == nil {
			t.Errorf("Add(%q, %q) accepted", bad.name, bad.role)
		}
	}
	role, fp, ok := s.Verify("Ayse", "uzun-bir-sifre")
	if !ok || role != RoleOperator || fp == "" {
		t.Fatalf("verify: %q %v", role, ok)
	}
	if _, _, ok := s.Verify("ayse", "yanlis-sifre-123"); ok {
		t.Fatal("wrong password accepted")
	}
	if _, _, ok := s.Verify("nobody", "uzun-bir-sifre"); ok {
		t.Fatal("unknown user accepted")
	}

	// The file holds hashes only and is private.
	data, _ := os.ReadFile(path)
	if strings.Contains(string(data), "uzun-bir-sifre") || !strings.Contains(string(data), "pbkdf2-sha256$1000$") {
		t.Fatalf("file: %s", data)
	}
	if st, _ := os.Stat(path); st.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
		t.Errorf("mode %v", st.Mode())
	}

	admin := RoleAdmin
	pass := "yeni-uzun-sifre"
	if err := s.Update("ayse", Change{Role: &admin, Password: &pass}); err != nil {
		t.Fatal(err)
	}
	if _, fp2, ok := s.Verify("ayse", pass); !ok || fp2 == fp {
		t.Fatal("fingerprint must change with the password")
	}
	disabled := true
	s.Update("ayse", Change{Disabled: &disabled})
	if _, _, ok := s.Role("ayse"); ok {
		t.Fatal("disabled account has a role")
	}
	if _, _, ok := s.Verify("ayse", pass); ok {
		t.Fatal("disabled account signs in")
	}
	if err := s.Update("admin", Change{Disabled: &disabled}); err != ErrBuiltin {
		t.Fatalf("built-in: %v", err)
	}

	// Reload from disk.
	s2, err := Open(path, "admin")
	if err != nil {
		t.Fatal(err)
	}
	list := s2.List()
	if len(list) != 1 || list[0].Name != "ayse" || list[0].Role != RoleAdmin || !list[0].Disabled || list[0].Hash != "" {
		t.Fatalf("reloaded: %+v", list)
	}
	if err := s2.Delete("ayse"); err != nil {
		t.Fatal(err)
	}
	if err := s2.Delete("ayse"); err != ErrNotFound {
		t.Fatalf("delete twice: %v", err)
	}
}

func TestCheckPassword(t *testing.T) {
	h, err := hashPassword("şifre-öçğüİı")
	if err != nil {
		t.Fatal(err)
	}
	if !checkPassword(h, "şifre-öçğüİı") || checkPassword(h, "şifre-öçğüİi") {
		t.Fatal("check")
	}
	for _, bad := range []string{"", "x", "pbkdf2-sha256$0$AA$AA", "md5$1$AA$AA", "pbkdf2-sha256$1000$!!$AA"} {
		if checkPassword(bad, "x") {
			t.Errorf("%q accepted", bad)
		}
	}
}
