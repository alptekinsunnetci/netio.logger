// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package webserver

import (
	"errors"
	"log"
	"net/http"

	"github.com/alptekinsunnetci/netio.logger/internal/users"
	"github.com/alptekinsunnetci/netio.logger/internal/webauth"
)

// adminOnly refuses requests of users without the administrator role.
func adminOnly(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !webauth.IsAdmin(r) {
			writeError(w, http.StatusForbidden, "Bu işlem için yönetici yetkisi gerekir")
			return
		}
		h(w, r)
	}
}

func (s *server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	list := []users.User{}
	if s.Users != nil {
		list = s.Users.List()
	}
	writeJSON(w, map[string]any{
		"builtin":      s.cfg.WebUser,
		"users":        list,
		"min_password": users.MinPasswordLen,
		"enabled":      s.Users != nil,
	})
}

func (s *server) storeError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, users.ErrNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, users.ErrExists):
		writeError(w, http.StatusConflict, err.Error())
	case errors.Is(err, users.ErrSave):
		// Do not show server paths to the client.
		log.Printf("Saving users failed: %v", err)
		writeError(w, http.StatusInternalServerError, "Kullanıcılar kaydedilemedi")
	default:
		writeError(w, http.StatusBadRequest, err.Error())
	}
}

func (s *server) handleAddUser(w http.ResponseWriter, r *http.Request) {
	if s.Users == nil {
		writeError(w, http.StatusConflict, "Kullanıcı deposu açılamadı; sunucu günlüğüne bakın")
		return
	}
	var req struct {
		Name     string `json:"name"`
		Role     string `json:"role"`
		Password string `json:"password"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if err := s.Users.Add(req.Name, req.Role, req.Password); err != nil {
		s.storeError(w, err)
		return
	}
	s.audit.record(r, webauth.User(r), "user_add", "name="+req.Name+" role="+req.Role)
	writeJSON(w, map[string]string{"status": "ok"})
}

func (s *server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	if s.Users == nil {
		writeError(w, http.StatusNotFound, users.ErrNotFound.Error())
		return
	}
	name := r.PathValue("name")
	var req struct {
		Role     *string `json:"role"`
		Password *string `json:"password"`
		Disabled *bool   `json:"disabled"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if name == webauth.User(r) && ((req.Disabled != nil && *req.Disabled) || (req.Role != nil && *req.Role != users.RoleAdmin)) {
		writeError(w, http.StatusBadRequest, "Kendi hesabınızı devre dışı bırakamaz veya yetkisini düşüremezsiniz")
		return
	}
	if err := s.Users.Update(name, users.Change{Role: req.Role, Password: req.Password, Disabled: req.Disabled}); err != nil {
		s.storeError(w, err)
		return
	}
	detail := "name=" + name
	if req.Role != nil {
		detail += " role=" + *req.Role
	}
	if req.Password != nil {
		detail += " password=changed"
	}
	if req.Disabled != nil {
		if *req.Disabled {
			detail += " disabled"
		} else {
			detail += " enabled"
		}
	}
	s.audit.record(r, webauth.User(r), "user_update", detail)
	writeJSON(w, map[string]string{"status": "ok"})
}

func (s *server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	if s.Users == nil {
		writeError(w, http.StatusNotFound, users.ErrNotFound.Error())
		return
	}
	if !webauth.SameOrigin(r) {
		writeError(w, http.StatusForbidden, "Geçersiz istek kaynağı")
		return
	}
	name := r.PathValue("name")
	if name == webauth.User(r) {
		writeError(w, http.StatusBadRequest, "Kendi hesabınızı silemezsiniz")
		return
	}
	if err := s.Users.Delete(name); err != nil {
		s.storeError(w, err)
		return
	}
	s.audit.record(r, webauth.User(r), "user_delete", "name="+name)
	writeJSON(w, map[string]string{"status": "ok"})
}

// handleChangePassword lets a store user change their own password.
func (s *server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	user := webauth.User(r)
	if s.Users == nil || s.Users.IsBuiltin(user) {
		writeError(w, http.StatusBadRequest, users.ErrBuiltin.Error())
		return
	}
	if _, _, ok := s.Users.Verify(user, req.Current); !ok {
		s.audit.record(r, user, "password_change_failed", "")
		writeError(w, http.StatusBadRequest, "Mevcut şifre hatalı")
		return
	}
	if err := s.Users.Update(user, users.Change{Password: &req.New}); err != nil {
		s.storeError(w, err)
		return
	}
	s.audit.record(r, user, "password_change", "")
	writeJSON(w, map[string]string{"status": "ok"})
}
