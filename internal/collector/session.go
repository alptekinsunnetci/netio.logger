// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package collector

import (
	"github.com/tehmaze/netflow/ipfix"
	"github.com/tehmaze/netflow/netflow9"
	"github.com/tehmaze/netflow/session"
)

// templateSession is the template store of one exporter observation domain.
// It replaces session.New() from the netflow library because:
//
//   - the library registers templates with `for _, tr := range records {
//     tr.register(s) }`; built with pre-Go 1.22 loop semantics, every
//     registered pointer aliases the same loop variable, so all templates of a
//     template set end up describing the last one. AddTemplate stores a copy.
//   - session.New() pre-allocates maps for 65536 templates, which is far too
//     expensive to do per exporter, let alone per packet.
//   - templates without fields (IPFIX template withdrawals, or malformed
//     templates) make the library's data set decoders loop forever; they are
//     dropped here instead.
//
// A templateSession is owned by one collector worker and is not safe for
// concurrent use.
type templateSession struct {
	templates map[uint16]session.Template
	sizes     map[uint16]int
	options   map[session.TypeID]map[session.OptionScope]*session.Option
}

func newTemplateSession() *templateSession {
	return &templateSession{
		templates: make(map[uint16]session.Template),
		sizes:     make(map[uint16]int),
		options:   make(map[session.TypeID]map[session.OptionScope]*session.Option),
	}
}

var _ session.Session = (*templateSession)(nil)

func (s *templateSession) AddTemplate(t session.Template) {
	if t == nil {
		return
	}
	id := t.ID()
	var stored session.Template
	switch v := t.(type) {
	case *netflow9.TemplateRecord:
		c := *v
		c.Fields = append(netflow9.FieldSpecifiers(nil), v.Fields...)
		stored = &c
	case *netflow9.OptionTemplateRecord:
		c := *v
		c.Scopes = append(netflow9.ScopeSpecifiers(nil), v.Scopes...)
		c.Options = append(netflow9.FieldSpecifiers(nil), v.Options...)
		stored = &c
	case *ipfix.TemplateRecord:
		c := *v
		c.Fields = append(ipfix.FieldSpecifiers(nil), v.Fields...)
		stored = &c
	case *ipfix.OptionsTemplateRecord:
		c := *v
		c.Fields = append(ipfix.FieldSpecifiers(nil), v.Fields...)
		c.ScopeFields = append(ipfix.FieldSpecifiers(nil), v.ScopeFields...)
		stored = &c
	default:
		stored = t
	}
	if len(stored.GetFields()) == 0 || stored.Size() <= 0 {
		delete(s.templates, id)
		return
	}
	s.templates[id] = stored
}

func (s *templateSession) GetTemplate(id uint16) (session.Template, bool) {
	t, ok := s.templates[id]
	return t, ok
}

func (s *templateSession) GetRecordSize(id uint16) (int, bool) {
	size, ok := s.sizes[id]
	return size, ok
}

func (s *templateSession) SetRecordSize(id uint16, size int) {
	if s.sizes[id] < size {
		s.sizes[id] = size
	}
}

func (s *templateSession) SetOption(enterprise uint32, field uint16, option *session.Option) {
	key := session.TypeID{EnterpriseNumber: enterprise, Type: field}
	opts, ok := s.options[key]
	if !ok {
		opts = make(map[session.OptionScope]*session.Option)
		s.options[key] = opts
	}
	opts[option.Scope] = option
}

func (s *templateSession) GetOption(enterprise uint32, field, scopeType, scopeIndex uint16) *session.Option {
	opts, ok := s.options[session.TypeID{EnterpriseNumber: enterprise, Type: field}]
	if !ok {
		return nil
	}
	if o, ok := opts[session.OptionScope{Type: scopeType, Index: scopeIndex}]; ok {
		return o
	}
	return opts[session.OptionScope{Type: session.SCOPE_SYSTEM}]
}
