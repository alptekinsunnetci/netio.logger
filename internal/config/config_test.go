// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"os"
	"path/filepath"
	"testing"
)

func valid() *Config {
	return &Config{ListenPort: 2055, MetricsPort: 8081, WebPort: 8080, WorkerCount: 4,
		SystemID: "netio-01", LogDir: "logs", ArchiveDir: "archive", WebUser: "admin"}
}

func TestValidate(t *testing.T) {
	if err := valid().Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*Config){
		"path in system id": func(c *Config) { c.SystemID = "../x" },
		"dots system id":    func(c *Config) { c.SystemID = ".." },
		"empty system id":   func(c *Config) { c.SystemID = "" },
		"bad port":          func(c *Config) { c.WebPort = 70000 },
		"zero workers":      func(c *Config) { c.WorkerCount = 0 },
		"bad exporter":      func(c *Config) { c.AllowedExporters = "10.0.0.0/33" },
		"colon in user":     func(c *Config) { c.WebUser = "a:b" },
		"empty user":        func(c *Config) { c.WebUser = "" },
		"bad metrics bind":  func(c *Config) { c.MetricsBind = "localhost" },
		"cert without key":  func(c *Config) { c.WebTLSCert = "c.pem" },
		"negative days":     func(c *Config) { c.RetentionDays = -1 },
	} {
		c := valid()
		mutate(c)
		if c.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestExporterPrefixes(t *testing.T) {
	c := valid()
	c.AllowedExporters = " 192.0.2.1, 10.1.2.3/16 ,,::ffff:198.51.100.7"
	p, err := c.ExporterPrefixes()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"192.0.2.1/32", "10.1.0.0/16", "198.51.100.7/32"}
	if len(p) != len(want) {
		t.Fatalf("got %v", p)
	}
	for i := range want {
		if p[i].String() != want[i] {
			t.Errorf("got %v, want %v", p, want)
		}
	}
}

func TestLoadEnvAndOverrides(t *testing.T) {
	t.Setenv("WORK_COUNT", "3")
	t.Setenv("SYSTEM_ID", "from-env")
	if c := Load(nil); c.WorkerCount != 3 || c.SystemID != "from-env" {
		t.Fatalf("legacy WORK_COUNT not honoured: %+v", c)
	}
	t.Setenv("WORKER_COUNT", "8")
	if c := Load(&Config{SystemID: "flag"}); c.WorkerCount != 8 || c.SystemID != "flag" {
		t.Fatalf("got %+v", c)
	}
}

func TestNewSettings(t *testing.T) {
	t.Setenv("LOG_IPV6", "no")
	t.Setenv("RETENTION_DAYS", "730")
	t.Setenv("METRICS_BIND", "127.0.0.1")
	t.Setenv("METRICS_PORT", "9100")
	c := Load(nil)
	if c.LogIPv6 || c.RetentionDays != 730 || c.MetricsAddr() != "127.0.0.1:9100" {
		t.Fatalf("got %+v", c)
	}
	t.Setenv("LOG_IPV6", "garbage")
	if !Load(nil).LogIPv6 {
		t.Fatal("invalid LOG_IPV6 must fall back to the default (true)")
	}
	t.Setenv("METRICS_BIND", "::1")
	if got := Load(nil).MetricsAddr(); got != "[::1]:9100" {
		t.Fatalf("MetricsAddr = %s", got)
	}
	t.Setenv("METRICS_BIND", "")
	if got := Load(nil).MetricsAddr(); got != ":9100" {
		t.Fatalf("MetricsAddr = %s", got)
	}
}

func TestResolveWebPass(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "pass")
	os.WriteFile(file, []byte("s3cret pass\r\n"), 0o600)

	c := valid()
	c.WebPassFile = file
	if err := c.ResolveWebPass(); err != nil || c.WebPass != "s3cret pass" {
		t.Fatalf("got %q, %v", c.WebPass, err)
	}

	c = valid()
	c.WebPass, c.WebPassFile = "direct", file
	if err := c.ResolveWebPass(); err != nil || c.WebPass != "direct" {
		t.Fatalf("WEB_PASS must win over the file: %q, %v", c.WebPass, err)
	}

	empty := filepath.Join(dir, "empty")
	os.WriteFile(empty, []byte("\n"), 0o600)
	for _, f := range []string{empty, filepath.Join(dir, "missing")} {
		c = valid()
		c.WebPassFile = f
		if c.ResolveWebPass() == nil {
			t.Errorf("%s: accepted", f)
		}
	}
}

func TestParseBool(t *testing.T) {
	for in, want := range map[string]bool{"1": true, "TRUE": true, " yes ": true, "on": true, "evet": true,
		"0": false, "false": false, "No": false, "off": false, "hayır": false} {
		if got, err := ParseBool(in); err != nil || got != want {
			t.Errorf("ParseBool(%q) = %v, %v", in, got, err)
		}
	}
	if _, err := ParseBool("maybe"); err == nil {
		t.Error("ParseBool accepted maybe")
	}
}

func TestSaveTSASettingsTo(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tsa.json")
	if err := SaveTSASettingsTo(path, &TSASettings{Provider: ProviderFreeTSA}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) == 0 {
		t.Fatalf("%v", err)
	}
	if entries, _ := os.ReadDir(filepath.Dir(path)); len(entries) != 1 {
		t.Fatalf("temporary files left behind: %v", entries)
	}
}
