// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package verify

import (
	"archive/zip"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alptekinsunnetci/netio.logger/internal/chain"
	"github.com/alptekinsunnetci/netio.logger/internal/models"
	"github.com/alptekinsunnetci/netio.logger/internal/worker"
	"github.com/digitorus/timestamp"
)

const content = models.CSVHeader + "\n" +
	"2026-02-22 20:43:02,10.0.0.1,443,198.51.100.45,37438,TCP,5908,16\n" +
	"2026-02-22 20:43:03,10.0.0.2,53,1.1.1.1,62102,UDP,109,1\n"

func sign(t *testing.T, data []byte) []byte {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Test TSA"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	cert, _ := x509.ParseCertificate(der)
	digest := sha256.Sum256(data)
	ts := &timestamp.Timestamp{
		HashAlgorithm: crypto.SHA256, HashedMessage: digest[:], Time: time.Now(),
		Policy: asn1.ObjectIdentifier{1, 2, 3}, AddTSACertificate: true,
	}
	resp, err := ts.CreateResponse(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// writeHour creates a log file with a correct meta and timestamp.
func writeHour(t *testing.T, dir string) string {
	t.Helper()
	day := filepath.Join(dir, "2026", "02", "22")
	os.MkdirAll(day, 0o755)
	path := filepath.Join(day, "20.log")
	os.WriteFile(path, []byte(content), 0o644)
	start := chain.Hash{7}
	c, _ := chain.ScanFile(path, start)
	chain.WriteMeta(path+".meta", &chain.Meta{
		Version: chain.MetaVersion, Algorithm: chain.Algorithm, SystemID: "sys",
		PrevHash: start.String(), HourHash: c.Sum().String(), Records: c.Count(),
	})
	os.WriteFile(path+".tsr", sign(t, []byte(content)), 0o644)
	return path
}

func status(r Report, check string) Status {
	for _, c := range r.Checks {
		if c.Name == check {
			return c.Status
		}
	}
	return -1
}

func TestVerifyLogAndArchive(t *testing.T) {
	dir := t.TempDir()
	path := writeHour(t, filepath.Join(dir, "logs"))

	reports, err := Paths([]string{path})
	if err != nil || len(reports) != 1 {
		t.Fatal(err)
	}
	if r := reports[0]; r.Failed() || status(r, "chain") != OK || status(r, "timestamp") != OK {
		Print(os.Stderr, reports)
		t.Fatal("valid file failed verification")
	}

	// The same checks must pass inside the archive.
	if err := worker.ArchiveHour(path, filepath.Join(dir, "archive"), "sys"); err != nil {
		t.Fatal(err)
	}
	reports, err = Paths([]string{filepath.Join(dir, "archive")})
	if err != nil || len(reports) != 1 || reports[0].Failed() {
		Print(os.Stderr, reports)
		t.Fatalf("archive verification: %v", err)
	}
}

func TestVerifyDetectsTampering(t *testing.T) {
	path := writeHour(t, t.TempDir())
	tampered := []byte(content)
	tampered[len(tampered)-2] = '9' // packets of the last record: 1 -> 9
	os.WriteFile(path, tampered, 0o644)

	reports, _ := Paths([]string{path})
	r := reports[0]
	if status(r, "chain") != Fail || status(r, "timestamp") != Fail || !r.Failed() {
		Print(os.Stderr, reports)
		t.Fatal("tampering not detected")
	}
}

func TestVerifyLegacyAndUnsigned(t *testing.T) {
	path := writeHour(t, t.TempDir())
	os.WriteFile(path+".meta", []byte(`{"hour_hash":"00","system_id":"x","timestamp":1}`), 0o644)
	os.Remove(path + ".tsr")
	reports, _ := Paths([]string{path})
	r := reports[0]
	if r.Failed() || status(r, "chain") != Warn || status(r, "timestamp") != Warn {
		Print(os.Stderr, reports)
		t.Fatal("legacy/unsigned files should warn, not fail")
	}
}

// Archives written by netio.logger hold plain names; anything else is refused.
func TestVerifyRefusesPathEntries(t *testing.T) {
	for _, name := range []string{"../12.log", "x/12.log", `x\12.log`, "12.log/.."} {
		path := filepath.Join(t.TempDir(), "a.zip")
		f, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		zw := zip.NewWriter(f)
		w, _ := zw.Create(name)
		w.Write([]byte(models.CSVHeader + "\n"))
		zw.Close()
		f.Close()
		if _, err := Paths([]string{path}); err == nil || !strings.Contains(err.Error(), "unexpected entry") {
			t.Errorf("entry %q: err = %v", name, err)
		}
	}
}
