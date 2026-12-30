// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package tsa

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/digitorus/timestamp"
)

// testTSA is a minimal RFC 3161 server.
func testTSA(t *testing.T, tamper func(*timestamp.Timestamp)) *httptest.Server {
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
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		req, err := timestamp.ParseRequest(body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		ts := &timestamp.Timestamp{
			HashAlgorithm:     req.HashAlgorithm,
			HashedMessage:     req.HashedMessage,
			Time:              time.Now(),
			Nonce:             req.Nonce,
			Policy:            asn1.ObjectIdentifier{1, 2, 3, 4, 1},
			AddTSACertificate: req.Certificates,
		}
		if tamper != nil {
			tamper(ts)
		}
		resp, err := ts.CreateResponse(cert, key)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/timestamp-reply")
		w.Write(resp)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestRFC3161(t *testing.T) {
	srv := testTSA(t, nil)
	path := filepath.Join(t.TempDir(), "10.log")
	os.WriteFile(path, []byte("hello\n"), 0o644)

	if HasTimestamp(path) {
		t.Fatal("unsigned file reported as signed")
	}
	if err := rfc3161(context.Background(), srv.URL, path); err != nil {
		t.Fatal(err)
	}
	for _, ext := range []string{".tsq", ".tsr"} {
		if _, err := os.Stat(path + ext); err != nil {
			t.Fatalf("%s missing", ext)
		}
	}
	data, _ := os.ReadFile(path + ".tsr")
	ts, err := timestamp.ParseResponse(data)
	if err != nil || len(ts.Certificates) == 0 || ts.HashAlgorithm != crypto.SHA256 {
		t.Fatalf("stored response: %v", err)
	}
	if !HasTimestamp(path) {
		t.Fatal("signed file not recognised")
	}
	os.WriteFile(path, []byte("changed\n"), 0o644)
	if HasTimestamp(path) {
		t.Fatal("timestamp of changed file accepted")
	}
}

func TestRFC3161RejectsBadResponses(t *testing.T) {
	for name, tamper := range map[string]func(*timestamp.Timestamp){
		"wrong hash":  func(ts *timestamp.Timestamp) { ts.HashedMessage = make([]byte, 32) },
		"wrong nonce": func(ts *timestamp.Timestamp) { ts.Nonce = big.NewInt(42) },
	} {
		srv := testTSA(t, tamper)
		path := filepath.Join(t.TempDir(), "10.log")
		os.WriteFile(path, []byte("hello\n"), 0o644)
		if err := rfc3161(context.Background(), srv.URL, path); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if _, err := os.Stat(path + ".tsr"); err == nil {
			t.Errorf("%s: .tsr written", name)
		}
	}
}

func TestZamaneRejection(t *testing.T) {
	const credit = "[2026-Dec-30 11:12:37,524 AM] [INFO ] : Zaman damgasi olusturulacak.\n" +
		"[2026-Dec-30 11:12:37,983 AM] [ERROR] : PKI Status: 2, Status String: 12345 musterisinin kredisi yetersiz!\n" +
		"tr.gov.tubitak.uekae.esya.api.common.ESYAException: PKI Status: 2, Status String: 12345 musterisinin kredisi yetersiz!\n" +
		"\tat tr.gov.tubitak.uekae.esya.api.infra.tsclient.TSClient.a(TSClient.java) ~[ZamaneKS.jar:3.1.32]"
	for in, want := range map[string]string{
		credit: "PKI status 2: 12345 musterisinin kredisi yetersiz!",
		"[ERROR] : PKI Status: 2, Status String: bad request tr.gov.tubitak.uekae.esya.api.common.ESYAException: PKI Status: 2": "PKI status 2: bad request",
		// The server's own message may start with a class name.
		"[INFO ] : Zaman damgasi olusturulacak.\n" +
			"[ERROR] : PKI Status: 2, Status String: tr.gov.tubitak.uekae.esya.tss.server.TssProtokol gelen talep icin basarisiz bitti!\n" +
			"tr.gov.tubitak.uekae.esya.api.common.ESYAException: PKI Status: 2, Status String: tr.gov.tubitak.uekae.esya.tss.server.TssProtokol gelen talep icin basarisiz bitti!": "PKI status 2: tr.gov.tubitak.uekae.esya.tss.server.TssProtokol gelen talep icin basarisiz bitti!",
		"PKI Status: 3, Status String: ":               "PKI status 3 (no reason given)",
		"PKI Status: 2, Status String: null":           "PKI status 2 (no reason given)",
		"PKI Status: 2, Status String: kredi yok \r\n": "PKI status 2: kredi yok",
		"PKI Status: 0, Status String: Operation Okay": "",
		"[INFO ] : Zaman damgasi olusturuldu.":         "",
		"":                                             "",
		// No reason from the server: the other client lines stand in for it.
		"[2026-Dec-30 11:12:37,524 AM] [INFO ] : Zaman damgasi olusturulacak.\n" +
			"[2026-Dec-30 11:12:37,983 AM] [ERROR] : PKI Status: 2, Status String: \n" +
			"tr.gov.tubitak.uekae.esya.api.common.ESYAException: PKI Status: 2, Status String: \n" +
			"\tat tr.gov.tubitak.uekae.esya.api.infra.tsclient.TSClient.a(TSClient.java) ~[ZamaneKS.jar:3.1.32]\n" +
			"\t... 3 more": "PKI status 2 (no reason given; client output: Zaman damgasi olusturulacak.)",
		// The reason may come only with a later line.
		"[ERROR] : PKI Status: 2, Status String: \nESYAException: PKI Status: 2, Status String: hesap pasif": "PKI status 2: hesap pasif",
	} {
		if got := zamaneRejection(in); got != want {
			t.Errorf("zamaneRejection(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestZamaneExcerpt(t *testing.T) {
	out := "[2026-Dec-30 11:12:37,524 AM] [INFO ] : Baglaniliyor\n" +
		"[2026-Dec-30 11:12:37,983 AM] [ERROR] : PKI Status: 2, Status String: x\n" +
		"tr.gov.tubitak.uekae.esya.api.common.ESYAException: PKI Status: 2, Status String: x\n" +
		"\tat a.b(C.java:1)\n\tat d.e(F.java:2)\n\t... 7 more\n" +
		"[2026-Dec-30 11:12:38,001 AM] [INFO ] : Baglaniliyor\n"
	want := "Baglaniliyor | PKI Status: 2, Status String: x | " +
		"tr.gov.tubitak.uekae.esya.api.common.ESYAException: PKI Status: 2, Status String: x"
	if got := zamaneExcerpt(out, false, 2000); got != want {
		t.Errorf("excerpt = %q, want %q", got, want)
	}
	if got := zamaneExcerpt(out, true, 2000); got != "Baglaniliyor" {
		t.Errorf("excerpt without status = %q", got)
	}
	if got := zamaneExcerpt("ğğğğ", false, 3); got != "ğ…" {
		t.Errorf("cut excerpt = %q", got)
	}
}

func TestZamaneZdCountsAsTimestamp(t *testing.T) {
	path := filepath.Join(t.TempDir(), "10.log")
	os.WriteFile(path, []byte("x"), 0o644)
	os.WriteFile(path+".zd", []byte("token"), 0o644)
	if !HasTimestamp(path) {
		t.Fatal(".zd not recognised")
	}
}
