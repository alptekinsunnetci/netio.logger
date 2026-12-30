// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

// Package tsa obtains trusted timestamps for closed hourly log files, either
// from an RFC 3161 server (FreeTSA) or from TÜBİTAK Kamu SM Zamane.
package tsa

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/alptekinsunnetci/netio.logger/internal/chain"
	"github.com/alptekinsunnetci/netio.logger/internal/config"
	"github.com/digitorus/timestamp"
)

// FreeTSAURL is the RFC 3161 endpoint of freetsa.org.
const FreeTSAURL = "https://freetsa.org/tsr"

const (
	httpTimeout   = time.Minute
	zamaneTimeout = 3 * time.Minute
	maxResponse   = 1 << 20
)

var httpClient = &http.Client{Timeout: httpTimeout}

// Timestamp signs path with the provider selected in settings. On success
// <path>.tsq and <path>.tsr (FreeTSA) or <path>.zd (Zamane) exist next to it.
func Timestamp(ctx context.Context, path string, settings *config.TSASettings) error {
	switch settings.Provider {
	case config.ProviderZamane:
		return zamane(ctx, path, settings)
	default:
		return rfc3161(ctx, FreeTSAURL, path)
	}
}

// FileDigest returns the SHA-256 digest of a file.
func FileDigest(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return Digest(f)
}

// Digest returns the SHA-256 digest of r.
func Digest(r io.Reader) ([]byte, error) {
	h := sha256.New()
	if _, err := io.Copy(h, r); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}

func rfc3161(ctx context.Context, url, path string) error {
	digest, err := FileDigest(path)
	if err != nil {
		return fmt.Errorf("hashing file: %w", err)
	}
	nonce, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 63))
	if err != nil {
		return err
	}
	req := timestamp.Request{
		HashAlgorithm: crypto.SHA256,
		HashedMessage: digest,
		Certificates:  true, // embed the TSA certificate so the token is self-verifiable
		Nonce:         nonce,
	}
	tsq, err := req.Marshal()
	if err != nil {
		return fmt.Errorf("creating timestamp request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(tsq))
	if err != nil {
		return err
	}
	httpReq.Header.Set("Content-Type", "application/timestamp-query")
	resp, err := httpClient.Do(httpReq)
	if err != nil {
		return fmt.Errorf("contacting TSA: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("TSA returned HTTP %d", resp.StatusCode)
	}
	tsr, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return fmt.Errorf("reading TSA response: %w", err)
	}

	ts, err := timestamp.ParseResponse(tsr)
	if err != nil {
		return fmt.Errorf("invalid TSA response: %w", err)
	}
	if ts.HashAlgorithm != crypto.SHA256 || !bytes.Equal(ts.HashedMessage, digest) {
		return errors.New("TSA response does not match the file hash")
	}
	if ts.Nonce == nil || ts.Nonce.Cmp(nonce) != 0 {
		return errors.New("TSA response nonce mismatch")
	}

	if err := chain.WriteFileAtomic(path+".tsq", tsq, 0o640); err != nil {
		return fmt.Errorf("saving .tsq: %w", err)
	}
	if err := chain.WriteFileAtomic(path+".tsr", tsr, 0o640); err != nil {
		return fmt.Errorf("saving .tsr: %w", err)
	}
	log.Printf("Timestamped %s via FreeTSA (%s)", path, ts.Time.UTC().Format(time.RFC3339))
	return nil
}

func zamane(ctx context.Context, path string, s *config.TSASettings) error {
	if s.ZamaneJarPath == "" || s.ZamaneUser == "" || s.ZamanePass == "" || s.ZamaneServer == "" {
		return errors.New("zamane settings are incomplete")
	}
	if _, err := os.Stat(s.ZamaneJarPath); err != nil {
		return fmt.Errorf("zamane JAR not found: %s", s.ZamaneJarPath)
	}
	port := s.ZamanePort
	if port == "" {
		port = "80"
	}

	ctx, cancel := context.WithTimeout(ctx, zamaneTimeout)
	defer cancel()
	zd := path + ".zd"
	os.Remove(zd) // never mistake a stale token for a fresh one

	// java -jar ZamaneKS.jar -Z FILE SERVER_URL PORT USER PASSWORD SHA256
	cmd := exec.CommandContext(ctx, "java", "-jar", s.ZamaneJarPath,
		"-Z", path, s.ZamaneServer, port, s.ZamaneUser, s.ZamanePass, "SHA256")
	out, err := cmd.CombinedOutput()
	output := strings.TrimSpace(strings.ReplaceAll(string(out), s.ZamanePass, "********"))
	if reason := zamaneRejection(output); reason != "" {
		os.Remove(zd)
		// The reason alone is often not enough (the server may send none),
		// so keep what the client printed for the journal.
		log.Printf("Zamane client output for %s: %s", path, zamaneExcerpt(output, false, 2000))
		return errors.New("zamane rejected the request: " + reason)
	}
	if err != nil {
		return fmt.Errorf("zamane failed: %v: %s", err, output)
	}
	if st, err := os.Stat(zd); err != nil || st.Size() == 0 {
		return fmt.Errorf("zamane did not create %s: %s", zd, output)
	}
	log.Printf("Timestamped %s via Zamane", path)
	return nil
}

// pkiStatusRe matches the refusal the Zamane client logs, for example
// "PKI Status: 2, Status String: 12345 musterisinin kredisi yetersiz!",
// followed on the same or the next line by a Java stack trace. The status
// string ends at the line end or at a Java exception name on the same line;
// it may itself start with a class name, as in "tr.gov.tubitak.uekae.esya.
// tss.server.TssProtokol gelen talep icin basarisiz bitti!". Blanks are
// matched within the line only, so an empty status string is not taken from
// the line after it.
var pkiStatusRe = regexp.MustCompile(`(?m)PKI Status:[ \t]*(\d+),[ \t]*Status String:[ \t]*(.*?)(?:[ \t]+[a-z][\w$]*(?:\.[\w$]+)*\.[A-Z][\w$]*(?:Exception|Error):|[ \t]*$)`)

// zamaneRejection returns the reason the server gave for refusing a request
// (PKI status 2 and above, RFC 3161), or "" if the output holds none. When
// the server sent no status string, the rest of what the client printed is
// appended instead, so the operator has something to go on.
func zamaneRejection(output string) string {
	status := ""
	for _, m := range pkiStatusRe.FindAllStringSubmatch(output, -1) {
		if m[1] == "0" || m[1] == "1" { // granted, grantedWithMods
			return ""
		}
		if status == "" {
			status = m[1]
		}
		if reason := strings.TrimSpace(m[2]); m[1] == status && reason != "" && reason != "null" {
			return "PKI status " + status + ": " + reason
		}
	}
	if status == "" {
		return ""
	}
	if rest := zamaneExcerpt(output, true, 300); rest != "" {
		return "PKI status " + status + " (no reason given; client output: " + rest + ")"
	}
	return "PKI status " + status + " (no reason given)"
}

// logPrefixRe matches the timestamp and level the Zamane client puts in
// front of its log lines, such as "[2026-Dec-30 11:12:37,983 AM] [ERROR] : ".
var logPrefixRe = regexp.MustCompile(`^\[[^\]]*\]\s*\[[A-Z]+\s*\]\s*:?\s*`)

// zamaneExcerpt condenses the client output into one line of at most max
// bytes: Java stack frames are dropped, log prefixes stripped and repeated
// lines kept once. With skipStatus the lines that only repeat the PKI status
// are left out too.
func zamaneExcerpt(output string, skipStatus bool, max int) string {
	var parts []string
	seen := map[string]bool{}
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(logPrefixRe.ReplaceAllString(strings.TrimSpace(line), ""))
		if line == "" || seen[line] || strings.HasPrefix(line, "at ") ||
			(strings.HasPrefix(line, "...") && strings.HasSuffix(line, " more")) {
			continue
		}
		if skipStatus && strings.Contains(line, "PKI Status:") {
			continue
		}
		seen[line] = true
		parts = append(parts, line)
	}
	out := strings.Join(parts, " | ")
	if len(out) > max {
		cut := max
		for cut > 0 && !utf8.RuneStart(out[cut]) {
			cut--
		}
		out = out[:cut] + "…"
	}
	return out
}

// HasTimestamp reports whether path already has a timestamp: a Zamane token,
// or an RFC 3161 response that matches the file's current content.
func HasTimestamp(path string) bool {
	if st, err := os.Stat(path + ".zd"); err == nil && st.Size() > 0 {
		return true
	}
	tsr, err := os.ReadFile(path + ".tsr")
	if err != nil {
		return false
	}
	ts, err := timestamp.ParseResponse(tsr)
	if err != nil || ts.HashAlgorithm != crypto.SHA256 {
		return false
	}
	digest, err := FileDigest(path)
	return err == nil && bytes.Equal(ts.HashedMessage, digest)
}
