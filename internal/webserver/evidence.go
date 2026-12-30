// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package webserver

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/alptekinsunnetci/netio.logger/internal/chain"
	"github.com/alptekinsunnetci/netio.logger/internal/verify"
	"github.com/alptekinsunnetci/netio.logger/internal/viewer"
	"github.com/alptekinsunnetci/netio.logger/internal/webauth"
)

// Evidence package: what an operator hands over with the answer to an
// information request. It is a ZIP holding
//
//	sonuc.csv      the matching records, in the log format
//	kaynaklar/     the signed hourly archives the records come from
//	rapor.txt      the query, the NAT lookup verdict if the package was made
//	rapor.json     for one, and every source file with its hash chain and
//	               timestamp verified while the package was made
//	DOGRULAMA.txt  how a third party can check all of it
//	SHA256SUMS     the SHA-256 of every other file
//
// The SHA-256 of the whole package goes to the audit log, so a copy can
// later be matched to the request it was made for and to who made it.

// maxEvidenceSources bounds the archives verified and copied into one
// package; the files of further hours are listed with their meta only.
const maxEvidenceSources = 48

type evidenceSource struct {
	Hour     string        `json:"hour"`
	File     string        `json:"file"`
	Kind     string        `json:"kind"` // archive, or log (not archived yet)
	Matched  int           `json:"matched_records"`
	Size     int64         `json:"size,omitempty"`
	SHA256   string        `json:"sha256,omitempty"`
	Records  *int64        `json:"records,omitempty"`
	HourHash string        `json:"hour_hash,omitempty"`
	PrevHash string        `json:"prev_hash,omitempty"`
	Included string        `json:"included,omitempty"` // path in the package
	Verified bool          `json:"verified"`
	OK       bool          `json:"ok"`
	Note     string        `json:"note,omitempty"`
	Checks   []verifyCheck `json:"checks,omitempty"`
}

type evidenceLookup struct {
	IP         string         `json:"ip"`
	Port       int            `json:"port"` // -1 = any
	Time       string         `json:"time"`
	Tolerance  float64        `json:"tolerance_sec"`
	Verdict    natVerdict     `json:"verdict"`
	Candidates []natCandidate `json:"candidates"`
	Matches    int            `json:"matches"`
	Truncated  bool           `json:"truncated,omitempty"`
}

type evidenceReport struct {
	Product      string            `json:"product"`
	Version      string            `json:"version"`
	SystemID     string            `json:"system_id"`
	Created      string            `json:"created"`
	User         string            `json:"user"`
	Role         string            `json:"role"`
	ClientIP     string            `json:"client_ip"`
	From         string            `json:"from"`
	To           string            `json:"to"`
	Filters      map[string]string `json:"filters"`
	Rows         int               `json:"rows"`
	Lookup       *evidenceLookup   `json:"nat_lookup,omitempty"`
	Sources      []evidenceSource  `json:"sources"`
	ReadNoMatch  []string          `json:"read_without_match"`
	SkippedIndex []string          `json:"skipped_by_index"`
	MissingHours int               `json:"missing_hours"`
	Verified     bool              `json:"all_verified"`
}

// evidenceZip writes the package and keeps the SHA-256 of every entry.
type evidenceZip struct {
	zw   *zip.Writer
	now  time.Time
	sums []string
}

func (z *evidenceZip) entry(name string, method uint16, write func(io.Writer) error) error {
	w, err := z.zw.CreateHeader(&zip.FileHeader{Name: name, Method: method, Modified: z.now})
	if err != nil {
		return err
	}
	h := sha256.New()
	if err := write(io.MultiWriter(w, h)); err != nil {
		return err
	}
	z.sums = append(z.sums, hex.EncodeToString(h.Sum(nil))+"  "+name)
	return nil
}

func (z *evidenceZip) text(name, s string) error {
	return z.entry(name, zip.Deflate, func(w io.Writer) error {
		_, err := io.WriteString(w, s)
		return err
	})
}

// handleEvidence streams an evidence package for the records of a search
// (the parameters of /api/export). With lookup_time, nat_ip and optionally
// nat_port it also answers the NAT lookup for that time; tolerance is in
// seconds as for /api/nat-lookup.
func (s *server) handleEvidence(w http.ResponseWriter, r *http.Request) {
	qs := r.URL.Query()
	req, err := parseSearch(qs)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var nat *natCollector
	if v := strings.TrimSpace(qs.Get("lookup_time")); v != "" {
		if nat, err = evidenceLookupRequest(qs, req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if req.hour != nil && len(s.logSources(*req.hour)) == 0 {
		writeError(w, http.StatusNotFound, "Bu saat için log dosyası bulunamadı")
		return
	}

	now := s.Now()
	user := webauth.User(r)
	name := fmt.Sprintf("netio_delil_%s_%s_%s.zip", s.cfg.SystemID, req.from.Format("20060102-150405"), req.to.Format("20060102-150405"))
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))

	sent := &countingWriter{w: w}
	pkg := sha256.New()
	z := &evidenceZip{zw: zip.NewWriter(io.MultiWriter(sent, pkg)), now: now}
	rep := &evidenceReport{
		Product: "netio.logger", Version: s.Version, SystemID: s.cfg.SystemID,
		Created: now.Format(time.RFC3339), User: user, Role: webauth.Role(r), ClientIP: remoteIP(r),
		From: req.from.Format(time.DateTime), To: req.to.Format(time.DateTime),
		Filters: map[string]string{}, ReadNoMatch: []string{}, SkippedIndex: []string{},
	}
	for _, k := range filterParams {
		if v := strings.TrimSpace(qs.Get(k)); v != "" {
			rep.Filters[k] = v
		}
	}

	err = s.writeEvidence(r.Context(), z, req, nat, rep)
	if err == nil {
		err = z.zw.Close()
	}
	sum := hex.EncodeToString(pkg.Sum(nil))
	detail := fmt.Sprintf("sha256=%s rows=%d sources=%d %s", sum, rep.Rows, len(rep.Sources), req.describe())
	if nat != nil {
		detail += fmt.Sprintf(" lookup_time=%q", nat.req.at.Format(time.DateTime))
	}
	switch {
	case err == nil:
		s.audit.record(r, user, "evidence", detail)
	case r.Context().Err() != nil:
		s.audit.record(r, user, "evidence", detail+" (istemci ayrıldı)")
	default:
		log.Printf("Evidence package failed: %v", err)
		s.audit.record(r, user, "evidence", detail+" (hata)")
		if sent.n == 0 {
			w.Header().Del("Content-Disposition")
			writeError(w, http.StatusInternalServerError, "Delil paketi hazırlanamadı: "+err.Error())
			return
		}
		// Abort the connection so the download fails instead of ending in a
		// package that looks complete.
		panic(http.ErrAbortHandler)
	}
}

// evidenceLookupRequest builds the NAT lookup of a package: the address is
// nat_ip, which must be a single address, the port nat_port, and the window
// that of the search.
func evidenceLookupRequest(qs map[string][]string, req *search) (*natCollector, error) {
	get := func(k string) string {
		if v := qs[k]; len(v) > 0 {
			return strings.TrimSpace(v[0])
		}
		return ""
	}
	ip, err := netip.ParseAddr(get("nat_ip"))
	if err != nil {
		return nil, errors.New("NAT sorgusu için nat_ip tek bir adres olmalı")
	}
	nr := &natLookupRequest{ip: ip.Unmap(), port: -1, tolerance: 2 * time.Second}
	if v := get("nat_port"); v != "" {
		p, err := strconv.Atoi(v)
		if err != nil || p < 1 || p > 65535 {
			return nil, errors.New("port 1-65535 arası olmalı")
		}
		nr.port = p
	}
	if nr.at, err = viewer.ParseTime(get("lookup_time"), time.Local); err != nil {
		return nil, fmt.Errorf("geçersiz sorgu zamanı: %w", err)
	}
	if nr.at.Before(req.from) || nr.at.After(req.to) {
		return nil, errors.New("sorgu zamanı arama aralığının içinde olmalı")
	}
	nr.lookback = nr.at.Sub(req.from)
	if v := get("tolerance"); v != "" {
		sec, err := strconv.Atoi(v)
		if err != nil || sec < 0 || time.Duration(sec)*time.Second > maxTolerance {
			return nil, errors.New("tolerans 0-300 saniye arasında olmalı")
		}
		nr.tolerance = time.Duration(sec) * time.Second
	}
	return &natCollector{req: nr}, nil
}

func remoteIP(r *http.Request) string {
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return ip
}

func (s *server) writeEvidence(ctx context.Context, z *evidenceZip, req *search, nat *natCollector, rep *evidenceReport) error {
	// 1. The records.
	var st scanStats
	err := z.entry("sonuc.csv", zip.Deflate, func(w io.Writer) error {
		cw, err := viewer.NewCSVWriter(w)
		if err != nil {
			return err
		}
		var writeErr error
		st, err = s.scan(ctx, req, func(rec *viewer.FlowRecord, row []string) bool {
			if nat != nil {
				nat.add(rec)
			}
			writeErr = cw.Write(row)
			return writeErr == nil
		})
		if err == nil {
			err = writeErr
		}
		if err == nil {
			err = cw.Flush()
		}
		rep.Rows = cw.Count()
		return err
	})
	if err != nil {
		return err
	}
	rep.MissingHours = st.missing

	// 2. The NAT lookup.
	if nat != nil {
		obs, cands, verdict := s.natResult(ctx, nat)
		rep.Lookup = &evidenceLookup{
			IP: nat.req.ip.String(), Port: nat.req.port, Time: nat.req.at.Format(time.DateTime),
			Tolerance: nat.req.tolerance.Seconds(), Verdict: verdict, Candidates: cands,
			Matches: len(obs), Truncated: nat.truncated,
		}
	}

	// 3. The sources: files with matching records are verified and their
	// archives copied, up to maxEvidenceSources; the others are listed.
	select {
	case s.verify <- struct{}{}:
		defer func() { <-s.verify }()
	case <-ctx.Done():
		return ctx.Err()
	}
	rep.Verified = true
	for _, f := range st.files {
		switch {
		case f.skipped:
			rep.SkippedIndex = append(rep.SkippedIndex, filepath.Base(f.path))
			continue
		case f.matched == 0:
			rep.ReadNoMatch = append(rep.ReadNoMatch, sourceName(f))
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		src := evidenceSource{Hour: f.hour.String(), File: sourceName(f), Kind: "log", Matched: f.matched}
		if isArchive(f.path) {
			src.Kind = "archive"
		}
		s.sourceMeta(f, &src)
		if len(rep.Sources) >= maxEvidenceSources {
			src.Note = fmt.Sprintf("Pakete en fazla %d dosya eklenir; bu dosya eklenmedi ve doğrulanmadı.", maxEvidenceSources)
			rep.Verified = false
			rep.Sources = append(rep.Sources, src)
			continue
		}
		if err := s.evidenceSource(z, f, &src); err != nil {
			return err
		}
		rep.Verified = rep.Verified && src.Verified && src.OK
		rep.Sources = append(rep.Sources, src)
	}

	// 4. The report, the instructions and the checksums.
	data, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return err
	}
	if err := z.entry("rapor.json", zip.Deflate, func(w io.Writer) error {
		_, err := w.Write(append(data, '\n'))
		return err
	}); err != nil {
		return err
	}
	if err := z.text("rapor.txt", evidenceText(rep)); err != nil {
		return err
	}
	if err := z.text("DOGRULAMA.txt", evidenceHowTo); err != nil {
		return err
	}
	return z.text("SHA256SUMS", strings.Join(z.sums, "\n")+"\n")
}

// sourceName is the name a source file goes by in the package: the archive
// name, or the log file's path under the log directory.
func sourceName(f scanFile) string {
	if isArchive(f.path) {
		return filepath.Base(f.path)
	}
	q := f.hour
	return fmt.Sprintf("%04d/%02d/%02d/%s", q.year, q.month, q.day, q.logName())
}

// sourceMeta fills in the hour's record count and hashes from its .meta.
func (s *server) sourceMeta(f scanFile, src *evidenceSource) {
	var data []byte
	if isArchive(f.path) {
		rc, err := viewer.OpenFromZip(f.path, f.hour.logName()+".meta")
		if err != nil {
			return
		}
		data, err = io.ReadAll(io.LimitReader(rc, 1<<16))
		rc.Close()
		if err != nil {
			return
		}
	} else {
		var err error
		if data, err = os.ReadFile(f.path + ".meta"); err != nil {
			return
		}
	}
	if m, err := chain.ParseMeta(data); err == nil {
		src.Records, src.HourHash, src.PrevHash = &m.Records, m.HourHash, m.PrevHash
	}
}

// evidenceSource hashes a source file, copies it into the package if it is
// an archive, and verifies its hash chain and timestamp.
func (s *server) evidenceSource(z *evidenceZip, f scanFile, src *evidenceSource) error {
	if !isArchive(f.path) && s.Writer != nil && s.Writer.InUse(f.path) {
		src.Note = "Dosya hâlâ yazılıyor; saat kapanınca zaman damgası alınıp arşivlenecek. Bu dosyadaki kayıtlar henüz imzalı değildir."
		return nil
	}
	file, err := os.Open(f.path)
	if errors.Is(err, fs.ErrNotExist) && !isArchive(f.path) {
		// Archived since it was read: the records are in the hour's archive.
		src.Note = "Dosya okunduktan sonra arşivlendi; bu saatin arşivini doğrulayın."
		return nil
	}
	if err != nil {
		src.Note = "Dosya açılamadı: " + err.Error()
		return nil
	}
	defer file.Close()
	h := sha256.New()
	if isArchive(f.path) {
		src.Included = "kaynaklar/" + filepath.Base(f.path)
		err = z.entry(src.Included, zip.Store, func(w io.Writer) error {
			n, err := io.Copy(io.MultiWriter(w, h), file)
			src.Size = n
			return err
		})
		if err != nil {
			return err
		}
	} else {
		if src.Size, err = io.Copy(h, file); err != nil {
			src.Note = "Dosya okunamadı: " + err.Error()
			return nil
		}
	}
	src.SHA256 = hex.EncodeToString(h.Sum(nil))

	reports, err := verify.Paths([]string{f.path})
	src.Verified = true
	if err != nil {
		src.Checks = []verifyCheck{{Name: "file", Status: verify.Fail.String(), Detail: err.Error()}}
		return nil
	}
	src.OK = len(reports) > 0
	for _, r := range reports {
		src.OK = src.OK && !r.Failed()
		for _, c := range r.Checks {
			name := c.Name
			if len(reports) > 1 {
				name = r.File + " " + name
			}
			src.Checks = append(src.Checks, verifyCheck{Name: name, Status: c.Status.String(), Detail: c.Detail})
		}
	}
	return nil
}

func evidenceText(r *evidenceReport) string {
	var b strings.Builder
	p := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	role := "operatör"
	if r.Role == "admin" {
		role = "yönetici"
	}
	p("NETIO.LOGGER DELİL PAKETİ")
	p("=========================")
	p("")
	p("Sistem kimliği   : %s", r.SystemID)
	p("Yazılım          : %s %s", r.Product, r.Version)
	p("Hazırlanma zamanı: %s", r.Created)
	p("Hazırlayan       : %s (%s), %s", r.User, role, r.ClientIP)
	p("")
	p("SORGU")
	p("-----")
	p("Zaman aralığı    : %s – %s (sunucu saati)", r.From, r.To)
	if len(r.Filters) == 0 {
		p("Filtreler        : yok")
	} else {
		keys := make([]string, 0, len(r.Filters))
		for k := range r.Filters {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for i, k := range keys {
			label := "Filtreler        :"
			if i > 0 {
				label = "                  "
			}
			p("%s %s = %s", label, k, r.Filters[k])
		}
	}
	p("Eşleşen kayıt    : %d (sonuc.csv)", r.Rows)

	if l := r.Lookup; l != nil {
		p("")
		p("NAT SORGUSU")
		p("-----------")
		target := l.IP
		if l.Port >= 0 {
			target = netip.AddrPortFrom(netip.MustParseAddr(l.IP), uint16(l.Port)).String()
		}
		p("Sorulan          : %s, %s anında hangi iç adres kullanıyordu?", target, l.Time)
		p("Tolerans         : %.0f saniye", l.Tolerance)
		p("Sonuç            : %s", l.Verdict.Message)
		if l.Truncated {
			p("Uyarı            : Çok fazla eşleşme vardı; yalnızca ilk %d kayıt değerlendirildi.", l.Matches)
		}
		if len(l.Candidates) > 0 {
			p("Adaylar (anı kapsayan önce):")
			for _, c := range l.Candidates {
				state := fmt.Sprintf("en yakın kayıt %.0f sn uzakta", c.Nearest)
				if c.Covers {
					state = "anı kapsıyor"
					if c.ActiveBlock != "" {
						state += ", port bloğu " + c.ActiveBlock
					}
				}
				line := fmt.Sprintf("  %-39s %s, %d kayıt", c.InsideIP, state, c.Records)
				if d := c.DHCP; d != nil {
					line += fmt.Sprintf("; DHCP %s %s %s (%s)", d.Event, d.MAC, d.Hostname, d.Time)
				}
				p("%s", strings.TrimRight(line, " "))
			}
		}
	}

	p("")
	p("KAYNAK DOSYALAR")
	p("---------------")
	p("Eşleşen kayıtların okunduğu saatlik dosyalar. Arşivler (ZIP) saat kapandığında")
	p("zaman damgası alınmış log dosyasını, özet zinciri dosyasını (.meta) ve zaman")
	p("damgasını (.tsr veya .zd) içerir; kopyaları kaynaklar/ klasöründedir.")
	if len(r.Sources) == 0 {
		p("")
		p("Eşleşen kayıt yok.")
	}
	for i, src := range r.Sources {
		p("")
		p("%d) %s  (saat %s, %d eşleşen kayıt)", i+1, src.File, src.Hour, src.Matched)
		if src.Kind == "log" {
			p("   Tür            : henüz arşivlenmemiş log dosyası")
		}
		if src.SHA256 != "" {
			p("   SHA-256        : %s", src.SHA256)
			p("   Boyut          : %d bayt", src.Size)
		}
		if src.Records != nil {
			p("   Kayıt sayısı   : %d (.meta)", *src.Records)
		}
		if src.HourHash != "" {
			p("   Saat özeti     : %s", src.HourHash)
		}
		if src.PrevHash != "" {
			p("   Önceki özet    : %s", src.PrevHash)
		}
		if src.Included != "" {
			p("   Pakette        : %s", src.Included)
		}
		if src.Note != "" {
			p("   Not            : %s", src.Note)
		}
		if src.Verified {
			result := "BAŞARILI"
			if !src.OK {
				result = "BAŞARISIZ"
			}
			p("   Doğrulama      : %s", result)
			for _, c := range src.Checks {
				p("     [%s] %s: %s", c.Status, c.Name, c.Detail)
			}
		}
	}
	if len(r.ReadNoMatch) > 0 {
		p("")
		p("Okunan ancak eşleşme içermeyen dosyalar (%d): %s", len(r.ReadNoMatch), strings.Join(r.ReadNoMatch, ", "))
	}
	if len(r.SkippedIndex) > 0 {
		p("")
		p("Adres dizini sayesinde açılmadan atlanan arşivler (%d): aranan adres bu saatlerde", len(r.SkippedIndex))
		p("hiç geçmiyor. %s", strings.Join(r.SkippedIndex, ", "))
	}
	if r.MissingHours > 0 {
		p("")
		p("Dosyası olmayan saat sayısı: %d (o saatlerde kayıt alınmamış veya saklama süresi dolmuş)", r.MissingHours)
	}
	p("")
	p("SONUÇ")
	p("-----")
	if r.Verified {
		p("Eşleşen kayıtların okunduğu bütün dosyaların özet zinciri ve zaman damgası")
		p("paket hazırlanırken doğrulandı; dosyalar imzalandıktan sonra değiştirilmemiştir.")
	} else {
		p("Kaynak dosyalardan en az biri doğrulanamadı veya doğrulamada hata verdi;")
		p("ayrıntılar yukarıdadır. Bu dosyalardaki kayıtlar delil olarak kullanılmadan önce")
		p("incelenmelidir.")
	}
	p("")
	p("Paketin SHA-256 özeti sistemin denetim kaydına (işlem: evidence) yazılmıştır.")
	return b.String()
}

const evidenceHowTo = `DELİL PAKETİNİN DOĞRULANMASI
============================

1. Paketteki dosyaların değişmediği
   SHA256SUMS bu dosya dışındaki her dosyanın SHA-256 özetini içerir:

     sha256sum -c SHA256SUMS                          (Linux)
     Get-FileHash -Algorithm SHA256 <dosya>           (Windows PowerShell)

2. Paketin sistemde üretildiği
   Paketin (ZIP dosyasının) SHA-256 özeti, hazırlandığı anda netio.logger
   sisteminin zincirli denetim kaydına "evidence" işlemiyle yazılmıştır.
   Sistem yöneticisi Denetim kaydı sayfasında bu özeti, hazırlayan kullanıcıyı
   ve zamanı gösterebilir.

     sha256sum netio_delil_*.zip

3. Kayıtların imzalı kaynaklarla aynı olduğu
   kaynaklar/ klasöründeki her ZIP, bir saatin log dosyasını (HH.log), özet
   zinciri dosyasını (HH.log.meta) ve saat kapandığında alınan zaman damgasını
   (HH.log.tsr: RFC 3161, HH.log.zd: TÜBİTAK Zamane) içerir.

   a) netio.logger ile (zincir ve zaman damgası birlikte):

        netio.logger verify kaynaklar/*.zip

   b) OpenSSL ile RFC 3161 zaman damgası (.tsr):

        unzip kaynaklar/<SISTEM>_<YYYYMMDDHH>.zip -d saat
        openssl ts -verify -data saat/HH.log -in saat/HH.log.tsr \
                -CAfile cacert.pem -untrusted tsa.crt

      FreeTSA sertifikaları: https://freetsa.org/files/cacert.pem ve
      https://freetsa.org/files/tsa.crt

   c) TÜBİTAK Zamane (.zd): Kamu SM'nin Zamane istemcisiyle doğrulanır.

   sonuc.csv'deki her satır, ilgili saatin HH.log dosyasındaki satırın
   aynısıdır (eski sürümlerin yazdığı daha az sütunlu satırların sonuna boş
   sütunlar eklenir):

        grep -F '<sonuc.csv satırı>' saat/HH.log

4. Özet zinciri
   HH.log'daki her satır bir önceki satırın özetine zincirlenir; son özet
   .meta dosyasındaki hour_hash değeridir ve bir sonraki saatin prev_hash
   değeriyle aynıdır. Satır silinmesi, eklenmesi veya değiştirilmesi zinciri
   bozar ve netio.logger verify bunu gösterir.
`
