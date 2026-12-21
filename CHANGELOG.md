# Değişiklik günlüğü

Bu dosyadaki her sürüm bölümü, GitHub sürüm notlarına olduğu gibi aktarılır.

## [Yayımlanmamış]

### Kurulum scripti

- Script kurulum sırasında kendini `/usr/local/sbin/netio-logger-setup` olarak kaydeder. `curl | bash` ile kurulan sistemlerde `status`, `update`, `reconfigure` ve `uninstall` bu komutla çalıştırılır; kurulum özeti ve uyarılar artık çalışan komutu gösterir.
- `curl | bash` `/bin` gibi içinde `bash` dosyası bulunan bir dizinden çalıştırıldığında satır sonu düzeltmesinin bu dosyaya dokunabilmesi engellendi.

## [1.0.0] - 2026-12-21

İlk açık kaynak sürüm. Lisans kontrolü tamamen kaldırıldı; netio.logger artık Apache License 2.0 ile dağıtılıyor.

### Kurulum

```bash
curl -fsSL https://raw.githubusercontent.com/alptekinsunnetci/netio.logger/main/setup.sh | sudo bash
```

Script mimariye uygun binary'yi bu sürümden indirir, `checksums.txt` ile doğrular, ayarları sorar ve servisi kurar. Ayrıntılar için [README](https://github.com/alptekinsunnetci/netio.logger#kurulum-scripti) dosyasına bakın.

### Özellikler

- NetFlow v5, NetFlow v9 ve IPFIX toplama; şablonlar her cihaz ve observation domain için ayrı tutulur.
- Saatlik CSV dosyaları, satır satır SHA-256 hash zinciri ve çevrimdışı `verify` komutu.
- FreeTSA (RFC 3161) veya TÜBİTAK Kamu SM Zamane ile zaman damgası; imzalanan saatler ZIP olarak arşivlenir.
- NAT sonrası kaynak/hedef adres ve port kaydı (IPFIX/v9 alanları 225–228, 281–282 ve Cisco ASA NSEL).
- IPv6 akışları (`LOG_IPV6=false` ile kapatılabilir).
- `RETENTION_DAYS` ile eski arşivlerin otomatik silinmesi.
- Web arayüzü: tarih/saat sorgusu, kaynak/hedef/NAT IP (CIDR) ve port filtreleri, imzalı arşiv indirme, zaman damgası ayarları; yerleşik HTTPS.
- Prometheus metrikleri (`/metrics`) ve sağlık kontrolü (`/health`); izleme adresi `METRICS_BIND` ile sınırlandırılabilir.
- `-check-config` ile ayar kontrolü, `tsa-config` ile komut satırından zaman damgası ayarı, `WEB_PASS_FILE` ile dosyadan şifre okuma.
- Kurulum scripti: kurulum, otomatik geri almalı güncelleme, yeniden yapılandırma, durum ve kaldırma; root olmadan çalışan, sıkılaştırılmış systemd servisi, HTTPS sertifikası, NTP, ufw/firewalld ve Zamane kurulumu.

### Lisanslı sürümden geçiş

- `sudo bash setup.sh update` eski kurulumu tanır: ayarları `/etc/netio-logger/config.env` dosyasına taşır, web kullanıcı adı ve şifresini korur, servisi `netio` kullanıcısına geçirir ve yarım kalan saatlik dosyaları kurtarır. Yeni sürüm başlamazsa eski kurulum geri yüklenir.
- `-license` parametresi kaldırıldı; elle kurulumlarda `ExecStart` satırından silin.
- CSV dosyalarına dört NAT sütunu eklendi (toplam 12 sütun). Eski 8 sütunlu dosyalar okunmaya ve doğrulanmaya devam eder; CSV'yi kendi araçlarınızla işliyorsanız yeni sütunları hesaba katın.

### Dosyalar

| Dosya | İçerik |
| :--- | :--- |
| `netio.logger-linux-amd64` | Linux x86-64 |
| `netio.logger-linux-arm64` | Linux ARM64 |
| `netio.logger-windows-amd64.exe` | Windows x86-64 (kurulum scripti yalnızca Linux içindir) |
| `checksums.txt` | SHA-256 özetleri |
| `LICENSE`, `NOTICE` | Apache License 2.0 ve atıf metni |
| `THIRD_PARTY_NOTICES.txt` | Binary'ye dahil edilen kütüphanelerin lisansları |
