# netio.logger

[![CI](https://github.com/alptekinsunnetci/netio.logger/actions/workflows/ci.yml/badge.svg)](https://github.com/alptekinsunnetci/netio.logger/actions/workflows/ci.yml)
[![Go](https://img.shields.io/github/go-mod/go-version/alptekinsunnetci/netio.logger)](go.mod)
[![Lisans: Apache 2.0](https://img.shields.io/badge/lisans-Apache%202.0-blue.svg)](LICENSE)

**netio.logger**, router, firewall ve switch gibi ağ cihazlarından gelen **NetFlow v5, NetFlow v9 ve IPFIX** akışlarını toplayan, bunları saatlik dosyalara yazan, her dosyayı **SHA-256 hash zinciri** ve **güvenilir zaman damgası** (FreeTSA veya TÜBİTAK Kamu SM Zamane) ile koruyup arşivleyen açık kaynaklı bir log sunucusudur. 5651 sayılı Kanun kapsamındaki trafik kaydı tutma yükümlülüklerini kolaylaştırmak için tasarlanmıştır.

Tek bir statik Go binary'si olarak çalışır; veritabanı veya ek servis gerektirmez. Kayıtları aramak ve imzalı arşivleri indirmek için yerleşik bir web arayüzü ve Prometheus metrikleri sunar.

![netio.logger web arayüzü: kayıt arama, NAT sütunları ve sayfalama](docs/images/web-arama.png)

> **English:** netio.logger is a single-binary NetFlow v5/v9 and IPFIX collector that writes flows to hourly CSV files, protects every file with a SHA-256 hash chain and an RFC 3161 trusted timestamp (FreeTSA or the Turkish Kamu SM Zamane service), archives signed hours as ZIP files and ships a web UI for searching them. It was built for the logging obligations of Turkish Law No. 5651. The documentation is in Turkish; code, logs and CLI output are in English.

## İçindekiler

- [Özellikler](#özellikler)
- [Nasıl çalışır](#nasıl-çalışır)
- [Kurulum](#kurulum)
- [Kurulum scripti](#kurulum-scripti)
- [Yapılandırma](#yapılandırma)
- [Ağ cihazı ayarları](#ağ-cihazı-ayarları)
- [Dosya yapısı ve biçimler](#dosya-yapısı-ve-biçimler)
- [Bütünlük ve doğrulama](#bütünlük-ve-doğrulama)
- [Zaman damgası sağlayıcıları](#zaman-damgası-sağlayıcıları)
- [Saklama süresi](#saklama-süresi)
- [Web arayüzü ve API](#web-arayüzü-ve-api)
- [Bildirimler, doğrulama ve yedekleme](#bildirimler-doğrulama-ve-yedekleme)
- [Metrikler ve izleme](#metrikler-ve-izleme)
- [Güvenlik önerileri](#güvenlik-önerileri)
- [Lisanslı sürümden geçiş](#lisanslı-sürümden-geçiş)
- [Geliştirme](#geliştirme)
- [Bilinen sınırlamalar](#bilinen-sınırlamalar)
- [Yasal uyarı](#yasal-uyarı)
- [Lisans](#lisans)

## Özellikler

- **Protokoller:** NetFlow v5, NetFlow v9 ve IPFIX (RFC 7011). Şablonlar her exporter ve observation domain için ayrı tutulur; birden fazla cihaz aynı şablon numarasını farklı alanlarla kullanabilir.
- **NAT kaydı:** Cihaz gönderiyorsa NAT sonrası (dönüştürülmüş) kaynak/hedef adres ve portlar da yazılır: IPFIX/v9 alanları 225–228 ve 281–282, Cisco ASA NSEL alanları 40001–40004. Böylece "şu saatte şu genel IP:port'u hangi iç adres kullandı?" sorusu yanıtlanabilir. Sayaç taşımayan NAT olay kayıtları (Cisco IOS NAT logging, ASA bağlantı açılışı) da saklanır.
- **CGNAT:** IPFIX NAT olayları (RFC 8158 `natEvent`: oturum açma/kapama, adres ve port bağlama, port bloğu ayırma/bırakma, havuz tükenmesi) ve güvenlik duvarı olayları ayrı bir `nat_event` sütununa, port blokları (alanlar 361, 362, 364) `nat_port_start`/`nat_port_end` sütunlarına yazılır. Port bloğu ayıran (PBA) CGNAT cihazlarında abone başına bağlantı değil blok başına kayıt oluşur. Bkz. [CGNAT](#cgnat).
- **Cihaz zamanları:** Akışın cihazdaki başlangıç ve bitiş zamanı (alanlar 21/22, 150–160 ve 322–325; NetFlow v5 dahil) milisaniye hassasiyetiyle `flow_start`/`flow_end` sütunlarına yazılır.
- **Kim kullanıyordu?:** Genel IP adresi, port ve zaman girilir; akışlar, NAT oturumları ve port bloklarından o anda bu adresi kullanan iç adres bulunur, çelişkili veya belirsiz sonuçlar açıkça belirtilir. DHCP kayıtları varsa iç adresin o andaki cihazı (MAC adresi, cihaz adı) da gösterilir.
- **DHCP kayıtları:** ISC dhcpd, Kea, dnsmasq, MikroTik RouterOS ve FortiGate DHCP sunucularının syslog kayıtları (UDP ve TCP) alınır; kiralamalar akışlardan ayrı, aynı şekilde zincirlenen ve imzalanan saatlik dosyalara yazılır.
- **IPv4 ve IPv6:** Her iki adres ailesindeki akışlar kaydedilir (`LOG_IPV6=false` ile yalnızca IPv4).
- **Saatlik dosyalar:** Kayıtlar `logs/YYYY/MM/DD/HH.log` dosyalarına sunucu saatiyle, okunabilir CSV olarak yazılır. Trafik olmasa bile saat başında dosya kapatılır.
- **Hash zinciri:** Her satır bir önceki satırın hash'ine bağlanır; zincir saatten saate devam eder. Satır değiştirmek, silmek veya sırasını bozmak tespit edilir. Zincir yalnızca dosyadaki baytlardan hesaplandığından herkes bağımsız olarak doğrulayabilir.
- **Zaman damgası:** Kapanan her saatlik dosya, FreeTSA (RFC 3161) veya TÜBİTAK Kamu SM Zamane ile imzalanır. Zaman damgası alınamazsa dosya imzasız arşivlenmez; log dizininde kalır ve düzenli olarak yeniden denenir. Zamane kullanılıyorsa harcanan damgalar sayılır; kalan kredi ve tahmini bitiş tarihi gösterilir, kredi azalınca uyarılır.
- **Arşiv:** İmzalanan dosya, `.meta`, `.tsq`, `.tsr` / `.zd` dosyalarıyla birlikte `archive/YYYY/MM/DD/<SYSTEM_ID>_YYYYMMDDHH.zip` arşivine taşınır. Mevcut arşivlerin üzerine asla yazılmaz. Her arşivin yanında o saatteki IP adreslerinin dizini tutulur; tek bir adres veya dar bir blok arandığında yalnızca o adresi içeren saatler okunur.
- **Dayanıklılık:** Düzgün kapanışta kuyruktaki tüm kayıtlar diske yazılır. Çökme veya elektrik kesintisinden sonra yarım kalan dosyalar ve zincir otomatik olarak kurtarılır.
- **Doğrulama:** `netio.logger verify` komutu log dosyalarını, arşivleri veya dizinleri çevrimdışı doğrular. Servis de arşivleri arka planda düzenli olarak yeniden doğrular; bozulan, değiştirilen veya kaybolan arşivleri bildirir.
- **Yedekleme:** Arşivler ve denetim kaydı düzenli aralıklarla yerel bir diske veya SSH ile (rsync) başka bir sunucuya kopyalanır; yedekteki arşivlerin üzerine yazılmaz.
- **Bildirimler:** Sorunlar (zaman damgası hatası, susan exporter, dolan disk, azalan Zamane kredisi, bozuk arşiv, başarısız yedek…) e-posta, webhook veya Telegram ile bildirilir; çözüldüğünde de haber verilir.
- **Saklama süresi:** `RETENTION_DAYS` ile belirtilen günden eski arşivler otomatik silinir (varsayılan: kapalı).
- **Web arayüzü:** Kayıt arama (24 saate, tek adres veya dar blok aranırken 31 güne kadar; herhangi bir uçta IP/CIDR ve port, protokol, yöne göre filtreler), paylaşılabilir sorgu bağlantıları ve CSV dışa aktarma; "Kim kullanıyordu?" NAT sorgusu; DHCP kayıtları; saat saat arşiv takvimi, imzalı arşiv indirme ve tek tıkla doğrulama; uyarılar, akış hızı grafiği, exporter listesi, Zamane kredisi, bildirim, doğrulama ve yedek durumu içeren durum sayfası; TSA ayarları; izin listeleri, saklama süresi, bildirim, doğrulama ve yedekleme ayarlarının düzenlenmesi ve servisin yeniden başlatılması. Açık/koyu tema; HTTPS yerleşiktir.
- **Kullanıcılar ve denetim kaydı:** Yönetici ve operatör rollerinde birden fazla kullanıcı; kaba kuvvete karşı korumalı oturumlu giriş. Girişler, sorgular, dışa aktarmalar, indirmeler ve ayar değişiklikleri kalıcı, hash zincirli bir denetim kaydına yazılır ve `netio.logger audit-verify` ile doğrulanır.
- **Delil paketi:** Bir sorgunun sonucu; kayıtların geldiği imzalı saatlik arşivler, doğrulama raporu ve bağımsız doğrulama talimatıyla birlikte tek bir ZIP olarak indirilir. Paketin SHA-256 özeti denetim kaydına yazılır.
- **İzleme:** Prometheus metrikleri (`/metrics`) ve sağlık kontrolü (`/health`).
- **Güvenlik:** Exporter ve syslog izin listeleri, CSP ve diğer güvenlik başlıkları, CSRF koruması, root olmadan ve sıkılaştırılmış systemd ayarlarıyla çalışan servis.
- **Kurulum scripti:** Kurma, güncelleme (başarısızlıkta otomatik geri alma), yeniden yapılandırma, durum ve kaldırma; HTTPS sertifikası, NTP, güvenlik duvarı, Zamane, bildirim, yedekleme ve DHCP syslog kurulumu dahil.

## Nasıl çalışır

```mermaid
flowchart LR
    R["Router / Firewall / CGNAT"] -- "UDP 2055: NetFlow / IPFIX" --> C["Collector<br/>exporter başına şablonlar"]
    C --> W["Writer<br/>saatlik CSV + hash zinciri"]
    D["DHCP sunucusu"] -- "syslog (UDP/TCP)" --> S["Syslog alıcısı"]
    S --> WD["DHCP writer<br/>ayrı saatlik dosyalar"]
    W -- "saat kapanınca HH.log + .meta" --> F["Finalizer"]
    WD --> F
    F -- "SHA-256 özeti" --> T[("FreeTSA / Zamane")]
    T -- ".tsr / .zd" --> F
    F --> A[("archive/YYYY/MM/DD/SYSTEM_YYYYMMDDHH.zip<br/>+ adres dizini")]
    A --> V["Arka plan doğrulama"]
    A --> B[("Yedek: disk / SSH")]
    W -.-> UI["Web arayüzü"]
    A -.-> UI
```

1. **Collector** UDP paketlerini alır ve exporter adresine göre worker'lara dağıtır; böylece bir cihazın paketleri sırasıyla, o cihazın şablonlarıyla çözülür.
2. **Writer** kayıtları saatlik dosyaya yazar ve hash zincirini günceller. Saat dolduğunda dosyayı kapatır, `.meta` dosyasını yazar.
3. **Finalizer** kapanan dosya için zaman damgası alır, ardından dosyayı arşive taşır. Başarısız olan işlemler 15 dakikada bir yeniden denenir. Arşivlenen her saatin adres dizini hemen ardından yazılır.
4. **Syslog alıcısı** (açıksa) DHCP sunucularının kayıtlarından kiralamaları çıkarır; bunlar ayrı bir writer ile `logs/dhcp` altına yazılır ve aynı zaman damgası ve arşiv hattından `archive/dhcp` altına geçer.
5. **Arka plan işleri:** doğrulayıcı arşivleri düzenli olarak yeniden doğrular, yedekleme yeni arşivleri ve denetim kaydını ikinci bir yere kopyalar. Sorunlar Durum sayfasında uyarı olarak görünür; bildirim kanalı ayarlıysa ayrıca gönderilir.

## Kurulum

### Hızlı kurulum

```bash
curl -fsSL https://raw.githubusercontent.com/alptekinsunnetci/netio.logger/main/setup.sh | sudo bash
```

systemd kullanan Debian, Ubuntu ve RHEL ailesi (Rocky, AlmaLinux; `dnf`/`yum`) dağıtımlarda çalışır; Debian 12 üzerinde uçtan uca test edilmiştir. Script soruları sorar, yanıtları özetleyip onay ister ve kurulumdan sonra servisin sağlıklı çalıştığını kontrol eder. Ayrıntılar ve diğer komutlar için [Kurulum scripti](#kurulum-scripti) bölümüne bakın.

### Kaynaktan derleme

Go 1.26 veya üstü gerekir. Resmi sürümler `go.mod` dosyasındaki `toolchain` satırında belirtilen, güvenlik yamaları güncel Go sürümüyle derlenir; daha eski bir Go kuruluysa `go` komutu bu sürümü kendiliğinden indirir.

```bash
git clone https://github.com/alptekinsunnetci/netio.logger.git
cd netio.logger
go build -trimpath -ldflags "-s -w -X main.version=$(git describe --tags --always)" -o netio.logger .
```

Başka platformlar için çapraz derleme:

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o netio.logger-linux-arm64 .
```

### Elle çalıştırma

```bash
printf '%s\n' 'guclu-bir-sifre' > web_pass && chmod 600 web_pass
export WEB_PASS_FILE=./web_pass
export ALLOWED_EXPORTERS='192.0.2.1,10.10.0.0/24'
./netio.logger -system-id=netio-01 -check-config   # ayarları doğrula
./netio.logger -system-id=netio-01
```

Web şifresi (`WEB_PASS_FILE` veya `WEB_PASS`) verilmezse uygulama her açılışta rastgele bir şifre üretir ve log çıktısına yazar.

## Kurulum scripti

`setup.sh` hem ilk kurulumu hem de sonraki bakım işlerini yapar. Komut verilmeden çalıştırılırsa kurulum yoksa kurar, varsa günceller. Kurulum sırasında script kendini `/usr/local/sbin/netio-logger-setup` olarak kaydeder; `curl | bash` ile kurduysanız sonraki işler için bu komutu kullanın:

```bash
sudo /usr/local/sbin/netio-logger-setup update         # güncelleme (ayarlar korunur)
sudo /usr/local/sbin/netio-logger-setup reconfigure    # ayarları değiştir
sudo /usr/local/sbin/netio-logger-setup status         # servis, sağlık, bekleyen dosyalar, disk
sudo /usr/local/sbin/netio-logger-setup uninstall      # kaldır (loglar, arşivler ve ayarlar korunur)
sudo /usr/local/sbin/netio-logger-setup uninstall --purge   # her şeyi sil
sudo /usr/local/sbin/netio-logger-setup help
```

İndirdiğiniz `setup.sh` dosyasıyla da aynı komutlar çalışır (`sudo bash setup.sh install`, `sudo bash setup.sh update` …). Yönetim komutu her kurulum, `update` ve `reconfigure` sonrasında yenilenir: yerel bir `setup.sh` dosyasıyla çalıştırdıysanız o dosya, aksi halde GitHub'daki güncel script kurulur.

| Seçenek | Açıklama |
| :--- | :--- |
| `--version v1.2.3` | Belirli bir sürümü kurar (varsayılan: en son sürüm) |
| `--binary DOSYA` | İndirmek yerine yerel bir dosyayı kurar (internetsiz sunucular, kendi derlemeniz) |
| `--install-dir DİZİN` | Veri dizini (varsayılan: `/home/netio`) |
| `-y`, `--yes` | Soru sormaz; değerleri ortam değişkenlerinden ve varsayılanlardan alır |
| `--no-firewall` | ufw/firewalld kurallarına dokunmaz |

**Kurulum sırasında yapılanlar**

- Mimariye (amd64/arm64) uygun binary GitHub Releases'tan indirilir ve `checksums.txt` ile SHA-256 doğrulaması yapılır. Henüz yayımlanmış sürüm yoksa kaynaktan derleyip `--binary` ile kurma talimatı gösterilir.
- Sistem kimliği, NetFlow portu, izin verilen cihazlar, IPv6, saklama süresi, arşiv dizini, web kullanıcı adı/şifresi, HTTPS, web erişim izni, izleme adresi, zaman damgası sağlayıcısı, DHCP syslog alıcısı, bildirim kanalları (e-posta, webhook, Telegram) ve yedek hedefi sorulur. Geçersiz girişler yeniden sorulur; şifre boş bırakılırsa güçlü bir şifre üretilip sonda gösterilir.
- Portların boş olduğu ve diskte yer olduğu kontrol edilir.
- `netio` sistem kullanıcısı oluşturulur; servis root olmadan çalışır. 80/443 gibi portlar için yalnızca `CAP_NET_BIND_SERVICE` yetkisi verilir.
- **HTTPS:** Kendinden imzalı bir sertifika (EC P-256, 10 yıl, sunucu adı ve IP'leri SAN olarak) üretilir ya da mevcut sertifikanız kopyalanır. Sertifika Let's Encrypt'ten geliyorsa yenilemelerde kopyalayıp servisi yeniden başlatan bir certbot kancası kurulur.
- **Zaman:** Saat dilimi Europe/Istanbul değilse ayarlanması önerilir; NTP kapalıysa açılır (gerekirse `systemd-timesyncd` veya `chrony` kurulur).
- **Zamane:** Seçilirse JAR dosyası servis kullanıcısının okuyabileceği yere kopyalanır, gerekirse Java kurulur.
- **Bildirimler:** SMTP şifresi `config.env` dosyasına değil, ayrı bir dosyaya (`/etc/netio-logger/smtp_pass`) yazılır.
- **Yedekleme:** Yerel bir dizin seçilirse dizinin var olduğu ve servis kullanıcısının yazabildiği kontrol edilir (dizin yalnızca siz onaylarsanız oluşturulur; bağlanmamış bir diskin yerine sistem diskine yazılmasın diye) ve dizin servis dosyasında yazılabilir yapılır. `kullanici@sunucu:/yol` biçiminde bir SSH hedefi seçilirse `rsync` ve `ssh` kurulur, gerekirse bir ed25519 anahtarı üretilir, hedef sunucuya eklenecek `authorized_keys` satırı gösterilir ve bağlantı denenebilir.
- **Güvenlik duvarı:** ufw veya firewalld etkinse NetFlow portu yalnızca izin verilen cihazlara, web portu yalnızca izin verilen ağlara, DHCP syslog portu (UDP ve TCP) yalnızca izin verilen DHCP sunucularına açılır. Eklenen kurallar kaydedilir; kaldırma sırasında yalnızca bunlar silinir, sizin kurallarınıza dokunulmaz.
- Ayarlar uygulama tarafından `-check-config` ile servis kullanıcısı olarak doğrulanır; ardından servis başlatılır ve `/health` `UP` dönene kadar beklenir. Servis açılışta log dizininde bekleyen saatlik dosyaları denetler; uzun bir zaman damgası kesintisinden sonra veya eski bir kurulum taşınırken bu dakikalar sürebilir ve bu sırada gelen akışlar kaydedilemez. Script bu sürede ilerlemeyi gösterir ve servis ilerledikçe bekler; servis durursa, yeniden başlarsa ya da 5 dakika boyunca ilerlemezse güncelleme geri alınır.

**Dosyalar**

| Yol | İçerik |
| :--- | :--- |
| `/usr/local/bin/netio.logger` | Program |
| `/usr/local/sbin/netio-logger-setup` | Kurulum ve yönetim scripti (`--purge` ile silinir) |
| `/etc/netio-logger/config.env` | Ayarlar (`root:netio`, `0640`) |
| `/etc/netio-logger/web_pass` | Web şifresi (`root:netio`, `0640`) |
| `/etc/netio-logger/smtp_pass` | Bildirim e-postaları için SMTP şifresi (`root:netio`, `0640`) |
| `/etc/netio-logger/tls.crt`, `tls.key` | HTTPS sertifikası ve anahtarı |
| `/etc/netio-logger/firewall.rules` | Scriptin eklediği güvenlik duvarı kuralları |
| `/etc/systemd/system/netio-logger.service` | systemd servisi (`ProtectSystem=strict` ve diğer sıkılaştırmalarla) |
| `/home/netio/logs`, `/home/netio/archive` | Saatlik loglar ve imzalı arşivler (DHCP kayıtları `dhcp/` alt dizinlerinde) |
| `/home/netio/tsa_settings.json` | Zaman damgası ayarları |
| `/home/netio/tsa_usage.json` | Zamane kredi sayacı |
| `/home/netio/users.json` | Web arayüzünde eklenen kullanıcılar (PBKDF2 özetleri) |
| `/home/netio/audit/` | Kalıcı denetim kaydı (günlük, hash zincirli JSON Lines dosyaları) |
| `/home/netio/backup_ed25519`, `backup_known_hosts` | SSH ile yedekleme için anahtar ve hedef sunucunun anahtarı |
| `/var/backups/netio-logger/` | Güncelleme ve yeniden yapılandırma öncesi yedekler (son 5) |

**Güncelleme ve geri alma:** `update` yeni sürümü indirip doğrular, mevcut programı, servis dosyasını ve ayarları yedekler, servisi yeni sürümle başlatır ve sağlık kontrolü yapar. Yeni sürüm ayarları doğrulayamazsa veya başlamazsa önceki sürüm otomatik olarak geri yüklenir. Aynı yöntem `reconfigure` için de geçerlidir. Güncelleme sırasında servis birkaç saniye durur; bu sürede gelen UDP paketleri kaydedilemez.

**Etkileşimsiz kurulum:** `--yes` ile sorular sorulmaz; değerler aşağıdaki ortam değişkenlerinden, yoksa varsayılanlardan alınır. `sudo` ortam değişkenlerini temizlediği için `sudo env ...` kullanın:

```bash
curl -fsSL https://raw.githubusercontent.com/alptekinsunnetci/netio.logger/main/setup.sh |
  sudo env SYSTEM_ID=firma-01 WEB_PASS='Guclu-Bir-Sifre' ALLOWED_EXPORTERS=192.168.1.1 \
  RETENTION_DAYS=730 bash -s -- install --yes
```

`SYSTEM_ID`, `LISTEN_PORT`, `ALLOWED_EXPORTERS`, `LOG_IPV6`, `WORKER_COUNT`, `RETENTION_DAYS`, `ARCHIVE_DIR`, `WEB_USER`, `WEB_PASS`, `WEB_TLS` (`self-signed`, `custom`, `off`), `WEB_TLS_CERT_SRC`, `WEB_TLS_KEY_SRC`, `WEB_PORT`, `WEB_ALLOWED`, `METRICS_BIND`, `METRICS_PORT`, `TSA_PROVIDER` (`freetsa`, `zamane`), `ZAMANE_JAR`, `ZAMANE_USER`, `ZAMANE_PASS`, `ZAMANE_SERVER`, `ZAMANE_PORT`, `INSTALL_JAVA`, `CONFIGURE_FIREWALL`, `ENABLE_NTP` ve `TIMEZONE` desteklenir. Bildirim, yedekleme ve DHCP için [Ek ayarlar](#ek-ayarlar) tablosundaki değişkenler (`SMTP_PASS_FILE` yerine `SMTP_PASS`) ile `BACKUP_CREATE=evet` (yerel yedek dizini yoksa oluştur) de verilebilir. Etkileşimli kurulumda aynı değişkenler varsayılan yanıt olarak kullanılır.

## Yapılandırma

Ayarlar ortam değişkenleriyle veya komut satırı parametreleriyle verilir; ikisi birden verilirse **parametre geçerlidir**. Kurulum scriptiyle kurulan sistemlerde ayarlar `/etc/netio-logger/config.env` dosyasındadır; değiştirmek için `sudo /usr/local/sbin/netio-logger-setup reconfigure` kullanın. Akış kabul listesi, saklama süresi, bildirimler, doğrulama ve yedekleme aralığı gibi ayarlar web arayüzünden de değiştirilebilir; bkz. [Sunucu ayarları](#sunucu-ayarları).

| Parametre | Ortam değişkeni | Varsayılan | Açıklama |
| :--- | :--- | :--- | :--- |
| `-port` | `LISTEN_PORT` | `2055` | NetFlow/IPFIX dinleme portu (UDP, IPv4 ve IPv6) |
| `-system-id` | `SYSTEM_ID` | `netio-01` | Sistem tanımlayıcısı; `.meta` dosyalarına ve arşiv adlarına yazılır. Yalnızca `A-Z a-z 0-9 . _ -` |
| `-worker-count` | `WORKER_COUNT` | `1` | Paket çözümleyen worker sayısı (eski ad `WORK_COUNT` da geçerlidir) |
| `-allowed-exporters` | `ALLOWED_EXPORTERS` | _(boş: hepsi)_ | Akış kabul edilecek cihazlar; virgülle ayrılmış IP veya CIDR |
| `-log-ipv6` | `LOG_IPV6` | `true` | IPv6 akışlarını da kaydet (`true/false`, `yes/no`, `1/0`) |
| `-log-dir` | `LOG_DIR` | `./logs` | Saatlik log dosyalarının dizini |
| `-archive-dir` | `ARCHIVE_DIR` | `./archive` | İmzalı arşivlerin dizini |
| `-retention-days` | `RETENTION_DAYS` | `0` | Bu kadar günden eski arşivleri sil; `0` hiç silmez. Bkz. [Saklama süresi](#saklama-süresi) |
| `-web-port` | `WEB_PORT` | `8080` | Web arayüzü portu |
| `-web-user` | `WEB_USER` | `admin` | Web arayüzü kullanıcı adı (`:` içeremez) |
| `-web-pass-file` | `WEB_PASS_FILE` | | Web şifresinin okunacağı dosya (sondaki satır sonu atılır) |
| `-web-pass` | `WEB_PASS` | _(rastgele)_ | Web şifresi; verilirse dosyaya göre önceliklidir. Parametreler `ps` çıktısında görünür, dosya tercih edin |
| `-web-tls-cert` | `WEB_TLS_CERT` | | Verilirse web arayüzü HTTPS sunar (PEM sertifika, zincir dahil; en az TLS 1.2) |
| `-web-tls-key` | `WEB_TLS_KEY` | | PEM özel anahtar |
| `-metrics-port` | `METRICS_PORT` | `8081` | `/metrics` ve `/health` portu (kimlik doğrulamasız) |
| `-metrics-bind` | `METRICS_BIND` | _(boş: tüm ağlar)_ | İzleme sunucusunun dinleyeceği IP, ör. `127.0.0.1` |
| `-check-config` | | | Ayarları, şifre dosyasını, sertifikayı, dizin yazma izinlerini ve TSA ayarlarını kontrol edip çıkar (hata varsa çıkış kodu 1) |
| `-version` | | | Sürümü yazdırır |

Parametrelerin alt çizgili eski yazımları (`-system_id`, `-work_count`, `-web_port` vb.) da kabul edilir. Sertifika yenilendiğinde servisi yeniden başlatın.

### Ek ayarlar

Aşağıdaki ayarların komut satırı karşılığı yoktur; yalnızca ortam değişkeniyle (kurulum scriptiyle kurulan sistemlerde `config.env` dosyasında) verilir. Göreli yollar servisin çalışma dizinine (`/home/netio`) göredir.

| Ortam değişkeni | Varsayılan | Açıklama |
| :--- | :--- | :--- |
| `USERS_FILE` | `users.json` | Web arayüzünde eklenen kullanıcıların dosyası |
| `AUDIT_DIR` | `audit` | Kalıcı denetim kaydının dizini |
| `ALERT_EMAIL_TO` | | Bildirim e-postalarının alıcıları (virgülle). Verilirse `SMTP_HOST` ve `SMTP_FROM` zorunludur |
| `SMTP_HOST`, `SMTP_PORT` | `587` | SMTP sunucusu |
| `SMTP_TLS` | `starttls` | `starttls` (sunucu desteklemiyorsa gönderilmez), `tls` (doğrudan TLS, genellikle port 465) veya `none` |
| `SMTP_FROM` | | Gönderen adresi |
| `SMTP_USER`, `SMTP_PASS_FILE` | | SMTP kimlik doğrulaması; şifre dosyadan okunur (`SMTP_PASS` ile doğrudan da verilebilir) |
| `ALERT_WEBHOOK_URL` | | Bildirimlerin JSON olarak gönderileceği adres. Gövdedeki `text` alanını Slack, Mattermost, Rocket.Chat ve Google Chat doğrudan gösterir; `system_id`, `subject` ve uyarı listesi `alerts` gibi diğer alanlar otomasyon araçları içindir |
| `ALERT_TELEGRAM_TOKEN`, `ALERT_TELEGRAM_CHAT` | | Telegram bot token'ı ve sohbet kimliği; ikisi birlikte verilir |
| `ALERT_REPEAT_HOURS` | `24` | Süren bir sorun bu kadar saatte bir yeniden bildirilir; `0` yalnızca bir kez |
| `EXPORTER_SILENCE_MINUTES` | `15` | Daha önce akış gönderen bir cihaz bu kadar dakika susarsa uyarı; `0` kapalı |
| `VERIFY_INTERVAL_HOURS` | `24` | Arşivlerin arka planda doğrulanma aralığı; `0` kapalı |
| `VERIFY_FULL_DAYS` | `30` | Doğrulanmış bir arşiv bu kadar günde bir yeniden doğrulanır; `0` yalnızca yeni ve değişen arşivler |
| `BACKUP_TARGET` | | Yedek hedefi: mutlak bir dizin (ör. `/mnt/yedek/netio`) veya `kullanici@sunucu:/yol` (rsync + SSH) |
| `BACKUP_SSH_KEY` | | SSH ile yedekleme için özel anahtar |
| `BACKUP_INTERVAL_MINUTES` | `60` | Yedekleme aralığı (en az 5) |
| `SYSLOG_PORT` | `0` | DHCP kayıtları için syslog portu (UDP ve TCP); `0` kapalı |
| `SYSLOG_ALLOWED` | _(boş: hepsi)_ | Syslog kabul edilecek DHCP sunucuları; virgülle ayrılmış IP veya CIDR |

### Zaman damgası ayarları

Zaman damgası sağlayıcısı web arayüzündeki [Ayarlar](#ayarlar) sayfasından veya komut satırından seçilir ve çalışma dizinindeki `tsa_settings.json` dosyasına (izin `0600`) kaydedilir. Değişiklik bir sonraki dosyadan itibaren geçerli olur; yeniden başlatma gerekmez.

```bash
cd /home/netio
sudo -u netio netio.logger tsa-config                     # mevcut ayarları göster (şifre maskelenir)
sudo -u netio netio.logger tsa-config -provider freetsa
sudo -u netio env ZAMANE_PASS='...' netio.logger tsa-config -provider zamane \
     -jar /home/netio/zamane/tss-client-console.jar -user 123456 \
     -server http://zd.kamusm.gov.tr -port 80
```

Zamane şifresi `ZAMANE_PASS` ortam değişkeninden veya standart girdinin ilk satırından okunur; boş bırakılırsa kayıtlı şifre korunur.

## Ağ cihazı ayarları

Aşağıdaki örneklerde `192.0.2.10` netio.logger sunucusunun adresidir. Akışların ne kadar sürede kaydedileceği cihazın *active timeout* değerine bağlıdır; 1 dakika gibi kısa bir değer önerilir.

**MikroTik RouterOS**

```
/ip traffic-flow set enabled=yes interfaces=all active-flow-timeout=1m
/ip traffic-flow target add dst-address=192.0.2.10 port=2055 version=9
```

IPFIX için `version=ipfix` kullanabilirsiniz. NAT arkasındaki kullanıcıların genel IP/port eşleşmesini kaydetmek için IPFIX önerilir: RouterOS 7, IPFIX şablonunda NAT sonrası adres ve port alanlarını (`/ip traffic-flow ipfix` altındaki `nat-src-address`, `nat-src-port`, `nat-dst-address`, `nat-dst-port`) gönderebilir; `/ip traffic-flow ipfix print` ile açık olduklarını kontrol edin.

**Cisco IOS (klasik NetFlow)**

```
ip flow-export version 9
ip flow-export destination 192.0.2.10 2055
!
interface GigabitEthernet0/1
 ip flow ingress
 ip flow egress
```

**Cisco IOS NAT olayları**

```
ip nat log translations flow-export v9 udp destination 192.0.2.10 2055
```

**Cisco ASA (NSEL)**

```
flow-export destination inside 192.0.2.10 2055
policy-map global_policy
 class class-default
  flow-export event-type all destination 192.0.2.10
```

ASA'nın NSEL alanlarındaki dönüştürülmüş adres ve portlar (40001–40004) ile çift yönlü sayaçlar (231/232, 298/299) okunur.

**Linux (softflowd)**

```bash
softflowd -i eth0 -n 192.0.2.10:2055 -v 9
```

Şablonlu protokollerde (v9 / IPFIX) cihaz şablonları gönderene kadar gelen veri paketleri çözülemez ve atlanır; bu, açılıştan sonraki ilk dakikalarda normaldir.

### CGNAT

Çok sayıda abonenin aynı genel adresi paylaştığı CGNAT kurulumlarında, bir bilgi talebini yanıtlamak için genel adres ve portun belirli bir anda hangi aboneye (iç adrese) ait olduğu bilinmelidir. netio.logger cihazın gönderdiği üç tür kaydı okur ve "Kim kullanıyordu?" sorgusunda hepsini birlikte değerlendirir:

| Kayıt türü | Cihaz ne gönderir | Hacim |
| :--- | :--- | :--- |
| **Port bloğu ayırma (PBA)** | Aboneye port bloğu ayrıldığında ve bırakıldığında `natEvent` 16/17 ile iç adres, genel adres ve bloğun ilk/son portu (alanlar 361/362 veya 364) | Düşük: abone başına blok başına iki kayıt. **Önerilen yöntem** |
| **NAT oturum olayları** | Her bağlantı için `natEvent` 4/5 (NAT44) veya 6/7 (NAT64), iç ve dönüştürülmüş adres/port | Yüksek: bağlantı başına iki kayıt |
| **NAT alanlı akışlar** | Sıradan akış kayıtlarında 225–228 / 281–282 veya NSEL 40001–40004 alanları | Akış hacmi kadar |

- Cihazınızın belgelerinde bu özellik genellikle "NAT event logging over IPFIX (RFC 8158)", "NAT/NAPT logging" veya "port block allocation logging" olarak geçer. Kayıtları netio.logger'ın NetFlow/IPFIX portuna gönderin ve cihazı `ALLOWED_EXPORTERS` listesine ekleyin.
- Sorgu, aranan anı kapsayan kaydı arar: o anda ayrılmış ve henüz bırakılmamış port bloğu, açık NAT oturumu ya da süren akış. Tek bir iç adres bulunursa sonuç kesindir; birden çok iç adres bulunursa "birden çok aday" olarak gösterilir. Cihaz akış zamanlarını veya NAT olaylarını göndermiyorsa anı kesin kapsayan kayıt olamaz; en yakın kayıt "olası kullanıcı" olarak gösterilir. Varsayılan geriye bakış süresi 24 saattir ve sorguda 7 güne kadar artırılabilir; port blokları daha uzun süre ayrılı kalıyorsa bu süreyi artırın.
- Cihaz saatinden alınan `flow_start`/`flow_end` zamanları sorguda kullanılır; cihazın NTP ile senkron olduğundan emin olun. Sunucu ve cihaz saatleri arasındaki küçük farklar için sorguda tolerans (varsayılan 2 saniye) verilebilir.
- **Deterministik NAT** (iç adresten genel adres ve port aralığının bir formülle hesaplandığı yöntem) kullanan cihazlar çoğu zaman kayıt göndermez. Bu durumda eşleme kurallarını ve değişiklik tarihlerini ayrıca saklamanız gerekir.
- İç adresin o anda hangi cihaza (MAC adresi) ait olduğunu da kaydetmek için [DHCP kayıtlarını](#dhcp-sunucuları-syslog) açın.

### DHCP sunucuları (syslog)

`SYSLOG_PORT` ayarlıysa netio.logger bu portta UDP ve TCP üzerinden syslog dinler (RFC 3164 ve RFC 5424; TCP'de satır sonu veya RFC 6587 oktet sayımı). `SYSLOG_ALLOWED` ile yalnızca kendi DHCP sunucularınızı kabul edin; aksi halde portuna ulaşan herkes sahte kiralama kaydı gönderebilir. Tanınan iletiler:

| Sunucu | İletiler |
| :--- | :--- |
| ISC dhcpd | `DHCPACK on`, `DHCPRELEASE of`, `DHCPDECLINE of`, `DHCPEXPIRE on`; IPv6: `Reply NA` |
| ISC Kea | `DHCP4_LEASE_ALLOC`, `DHCP4_LEASE_REUSE`, `DHCP4_RELEASE`, `DHCP6_LEASE_ALLOC`, `DHCP6_LEASE_REUSE`, `DHCP6_RELEASE_NA` |
| dnsmasq | `DHCPACK`, `DHCPRELEASE`, `DHCPDECLINE`; IPv6: `DHCPREPLY` |
| MikroTik RouterOS | `assigned`, `deassigned` |
| FortiGate | `dhcp_msg` alanı `Ack`, `Release` veya `Decline` olan olay kayıtları |

Diğer syslog iletileri sayılır ama kaydedilmez; tanınmayan iletilerden birkaç örnek web arayüzünün **DHCP kayıtları** sayfasında gösterilir. Aşağıdaki örneklerde `192.0.2.10` netio.logger sunucusu, `514` syslog portudur.

**rsyslog (ISC dhcpd, Kea veya dnsmasq'ın çalıştığı sunucuda)**, ör. `/etc/rsyslog.d/60-netio.conf`:

```
if $programname startswith 'dhcpd' or $programname startswith 'kea' or $programname startswith 'dnsmasq' then @@192.0.2.10:514
```

`@@` TCP, `@` UDP ile gönderir. Kea'nın syslog'a yazması için `output_options` içinde `"output": "syslog"` ayarlı olmalıdır.

**MikroTik RouterOS**

```
/system logging action add name=netio target=remote remote=192.0.2.10 remote-port=514
/system logging add topics=dhcp action=netio
```

**FortiGate**

```
config log syslogd setting
    set status enable
    set server "192.0.2.10"
    set port 514
end
```

DHCP olayları sistem olay günlüğüne yazılır; olay günlüğünün syslog'a gönderildiğinden emin olun.

> **Zamane kullanıyorsanız:** DHCP kayıtları akışlardan ayrı saatlik dosyalara yazılır ve her biri ayrıca zaman damgası alır. DHCP kaydı gelen her saat bir damga, yani bir kredi daha harcar (yılda yaklaşık 8.760).

## Dosya yapısı ve biçimler

```
logs/
  .chain_state.json              # zincirin son hash'i (yeniden başlatmalar için)
  2026/03/06/
    14.log                       # yazılmakta olan saat
  dhcp/                          # DHCP kayıtları (SYSLOG_PORT ayarlıysa), aynı düzen ve ayrı zincir
archive/
  .verify_state.json             # arka plan doğrulamasının durumu
  2026/03/06/
    netio-01_2026030613.zip      # 13.log, 13.log.meta, 13.log.tsq, 13.log.tsr
    netio-01_2026030613.zip.idx  # o saatteki IP adreslerinin dizini
  dhcp/2026/03/06/
    netio-01_DHCP_2026030613.zip
audit/
  2026-03-06.jsonl               # web arayüzü denetim kaydı (hash zincirli)
users.json                       # web arayüzünde eklenen kullanıcılar
tsa_usage.json                   # Zamane kredi sayacı
```

`audit/`, `users.json` ve `tsa_usage.json` servisin çalışma dizinindedir (kurulum scriptiyle `/home/netio`).

### Saatlik log (CSV)

```
time,src_ip,src_port,dst_ip,dst_port,proto,bytes,packets,nat_src_ip,nat_src_port,nat_dst_ip,nat_dst_port,flow_start,flow_end,nat_event,nat_port_start,nat_port_end
2026-03-06 13:00:01,192.168.1.10,51000,198.51.100.34,443,TCP,1500,3,203.0.113.5,40001,,,2026-03-06 12:59:31.250,2026-03-06 13:00:00.980,,,
2026-03-06 13:00:01,10.0.0.5,5353,198.51.100.53,53,UDP,61,1,,,,,,,,,
2026-03-06 13:00:02,2001:db8:1::10,50000,2001:db8:ffff::5,443,TCP,800,4,,,,,,,,,
2026-03-06 13:00:05,100.64.1.10,0,,,0,0,0,203.0.113.10,,,,2026-03-06 13:00:04.120,,alloc,1024,1535
```

- `time`, paketin sunucuya ulaştığı yerel saattir.
- `proto` bilinen protokoller için ad (`TCP`, `UDP`, `ICMP`, `ICMPv6`), diğerleri için numaradır.
- `nat_*` sütunları cihaz bir adres dönüşümü bildirdiyse doludur, aksi halde boştur. Cihazlar çoğu zaman NAT alanlarını her akış için gönderir (sıfır ya da özgün adresle); bunlar boş yazılır. Adres dönüştürülüp port bildirilmediyse yalnızca port sütunu boş kalır. NAT olay kayıtlarında `bytes` ve `packets` 0 olabilir.
- `flow_start` ve `flow_end`, akışın cihazdaki başlangıç ve bitiş zamanıdır (sunucunun saat dilimine çevrilmiş, milisaniyeli). Cihaz göndermezse boştur. Bu sütunlar cihazın saatine dayanır; `time` ise her zaman sunucu saatidir.
- `nat_event`, cihazın bildirdiği NAT veya güvenlik duvarı olayıdır: `create`, `delete` (oturum), `alloc`, `dealloc` (port bloğu), `bind`, `unbind` (adres/port bağlama), `exhausted`, `quota`, `threshold` (havuz), `denied`, `alert`, `update` (güvenlik duvarı). Bilinmeyen değerler `nat:N` veya `fw:N` olarak yazılır. Sıradan akışlarda boştur.
- `nat_port_start` ve `nat_port_end`, port bloğu olaylarında bloğun ilk ve son portudur. Yukarıdaki son satır, `100.64.1.10` abonesine `203.0.113.10` adresinin 1024–1535 portlarının ayrıldığını gösterir.
- Önceki sürümlerin yazdığı dosyalar 8 sütunlu (NAT desteğinden önce) veya 12 sütunludur (1.0 ve 1.1). Program saat ortasında güncellenirse aynı dosyada iki biçim bir arada bulunabilir; web arayüzü ve `verify` hepsini okur.

### DHCP kayıtları (CSV)

```
time,source,event,ip,mac,hostname,message
2026-03-06 13:04:10,192.0.2.5,lease,192.168.1.10,aa:bb:cc:dd:ee:01,dizustu-12,DHCPACK on 192.168.1.10 to aa:bb:cc:dd:ee:01 (dizustu-12) via eth1
2026-03-06 13:20:41,192.0.2.5,release,192.168.1.10,aa:bb:cc:dd:ee:01,dizustu-12,DHCPRELEASE of 192.168.1.10 from aa:bb:cc:dd:ee:01 (dizustu-12) via eth1
```

- `source`, kaydı gönderen DHCP sunucusunun adresidir; `event` `lease`, `release`, `expire` veya `decline` olur.
- `mac`, IPv6'da istemcinin DUID değeridir. `hostname` ve `message` (alınan ileti, en çok 400 karakter) kontrol karakterlerinden temizlenir ve gerekirse tırnak içine alınır; böylece her kayıt zincirde tek bir satırdır.
- Dosyalar `logs/dhcp/YYYY/MM/DD/HH.log` altında akışlarla aynı şekilde zincirlenir, zaman damgası alır ve `archive/dhcp/` altına `<SYSTEM_ID>_DHCP_YYYYMMDDHH.zip` olarak arşivlenir. `verify` bu arşivleri de doğrular.

### `.meta`

```json
{
  "version": 2,
  "algorithm": "sha256-chain-v1",
  "system_id": "netio-01",
  "file": "13.log",
  "prev_hash": "…önceki saatin hour_hash değeri…",
  "hour_hash": "…bu dosyanın son hash'i…",
  "records": 128734,
  "timestamp": 1772805600
}
```

### Arşiv

Bir saat, zaman damgası alındıktan sonra tek bir ZIP dosyasına taşınır: `.log`, `.meta` ve sağlayıcıya göre `.tsq` + `.tsr` (FreeTSA) veya `.zd` (Zamane). Aynı saat için ikinci bir arşiv gerekirse (örneğin sistem saati geri alındıysa) mevcut arşive dokunulmaz, yeni arşiv `_2`, `_3` ekiyle oluşturulur.

Her arşivin yanına, içindeki IP adreslerinin sıralı listesi `.zip.idx` dosyası olarak yazılır (akışlarda kaynak, hedef ve NAT adresleri; DHCP'de kiralanan adres). Dizin yalnızca okunacak dosyaları azaltır, sonuç üretmez: eksik, eski veya bozuk bir dizin yok sayılır ve arşiv baştan sona okunur. Dizin arşivin parçası değildir, imzalanmaz ve yedeklenmez; servis eksik dizinleri (ör. önceki sürümlerin arşivleri için) açılıştan bir dakika sonra ve 6 saatte bir oluşturur.

## Bütünlük ve doğrulama

### Hash zinciri

Bir dosyadaki her veri satırı (satır sonu karakteri olmadan) şöyle zincirlenir. İlk satır `time,` ile başlıyorsa başlıktır ve zincire girmez; veri satırları tarihle başladığından bu ayrım kesindir.

```
h(0) = prev_hash                      (önceki saatin hour_hash değeri; ilk dosyada 32 sıfır bayt)
h(n) = SHA256( h(n-1) || satır(n) )
hour_hash = h(son satır)
```

Bir dosyanın `prev_hash` değeri bir önceki dosyanın `hour_hash` değerine eşittir; bu sayede saatler arasında kayıp ya da araya eklenmiş dosya da fark edilir. Zaman damgası ise dosyanın tamamının SHA-256 özetini, güvenilir bir üçüncü tarafın imzasıyla belirli bir ana bağlar.

### `verify` komutu

```bash
netio.logger verify /home/netio/archive/2026/03/06/netio-01_2026030613.zip
netio.logger verify /home/netio/logs/2026/03/06/14.log
netio.logger verify /home/netio/archive            # dizini tarar
```

```
13.log  (archive/2026/03/06/netio-01_2026030613.zip)
  chain      OK    128734 records, hour_hash 0c80d8df…
  timestamp  OK    .tsr signed at 2026-03-06T11:00:02Z, signature verified (www.freetsa.org)

1 file(s) checked, 0 failed
```

Herhangi bir kontrol başarısız olursa komut `1` ile çıkar. Eski sürümlerin yazdığı `.meta` dosyaları için zincir kontrolü uyarı olarak raporlanır, zaman damgası yine doğrulanır.

### Bağımsız doğrulama

Zinciri netio.logger'a güvenmeden, örneğin Python ile doğrulayabilirsiniz:

```python
import hashlib, json, sys

log = sys.argv[1]
meta = json.load(open(log + ".meta"))
h, n = bytes.fromhex(meta["prev_hash"]), 0
with open(log, "rb") as f:
    for i, line in enumerate(f):
        line = line[:-1] if line.endswith(b"\n") else line
        if i == 0 and line.startswith(b"time,"):
            continue
        h, n = hashlib.sha256(h + line).digest(), n + 1
print("OK" if h.hex() == meta["hour_hash"] and n == meta["records"] else "UYUŞMAZLIK")
```

FreeTSA zaman damgasını OpenSSL ile doğrulamak için:

```bash
curl -fsSO https://freetsa.org/files/cacert.pem
curl -fsSO https://freetsa.org/files/tsa.crt
openssl ts -verify -data 13.log -in 13.log.tsr -CAfile cacert.pem -untrusted tsa.crt
```

## Zaman damgası sağlayıcıları

| Sağlayıcı | Gereksinim | Üretilen dosyalar |
| :--- | :--- | :--- |
| **FreeTSA** (varsayılan) | `https://freetsa.org` adresine çıkış | `.tsq`, `.tsr` |
| **TÜBİTAK Kamu SM Zamane** | Kamu SM hesabı, Java 8+, Zamane istemci JAR dosyası | `.zd` |

FreeTSA istekleri nonce ve sertifika talebiyle gönderilir; gelen yanıtın imzası, dosya özeti ve nonce değeri kaydedilmeden önce kontrol edilir. Sunucuya yalnızca dosyanın SHA-256 özeti gider, log içeriği gönderilmez.

Zamane için: Kamu SM'nin sağladığı istemci ZIP dosyasındaki JAR'ı sunucuya kopyalayın ve `sudo /usr/local/sbin/netio-logger-setup reconfigure` ile Zamane'yi seçin; script JAR'ı `/home/netio/zamane/` altına kopyalar ve gerekirse Java'yı kurar. Elle kurulumda JAR'ı servis kullanıcısının okuyabileceği bir yere koyun, Java'yı kurun ve `tsa-config` komutuyla JAR yolu, kullanıcı adı, şifre ve sunucu adresini girin. JAR yolu güvenlik nedeniyle yalnızca sunucuda ayarlanır; kullanıcı adı, şifre, sunucu ve port daha sonra web arayüzünün [Ayarlar](#ayarlar) sayfasından da değiştirilebilir. Kurulumu `test_zamane.sh` ile önceden deneyebilirsiniz. Zamane istemcisi şifreyi komut satırı parametresi olarak aldığından, çalıştığı sırada şifre sunucudaki diğer kullanıcılara `ps` çıktısında görünebilir.

Zamane kredi ile çalışır: her saatlik dosya bir zaman damgası, yani bir kredi harcar (yılda yaklaşık 8.760). Kredi bittiğinde Zamane istekleri `… kredisi yetersiz` gerekçesiyle reddeder ve [Sistem durumu](#sistem-durumu) sayfası bunu ayrı bir uyarıyla gösterir. Dosyalar kaybolmaz; log dizininde bekler ve kredi yüklendikten sonraki ilk denemede en eskisinden başlayarak imzalanıp arşivlenir. Sağlayıcı erişilemez olduğunda veya istekleri reddettiğinde her taramada (15 dakikada bir) yalnızca en eski dosya denenir; birikmiş dosyaların her biri için ayrı istek gönderilmez.

### Kredi takibi

Zamane kredisi önceden satın alınır ve bittiğinde dosyalar imzasız bekler. netio.logger bu yüzden Zamane ile alınan her damgayı gün gün sayar (`tsa_usage.json`). Durum sayfasının **İmzalama ve arşiv** sekmesindeki **Zamane kredisi** kartından bir yönetici:

- **Kredi ekle:** satın alınan paketin miktarını girer; bakiyeye eklenir.
- **Bakiye gir:** Kamu SM'nin gösterdiği güncel bakiyeyi girer; sayaç bu değerle düzeltilir.

Bundan sonra her damga bakiyeden düşülür; son 30 günün ortalama kullanımına göre tahmini bitiş tarihi hesaplanır. Bakiye tükendiğinde, 7 günden az kredi kaldığında veya son girilen miktarın %10'unun altına düştüğünde uyarı verilir ve bildirim kanalı ayarlıysa bildirilir. Bakiye hiç girilmemişse yalnızca harcanan damga sayısı ve günlük ortalama gösterilir. Bakiye tahminidir: aynı Zamane hesabını başka bir sistem de kullanıyorsa ara sıra **Bakiye gir** ile düzeltin. Kredi girişleri denetim kaydına yazılır.

Her saatlik akış dosyası bir damga harcar; DHCP kayıtları açıksa DHCP kaydı gelen her saat bir damga daha harcar.

### Zamane sorun giderme

Zamane bir isteği reddettiğinde [Sistem durumu](#sistem-durumu) sayfası `zamane rejected the request: PKI status 2: <gerekçe>` biçiminde bir hata gösterir. Gerekçe Kamu SM sunucusundan gelir: kredi bittiğinde `… kredisi yetersiz!`, kayıtlı müşteri numarası veya şifre yanlışken ise `tr.gov.tubitak.uekae.esya.tss.server.TssProtokol gelen talep icin basarisiz bitti!` görülmüştür. Sunucu gerekçe göndermezse hata `PKI status 2 (no reason given …)` olur. Sebebi bulmak için:

1. **İstemcinin çıktısına bakın.** Her retten sonra servis günlüğüne, istemcinin yazdıklarının tek satırlık bir özeti düşer (şifre maskelenir, Java yığın izi atlanır):

   ```bash
   sudo journalctl -u netio-logger --since today | grep 'Zamane client output' | tail -n 3
   ```

2. **Hesabı ve kalan krediyi damga harcamadan sorgulayın.** Zamane istemcisinin `-K` seçeneği yalnızca kalan krediyi sorar. Varsayılan kurulumda JAR `/home/netio/zamane/` altındadır:

   ```bash
   JAR=$(ls /home/netio/zamane/*.jar | head -n 1)
   read -rp "Müşteri no: " ZU; read -rsp "Şifre: " ZP; echo
   sudo -u netio java -jar "$JAR" -K http://zd.kamusm.gov.tr 80 "$ZU" "$ZP"; unset ZU ZP
   ```

   - Komut kalan krediyi gösteriyor ve kredi sıfırdan büyükse müşteri numarası ile şifre doğrudur. Servisin istekleri yine de reddediliyorsa netio.logger'da kayıtlı bilgiler farklıdır: [Ayarlar](#ayarlar) sayfasından müşteri numarasını ve şifreyi yeniden girin ya da komut satırından kaydedin:

     ```bash
     read -rp "Müşteri no: " ZU; read -rsp "Şifre: " ZP; echo
     printf '%s\n' "$ZP" | sudo -u netio /usr/local/bin/netio.logger tsa-config -file /home/netio/tsa_settings.json \
         -provider zamane -jar "$JAR" -user "$ZU"; unset ZU ZP
     ```

     Servis ayarları her denemede yeniden okur; yeniden başlatma gerekmez. Bekleyen dosyalar bir sonraki taramada (en geç 15 dakika sonra) imzalanır ve Sistem durumu sayfasındaki hata ilk başarılı damgayla kalkar.
   - Kredi 0 ise Kamu SM'den kredi yükleyin ve yüklenen miktarı [Kredi takibi](#kredi-takibi) kartına girin.
   - Sorgu da reddediliyorsa müşteri numarası, şifre veya hesabın durumu için Kamu SM ile görüşün ve günlükteki çıktıyı iletin.

Şifre `read -s` ile okunduğu için kabuk geçmişine yazılmaz; ancak istemci çalıştığı sürece `ps` çıktısında görünebilir.

## Saklama süresi

`RETENTION_DAYS` sıfırdan büyükse, arşiv dizinindeki gün klasörleri (`archive/YYYY/MM/DD`) klasör adındaki tarihe göre o kadar günden eskiyse silinir. Kontrol açılışta ve 6 saatte bir yapılır. Yalnızca `.zip` arşivleri ve yarım kalmış geçici dosyalar silinir; klasörde başka bir dosya varsa klasör bırakılır. DHCP arşivlerine (`archive/dhcp`) aynı süre uygulanır; denetim kaydı silinmez. İmzalanmayı bekleyen dosyalar (`logs/`) hiçbir zaman silinmez. Silinen arşivler `netio_archives_deleted_total` metriğiyle sayılır.

5651 sayılı Kanun kapsamındaki yönetmelikler trafik kayıtlarının en az 1 yıl, erişim sağlayıcılar için en fazla 2 yıl saklanmasını öngörür; kurulum scripti bu nedenle 730 gün önerir ve 365 günden kısa değerler için uyarır. Süre web arayüzünden de değiştirilebilir; kısaltmak ayrıca onay ister. Yükümlülüğünüzün ayrıntısı için güncel mevzuatı kontrol edin ve gerekiyorsa hukuki danışmanlık alın. Varsayılan değer `0`'dır; elle kurulumda arşivler siz ayarlamadıkça silinmez.

## Web arayüzü ve API

Web arayüzü `https://SUNUCU:WEB_PORT` (TLS ayarlıysa) veya `http://SUNUCU:WEB_PORT` adresindedir. Açık ve koyu temayı destekler, telefon ve tablette de kullanılabilir. Ekran görüntülerindeki veriler örnektir; yalnızca dokümantasyon için ayrılmış adresler kullanılmıştır.

### Giriş ve oturum

Arayüz, kurulumda belirlenen kullanıcı adı ve şifreyle giriş sayfasından açılır. Giriş başarılı olunca tarayıcıya `HttpOnly` ve `SameSite=Lax` (HTTPS'te ayrıca `Secure`) bir oturum çerezi verilir; şifre tarayıcıda saklanmaz.

<img src="docs/images/web-giris.png" alt="Giriş sayfası" width="640">

- Oturum 30 dakika işlem yapılmazsa ya da girişten 12 saat sonra kapanır. Durum sayfasının otomatik yenilemesi işlem sayılmaz; açık bırakılan bir sayfa da süre dolunca giriş sayfasına döner.
- Aynı IP adresinden (IPv6'da aynı /64 bloğundan) 5 hatalı denemeden sonra giriş 30 saniye kilitlenir; her yeni hatada süre iki katına çıkar (en çok 15 dakika). Başarılı giriş sayacı sıfırlar. Kilit sırasında şifre denenmez; giriş sayfası kalan süreyi gösterir.
- Betikler ve `curl` için HTTP Basic kimlik doğrulaması desteklenmeye devam eder; aynı kilitleme kuralları geçerlidir.
- Girişler, çıkışlar, hatalı denemeler, sorgular, dışa aktarmalar, indirmeler, NAT sorguları, delil paketleri, doğrulamalar ve ayar değişiklikleri kullanıcı adı, rol ve istemci adresiyle kalıcı [denetim kaydına](#denetim-kaydı) yazılır.

### Kullanıcılar ve roller

Kurulumda belirlenen `WEB_USER` hesabı her zaman yöneticidir; şifresi `web_pass` dosyasından gelir ve yalnızca `netio-logger-setup reconfigure` ile değiştirilir. Yöneticiler **Kullanıcılar** sayfasından başka hesaplar açar:

| Rol | Yetkiler |
| :--- | :--- |
| **Operatör** | Kayıt arama ve dışa aktarma, "Kim kullanıyordu?", DHCP kayıtları, arşiv takvimi, arşiv indirme ve doğrulama, delil paketi, durum sayfası |
| **Yönetici** | Operatörün yapabildikleri; ayrıca kullanıcı yönetimi, zaman damgası ayarları, Zamane kredisi, bildirim testi, elle yedekleme ve denetim kaydı |

- Şifreler en az 10 karakterdir ve `users.json` dosyasında PBKDF2-SHA256 (600.000 tur) özetleriyle saklanır.
- Bir hesap devre dışı bırakıldığında, silindiğinde ya da rolü veya şifresi değiştiğinde o hesabın açık oturumları hemen geçersiz olur.
- Kullanıcılar kendi şifrelerini **Ayarlar** sayfasından değiştirebilir.

### Kayıt arama

![Kayıt arama: iki saatlik aralık, NAT sütunları ve sayfalama](docs/images/web-arama.png)

Bir zaman aralığı seçin ve **Ara**'ya basın. Hızlı seçenekler son 15 dakikayı, 1, 6 veya 24 saati doldurur; başlangıç ve bitiş saniye hassasiyetinde de girilebilir. Tek sorguda en fazla 24 saat aranabilir; IP filtrelerinden birinde tek bir adres veya /24 (IPv6'da /48) ya da daha dar bir blok verilirse aralık **31 güne** kadar uzatılabilir. Bu durumda arşivlenmiş saatlerden yalnızca [adres dizininde](#arşiv) o adres geçenler okunur. Aralıktaki saatlik dosyalar sırayla okunur; arşivlenmiş saatler imzalı ZIP içinden okunur. Tüm saatler sunucu saatidir.

- **IP adresi**, kaynak, hedef veya NAT sonrası uçlardan herhangi biriyle eşleşir; tek adres ya da CIDR blok (IPv4 veya IPv6) olabilir. **Port** verilirse IP ile aynı uçta aranır. **Protokol** TCP, UDP, ICMP veya ICMPv6 ile sınırlar.
- **Gelişmiş filtreler** yönü belirler: kaynak, hedef ve NAT için ayrı IP ve port. Tüm filtreler birlikte uygulanır.
- Tablodaki bir IP adresine tıklamak, o adresle yeniden arar.
- Sorgu adres çubuğunda tutulur (`#/search?from=…&to=…&ip=…`). **Bağlantı** düğmesiyle kopyalayıp paylaşabilir, tarayıcının geri ve ileri düğmeleriyle önceki sorgulara dönebilirsiniz.
- **CSV indir**, eşleşen kayıtların tamamını log dosyalarıyla aynı 17 sütunlu biçimde indirir; eski biçimdeki satırların eksik sütunları boş bırakılır.
- **Delil paketi**, sonucu kayıtların geldiği imzalı arşivlerle birlikte tek bir ZIP olarak indirir; bkz. [Delil paketi](#delil-paketi).

| Sütun | İçerik |
| :--- | :--- |
| Zaman | Akışın sunucuya ulaştığı an (sunucu saati) |
| Kaynak IP / K. port | Akışı başlatan uç; NAT varsa iç (özel) adres |
| Hedef IP / H. port | Karşı uç |
| Protokol | TCP, UDP, ICMP, ICMPv6 veya protokol numarası |
| Boyut / Paket | Akıştaki bayt ve paket sayısı |
| NAT kaynak / NAT hedef | Cihazın bildirdiği NAT sonrası adres ve port (port bloğu olaylarında blok); dönüşüm yoksa `—` |
| Olay | NAT veya güvenlik duvarı olayı; yalnızca sonuçta olay varsa görünür |
| Cihaz başlangıç / bitiş | Akışın cihaz saatine göre başlangıç ve bitişi; yalnızca cihaz bildirdiyse görünür |
| Cihaz (DHCP) | Kaynak adresi o anda kullanan cihazın MAC adresi ve adı; DHCP kayıtları açıksa görünür |

Bir şikâyette bildirilen genel IP adresi ve port ile o anda bu bağlantıyı kullanan iç adresi bulmak için [Kim kullanıyordu?](#kim-kullanıyordu) sayfası daha uygundur. Kayıt aramasında da IP alanına NAT adresini, port alanına NAT portunu yazarak ilgili kayıtları listeleyebilirsiniz.

![NAT adresi ve portuyla arama: 203.0.113.11 adresinin portunu kullanan iç istemci](docs/images/web-nat-filtre.png)

Kayıtlar, yazıldıkları saatin dosyasına girer. Saat sınırına çok yakın bir akış bir sonraki saatin dosyasında olabileceğinden, arama aralığın bittiği saatten sonraki dosyanın ilk iki dakikasına da bakar.

### Kim kullanıyordu?

Bilgi taleplerindeki tipik soru içindir: "şu genel IP adresini, şu portla, şu anda kim kullanıyordu?". Genel (NAT sonrası) adresi, varsa portu ve zamanı girin. Sorgu, NAT sonrası kaynağı bu adres (ve port ya da portu içeren blok) olan kayıtları zamandan geriye doğru 24 saat (en çok 7 gün) tarar:

- **Kullanıcı bulundu:** O anı kapsayan bir port bloğu, NAT oturumu veya akış tek bir iç adrese ait.
- **Birden çok aday var:** O anı kapsayan kayıtlar birden çok iç adrese ait. Port belirtilmediyse port ekleyin; belirtildiyse toleransı azaltın ve kayıtları inceleyin.
- **Olası kullanıcı:** Anı kesin kapsayan kayıt yok; cihaz akış zamanlarını veya NAT olaylarını göndermediği için yalnızca en yakın kayıt gösterilir.
- **Kesin kayıt yok:** Bu adres için yakın zamanlı kayıt bulunamadı.

Adaylar tablosunda her iç adres için kayıt sayısı, port bloğu, en yakın kaydın zaman farkı ve DHCP kayıtları açıksa o andaki cihaz (MAC adresi ve adı) gösterilir; altında sonucu oluşturan kayıtlar listelenir. **Tolerans** (0–300 saniye, varsayılan 2), şikâyetteki zaman ile sunucu/cihaz saati arasındaki küçük farkları karşılar. **Delil paketi indir**, sorgunun kayıtlarını ve kaynak arşivlerini pakete koyar ve sonucu rapora ekler. Her sorgu denetim kaydına yazılır.

### Delil paketi

Kayıt aramasından veya "Kim kullanıyordu?" sayfasından indirilen ZIP dosyasıdır; bir bilgi talebine verilen yanıtın kanıtını tek dosyada toplar:

| Dosya | İçerik |
| :--- | :--- |
| `sonuc.csv` | Eşleşen kayıtlar (17 sütunlu log biçiminde) |
| `kaynaklar/` | Kayıtların geldiği imzalı saatlik arşivler, olduğu gibi (en çok 48 arşiv; fazlası raporda listelenir) |
| `rapor.txt`, `rapor.json` | Sorgu, sorgulayan kullanıcı, zaman, NAT sorgusunun sonucu, her kaynak arşivin doğrulama sonucu ve SHA-256 değeri |
| `DOGRULAMA.txt` | Paketin netio.logger'a güvenmeden nasıl doğrulanacağı (`verify` ve `openssl ts`) |
| `SHA256SUMS` | Paketteki her dosyanın SHA-256 değeri |

Kaynak arşivler pakete eklenmeden önce doğrulanır. Henüz imzalanmamış saatlerden gelen kayıtlar `sonuc.csv` dosyasına girer, ancak arşivleri olmadığından raporda ayrıca belirtilir. Paketin SHA-256 değeri denetim kaydına yazılır; böylece daha sonra teslim edilen paketin değiştirilmediği gösterilebilir.

### DHCP kayıtları

`SYSLOG_PORT` ayarlıysa menüde görünür. Kiralamalar adrese (tek adres veya blok), MAC adresine (veya başına), cihaz adına ve olay türüne göre aranır; tek sorguda en çok 7 gün, tek bir adres, /24 veya daha dar bir blok ya da tam bir MAC adresiyle 31 gün aranabilir. Sonuç CSV olarak indirilebilir. **Kaynaklar** bölümü, kayıt gönderen DHCP sunucularını, tanınan biçimi, son mesaj zamanını ve tanınmayan son mesajlardan örnekleri gösterir; kurulum örnekleri de buradadır. Kayıt aramasındaki ve "Kim kullanıyordu?" sayfasındaki DHCP sütunları, iç adresin o andaki son kiralamasını (en çok 72 saat geriye bakarak) gösterir.

### Denetim kaydı

Yalnızca yöneticiler görür. Web arayüzündeki her işlem (giriş, hatalı giriş, arama, dışa aktarma, indirme, NAT sorgusu, delil paketi, doğrulama, ayar ve kullanıcı değişiklikleri, kredi girişi, elle yedekleme) `AUDIT_DIR` altında günlük JSON Lines dosyalarına yazılır. Her olay bir öncekinin SHA-256 değerini taşır; bir olayın silinmesi, değiştirilmesi veya sırasının bozulması zinciri o noktada kırar. Sayfada tarih aralığı, kullanıcı, işlem türü ve metinle arama yapılabilir; sonuç CSV olarak indirilebilir ve **Zinciri doğrula** düğmesi bütün kaydı kontrol eder. Aynı kontrol komut satırından da yapılabilir:

```bash
sudo netio.logger audit-verify /home/netio/audit
```

Denetim kaydı saklama süresiyle silinmez ve yedekleme açıksa yedeklenir.

### Arşiv

![Arşiv: takvim, günün 24 saatinin durumu, indirme ve doğrulama](docs/images/web-arsiv.png)

Takvimden bir gün seçildiğinde o günün saatleri durumlarıyla listelenir:

| Durum | Anlamı |
| :--- | :--- |
| Arşivlendi | Zaman damgası alındı, dosya ZIP arşivinde |
| İmzalandı | Zaman damgası alındı, arşive taşınmayı bekliyor |
| İmza bekliyor | Saat kapandı, zaman damgası henüz alınamadı (düzenli olarak yeniden denenir) |
| Yazılıyor | O saatin kayıtları şu anda yazılıyor |
| Kayıt yok | Dosya yok: o saatte trafik gelmemiş ya da saklama süresi dolmuş |

Her saat için kayıt sayısı, boyut, zaman damgası türü ve hash zincirinin son değeri (saat özeti) gösterilir. Bir saat arşivlendikten sonra aynı saate yeniden kayıt yazılırsa (örneğin sistem saati geri alındığında) ikinci bir arşiv (`…_2.zip`) oluşur; satırda arşiv sayısı ve her arşiv için ayrı indirme düğmesi görünür, arama ve doğrulama hepsini kapsar. Satırdaki düğmeler o saatin kayıtlarını aramada açar, imzalı ZIP arşivini indirir veya dosyayı doğrular. **Doğrula**, sunucuda hash zincirini yeniden hesaplar ve zaman damgasını kontrol eder; [`verify`](#verify-komutu) komutuyla aynı kontrolleri yapar.

<img src="docs/images/web-dogrulama.png" alt="Doğrulama sonucu: hash zinciri ve zaman damgası geçerli" width="640">

### Sistem durumu

![Sistem durumu: uyarılar, akış hızı grafiği, exporter listesi, zaman damgası, depolama ve denetim kaydı](docs/images/web-durum.png)

Durum sayfası 10 saniyede bir yenilenir ve sekmelere ayrılmıştır. Seçili sekme adreste (`#/status?tab=…`) tutulur; sayfa yenilendiğinde veya bağlantı paylaşıldığında aynı sekme açılır. Bir sekmeye ait uyarı varsa sekme adının yanında sayısı görünür (hata varsa kırmızı).

- **Genel bakış:**
  - **Uyarılar:** zaman damgası veya arşiv hataları, biriken imzasız dosyalar, azalan veya biten Zamane kredisi, disk doluluğu, sertifika süresi, izin listesinde olmayan exporter'lar, çözülemeyen paketler, susan exporter'lar, gelmeyen akışlar, arka plan doğrulamasında bozuk çıkan arşivler, başarısız veya geciken yedekleme, gönderilemeyen bildirimler, susan DHCP sunucuları, kapalı HTTPS ve kısa saklama süresi. Uyarı sayısı menüdeki **Durum** bağlantısında da görünür.
  - **Özet:** akış ve paket hızı, veri gönderen exporter sayısı, imza bekleyen dosyalar, boş disk alanı ve çalışma süresi.
  - **Akış hızı:** son 60 dakikanın dakikalık ortalaması; değerler tablo olarak da açılabilir.
- **Exporter'lar:** adres, izin durumu, NetFlow sürümü, son paket zamanı, paket, akış ve hata sayıları, son çözme hatası.
- **İmzalama ve arşiv:** son damga ve arşiv, bekleyen dosyalar, disk durumu, arşiv boyutu ve aralığı, saklama süresi. Zamane kullanılıyorsa **Zamane kredisi** kartı: bugün ve günlük ortalama harcanan damga, kalan kredi, tahmini bitiş tarihi ve son kredi girişleri; bkz. [Kredi takibi](#kredi-takibi).
- **Doğrulama ve yedek:** son doğrulama turu, doğrulanan ve bozuk arşiv sayısı; son yedekleme, hedefi ve hatası. Yöneticiler yedeklemeyi beklemeden başlatabilir.
- **Sistem ve bildirimler:** sürüm ve çalışma ortamı; ayarlı bildirim kanalları, son gönderim sonucu ve süren uyarılar. Yöneticiler test bildirimi gönderebilir.
- **Son olaylar:** denetim kaydındaki son 50 olay (yalnızca yöneticiler; sekme açıldığında yüklenir).

<img src="docs/images/web-durum-koyu.png" alt="Sistem durumu, koyu tema" width="720">

### Ayarlar

Ayarlar sayfası da sekmelere ayrılmıştır; seçili sekme adreste (`#/settings?tab=…`) tutulur:

| Sekme | İçerik |
| :--- | :--- |
| **Genel** | Tema seçimi (sistem, açık, koyu), oturum ve rol bilgisi, şifre değiştirme (arayüzde eklenen kullanıcılar için), sürüm ve lisans |
| **Zaman damgası** | Sağlayıcı ve Zamane hesap bilgileri (yöneticiler) |
| **Toplama ve saklama** | İzin verilen cihazlar, IPv6, saklama süresi, doğrulama ve yedekleme aralıkları, DHCP sunucuları (yöneticiler); bkz. [Sunucu ayarları](#sunucu-ayarları) |
| **Bildirimler** | Uyarı süreleri, e-posta, webhook ve Telegram (yöneticiler); bkz. [Sunucu ayarları](#sunucu-ayarları) |
| **Yapılandırma** | Servisin kullandığı yapılandırmanın salt okunur özeti |

Zaman damgası sağlayıcısı (FreeTSA veya TÜBİTAK Zamane) ve Zamane hesap bilgileri **Zaman damgası** sekmesinden değiştirilir (yalnızca yöneticiler). Kayıtlı şifre gösterilmez; şifre alanı boş bırakılırsa mevcut şifre korunur. Sunucu adresi, port veya kullanıcı adı değiştirildiğinde şifrenin yeniden girilmesi gerekir; kayıtlı şifre yeni bir sunucuya taşınmaz. Zamane istemcisinin JAR yolu burada yalnızca gösterilir: bu dosya Java ile çalıştırıldığından yolu, web oturumu ele geçirilse bile değiştirilemesin diye yalnızca sunucuda (`netio-logger-setup reconfigure` veya `tsa-config -jar`) ayarlanır. Değişiklik bir sonraki saatlik dosyadan itibaren geçerli olur. Sekmelerde olmayan ayarlar `netio-logger-setup reconfigure` ile değiştirilir.

<img src="docs/images/web-ayarlar.png" alt="Ayarlar: zaman damgası sağlayıcısı TÜBİTAK Zamane seçili" width="720">

### Sunucu ayarları

Yöneticiler, **Ayarlar** sayfasının **Toplama ve saklama** ve **Bildirimler** sekmelerinden `config.env` dosyasındaki şu ayarları değiştirebilir. Her sekmenin kendi **Kaydet** düğmesi vardır ve yalnızca kendi ayarlarını kaydeder; diğer sekmede kaydedilmemiş değişiklikler korunur.

| Sekme | Grup | Ayarlar |
| :--- | :--- | :--- |
| Toplama ve saklama | Akış toplama | `ALLOWED_EXPORTERS`, `LOG_IPV6`, `WORKER_COUNT` |
| Toplama ve saklama | Saklama | `RETENTION_DAYS` |
| Toplama ve saklama | Doğrulama ve yedekleme | `VERIFY_INTERVAL_HOURS`, `VERIFY_FULL_DAYS`, `BACKUP_INTERVAL_MINUTES` (yedek hedefi tanımlıysa) |
| Toplama ve saklama | DHCP | `SYSLOG_ALLOWED` (syslog alıcısı açıksa) |
| Bildirimler | Uyarılar | `EXPORTER_SILENCE_MINUTES`, `ALERT_REPEAT_HOURS` |
| Bildirimler | E-posta | `ALERT_EMAIL_TO`, `SMTP_HOST`, `SMTP_PORT`, `SMTP_TLS`, `SMTP_FROM`, `SMTP_USER`, SMTP şifresi |
| Bildirimler | Webhook ve Telegram | `ALERT_WEBHOOK_URL`, `ALERT_TELEGRAM_TOKEN`, `ALERT_TELEGRAM_CHAT` |

Nasıl çalışır:

- Servis `/etc` altındaki dosyaya yazamadığı için değişiklikler çalışma dizinindeki `panel_settings.env` dosyasına, SMTP şifresi `panel_smtp_pass` dosyasına yazılır. Bu dosyaları yalnızca servis kullanıcısı okuyabilir. Buradaki değerler `config.env` dosyasındakilerin yerine geçer.
- Değişiklikler **servis yeniden başlatılınca** geçerli olur. Bekleyen değişiklikler alanlarında işaretlenir ve sekmelerin üstünde bir uyarı çıkar; systemd altında çalışan kurulumlarda uyarıda **Servisi yeniden başlat** düğmesi bulunur. Servis kapanır ve systemd onu kaydedilen ayarlarla yeniden başlatır. Bu sırada birkaç saniye boyunca gelen akışlar kaydedilemez. Oturumlar bellekte tutulduğu için sonrasında yeniden giriş yapmanız gerekir.
- Değerler kurulum scriptinin kurallarıyla denetlenir. Kaydedilmeden önce yapılandırmanın tamamı doğrulanır.
- **Saklama süresini kısaltmak** veya süresizden süreliye geçmek ayrıca onay ister: servis yeniden başladığında yeni süreden eski imzalı arşivler kalıcı olarak silinir.
- **Gizli değerler gösterilmez.** Telegram token'ı maskelenir. Webhook adresinin yalnızca sunucu kısmı görünür. Bunları değiştirmek için yeni değerin tamamını girin; alan olduğu gibi bırakılırsa kayıtlı değer korunur. Kayıtlı SMTP şifresi yalnızca girildiği SMTP sunucusu, portu, bağlantı güvenliği ve kullanıcı adıyla kullanılır. Bunlardan biri değişirse şifrenin yeniden girilmesi gerekir, böylece şifre başka bir sunucuya gönderilemez.
- **config.env değerlerine dön** düğmesi paneldeki bütün değişiklikleri (iki sekmedekiler ve SMTP şifresi) siler.
- Her değişiklik, eski ve yeni değerleriyle denetim kaydına yazılır. Gizli değerler için yalnızca "değişti" yazılır.
- `sudo netio-logger-setup reconfigure` paneldeki değerleri varsayılan olarak sunar, onaylanınca `config.env` dosyasına taşır ve panel dosyalarını siler. `sudo netio-logger-setup status` paneldeki değişiklikleri listeler.
- **Güvenlik duvarı:** kurulum scripti güvenlik duvarını yönetiyorsa, NetFlow ve syslog portları yalnızca kurulumda girilen `ALLOWED_EXPORTERS` ve `SYSLOG_ALLOWED` adreslerine açılır. Panelden yeni bir cihaz eklediğinizde güvenlik duvarı kuralları değişmez. Yeni adreslerin kuralı için sunucuda `sudo netio-logger-setup reconfigure` çalıştırın.

Dizinler, portlar, HTTPS, web kullanıcısı ve şifresi, sistem kimliği, yedek hedefi ve SSH anahtarı bilerek bu listede yoktur: bir web oturumu ele geçirilse bile dosya yazdırmak veya arşivleri başka yere kopyalatmak için kullanılamasınlar diye yalnızca sunucuda değiştirilirler.

### API

Arayüzün kullandığı JSON API betiklerden de kullanılabilir. Her uç nokta HTTP Basic kimlik doğrulaması veya oturum çerezi gerektirir (`/api/login` hariç). Oturum çereziyle yapılan `POST` istekleri aynı kaynaktan gelmeli (`Origin` / `Sec-Fetch-Site`) ve `Content-Type: application/json` taşımalıdır. Tarayıcının başka bir siteden geldiğini bildirdiği API istekleri (`Sec-Fetch-Site: cross-site` veya `same-site`) reddedilir. Hatalar `{"error": "…"}` biçiminde döner.

| Uç nokta | Açıklama |
| :--- | :--- |
| `POST /api/login` | `{"username": "…", "password": "…"}` ile oturum açar |
| `POST /api/logout` | Oturumu kapatır |
| `GET /api/session` | Kullanıcı, rol, giriş yöntemi, oturum bitişi, sistem kimliği, sürüm, sunucu saati, servisin başlama zamanı ve DHCP kayıtlarının açık olup olmadığı |
| `GET /api/logs` | Kayıt arama. Aralık: `from` ve `to` (`YYYY-MM-DDTHH:MM[:SS]`, sunucu saati, en çok 24 saat; tek adres veya dar blok filtresiyle 31 gün) ya da tek saat için `date=YYYY-MM-DD&hour=HH`. Filtreler: `ip`, `port`, `proto`, `src_ip`, `src_port`, `dst_ip`, `dst_port`, `nat_ip`, `nat_port`. Sayfalama: `page`, `page_size` (en çok 500) |
| `GET /api/export` | `/api/logs` ile aynı aralık ve filtrelere uyan tüm kayıtlar, CSV olarak |
| `GET /api/evidence` | Delil paketi (ZIP). `/api/logs` ile aynı parametreler; NAT sorgusu sonucu için ayrıca `lookup_time` ve `tolerance` |
| `GET /api/nat-lookup?ip=…&port=…&time=…` | "Kim kullanıyordu?" sorgusu. İsteğe bağlı: `lookback` (ör. `48h`, en çok `168h`), `tolerance` (saniye, 0–300) |
| `GET /api/dhcp` | DHCP kayıtları. `from`, `to`, `ip`, `mac`, `host`, `event`, `page`, `page_size` |
| `GET /api/dhcp/export` | DHCP kayıtları, CSV olarak |
| `GET /api/dhcp/at?ip=…&time=…` | Bir adresin o andaki son DHCP kaydı |
| `GET /api/dhcp/sources` | Syslog alıcısının durumu ve DHCP sunucuları |
| `GET /api/download?date=YYYY-MM-DD&hour=HH` | Bir saatin imzalı ZIP arşivi. Saatin ek arşivleri (`…_2.zip`, saat geri alındığında oluşur) `part=2`, `part=3` … ile indirilir |
| `GET /api/archive?date=YYYY-MM-DD` | Bir günün 24 saati ve durumları |
| `GET /api/archive/days?month=YYYY-MM` | Ayın arşivi veya log dosyası olan günleri |
| `POST /api/verify` | `{"date": "YYYY-MM-DD", "hour": 7}`: o saatin doğrulama raporu |
| `GET /api/status` | Toplayıcı, exporter'lar, zaman damgası, Zamane kredisi, bildirim, doğrulama, yedekleme, DHCP, depolama, sistem ve uyarılar |
| `POST /api/account/password` | `{"current": "…", "new": "…"}`: oturumdaki kullanıcının şifresini değiştirir |

Aşağıdakiler yalnızca yöneticiler içindir:

| Uç nokta | Açıklama |
| :--- | :--- |
| `GET /api/audit` | Denetim kaydı. `limit=N` ile son olaylar; ya da `from`, `to`, `user`, `action`, `q`, `page`, `page_size` ile arama |
| `GET /api/audit/export` | Denetim kaydı, CSV olarak (aynı filtreler) |
| `POST /api/audit/verify` | Denetim kaydının hash zincirini doğrular |
| `GET /api/users`, `POST /api/users` | Kullanıcıları listeler; `{"name", "role", "password"}` ile kullanıcı ekler |
| `PUT /api/users/{ad}`, `DELETE /api/users/{ad}` | Kullanıcının rolünü, şifresini veya durumunu değiştirir; kullanıcıyı siler |
| `GET /api/tsa-settings` | Zaman damgası ayarları (şifre maskelenir) |
| `POST /api/tsa-settings` | Zaman damgası ayarlarını kaydeder |
| `POST /api/credit` | Zamane kredisi: `{"kind": "add", "amount": 10000}` satın alma, `{"kind": "set", "amount": 8500}` güncel bakiye; isteğe bağlı `note` |
| `POST /api/notify/test` | Ayarlı bütün kanallara test bildirimi gönderir |
| `POST /api/backup/run` | Yedeklemeyi hemen başlatır |
| `GET /api/server-settings` | [Sunucu ayarları](#sunucu-ayarları): her ayarın değeri (gizliler maskelenir), kaynağı (`panel`, `config`, `default`), yeniden başlatma bekleyip beklemediği |
| `POST /api/server-settings` | `{"values": {"RETENTION_DAYS": "1825"}, "smtp_pass": "…"}` ile ayarları kaydeder; verilmeyenler korunur. `{"reset": true}` paneldeki değişiklikleri siler. Saklama süresini kısaltan istek `409` döner ve `"confirm_retention": true` ile yinelenmelidir |
| `POST /api/restart` | Servisi kaydedilen ayarlarla yeniden başlatır (yalnızca systemd altında; aksi halde `409`) |

```bash
# Bir NAT adresi ve portunu kullanan iç istemci (curl şifreyi sorar)
curl -u admin "https://SUNUCU:8080/api/logs?from=2026-03-06T14:00:00&to=2026-03-06T14:30:00&ip=203.0.113.6&port=64519"

# Bir günün DNS trafiği, CSV olarak
curl -u admin -o dns.csv "https://SUNUCU:8080/api/export?from=2026-03-06T00:00:00&to=2026-03-06T23:59:59&proto=udp&port=53"
```

Kurulum scriptinin ürettiği kendinden imzalı sertifikayı `--cacert /etc/netio-logger/tls.crt` ile verin. `X-Requested-With` başlığı taşıyan isteklere 401 yanıtında Basic kimlik penceresi istenmez. Dosyalar akış halinde okunduğundan büyük saatlik dosyalarda da bellekte yalnızca istenen sayfa tutulur; istemci bağlantıyı kapatınca okuma durur ve aynı anda en fazla 4 arama veya dışa aktarma çalışır. Dışa aktarma sırasında okuma hatası olursa bağlantı kesilir; yarım dosya tamamlanmış gibi görünmez.

## Bildirimler, doğrulama ve yedekleme

### Bildirimler

Durum sayfasındaki hata ve uyarılar dakikada bir kontrol edilir (bilgi düzeyindekiler bildirilmez). Bir sorun iki ardışık kontrolde görülürse bildirilir; iki ardışık kontrolde görülmezse "çözüldü" bildirimi gönderilir, böylece kısa dalgalanmalar bildirim üretmez. Aynı anda ortaya çıkan sorunlar tek mesajda toplanır ve süren bir sorun `ALERT_REPEAT_HOURS` saatte bir hatırlatılır. Hiçbir kanala gönderilemeyen bildirim bir sonraki kontrolde yeniden denenir; gönderim hataları Durum sayfasında görünür.

| Kanal | Ayar | Not |
| :--- | :--- | :--- |
| E-posta | `ALERT_EMAIL_TO`, `SMTP_*` | Varsayılan olarak STARTTLS zorunludur; `SMTP_TLS=tls` doğrudan TLS (465), `none` yalnızca güvenilir iç ağdaki bir röle için |
| Webhook | `ALERT_WEBHOOK_URL` | JSON POST; `text` alanı Slack, Mattermost, Rocket.Chat ve Google Chat ile uyumludur |
| Telegram | `ALERT_TELEGRAM_TOKEN`, `ALERT_TELEGRAM_CHAT` | @BotFather ile bir bot açın, gruba ekleyin; sohbet kimliğini `https://api.telegram.org/bot<TOKEN>/getUpdates` yanıtında bulabilirsiniz |

Ayarlardan sonra Durum sayfasının **Sistem ve bildirimler** sekmesindeki **Test bildirimi gönder** düğmesiyle (yöneticiler) her kanalı deneyin. Bildirimler sistem kimliğini (`SYSTEM_ID`) taşır; birden çok sunucunuz varsa ayırt etmek için farklı kimlikler kullanın.

**Susan cihazlar:** Daha önce akış gönderen bir exporter `EXPORTER_SILENCE_MINUTES` dakika (varsayılan 15) boyunca paket göndermezse uyarı verilir; DHCP sunucuları için de aynı süre (en az 1 saat) uygulanır. Trafiği gece çok azalan cihazlarda süreyi artırın.

### Arka plan doğrulama

Servis `VERIFY_INTERVAL_HOURS` saatte bir (varsayılan 24) arşiv dizinini tarar ve yeni, değişmiş (boyutu veya değişiklik zamanı farklı), önceki turda başarısız olmuş ya da son doğrulaması `VERIFY_FULL_DAYS` günden (varsayılan 30) eski arşivleri, en yeniden başlayarak `verify` komutuyla aynı kontrollerden geçirir. Diski yormamak için dosyalar arasında kısa bir ara verilir. Durum `archive/.verify_state.json` dosyasında tutulur; bozuk veya kaybolan bir arşiv Durum sayfasında hata olarak görünür ve bildirilir.

### Yedekleme

`BACKUP_TARGET` ayarlıysa imzalı arşivler (DHCP arşivleri dahil) ve denetim kaydı `BACKUP_INTERVAL_MINUTES` dakikada bir (varsayılan 60) hedefin `archive/` ve `audit/` alt dizinlerine kopyalanır. Adres dizinleri (`.idx`) ve nokta ile başlayan durum dosyaları kopyalanmaz.

- **Yerel dizin** (ör. bağlı bir NAS veya USB diski): Dosyalar geçici adla yazılıp boyutu kontrol edildikten sonra yerine taşınır. Yedekte aynı adda bir arşiv varsa üzerine yazılmaz; boyutu farklıysa çakışma olarak bildirilir. Büyüyen denetim kaydı dosyaları yeniden kopyalanır. Hedef dizin yoksa oluşturulmaz: disk bağlı değilken yedeğin sistem diskine yazılmaması için yedekleme hata verir.
- **SSH** (`kullanici@sunucu:/yol`): `rsync` ile; arşivlerde `--ignore-existing`, denetim kaydında `--append-verify` kullanılır. Bağlantı yalnızca anahtarla, parola sormadan yapılır; hedef sunucunun anahtarı ilk bağlantıda `backup_known_hosts` dosyasına kaydedilir ve sonra değişirse bağlantı reddedilir. Hedef sunucuda `rsync` kurulu olmalı ve yol bu kullanıcıya yazılabilir olmalıdır. Kurulum scripti anahtarı üretir ve hedefe eklenecek satırı gösterir; satırın başına `restrict` eklemeniz önerilir.

Son yedeklemenin zamanı, kopyalanan dosya sayısı ve varsa hata Durum sayfasında görünür. Yedekleme başarısız olursa veya aralığın üç katı (en az 6 saat) boyunca başarılı bir yedekleme yapılamazsa uyarı verilir. **Şimdi yedekle** düğmesi (yöneticiler) beklemeden bir tur başlatır.

## Metrikler ve izleme

`http://SUNUCU:8081/health` sürüm, çalışma süresi, bellek ve ayar özetini JSON olarak döner. Servis açılırken, bekleyen saatlik dosyaları denetlediği sürece HTTP 503 ile `{"status":"STARTING","phase":"recovery","done":120,"total":3300,…}` döner; hazır olunca `"status":"UP"` olur. `http://SUNUCU:8081/metrics` Prometheus metriklerini sunar. Kurulum scripti bu portu varsayılan olarak yalnızca `127.0.0.1` üzerinde açar (`METRICS_BIND`).

| Metrik | Açıklama |
| :--- | :--- |
| `netio_packets_received_total` | Alınan UDP paketleri |
| `netio_packets_dropped_total{reason}` | Çözülmeden atılan paketler (`not_allowed`, `queue_full`) |
| `netio_flows_logged_total` | Diske yazılan akışlar |
| `netio_decode_errors_total` | Çözümleme hataları |
| `netio_records_dropped_total{reason}` | Yazılmayan akışlar (`invalid_address`: eksik, sıfır, multicast veya karışık aileli adres; `ipv6_disabled`; `empty_flow`: sayaç ve NAT bilgisi yok) |
| `netio_write_errors_total` | Dosya yazma hataları |
| `netio_timestamps_total{result}` | Zaman damgası istekleri (`success`, `failure`) |
| `netio_archives_total{result}` | Arşivleme işlemleri |
| `netio_archives_deleted_total` | Saklama süresi dolduğu için silinen arşivler |
| `netio_pending_files` | İmzalanıp arşivlenmeyi bekleyen dosyalar |

Uyarı için öneriler: `netio_flows_logged_total` artmıyorsa (cihaz akış göndermiyor), `netio_pending_files` 2'nin üzerindeyse (zaman damgası alınamıyor) veya `netio_write_errors_total` artıyorsa (disk dolu).

## Güvenlik önerileri

- **Exporter listesi:** UDP 2055'e ulaşabilen herkes sahte kayıt gönderebilir. `ALLOWED_EXPORTERS` ile yalnızca kendi cihazlarınızı kabul edin ve portu güvenlik duvarında kısıtlayın. DHCP syslog için aynısını `SYSLOG_ALLOWED` ile yapın.
- **HTTPS:** Şifre ve oturum çerezi düz HTTP'de şifrelenmeden gider. `WEB_TLS_CERT`/`WEB_TLS_KEY` ile HTTPS'i açın (kurulum scripti varsayılan olarak açar) ve arayüzü yalnızca yönetim ağından erişilebilir yapın.
- **Metrik portu:** `/metrics` ve `/health` kimlik doğrulaması istemez; `METRICS_BIND=127.0.0.1` kullanın veya portu yalnızca Prometheus sunucusuna açın.
- **Şifre ve kullanıcılar:** Web şifresini `WEB_PASS_FILE` ile bir dosyadan verin; komut satırı parametreleri `ps` çıktısında görünür. Uzun ve rastgele bir şifre kullanın; hatalı denemeler IP başına kilitlenir ve denetim kaydında görünür. Sorgu yapan her kişiye ayrı bir operatör hesabı açın; böylece denetim kaydı kimin neyi sorguladığını gösterir.
- **Güncel kalın:** Güvenlik düzeltmeleri yeni sürümlerle gelir; [sürümleri](https://github.com/alptekinsunnetci/netio.logger/releases) takip edin ve `sudo /usr/local/sbin/netio-logger-setup update` ile güncelleyin. Güncelleme başarısız olursa script eski sürüme döner.
- **Yedekleme:** `BACKUP_TARGET` ile arşivleri ve denetim kaydını başka bir diske veya sunucuya yedekleyin; yedeği arşivle aynı diskte tutmayın.
- **Saat senkronizasyonu:** Kayıt zamanları sunucu saatinden alınır; NTP (ör. `systemd-timesyncd` veya `chrony`) etkin olmalıdır. Kurulum scripti bunu kontrol eder.

## Lisanslı sürümden geçiş

netio.logger daha önce lisans anahtarıyla dağıtılıyordu. Açık kaynak sürümde lisans kontrolü tamamen kaldırılmıştır.

**Kurulum scriptiyle (önerilen):** Eski kurulumun bulunduğu sunucuda `sudo bash setup.sh update` çalıştırın (veya hızlı kurulum komutunu tekrar çalıştırın). Script eski servisi tanır ve:

- Servis dosyasının `ExecStart` satırındaki parametreleri (`-system_id`, `-web_port`, `-web_user`, `-web_pass`, `-worker_count` vb.) ve `Environment=` satırlarını okuyup `/etc/netio-logger/config.env` dosyasına taşır; `-license` parametresi atılır. Web kullanıcı adı ve şifresi korunur.
- Programı `/usr/local/bin` altına kurar, servisi root yerine `netio` kullanıcısıyla çalışacak şekilde yeniden yazar ve mevcut log/arşiv dosyalarının sahipliğini bu kullanıcıya devreder.
- Yeni sürüm sağlıklı başlarsa eski programı ve `license_cache.json` dosyasını siler; başlamazsa eski kurulumu olduğu gibi geri yükler. Yedekler `/var/backups/netio-logger/` altındadır.
- Davranışı değiştirmemek için portlar aynı kalır, HTTPS ve saklama süresi kapalı başlar; açmak için `sudo /usr/local/sbin/netio-logger-setup reconfigure` çalıştırın.

**Elle kurulumda:**

- `-license` parametresi artık yoktur ve verilirse uygulama başlamaz; `ExecStart` satırından kaldırın.
- `license_cache.json` dosyası artık kullanılmaz, silebilirsiniz.

**Her iki durumda:**

- `.meta` biçimi değişti (sürüm 2). Eski `.meta` dosyalarındaki zincir yeniden hesaplanamıyordu; `verify` bunları uyarı olarak raporlar, zaman damgalarını yine doğrular.
- Dosyalar artık yalnızca zaman damgası alındıktan sonra arşivlenir.
- Eski sürüm, zaman damgası birkaç denemede alınamayan dosyalardan vazgeçiyordu; bu dosyalar log dizininde imzasız kalmış olabilir. Yeni sürüm açılışta log dizinindeki bütün kapanmış dosyaları bulur ve en eskisinden başlayarak imzalayıp arşivler. Zamane kullanıyorsanız her dosya bir kredi harcar; bekleyen dosya sayısı ve en eskisi [Sistem durumu](#sistem-durumu) sayfasında görünür.
- Mevcut log ve arşiv dizinleri olduğu gibi kullanılmaya devam eder; eski 8 sütunlu log dosyaları okunur ve doğrulanır.

## Geliştirme

```
main.go                 parametreler, servislerin başlatılması/durdurulması, verify / tsa-config / -check-config
setup.sh                kurulum ve yönetim scripti
internal/collector      UDP alımı, NetFlow v5/v9 ve IPFIX çözümleme, exporter başına şablonlar
internal/writer         saatlik dosyalar, hash zinciri, çökme sonrası kurtarma
internal/chain          zincir algoritması ve .meta biçimi
internal/tsa            FreeTSA (RFC 3161) ve Zamane istemcileri
internal/worker         zaman damgası → arşiv hattı (finalizer), ZIP arşivleyici, saklama süresi
internal/verify         çevrimdışı ve arka plan doğrulama
internal/viewer         web arayüzü için akış halinde okuma, zaman aralığı ve filtreler
internal/webauth        oturumlar, Basic kimlik doğrulama, giriş kilitleme
internal/webserver      JSON API: arama, NAT sorgusu, delil paketi, DHCP, arşiv, durum, kullanıcılar, denetim
internal/webserver/static  web arayüzü (derleme adımı olmayan ES modülleri, binary'ye gömülür)
internal/index          arşiv başına IP adresi dizini
internal/dhcp           syslog alıcısı, DHCP sunucusu ayrıştırıcıları ve DHCP kayıt biçimi
internal/users          web kullanıcıları ve roller (PBKDF2)
internal/audit          kalıcı, hash zincirli denetim kaydı
internal/notify         e-posta, webhook ve Telegram bildirimleri, uyarı takibi
internal/credit         Zamane kredi sayacı ve tahmini
internal/backup         yerel ve rsync/SSH yedekleme
internal/sysinfo        disk kullanımı (Linux ve Windows)
internal/config         ortam değişkenleri, parametreler ve TSA ayarları
internal/metrics        Prometheus metrikleri
```

```bash
go vet ./...
go test ./...
shellcheck setup.sh
```

Yeni sürüm yayımlamak için önce [CHANGELOG.md](CHANGELOG.md) dosyasına `## [1.2.3] - YYYY-AA-GG` başlıklı bir bölüm ekleyin (sürüm notları oradan alınır), ardından `v1.2.3` biçiminde bir etiket gönderin. GitHub Actions Linux (amd64, arm64) ve Windows (amd64) binary'lerini `checksums.txt`, `LICENSE`, `NOTICE` ve bağımlılık lisanslarını içeren `THIRD_PARTY_NOTICES.txt` ile birlikte yayımlar:

```bash
git tag v1.0.0 && git push origin v1.0.0
```

Katkılar memnuniyetle karşılanır; geliştirme ortamı, kod kuralları ve pull request süreci için [CONTRIBUTING.md](CONTRIBUTING.md) dosyasına bakın. Gönderilen katkılar, Apache License 2.0'ın 5. maddesi gereği aynı lisansla kabul edilir. Güvenlik açıklarını [SECURITY.md](SECURITY.md) dosyasındaki yolla gizli bildirin.

README'deki ekran görüntüleri yalnızca dokümantasyon adresleri (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`) içeren örnek verilerle hazırlanmıştır. Gerçek trafik kayıtları kişisel veri içerdiğinden depoya veya ekran görüntülerine asla eklenmemelidir.

## Bilinen sınırlamalar

- `time` sütunu paketin sunucuya ulaştığı andır. Cihazın bildirdiği başlangıç ve bitiş zamanları `flow_start`/`flow_end` sütunlarındadır; bunlar cihazın saatine dayanır.
- NAT bilgisi yalnızca cihaz gönderirse kaydedilir; cihazınızın NAT sonrası alanları (veya NAT olaylarını) dışa aktardığından emin olun. Deterministik NAT kullanan ve kayıt göndermeyen cihazlar için eşleme kuralları ayrıca saklanmalıdır.
- Üreticiye özel (enterprise) IPFIX alanları okunmaz; Cisco ASA NSEL alanları NetFlow v9 üzerinden desteklenir. Port blokları IANA alanlarıyla (361, 362, 364) gönderilmelidir.
- Susan exporter uyarısı yalnızca servis başladıktan sonra en az bir paket gönderen cihazları kapsar; servis yeniden başladıktan sonra hiç paket göndermeyen bir cihaz "gelmeyen akışlar" genel uyarısıyla fark edilir.
- DHCP arşivleri Arşiv sayfasının takviminde gösterilmez; DHCP kayıtları sayfasından aranır, `verify` ile doğrulanır.
- Güncelleme ve yeniden başlatma sırasında birkaç saniye boyunca gelen UDP paketleri (NetFlow ve syslog) kaydedilemez.
- TLS sertifikası yenilendiğinde servisin yeniden başlatılması gerekir (Let's Encrypt için kurulum scriptinin kancası bunu yapar).
- Oturumlar bellekte tutulur; servis yeniden başlayınca kullanıcıların yeniden giriş yapması gerekir.

## Yasal uyarı

Bu yazılım 5651 sayılı Kanun ve ilgili yönetmeliklerdeki kayıt tutma yükümlülüklerini yerine getirmeye **yardımcı olmak** amacıyla geliştirilmiştir; tek başına hukuki uyumluluk garantisi vermez. Hangi kayıtların, ne kadar süreyle ve hangi biçimde tutulması gerektiği kurumunuzun durumuna göre değişebilir; bu konuda hukuki danışmanlık alın. Yazılım, [LICENSE](LICENSE) dosyasında belirtildiği üzere hiçbir garanti olmaksızın sunulmaktadır.

## Lisans

Copyright 2026 Alptekin Sünnetci

netio.logger [Apache License 2.0](LICENSE) ile lisanslanmıştır. Ticari kullanım dahil olmak üzere kullanabilir, değiştirebilir ve dağıtabilirsiniz. Yazılımı veya ondan türetilmiş bir çalışmayı (kaynak kod ya da binary olarak, değiştirilmiş veya değiştirilmemiş) dağıtırken:

- [LICENSE](LICENSE) dosyasının bir kopyasını verin,
- [NOTICE](NOTICE) dosyasındaki atıf metnini (*Alptekin Sünnetci* adı ve proje adresi) dağıtımınıza ekleyin,
- kaynak dosyalarındaki telif ve lisans başlıklarını silmeyin,
- değiştirdiğiniz dosyalarda değişiklik yaptığınızı belirtin.

Lisans, proje adını veya yazarın adını marka olarak kullanma hakkı vermez; bu adlar yalnızca yazılımın kaynağını belirtmek için kullanılabilir. Yazılım hiçbir garanti olmaksızın sunulur; ayrıntılar için lisans metnine bakın.
