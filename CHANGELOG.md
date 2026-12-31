# Değişiklik günlüğü

Bu dosyadaki her sürüm bölümü, GitHub sürüm notlarına olduğu gibi aktarılır.

## [1.2.8] - 2026-12-31

Zstd çözücü kütüphanesi (github.com/klauspost/compress) 1.21.0'a yükseltildi. README'ye yaygın güvenlik duvarı ve yönlendirici markaları için NetFlow/IPFIX ayar örnekleri eklendi. Servisin çalışmasında bir değişiklik yok.

### Güncelleme

```bash
sudo /usr/local/sbin/netio-logger-setup update
```

1.0.0 kurulumlarında ve lisanslı eski sürümlerde `netio-logger-setup` komutu yoktur; bu sistemleri şöyle güncelleyin:

```bash
curl -fsSL https://raw.githubusercontent.com/alptekinsunnetci/netio.logger/main/setup.sh | sudo bash -s -- update
```

Ayarlar, loglar ve arşivler korunur; yeni sürüm başlamazsa eski sürüme dönülür. Log dizininde imzalanmayı bekleyen çok sayıda saatlik dosya varsa 1.2.4'ün güncelleme notları geçerlidir: ikinci komutu kullanın. 1.1.x'ten geliyorsanız 1.2.0'ın notları da geçerlidir.

### Bağımlılıklar

- github.com/klauspost/compress 1.20.2'den 1.21.0'a yükseltildi.
  - Bu kütüphane yalnızca açık kaynak öncesi sürümlerin zstd ile sıkıştırdığı eski arşivleri okurken kullanılıyor. Yeni arşivler etkilenmez.
  - Yeni sürüm, zstd çözücüdeki birçok hatayı düzeltiyor ve bozuk veriyi daha sıkı denetliyor.
  - Lisansı `THIRD_PARTY_NOTICES.txt` içindedir.

### Belgeler

- README'nin "Ağ cihazı ayarları" bölümü genişletildi:
  - MikroTik, Cisco IOS/IOS XE, Cisco ASA/Firepower, Juniper SRX, Huawei, FortiGate, Palo Alto, Check Point, Sophos, pfSense, OPNsense, Ubiquiti, VyOS ve Linux (softflowd, ipt_NETFLOW) için ayar örnekleri eklendi.
  - Bir özet tablo, hangi cihazların NAT sonrası adres ve portu gönderdiğini gösteriyor.
  - Her cihazda dikkat edilmesi gerekenler (örnekleme, zaman aşımları, `ALLOWED_EXPORTERS`) tek listede toplandı.

### Dosyalar

| Dosya | İçerik |
| :--- | :--- |
| `netio.logger-linux-amd64` | Linux x86-64 |
| `netio.logger-linux-arm64` | Linux ARM64 |
| `netio.logger-windows-amd64.exe` | Windows x86-64 (kurulum scripti yalnızca Linux içindir) |
| `checksums.txt` | SHA-256 özetleri |
| `LICENSE`, `NOTICE` | Apache License 2.0 ve atıf metni |
| `THIRD_PARTY_NOTICES.txt` | Programa dahil edilen kütüphanelerin lisansları |

## [1.2.7] - 2026-12-30

Web arayüzündeki sekme ve diyalog kimlikleri artık rastgele sayı yerine bir sayaçla üretiliyor. Bu, kod taramasının (CodeQL) işaretlediği bir noktaydı; istismar edilebilir bir açık yoktu. README de baştan güncellendi. Servisin çalışmasında bir değişiklik yok.

### Güncelleme

```bash
sudo /usr/local/sbin/netio-logger-setup update
```

1.0.0 kurulumlarında ve lisanslı eski sürümlerde `netio-logger-setup` komutu yoktur; bu sistemleri şöyle güncelleyin:

```bash
curl -fsSL https://raw.githubusercontent.com/alptekinsunnetci/netio.logger/main/setup.sh | sudo bash -s -- update
```

Ayarlar, loglar ve arşivler korunur; yeni sürüm başlamazsa eski sürüme dönülür. Log dizininde imzalanmayı bekleyen çok sayıda saatlik dosya varsa 1.2.4'ün güncelleme notları geçerlidir: ikinci komutu kullanın. 1.1.x'ten geliyorsanız 1.2.0'ın notları da geçerlidir. Güncellemeden sonra açık sekmeleri yenileyin.

### Düzeltmeler

- **Web arayüzü:** Sekmeleri panellerine, diyalogları başlıklarına bağlayan HTML kimlikleri `Math.random()` yerine sayfa içinde artan bir sayaçla üretiliyor.
  - Bu kimlikler yalnızca ekran okuyucular (ARIA) içindir ve gizli değildir; tahmin edilmeleri hiçbir şeye izin vermiyordu.
  - Sayaç sayesinde iki kimliğin çakışması da olanaksız.
  - Kod taraması uyarısı: `js/insecure-randomness`.

### Belgeler

- README baştan güncellendi:
  - Hızlı başlangıç ve Sorun giderme bölümleri ile okunan NetFlow/IPFIX alanlarının tablosu eklendi.
  - Özellikler konularına göre gruplandı.
  - Durum ve Ayarlar sekmeleri, sunucu ayarları ve yönetici yetkileri güncel arayüze göre anlatıldı.
- README'deki ekran görüntüleri güncel arayüzle yeniden çekildi ve "Kim kullanıyordu?" sayfasının görüntüsü eklendi. Görüntülerde yalnızca özel adresler, CGNAT aralığı ve dokümantasyon adresleri içeren örnek veriler var.

### Dosyalar

| Dosya | İçerik |
| :--- | :--- |
| `netio.logger-linux-amd64` | Linux x86-64 |
| `netio.logger-linux-arm64` | Linux ARM64 |
| `netio.logger-windows-amd64.exe` | Windows x86-64 (kurulum scripti yalnızca Linux içindir) |
| `checksums.txt` | SHA-256 özetleri |
| `LICENSE`, `NOTICE` | Apache License 2.0 ve atıf metni |
| `THIRD_PARTY_NOTICES.txt` | Programa dahil edilen kütüphanelerin lisansları |

## [1.2.6] - 2026-12-30

Web arayüzündeki Durum ve Ayarlar sayfaları sekmelere ayrıldı. Sayfalar uzayıp karışık hale geldiği için her konu kendi sekmesine taşındı. Servisin çalışmasında bir değişiklik yok.

### Güncelleme

```bash
sudo /usr/local/sbin/netio-logger-setup update
```

1.0.0 kurulumlarında ve lisanslı eski sürümlerde `netio-logger-setup` komutu yoktur; bu sistemleri şöyle güncelleyin:

```bash
curl -fsSL https://raw.githubusercontent.com/alptekinsunnetci/netio.logger/main/setup.sh | sudo bash -s -- update
```

Ayarlar, loglar ve arşivler korunur; yeni sürüm başlamazsa eski sürüme dönülür. Log dizininde imzalanmayı bekleyen çok sayıda saatlik dosya varsa 1.2.4'ün güncelleme notları geçerlidir: ikinci komutu kullanın. 1.1.x'ten geliyorsanız 1.2.0'ın notları da geçerlidir. Güncellemeden sonra açık sekmeleri yenileyin.

### Yeni özellikler

- **Durum sayfası sekmeleri:** Genel bakış, Exporter'lar, İmzalama ve arşiv, Doğrulama ve yedek, Sistem ve bildirimler, Son olaylar.
  - Bir sekmeye ait uyarı varsa sekme adının yanında sayısı görünür; hata varsa kırmızı.
  - Son olaylar (denetim kaydı) yalnızca yöneticilere görünür ve sekme açıldığında yüklenir.
  - Bildirim kanalı ayarlanmamışsa yöneticiye Ayarlar › Bildirimler sekmesine giden bir bağlantı gösterilir.
- **Ayarlar sayfası sekmeleri:** Genel, Zaman damgası, Toplama ve saklama, Bildirimler, Yapılandırma.
  - Önceki tek "Sunucu ayarları" kartı Toplama ve saklama ile Bildirimler sekmelerine bölündü. Her sekmenin kendi Kaydet düğmesi vardır ve yalnızca kendi ayarlarını kaydeder; diğer sekmedeki kaydedilmemiş değişiklikler korunur.
  - Yeniden başlatma bekleyen ayarlar varsa uyarı ve **Servisi yeniden başlat** düğmesi sekmelerin üstünde görünür.
  - Operatörler yalnızca Genel ve Yapılandırma sekmelerini görür.
- **Her iki sayfada:**
  - Seçili sekme adreste tutulur (ör. `#/settings?tab=alerts`); sayfa yenilendiğinde veya bağlantı paylaşıldığında aynı sekme açılır.
  - Sekmeler ok tuşları, Home ve End ile gezilebilir.
  - Dar ekranda sekme listesi yana kayar ve seçili sekme görünür alana getirilir.

### Belgeler

- README'deki Sistem durumu, Ayarlar ve Sunucu ayarları bölümleri sekmelere göre güncellendi. README'deki ekran görüntüleri henüz önceki düzeni gösteriyor.

### Dosyalar

| Dosya | İçerik |
| :--- | :--- |
| `netio.logger-linux-amd64` | Linux x86-64 |
| `netio.logger-linux-arm64` | Linux ARM64 |
| `netio.logger-windows-amd64.exe` | Windows x86-64 (kurulum scripti yalnızca Linux içindir) |
| `checksums.txt` | SHA-256 özetleri |
| `LICENSE`, `NOTICE` | Apache License 2.0 ve atıf metni |
| `THIRD_PARTY_NOTICES.txt` | Binary'ye dahil edilen kütüphanelerin lisansları |

## [1.2.5] - 2026-12-30

Denetim kaydının son olaylarını döndüren fonksiyon sağlamlaştırıldı. Bu, kod taramasının (CodeQL) işaretlediği bir noktaydı. Dışarıdan istismar edilebilir bir açık yoktu; yine de güncellemeniz önerilir.

### Güncelleme

```bash
sudo /usr/local/sbin/netio-logger-setup update
```

1.0.0 kurulumlarında ve lisanslı eski sürümlerde `netio-logger-setup` komutu yoktur; bu sistemleri şöyle güncelleyin:

```bash
curl -fsSL https://raw.githubusercontent.com/alptekinsunnetci/netio.logger/main/setup.sh | sudo bash -s -- update
```

Ayarlar, loglar ve arşivler korunur; yeni sürüm başlamazsa eski sürüme dönülür. Log dizininde imzalanmayı bekleyen çok sayıda saatlik dosya varsa 1.2.4'ün güncelleme notları geçerlidir: ikinci komutu kullanın. 1.1.x'ten geliyorsanız 1.2.0'ın notları da geçerlidir.

### Düzeltmeler

- **Denetim kaydı:** Son olayları döndüren fonksiyon, istekten gelen sayıyı bellek ayırmadan önce kayıt tamponunun boyutuyla sınırlıyor.
  - API bu sayıyı zaten 1–500 aralığına çektiği için büyük bir değerle bellek tüketilemiyordu.
  - Fonksiyon negatif bir sayıyla çağrılırsa hata verip duruyordu; artık boş liste döndürüyor.
  - Kod taraması uyarısı: `go/uncontrolled-allocation-size`.

### Dosyalar

| Dosya | İçerik |
| :--- | :--- |
| `netio.logger-linux-amd64` | Linux x86-64 |
| `netio.logger-linux-arm64` | Linux ARM64 |
| `netio.logger-windows-amd64.exe` | Windows x86-64 (kurulum scripti yalnızca Linux içindir) |
| `checksums.txt` | SHA-256 özetleri |
| `LICENSE`, `NOTICE` | Apache License 2.0 ve atıf metni |
| `THIRD_PARTY_NOTICES.txt` | Binary'ye dahil edilen kütüphanelerin lisansları |

## [1.2.4] - 2026-12-30

`config.env` dosyasındaki ayarların bir kısmı artık web arayüzünden değiştirilebiliyor: izin verilen cihazlar, saklama süresi, bildirimler, doğrulama ve yedekleme aralığı. Servis de arayüzden yeniden başlatılabiliyor. Ayrıca güncellemenin, servis açılışta çok sayıda bekleyen saatlik dosyayı denetlerken yanlışlıkla geri alınması düzeltildi.

### Güncelleme

```bash
sudo /usr/local/sbin/netio-logger-setup update
```

1.0.0 kurulumlarında ve lisanslı eski sürümlerde `netio-logger-setup` komutu yoktur; bu sistemleri şöyle güncelleyin:

```bash
curl -fsSL https://raw.githubusercontent.com/alptekinsunnetci/netio.logger/main/setup.sh | sudo bash -s -- update
```

Ayarlar, loglar ve arşivler korunur; yeni sürüm başlamazsa eski sürüme dönülür. 1.1.x'ten geliyorsanız 1.2.0'ın güncelleme notları da geçerlidir.

Log dizininde imzalanmayı veya arşivlenmeyi bekleyen çok sayıda saatlik dosya varsa (ör. daha önceki bir güncelleme "Yeni sürüm sağlıklı başlamadı" diyerek geri alındıysa), güncellemeyi ikinci komutla, yani GitHub'daki güncel scriptle yapın. Kurulu yönetim komutu güncelleme sırasında kendi eski sürümüyle çalışır ve 30 saniye sonra vazgeçer. Servis açılışta bu dosyaları bir kez denetler; denetim bitene kadar gelen akışlar kaydedilemez, bu yüzden güncellemeyi trafiğin az olduğu bir saatte yapın.

### Yeni özellikler

- **Sunucu ayarları** (Ayarlar sayfası, yalnızca yöneticiler). Şu ayarlar arayüzden değiştirilebilir: `ALLOWED_EXPORTERS`, `LOG_IPV6`, `WORKER_COUNT`, `RETENTION_DAYS`, bildirim ayarları (`EXPORTER_SILENCE_MINUTES`, `ALERT_REPEAT_HOURS`, e-posta/SMTP ve SMTP şifresi, webhook, Telegram), `VERIFY_INTERVAL_HOURS`, `VERIFY_FULL_DAYS`, `BACKUP_INTERVAL_MINUTES` ve `SYSLOG_ALLOWED`.
  - Değişiklikler çalışma dizinindeki `panel_settings.env` ve `panel_smtp_pass` dosyalarına yazılır ve `config.env`'deki değerlerin yerine geçer.
  - Değişiklikler servis yeniden başlatılınca geçerli olur. Bekleyen değişiklikler işaretlenir; systemd altında çalışan kurulumlarda servis aynı karttan yeniden başlatılır.
  - Değerler kurulum scriptinin kurallarıyla denetlenir. Saklama süresini kısaltmak ayrıca onay ister.
  - Telegram token'ı ve webhook adresinin yolu gösterilmez. Kayıtlı SMTP şifresi yalnızca girildiği sunucu, port, bağlantı güvenliği ve kullanıcı adıyla kullanılır.
  - Her değişiklik denetim kaydına yazılır.
- **Kurulum scripti:**
  - `reconfigure`, arayüzde değiştirilen değerleri varsayılan olarak sunar, `config.env` dosyasına taşır ve panel dosyalarını siler.
  - `status` arayüzde değiştirilen ayarları listeler.
  - `update` ve `reconfigure` panel dosyalarını yedekler ve geri alırken geri yükler.
  - `uninstall --purge` panel dosyalarını da siler.
- **API:**
  - Yeni uçlar: `GET`/`POST /api/server-settings` ve `POST /api/restart` (yöneticiler).
  - `GET /api/session` servisin başlama zamanını (`started`) da döndürür.

### Düzeltmeler

- **Geri alınan güncelleme:** Servis açılışta log dizinindeki bekleyen saatlik dosyaları denetler. Bu dosyalar çoksa denetim uzun sürüyordu; kurulum scripti 30 saniye sonra servisi sağlıksız sayıp eski sürüme dönüyordu.
  - `/health` artık denetim sürerken HTTP 503 ile `{"status":"STARTING","phase":"recovery","done":…,"total":…}` döner. Önceden bu sırada hiç yanıt vermiyordu.
  - Script ilerleme olduğu sürece bekler ve 30 saniyede bir durumu yazar.
  - Servis çökerse veya 5 dakika boyunca ilerleme olmazsa script yine eski sürüme döner.
  - Servis denetimi ve ilerlemesini loglar (`Recovery: checking N hourly file(s)`).
- **reconfigure:** `config.env` dosyasına elle yazılmış `VERIFY_INTERVAL_HOURS` ve `VERIFY_FULL_DAYS` değerleri varsayılanlara (24 ve 30) dönüyordu. Artık korunuyorlar.

### Belgeler

- README'ye "Sunucu ayarları" bölümü eklendi. Bölüm, ayarların nasıl saklandığını, yeniden başlatmayı, gizli değerleri ve güvenlik duvarı kurallarını anlatıyor; API tablosu da güncellendi.
- Kurulum scripti bölümüne güncelleme sırasındaki bekleme ve geri alma kuralları, izleme bölümüne `STARTING` durumu eklendi.

### Dosyalar

| Dosya | İçerik |
| :--- | :--- |
| `netio.logger-linux-amd64` | Linux x86-64 |
| `netio.logger-linux-arm64` | Linux ARM64 |
| `netio.logger-windows-amd64.exe` | Windows x86-64 (kurulum scripti yalnızca Linux içindir) |
| `checksums.txt` | SHA-256 özetleri |
| `LICENSE`, `NOTICE` | Apache License 2.0 ve atıf metni |
| `THIRD_PARTY_NOTICES.txt` | Binary'ye dahil edilen kütüphanelerin lisansları |

## [1.2.3] - 2026-12-30

Zamane'nin ret gerekçesi bazı durumlarda gösterilmiyordu: Kamu SM'nin `tr.gov.…` ile başlayan mesajları "gerekçe yok" diye özetleniyordu. Bu mesajlar artık olduğu gibi görünüyor.

### Güncelleme

```bash
sudo /usr/local/sbin/netio-logger-setup update
```

1.0.0 kurulumlarında ve lisanslı eski sürümlerde `netio-logger-setup` komutu yoktur; bu sistemleri şöyle güncelleyin:

```bash
curl -fsSL https://raw.githubusercontent.com/alptekinsunnetci/netio.logger/main/setup.sh | sudo bash -s -- update
```

Ayarlar, loglar ve arşivler korunur; yeni sürüm başlamazsa eski sürüme dönülür. 1.1.x'ten geliyorsanız 1.2.0'ın güncelleme notları da geçerlidir.

### Düzeltmeler

- Zamane ret gerekçesi bir Java sınıf adıyla başladığında (ör. `tr.gov.tubitak.uekae.esya.tss.server.TssProtokol gelen talep icin basarisiz bitti!`) kesiliyor, hata `PKI status 2 (no reason given …)` olarak gösteriliyordu. Gerekçe artık yalnızca satır sonunda veya aynı satırdaki Java hata adında bitiyor.

### Belgeler

- README'deki Zamane sorun giderme bölümüne eklenenler: yanlış müşteri numarası veya şifreyle görülen ret mesajı, bilgilerin komut satırından (`tsa-config`) yeniden kaydedilmesi ve hatanın ne zaman kalktığı.

### Dosyalar

| Dosya | İçerik |
| :--- | :--- |
| `netio.logger-linux-amd64` | Linux x86-64 |
| `netio.logger-linux-arm64` | Linux ARM64 |
| `netio.logger-windows-amd64.exe` | Windows x86-64 (kurulum scripti yalnızca Linux içindir) |
| `checksums.txt` | SHA-256 özetleri |
| `LICENSE`, `NOTICE` | Apache License 2.0 ve atıf metni |
| `THIRD_PARTY_NOTICES.txt` | Binary'ye dahil edilen kütüphanelerin lisansları |

## [1.2.2] - 2026-12-30

Açık kaynak öncesi sürümlerin zstd ile sıkıştırdığı eski arşivler artık okunabiliyor. 1.2.0 ile gelen arka plan doğrulaması bu arşivleri "doğrulamadan geçmedi" diye gösteriyordu; dosyalar bozuk değildi, yalnızca okunamıyordu.

### Güncelleme

```bash
sudo /usr/local/sbin/netio-logger-setup update
```

1.0.0 kurulumlarında ve lisanslı eski sürümlerde `netio-logger-setup` komutu yoktur; bu sistemleri şöyle güncelleyin:

```bash
curl -fsSL https://raw.githubusercontent.com/alptekinsunnetci/netio.logger/main/setup.sh | sudo bash -s -- update
```

Ayarlar, loglar ve arşivler korunur; yeni sürüm başlamazsa eski sürüme dönülür. 1.1.x'ten geliyorsanız 1.2.0'ın güncelleme notları da geçerlidir.

Durum sayfasında eski tarihli arşivler için `… arşiv doğrulamadan geçmedi` hatası görüyorsanız arşivlere dokunmayın ve yedekten geri yüklemeyin. Servis başladıktan 3 dakika sonraki ilk doğrulama turunda bu arşivler yeniden kontrol edilir ve hata kalkar. Eski arşivlerin hash zinciri yeniden hesaplanamadığı ve zaman damgası bulunmadığı için `verify` çıktısında bunlar uyarı (WARN) olarak görünmeye devam eder.

### Düzeltmeler

- Zstd ile sıkıştırılmış ZIP arşivleri (yöntem 93) okunamıyor, `zip: unsupported compression algorithm` hatası veriyordu. Arka plan doğrulaması ve `verify` komutu bu yüzden eski arşivleri başarısız sayıyordu.

### Bağımlılıklar

- github.com/klauspost/compress 1.20.2 binary'ye eklendi (zstd çözücü; 1.20.1'deki GO-2026-6865 açığı bu sürümde kapalı). Lisansı `THIRD_PARTY_NOTICES.txt` içindedir.

### Dosyalar

| Dosya | İçerik |
| :--- | :--- |
| `netio.logger-linux-amd64` | Linux x86-64 |
| `netio.logger-linux-arm64` | Linux ARM64 |
| `netio.logger-windows-amd64.exe` | Windows x86-64 (kurulum scripti yalnızca Linux içindir) |
| `checksums.txt` | SHA-256 özetleri |
| `LICENSE`, `NOTICE` | Apache License 2.0 ve atıf metni |
| `THIRD_PARTY_NOTICES.txt` | Binary'ye dahil edilen kütüphanelerin lisansları |

## [1.2.1] - 2026-12-30

1.2.0'da Sistem durumu sayfası açılmıyordu; bu sürüm bunu düzeltir. Zamane bir isteği gerekçe vermeden reddettiğinde sebebin bulunabilmesi için istemci çıktısı artık servis günlüğüne yazılıyor. 1.2.0 kullanıyorsanız güncelleyin.

### Güncelleme

```bash
sudo /usr/local/sbin/netio-logger-setup update
```

1.0.0 kurulumlarında ve lisanslı eski sürümlerde `netio-logger-setup` komutu yoktur; bu sistemleri şöyle güncelleyin:

```bash
curl -fsSL https://raw.githubusercontent.com/alptekinsunnetci/netio.logger/main/setup.sh | sudo bash -s -- update
```

Ayarlar, loglar ve arşivler korunur; yeni sürüm başlamazsa eski sürüme dönülür. 1.1.x'ten geliyorsanız 1.2.0'ın güncelleme notları da geçerlidir.

### Düzeltmeler

- Sistem durumu sayfası 1.2.0'da tarayıcıda `Cannot access 'card' before initialization` hatası verip boş kalıyordu. Sayfa yeniden açılıyor. CI artık web arayüzü betiklerinde tanımından önce kullanılan değişkenleri de arıyor.
- Zamane bir isteği reddettiğinde istemcinin çıktısı, şifre maskelenmiş ve Java yığın izi atlanmış olarak servis günlüğüne tek satırda yazılır (`Zamane client output`). Sunucu gerekçe göndermediğinde hata metni `PKI status 2 (no reason given …)` olur ve istemcinin yazdığı diğer satırları içerir.
- Gerekçe satırı boş geldiğinde Zamane yanıtı bir sonraki satırdan yanlış okunabiliyordu (ör. gerekçe yerine `at`). Düzeltildi.
- Sistem durumu sayfası, kredi dışındaki Zamane retlerinde olası nedenleri sayan ayrı bir uyarı gösterir.

### Belgeler

- README'ye "Zamane sorun giderme" bölümü eklendi: hesabı ve kalan krediyi damga harcamadan sorgulama (`-K`) ve servis günlüğünde istemci çıktısını bulma.

### Dosyalar

| Dosya | İçerik |
| :--- | :--- |
| `netio.logger-linux-amd64` | Linux x86-64 |
| `netio.logger-linux-arm64` | Linux ARM64 |
| `netio.logger-windows-amd64.exe` | Windows x86-64 (kurulum scripti yalnızca Linux içindir) |
| `checksums.txt` | SHA-256 özetleri |
| `LICENSE`, `NOTICE` | Apache License 2.0 ve atıf metni |
| `THIRD_PARTY_NOTICES.txt` | Binary'ye dahil edilen kütüphanelerin lisansları |

## [1.2.0] - 2026-12-30

CGNAT desteği tamamlandı ve "Kim kullanıyordu?" sorgusu eklendi. DHCP kayıtları, birden çok kullanıcı ve rol, kalıcı denetim kaydı, delil paketi, bildirimler, Zamane kredi takibi, arka planda arşiv doğrulama ve yedekleme geldi. Tek adres aramaları artık 31 güne kadar yapılabiliyor.

### Güncelleme

```bash
sudo /usr/local/sbin/netio-logger-setup update
```

1.0.0 kurulumlarında ve lisanslı eski sürümlerde `netio-logger-setup` komutu yoktur; bu sistemleri şöyle güncelleyin:

```bash
curl -fsSL https://raw.githubusercontent.com/alptekinsunnetci/netio.logger/main/setup.sh | sudo bash -s -- update
```

Ayarlar, loglar ve arşivler korunur; yeni sürüm başlamazsa eski sürüme dönülür. Güncellemeden sonra bilmeniz gerekenler:

- **Log biçimi 17 sütuna çıktı.** Yeni sütunlar: `flow_start`, `flow_end`, `nat_event`, `nat_port_start`, `nat_port_end`. Güncellemenin yapıldığı saatin dosyasında eski ve yeni satırlar bir arada bulunur; web arayüzü, `verify` ve dışa aktarma bütün biçimleri okur. Log dosyalarını veya CSV dışa aktarmalarını kendi araçlarınızla işliyorsanız yeni sütunları dikkate alın.
- **Arka plan doğrulama varsayılan olarak açıktır** (`VERIFY_INTERVAL_HOURS=24`). İlk tur bütün arşivleri okuduğundan büyük arşivlerde saatler sürebilir; servis dosyalar arasında bekleyerek diski yormamaya çalışır.
- **Mevcut arşivlerin adres dizinleri** açılıştan bir dakika sonra arka planda oluşturulur. Tamamlanana kadar uzun aralıklı aramalar dizini olmayan saatleri baştan sona okur.
- **Denetim kaydı artık kalıcıdır** ve çalışma dizinindeki `audit/` altına yazılır (önceden yalnızca bellekte ve uygulama logundaydı).
- Bildirimler, yedekleme ve DHCP kayıtları kapalı başlar. Açmak için `sudo /usr/local/sbin/netio-logger-setup reconfigure` çalıştırın; script yeni ayarları sorar.

### Yeni özellikler

- **CGNAT:** IPFIX NAT olayları (RFC 8158 `natEvent`: NAT44/NAT64 oturumları, adres ve port bağlama, port bloğu ayırma/bırakma, havuz tükenmesi, kota) ve güvenlik duvarı olayları (`firewallEvent`, ASA NSEL) `nat_event` sütununa yazılır. Port blokları (alanlar 361, 362, 364) `nat_port_start`/`nat_port_end` sütunlarına yazılır. Sayaç taşımayan olay kayıtları kaybolmaz.
- **Cihaz zamanları:** Akışın cihazdaki başlangıç ve bitiş zamanı (NetFlow v5/v9 sistem çalışma süresine göre, IPFIX mutlak veya göreli zaman alanları) milisaniye hassasiyetiyle kaydedilir.
- **Kim kullanıyordu?:** Genel IP, port ve zamandan o anda bu adresi kullanan iç adresi bulan yeni sayfa. Port blokları, NAT oturumları ve akışlar birlikte değerlendirilir; sonuç "bulundu", "birden çok aday", "olası" veya "kayıt yok" olarak gerekçesiyle gösterilir. Saat farkları için tolerans ve 7 güne kadar geriye bakış verilebilir.
- **DHCP kayıtları:** `SYSLOG_PORT` ile UDP ve TCP syslog alıcısı. ISC dhcpd, Kea, dnsmasq, MikroTik RouterOS ve FortiGate kiralama iletileri tanınır; kiralamalar ayrı, zincirli ve zaman damgalı saatlik dosyalara (`logs/dhcp`, `archive/dhcp`) yazılır. Yeni **DHCP kayıtları** sayfasında aranır ve dışa aktarılır; kayıt aramasında ve "Kim kullanıyordu?" sayfasında iç adresin o andaki cihazı (MAC adresi, cihaz adı) gösterilir. `SYSLOG_ALLOWED` ile yalnızca belirtilen DHCP sunucuları kabul edilir. Zamane kullanıyorsanız DHCP kaydı gelen her saat bir damga daha harcar.
- **Adres dizini ve 31 günlük arama:** Her arşivin yanına o saatteki IP adreslerinin dizini (`.zip.idx`) yazılır. Tek bir adres veya /24 (IPv6'da /48) ya da daha dar bir blok arandığında aralık 31 güne kadar uzatılabilir; yalnızca o adresi içeren saatler okunur.
- **Kullanıcılar ve roller:** Yöneticiler **Kullanıcılar** sayfasından operatör ve yönetici hesapları açar, devre dışı bırakır, siler. Operatörler arama, dışa aktarma, NAT ve DHCP sorgusu, arşiv indirme ve delil paketi işlemlerini yapabilir; ayarlar, kullanıcılar ve denetim kaydı yöneticilere özeldir. Şifreler PBKDF2-SHA256 ile `users.json` dosyasında saklanır; kullanıcılar kendi şifrelerini değiştirebilir. Kurulumdaki `WEB_USER` hesabı yönetici olarak kalır.
- **Kalıcı denetim kaydı:** Her işlem `audit/YYYY-MM-DD.jsonl` dosyalarına, her olay bir öncekinin özetini taşıyacak şekilde zincirlenerek yazılır. Yeni **Denetim kaydı** sayfasında tarih, kullanıcı, işlem ve metinle aranır, CSV olarak indirilir ve zinciri doğrulanır. Komut satırından: `netio.logger audit-verify [DİZİN]`.
- **Delil paketi:** Kayıt aramasının veya NAT sorgusunun sonucu; kayıtların geldiği imzalı arşivler, doğrulama raporu (`rapor.txt`, `rapor.json`), bağımsız doğrulama talimatı ve `SHA256SUMS` ile tek ZIP olarak indirilir. Kaynak arşivler pakete konmadan önce doğrulanır; paketin SHA-256 değeri denetim kaydına yazılır.
- **Bildirimler:** Durum sayfasındaki hata ve uyarılar e-posta (SMTP, STARTTLS varsayılan), webhook (JSON; Slack, Mattermost, Rocket.Chat, Google Chat) veya Telegram ile bildirilir. İki ardışık kontrolde görülen sorunlar bildirilir, çözülünce haber verilir, süren sorunlar `ALERT_REPEAT_HOURS` saatte bir hatırlatılır. Durum sayfasından test bildirimi gönderilebilir.
- **Susan cihaz uyarısı:** Daha önce akış gönderen bir exporter `EXPORTER_SILENCE_MINUTES` dakika (varsayılan 15) susarsa, bir DHCP sunucusu da en az bir saat susarsa uyarı verilir.
- **Zamane kredi takibi:** Harcanan damgalar gün gün sayılır. Yönetici satın aldığı krediyi veya Kamu SM'nin gösterdiği bakiyeyi girer; kalan kredi, günlük ortalama ve tahmini bitiş tarihi Durum sayfasında gösterilir. Kredi bitince, 7 günden az kalınca veya son girilen miktarın %10'unun altına inince uyarı verilir.
- **Arka plan doğrulama:** Arşivler düzenli olarak `verify` ile aynı kontrollerden geçirilir: yeni ve değişen arşivler her turda, diğerleri `VERIFY_FULL_DAYS` günde bir. Bozuk veya kaybolan arşivler hata olarak gösterilir ve bildirilir.
- **Yedekleme:** `BACKUP_TARGET` ile arşivler ve denetim kaydı düzenli olarak yerel bir dizine (bağlı disk, NAS) veya SSH ile rsync kullanarak başka bir sunucuya kopyalanır. Yedekteki arşivlerin üzerine yazılmaz; bağlanmamış bir diskin yerine sistem diskine yazılmaz. Durum sayfasında son yedek ve hatalar görünür, yedekleme elle de başlatılabilir.
- **Kurulum scripti:** Bildirim kanallarını (SMTP şifresi ayrı bir dosyada), yedek hedefini (yerel dizin kontrolleri; SSH için rsync kurulumu, ed25519 anahtarı üretme ve bağlantı denemesi) ve DHCP syslog alıcısını sorar. Syslog portunu güvenlik duvarında yalnızca izin verilen DHCP sunucularına açar ve port çakışmalarını kontrol eder. `status` komutu bildirim, yedek ve DHCP ayarlarını da gösterir.

### Değişiklikler

- CSV dışa aktarma 17 sütunludur; eski biçimdeki satırların eksik sütunları boş bırakılır.
- Kayıt aramasında olay ve cihaz zamanı sütunları yalnızca sonuçta bu bilgiler varsa, DHCP sütunu DHCP kayıtları açıksa görünür.
- Zaman damgası ayarları yalnızca yöneticiler tarafından görülür ve değiştirilir.
- Durum sayfasına Zamane kredisi, bildirimler, doğrulama ve yedekleme kartları eklendi.
- `-check-config` bildirim, doğrulama, yedekleme ve DHCP ayarlarını da kontrol eder. Syslog portu NetFlow, web veya izleme portuyla aynı olamaz.

### Dosyalar

| Dosya | İçerik |
| :--- | :--- |
| `netio.logger-linux-amd64` | Linux x86-64 |
| `netio.logger-linux-arm64` | Linux ARM64 |
| `netio.logger-windows-amd64.exe` | Windows x86-64 (kurulum scripti yalnızca Linux içindir) |
| `checksums.txt` | SHA-256 özetleri |
| `LICENSE`, `NOTICE` | Apache License 2.0 ve atıf metni |
| `THIRD_PARTY_NOTICES.txt` | Binary'ye dahil edilen kütüphanelerin lisansları |

## [1.1.2] - 2026-12-30

Zaman damgası alınamadığında davranış düzeltildi: Zamane kredisi bittiğinde veya sağlayıcı erişilemez olduğunda bekleyen dosyalar için artık art arda istek gönderilmiyor ve hata nedeni açıkça gösteriliyor. Zamane kullanıyorsanız güncellemeniz önerilir.

### Güncelleme

```bash
sudo /usr/local/sbin/netio-logger-setup update
```

1.0.0 kurulumlarında ve lisanslı eski sürümlerde `netio-logger-setup` komutu yoktur; bu sistemleri şöyle güncelleyin:

```bash
curl -fsSL https://raw.githubusercontent.com/alptekinsunnetci/netio.logger/main/setup.sh | sudo bash -s -- update
```

Ayarlar, loglar ve arşivler korunur; yeni sürüm başlamazsa eski sürüme dönülür.

Durum sayfasında `Zamane zaman damgası kredisi tükendi` uyarısını görürseniz Kamu SM hesabınıza kredi yükleyin. Her saatlik dosya bir kredi harcar; bekleyen dosya sayısı ve en eskisi aynı sayfadaki "İmza bekleyen" satırında görünür. Kredi yüklendikten sonra en geç 15 dakika içinde, en eski dosyadan başlayarak imzalama kendiliğinden başlar; başka bir işlem gerekmez. Lisanslı eski sürümden geçtiyseniz, eski sürümün zaman damgası alamayıp log dizininde bıraktığı dosyalar da bu sayıya dahildir.

### Düzeltmeler

- Bir dosya için zaman damgası alınamadığında, imza bekleyen diğer dosyalar o turda sağlayıcıya gönderilmez; bir sonraki taramada (15 dakika sonra) yeniden denenir. Önceden Zamane kredisi bittiğinde veya sağlayıcı erişilemez olduğunda birikmiş her dosya için üçer istek gönderiliyor, bir tarama saatlerce, büyük birikimlerde günlerce sürüyor ve günlük Java hata çıktılarıyla doluyordu. Zaten damgalanmış dosyalar bu sırada arşivlenmeye devam eder.
- Zamane bir isteği reddettiğinde (ör. `12345 musterisinin kredisi yetersiz!`) hata metni Java yığın çıktısının tamamı yerine yalnızca sunucunun verdiği gerekçeyi içerir. Kredi bittiğinde durum sayfası ne yapılması gerektiğini ayrıca belirtir.

### Bağımlılıklar

- prometheus/client_golang 1.25.0.
- GitHub Actions: actions/checkout ve actions/setup-go v7, github/codeql-action v4.

### Dosyalar

| Dosya | İçerik |
| :--- | :--- |
| `netio.logger-linux-amd64` | Linux x86-64 |
| `netio.logger-linux-arm64` | Linux ARM64 |
| `netio.logger-windows-amd64.exe` | Windows x86-64 (kurulum scripti yalnızca Linux içindir) |
| `checksums.txt` | SHA-256 özetleri |
| `LICENSE`, `NOTICE` | Apache License 2.0 ve atıf metni |
| `THIRD_PARTY_NOTICES.txt` | Binary'ye dahil edilen kütüphanelerin lisansları |

## [1.1.1] - 2026-12-24

Güvenlik düzeltmeleri: CodeQL kod taramasının bulguları giderildi. 1.1.0 kullanıyorsanız güncellemeniz önerilir.

### Güncelleme

```bash
sudo /usr/local/sbin/netio-logger-setup update
```

1.0.0 kurulumlarında `netio-logger-setup` komutu yoktur; bu sistemleri şöyle güncelleyin:

```bash
curl -fsSL https://raw.githubusercontent.com/alptekinsunnetci/netio.logger/main/setup.sh | sudo bash -s -- update
```

Ayarlar, loglar ve arşivler korunur; yeni sürüm başlamazsa eski sürüme dönülür. Zamane kullanıyorsanız kayıtlı JAR yolu olduğu gibi çalışmaya devam eder; yolu değiştirmek için artık sunucuda `sudo /usr/local/sbin/netio-logger-setup reconfigure` kullanın.

### Güvenlik

- Zamane istemcisinin JAR yolu artık web arayüzünden değiştirilemez; yalnızca sunucuda `netio-logger-setup reconfigure` veya `netio.logger tsa-config -jar` ile ayarlanır. Bu dosya her zaman damgasında Java ile çalıştırıldığından, ele geçirilmiş bir web oturumu yolu sunucudaki başka bir `.jar` dosyasına çeviremez. Kayıtlı yol Ayarlar sayfasında gösterilmeye devam eder; kullanıcı adı, şifre, sunucu ve port web arayüzünden değiştirilebilir.
- `verify` ve web arayüzündeki doğrulama, içinde klasör veya `..` geçen girdileri olan arşivleri reddeder. netio.logger arşivleri yalnızca düz dosya adları içerir; böyle bir girdi bozulmuş veya değiştirilmiş bir arşive işaret eder.
- Denetim kaydında satır sonları boşluğa, diğer kontrol karakterleri `?` işaretine çevrilir.

### Düzeltmeler

- Saatlik log dosyası açılırken bir hata olursa dosyanın kapatılmasındaki hata da raporlanır; diske yazılamayan veri sessizce kaybolmaz.

### Dosyalar

| Dosya | İçerik |
| :--- | :--- |
| `netio.logger-linux-amd64` | Linux x86-64 |
| `netio.logger-linux-arm64` | Linux ARM64 |
| `netio.logger-windows-amd64.exe` | Windows x86-64 (kurulum scripti yalnızca Linux içindir) |
| `checksums.txt` | SHA-256 özetleri |
| `LICENSE`, `NOTICE` | Apache License 2.0 ve atıf metni |
| `THIRD_PARTY_NOTICES.txt` | Binary'ye dahil edilen kütüphanelerin lisansları |

## [1.1.0] - 2026-12-23

Web arayüzü baştan tasarlandı: oturumlu giriş, zaman aralığıyla arama, arşiv takvimi, tek tıkla doğrulama ve sistem durumu sayfası.

> **1.0.0 kullanıyorsanız güncelleyin.** 1.0.0 binary'leri, standart kütüphanesinde bilinen güvenlik açıkları bulunan Go 1.24.3 ile derlenmişti; 1.1.0 Go 1.27.5 ile derlendi (ayrıntılar aşağıda).

### Güncelleme

Kurulum scriptiyle kurulmuş sistemlerde (ayarlar, loglar ve arşivler korunur; yeni sürüm başlamazsa eski sürüme dönülür):

```bash
curl -fsSL https://raw.githubusercontent.com/alptekinsunnetci/netio.logger/main/setup.sh | sudo bash -s -- update
```

Bu sürümden sonra aynı işlem `sudo /usr/local/sbin/netio-logger-setup update` ile yapılabilir. Yeni kurulum için `curl -fsSL https://raw.githubusercontent.com/alptekinsunnetci/netio.logger/main/setup.sh | sudo bash` çalıştırın.

Güncellemeden sonra web arayüzü giriş sayfasıyla açılır; kullanıcı adı ve şifre değişmez. API'yi betiklerden HTTP Basic kimlik doğrulamasıyla kullanmaya devam edebilirsiniz.

### Web arayüzü

- Yeni arayüz: sol menülü uygulama düzeni, açık/koyu tema (sistem ayarını izler), telefon ve tablet uyumu, klavye ve ekran okuyucu desteği.
- **Kayıt arama:** tek saat yerine 24 saate kadar, saniye hassasiyetinde zaman aralığı ve hızlı seçenekler (15 dk, 1, 6, 24 saat). Kaynak, hedef veya NAT uçlarından herhangi birinde IP/CIDR ve port araması, protokol filtresi; yöne göre filtreler "Gelişmiş" altında. Tablodaki bir IP'ye tıklayınca o adresle aranır.
- Sorgular adres çubuğunda tutulur; bağlantı olarak paylaşılabilir, geri/ileri düğmeleri çalışır.
- **CSV dışa aktarma:** aralıktaki eşleşen kayıtların tamamı, log dosyalarıyla aynı biçimde. Okuma hatasında indirme yarım ama tamamlanmış gibi görünen bir dosyayla bitmez; hata olarak başarısız olur.
- Arama ve dışa aktarma, kullanıcı sayfadan ayrılınca durur; aynı anda en fazla 4 tarama çalışır, diğerleri sıra bekler.
- Bir saat arşivlendikten sonra aynı saate yeniden kayıt yazıldığında (ör. sistem saati geri alındığında) oluşan ek arşivler (`…_2.zip`) aramada, arşiv sayfasında, indirmede ve doğrulamada görünür.
- **Arşiv sayfası:** ay takvimi ve günün 24 saati için durum (arşivlendi, imzalandı, imza bekliyor, yazılıyor, kayıt yok), kayıt sayısı, boyut, zaman damgası türü ve saat özeti; arşiv indirme ve tek tıkla doğrulama.
- **Sistem durumu sayfası:** uyarılar, akış ve paket hızı, son 60 dakikanın akış grafiği, exporter listesi (izin durumu, NetFlow sürümü, son paket, hata), zaman damgası ve arşiv durumu, disk ve arşiv boyutu, sistem bilgisi ve denetim kaydı. 10 saniyede bir yenilenir; uyarı sayısı menüde görünür.
- **Ayarlar sayfası:** zaman damgası sağlayıcısı, tema, oturum bilgisi ve salt okunur yapılandırma özeti.

### Güvenlik

- Giriş sayfası ve sunucu tarafı oturumlar: `HttpOnly`, `SameSite=Lax`, HTTPS'te `Secure` çerez; 30 dakika işlem yapılmazsa ya da 12 saat sonra oturum kapanır. Otomatik yenilemeler işlem sayılmaz.
- Kaba kuvvet koruması: aynı IP'den (IPv6'da aynı /64 bloğundan) 5 hatalı denemeden sonra giriş 30 saniyeden başlayıp 15 dakikaya kadar artan sürelerle kilitlenir. Paralel istekler ek deneme hakkı kazandırmaz; çok sayıda adresten gelen denemeler mevcut kilitleri kaldıramaz.
- Denetim kaydı: giriş, çıkış, hatalı deneme, sorgu, dışa aktarma, indirme, doğrulama ve ayar değişiklikleri kullanıcı ve IP adresiyle kaydedilir. Kilit sırasındaki denemeler kilit başına bir kez yazılır; kullanıcı adı ve ayrıntı alanları kısaltılır ve kontrol karakterlerinden arındırılır, böylece kayıt doldurulamaz ve log satırı taklit edilemez.
- Başka bir siteden açılan API istekleri (`Sec-Fetch-Site: cross-site` / `same-site`) reddedilir; başka bir sayfadaki bağlantı kullanıcının oturumuyla arama veya dışa aktarma başlatamaz.
- Zamane sunucu adresi, portu, kullanıcı adı veya JAR yolu değiştirilirken kayıtlı şifre yeni ayarlara taşınmaz; şifrenin yeniden girilmesi gerekir. Böylece ele geçirilmiş bir oturum kayıtlı şifreyi başka bir sunucuya gönderemez.
- HTTP Basic kimlik doğrulaması betikler için desteklenmeye devam eder.
- Daha sıkı güvenlik başlıkları (`Permissions-Policy`, `Cross-Origin-Opener-Policy`, HTTPS'te `Strict-Transport-Security`); API yanıtları önbelleğe alınmaz.

### API

- `GET /api/logs`: `from`/`to` zaman aralığı ve `ip`, `port`, `proto` filtreleri; `date`/`hour` biçimi çalışmaya devam eder.
- Yeni uç noktalar: `/api/login`, `/api/logout`, `/api/session`, `/api/export`, `/api/archive`, `/api/archive/days`, `/api/verify`, `/api/status`, `/api/audit`.
- Hatalar `{"error": "…"}` biçiminde döner.

### Derleme ve bağımlılıklar

- Binary'ler artık Go 1.27.5 ile derleniyor. 1.0.0 binary'leri desteği sona ermiş Go 1.24.3 ile derlenmişti ve standart kütüphanedeki (`net/http`, `crypto/tls`, `crypto/x509` vb.) bilinen güvenlik açıklarını içeriyordu; **güncellemeniz önerilir.**
- `golang.org/x/sys` güncellendi. Kaynaktan derlemek için en az Go 1.26 gerekir.
- CI'ye `govulncheck` taraması, CodeQL analizi ve Dependabot eklendi; sürüm iş akışı bilinen bir açık içeren binary'yi yayımlamaz.
- `SECURITY.md`, `CONTRIBUTING.md`, issue ve pull request şablonları eklendi.

### Kurulum scripti

- Script kurulum sırasında kendini `/usr/local/sbin/netio-logger-setup` olarak kaydeder. `curl | bash` ile kurulan sistemlerde `status`, `update`, `reconfigure` ve `uninstall` bu komutla çalıştırılır; kurulum özeti ve uyarılar artık çalışan komutu gösterir.
- `curl | bash` `/bin` gibi içinde `bash` dosyası bulunan bir dizinden çalıştırıldığında satır sonu düzeltmesinin bu dosyaya dokunabilmesi engellendi.

### Dosyalar

| Dosya | İçerik |
| :--- | :--- |
| `netio.logger-linux-amd64` | Linux x86-64 |
| `netio.logger-linux-arm64` | Linux ARM64 |
| `netio.logger-windows-amd64.exe` | Windows x86-64 (kurulum scripti yalnızca Linux içindir) |
| `checksums.txt` | SHA-256 özetleri |
| `LICENSE`, `NOTICE` | Apache License 2.0 ve atıf metni |
| `THIRD_PARTY_NOTICES.txt` | Binary'ye dahil edilen kütüphanelerin lisansları |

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
