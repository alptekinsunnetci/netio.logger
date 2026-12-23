# Güvenlik politikası

netio.logger, yasal yükümlülük kapsamında tutulan trafik kayıtlarını saklar. Bu kayıtlar kişisel veri içerir ve bütünlükleri delil niteliği taşır; güvenlik açığı bildirimlerini bu nedenle öncelikli ele alıyoruz.

## Desteklenen sürümler

Güvenlik düzeltmeleri yalnızca en son yayımlanan sürüm için yapılır. Lütfen önce [en son sürüme](https://github.com/alptekinsunnetci/netio.logger/releases/latest) güncelleyip sorunun devam ettiğini doğrulayın.

## Açık bildirme

**Güvenlik açıklarını herkese açık issue olarak bildirmeyin.** Bunun yerine GitHub'ın gizli bildirim özelliğini kullanın:

1. Deponun [Security](https://github.com/alptekinsunnetci/netio.logger/security) sekmesine gidin.
2. **Report a vulnerability** düğmesine basın ve formu doldurun.

Bildiriminizde mümkünse şunlar bulunsun:

- Etkilenen sürüm (`netio.logger -version` çıktısı) ve işletim sistemi
- Açığın türü ve etkisi (ör. kimlik doğrulamayı aşma, log kaydını fark edilmeden değiştirme, kişisel verilere yetkisiz erişim)
- Adım adım yeniden üretme yöntemi veya kavram kanıtı
- Varsa önerdiğiniz düzeltme

Bildirimlere birkaç iş günü içinde yanıt vermeye çalışırız. Düzeltme yayımlanana kadar açığı gizli tutmanızı, yayımlandıktan sonra birlikte duyurmayı rica ederiz. İsterseniz duyuruda adınız teşekkür olarak belirtilir.

**Bildirimlerinize gerçek trafik kayıtları, log dosyaları veya arşivler eklemeyin.** Örnek gerekiyorsa yalnızca dokümantasyon adreslerini (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`) kullanın.

## Kapsam

Özellikle ilgilendiğimiz alanlar:

- Web arayüzü ve API: kimlik doğrulama, oturumlar, giriş kilitleme, CSRF, XSS, yol geçişi (path traversal)
- Hash zinciri, `.meta` biçimi ve `verify` komutu: bir log dosyasının fark edilmeden değiştirilebilmesi
- Zaman damgası istemcileri (FreeTSA / RFC 3161 ve Zamane)
- NetFlow / IPFIX çözümleme: çökme, aşırı bellek kullanımı, izin listesini aşma
- `setup.sh`: yetki yükseltme, güvensiz dosya izinleri, indirme doğrulaması

Kapsam dışı: kullanıcının kendi açtığı ayarlar (ör. HTTPS'i kapatmak, izin listesi tanımlamamak, metrik portunu internete açmak), hizmet dışı bırakma amaçlı yoğun UDP trafiği ve üçüncü taraf hizmetlerin (FreeTSA, Kamu SM) kendi açıkları.

## Güvenli kullanım

Kurulum ve işletme önerileri için README'deki [Güvenlik önerileri](README.md#güvenlik-önerileri) bölümüne bakın.

---

**English:** Please do not report security issues in public issues. Use GitHub's private vulnerability reporting (Security tab → *Report a vulnerability*). Only the latest release receives security fixes. Never attach real traffic logs; use documentation address ranges in examples.
