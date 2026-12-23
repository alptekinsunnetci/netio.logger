# Katkı rehberi

netio.logger'a katkıda bulunmak istediğiniz için teşekkürler. Hata bildirimleri, belge düzeltmeleri, testler ve kod katkıları memnuniyetle karşılanır.

## Başlamadan önce

- **Hata bildirimi** ve **özellik isteği** için [issue açın](https://github.com/alptekinsunnetci/netio.logger/issues/new/choose). Büyük bir değişiklik planlıyorsanız önce issue'da tartışalım; böylece emeğiniz boşa gitmez.
- **Güvenlik açıklarını** issue olarak değil, [SECURITY.md](SECURITY.md) dosyasındaki yolla gizli bildirin.
- **Gerçek trafik kayıtlarını** (log dosyaları, arşivler, CSV dışa aktarmaları, bunları içeren ekran görüntüleri) asla issue'lara, pull request'lere veya depoya eklemeyin. Bu kayıtlar kişisel veridir. Örnek veride yalnızca dokümantasyon adreslerini (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`) ve özel ağ adreslerini (`10.0.0.0/8`, `192.168.0.0/16`) kullanın.

## Geliştirme ortamı

Gerekenler: [Go](https://go.dev/dl/) 1.26 veya üstü. `go.mod` dosyasındaki `toolchain` satırında belirtilen sürüm gerekirse kendiliğinden indirilir. Kurulum scripti üzerinde çalışacaksanız [ShellCheck](https://www.shellcheck.net/) de gerekir.

```bash
git clone https://github.com/alptekinsunnetci/netio.logger.git
cd netio.logger
go build -o netio.logger .
WEB_PASS=yerel-bir-sifre ./netio.logger -log-dir ./logs -archive-dir ./archive
```

Web arayüzü `http://localhost:8080` adresinde açılır. NetFlow göndermek için cihazınızı veya bir NetFlow üreticisini UDP 2055'e yönlendirin.

### Web arayüzü

Arayüz `internal/webserver/static` altındadır ve derleme adımı yoktur: düz HTML, CSS ve ES modülleri. Dosyalar `go:embed` ile binary'ye gömüldüğünden değişikliği görmek için binary'yi yeniden derleyip başlatın.

- Sayfalar `assets/js/pages/` altındadır; her biri `mount(container, params, ctx)` fonksiyonunu dışa aktarır.
- İçerik güvenlik politikası (CSP) satır içi betik ve stile izin vermez: `<script>` ve `style="…"` kullanmayın, olay işleyicilerini `addEventListener` ile bağlayın.
- Sunucudan gelen her metin DOM'a `textContent` ile yazılır; `innerHTML` yalnızca sabit ikon çizimleri için kullanılır.
- Arayüz metinleri Türkçedir. Renkler `app.css` içindeki değişkenlerden gelir; açık ve koyu temada ayrı ayrı kontrol edin.

## Testler ve kontroller

Pull request göndermeden önce şunları çalıştırın; CI aynı kontrolleri yapar:

```bash
gofmt -l .            # çıktı boş olmalı
go vet ./...
go test -race ./...
shellcheck -s bash setup.sh
```

- Yeni davranışları testlerle birlikte gönderin. Hata düzeltmelerinde önce hatayı yakalayan bir test yazın.
- Test verilerinde de yalnızca dokümantasyon adreslerini kullanın.
- Hash zinciri, `.meta` biçimi veya CSV sütunlarını değiştiren katkılar, eski dosyaların okunmaya ve doğrulanmaya devam ettiğini gösteren testler içermelidir.

## Kod ve belge kuralları

- Kod, yorumlar, log mesajları ve komut satırı çıktısı İngilizcedir. README, CHANGELOG ve web arayüzü Türkçedir.
- Her yeni kaynak dosyasının başına telif ve lisans başlığını ekleyin:

  ```go
  // Copyright 2026 Alptekin Sünnetci
  // SPDX-License-Identifier: Apache-2.0
  ```

- Kullanıcıyı etkileyen her değişikliği [CHANGELOG.md](CHANGELOG.md) dosyasının `Yayımlanmamış` bölümüne ekleyin.
- Yeni bir bağımlılık eklemeden önce issue'da konuşun; projenin tek ve bağımsız bir binary olarak kalması önemlidir.

## Pull request süreci

1. Depoyu fork'layın ve `main` dalından yeni bir dal açın.
2. Değişikliklerinizi küçük ve odaklı tutun; ilgisiz düzenlemeleri ayrı pull request'lere bölün.
3. Commit mesajlarını kısa bir özet satırıyla başlatın (ör. `viewer: match NAT ports on either side`).
4. Pull request şablonundaki kontrol listesini doldurun.

## Lisans

Gönderdiğiniz katkılar, [Apache License 2.0](LICENSE)'ın 5. maddesi gereği projeyle aynı lisans altında kabul edilir. Katkınızın size ait olduğunu veya bu lisansla gönderme hakkınız bulunduğunu onaylamış sayılırsınız.
