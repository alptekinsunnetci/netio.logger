## Ne değişti?

<!-- Kısaca neyi ve neden değiştirdiğinizi yazın. İlgili issue varsa bağlayın: Fixes #123 -->

## Nasıl test edildi?

<!-- Eklediğiniz testler, elle denediğiniz adımlar, kullandığınız cihaz veya NetFlow sürümü. -->

## Kontrol listesi

- [ ] `gofmt -l .` boş, `go vet ./...` ve `go test -race ./...` geçiyor
- [ ] `setup.sh` değiştiyse `shellcheck -s bash setup.sh` temiz
- [ ] Kullanıcıyı etkileyen değişiklikler `CHANGELOG.md` dosyasının `Yayımlanmamış` bölümünde ve gerekiyorsa README'de
- [ ] Yeni dosyalarda telif ve `SPDX-License-Identifier: Apache-2.0` başlığı var
- [ ] Test verileri, örnekler ve ekran görüntüleri yalnızca dokümantasyon adresleri içeriyor; gerçek trafik kaydı veya kişisel veri yok
- [ ] Web arayüzü değiştiyse açık ve koyu temada, dar ekranda denendi
