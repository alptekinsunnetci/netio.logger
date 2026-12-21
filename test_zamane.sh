#!/bin/bash
# ============================================================
# Zamane TSA Manuel Test Scripti
# netio.logger icin zamane imzalama testi
# ============================================================

set -e

# --- Ayarlar (kendi ortamina gore degistir) ---
JAR_PATH="./ZamaneKS.jar"
SERVER_URL="http://zd.tubitak.gov.tr"
PORT="80"
USER=""
PASS=""
TEST_DIR="./test_zamane_tmp"

# Renkli cikti
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

usage() {
    echo ""
    echo "Kullanim:"
    echo "  $0 -u KULLANICI -p SIFRE [-j JAR_PATH] [-s SUNUCU] [-P PORT]"
    echo ""
    echo "Ornekler:"
    echo "  $0 -u testuser -p testpass"
    echo "  $0 -u testuser -p testpass -j /opt/zamane/ZamaneKS.jar"
    echo "  $0 -u testuser -p testpass -s http://zd.tubitak.gov.tr -P 80"
    echo ""
    echo "Parametreler:"
    echo "  -u    Zamane kullanici adi (zorunlu)"
    echo "  -p    Zamane sifresi (zorunlu)"
    echo "  -j    ZamaneKS.jar dosya yolu (varsayilan: ./ZamaneKS.jar)"
    echo "  -s    Zamane sunucu URL (varsayilan: http://zd.tubitak.gov.tr)"
    echo "  -P    Zamane port (varsayilan: 80)"
    echo ""
    exit 1
}

while getopts "u:p:j:s:P:h" opt; do
    case $opt in
        u) USER="$OPTARG" ;;
        p) PASS="$OPTARG" ;;
        j) JAR_PATH="$OPTARG" ;;
        s) SERVER_URL="$OPTARG" ;;
        P) PORT="$OPTARG" ;;
        h) usage ;;
        *) usage ;;
    esac
done

if [ -z "$USER" ] || [ -z "$PASS" ]; then
    echo -e "${RED}[HATA] Kullanici (-u) ve sifre (-p) zorunludur!${NC}"
    usage
fi

echo ""
echo "========================================"
echo "  Zamane TSA Manuel Test"
echo "========================================"
echo ""

# 1. Onkosullar
echo -e "${YELLOW}[1/5] Onkosullar kontrol ediliyor...${NC}"

if ! command -v java &> /dev/null; then
    echo -e "${RED}[HATA] Java bulunamadi! Java yukleyin.${NC}"
    exit 1
fi
echo "  Java: $(java -version 2>&1 | head -1)"

if [ ! -f "$JAR_PATH" ]; then
    echo -e "${RED}[HATA] ZamaneKS.jar bulunamadi: $JAR_PATH${NC}"
    exit 1
fi
echo "  JAR: $JAR_PATH"
echo "  Sunucu: $SERVER_URL:$PORT"
echo "  Kullanici: $USER"
echo ""

# 2. Test dizini ve dosyasi olustur
echo -e "${YELLOW}[2/5] Test dosyasi olusturuluyor...${NC}"
mkdir -p "$TEST_DIR"

TEST_FILE="$TEST_DIR/test_$(date +%Y%m%d%H%M%S).log"
# Gercekci bir log dosyasi olustur (CSV formati)
echo "time,src_ip,src_port,dst_ip,dst_port,proto,bytes,packets" > "$TEST_FILE"
echo "2026-03-09 15:00:01,192.168.1.100,54321,10.0.0.1,443,TCP,1500,10" >> "$TEST_FILE"
echo "2026-03-09 15:00:02,192.168.1.101,12345,10.0.0.2,80,TCP,2048,15" >> "$TEST_FILE"
echo "2026-03-09 15:00:03,172.16.0.50,9999,192.168.1.1,53,UDP,512,3" >> "$TEST_FILE"

echo "  Dosya: $TEST_FILE"
echo "  Boyut: $(wc -c < "$TEST_FILE") byte"
echo "  SHA256: $(sha256sum "$TEST_FILE" | cut -d' ' -f1)"
echo ""

# 3. Zamane imzalama
echo -e "${YELLOW}[3/5] Zamane imzalama baslatiliyor...${NC}"
echo "  Komut: java -jar $JAR_PATH -Z $TEST_FILE $SERVER_URL $PORT $USER ******* SHA256"
echo ""

ZAMANE_START=$(date +%s%N)
java -jar "$JAR_PATH" -Z "$TEST_FILE" "$SERVER_URL" "$PORT" "$USER" "$PASS" SHA256 2>&1 | while IFS= read -r line; do
    echo "  [Zamane] $line"
done
ZAMANE_EXIT=${PIPESTATUS[0]}
ZAMANE_END=$(date +%s%N)
ZAMANE_MS=$(( (ZAMANE_END - ZAMANE_START) / 1000000 ))

echo ""
if [ $ZAMANE_EXIT -eq 0 ]; then
    echo -e "${GREEN}[OK] Zamane komutu basariyla tamamlandi (${ZAMANE_MS}ms)${NC}"
else
    echo -e "${RED}[HATA] Zamane komutu basarisiz oldu (cikis kodu: $ZAMANE_EXIT)${NC}"
fi
echo ""

# 4. Sonuclari kontrol et
echo -e "${YELLOW}[4/5] Imza dosyalari kontrol ediliyor...${NC}"

ZD_FILE="${TEST_FILE}.zd"
if [ -f "$ZD_FILE" ]; then
    echo -e "${GREEN}  [OK] .zd dosyasi bulundu: $ZD_FILE${NC}"
    echo "       Boyut: $(wc -c < "$ZD_FILE") byte"
else
    echo -e "${RED}  [YOK] .zd dosyasi bulunamadi: $ZD_FILE${NC}"
    # Belki farkli uzanti ile olusturulmustur?
    echo "  Dizindeki dosyalar:"
    ls -la "$TEST_DIR/" 2>/dev/null
fi
echo ""

# 5. Arşivleme simulasyonu
echo -e "${YELLOW}[5/5] Arsivleme testi...${NC}"
if [ -f "$ZD_FILE" ]; then
    ZIP_FILE="$TEST_DIR/test_archive.zip"
    cd "$TEST_DIR"
    zip -j "$ZIP_FILE" "$(basename "$TEST_FILE")" "$(basename "$ZD_FILE")" 2>/dev/null
    cd - > /dev/null
    if [ -f "$ZIP_FILE" ]; then
        echo -e "${GREEN}  [OK] ZIP arsiv olusturuldu: $ZIP_FILE${NC}"
        echo "  ZIP icerigi:"
        unzip -l "$ZIP_FILE" 2>/dev/null | tail -n +4 | head -n -2 | while IFS= read -r line; do
            echo "    $line"
        done
    fi
fi

echo ""
echo "========================================"
echo "  Test tamamlandi"
echo "========================================"
echo ""
echo "Temizlik icin: rm -rf $TEST_DIR"
echo ""
