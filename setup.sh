#!/usr/bin/env bash
# netio.logger kurulum ve yönetim scripti
# https://github.com/alptekinsunnetci/netio.logger
# Copyright 2026 Alptekin Sünnetci · Apache License 2.0 (SPDX-License-Identifier: Apache-2.0)
#
# Kullanım:
#   curl -fsSL https://raw.githubusercontent.com/alptekinsunnetci/netio.logger/main/setup.sh | sudo bash
#   sudo bash setup.sh [KOMUT] [SEÇENEKLER]
#   sudo /usr/local/sbin/netio-logger-setup [KOMUT] [SEÇENEKLER]   (kurulumdan sonra)
#
# Komutlar:
#   install       Kurar. Komut verilmezse: kurulum yoksa install, varsa update.
#   update        Programı günceller, ayarları korur; yeni sürüm başlamazsa geri alır.
#   reconfigure   Ayarları yeniden sorar ve uygular; başarısız olursa geri alır.
#   status        Servis durumu, sağlık bilgisi, bekleyen dosyalar ve disk kullanımı.
#   uninstall     Servisi kaldırır. Loglar, arşivler ve ayarlar korunur (--purge ile silinir).
#   help          Bu yardımı gösterir.
#
# Seçenekler:
#   --version vX.Y.Z     Belirli bir sürümü kur (varsayılan: en son sürüm)
#   --binary DOSYA       İndirmek yerine bu dosyayı kur (çevrimdışı kurulum, kendi derlemeniz)
#   --install-dir DİZİN  Veri dizini (varsayılan: /home/netio)
#   -y, --yes            Soru sorma: değerleri ortam değişkenlerinden ve varsayılanlardan al
#   --no-firewall        Güvenlik duvarı (ufw/firewalld) kurallarına dokunma
#   --purge              uninstall ile birlikte: loglar, arşivler, ayarlar ve kullanıcı da silinir
#
# Etkileşimsiz kurulum örneği:
#   curl -fsSL https://raw.githubusercontent.com/alptekinsunnetci/netio.logger/main/setup.sh |
#     sudo env SYSTEM_ID=firma-01 WEB_PASS='Guclu-Bir-Sifre' ALLOWED_EXPORTERS=192.168.1.1 \
#     RETENTION_DAYS=730 bash -s -- install --yes
#
# Ortam değişkenleri (etkileşimsiz kurulumda değerin kendisi, etkileşimli kurulumda varsayılanı):
#   SYSTEM_ID  LISTEN_PORT  ALLOWED_EXPORTERS  LOG_IPV6  WORKER_COUNT  RETENTION_DAYS  ARCHIVE_DIR
#   WEB_USER  WEB_PASS  WEB_TLS (self-signed|custom|off)  WEB_TLS_CERT_SRC  WEB_TLS_KEY_SRC
#   WEB_PORT  WEB_ALLOWED  METRICS_BIND  METRICS_PORT
#   TSA_PROVIDER (freetsa|zamane)  ZAMANE_JAR  ZAMANE_USER  ZAMANE_PASS  ZAMANE_SERVER  ZAMANE_PORT
#   INSTALL_JAVA  CONFIGURE_FIREWALL  ENABLE_NTP (evet|hayır)  TIMEZONE (örn. Europe/Istanbul)
#   ALERT_EMAIL_TO  SMTP_HOST  SMTP_PORT  SMTP_TLS (starttls|tls|none)  SMTP_FROM  SMTP_USER  SMTP_PASS
#   ALERT_WEBHOOK_URL  ALERT_TELEGRAM_TOKEN  ALERT_TELEGRAM_CHAT  EXPORTER_SILENCE_MINUTES
#   BACKUP_TARGET (/dizin veya kullanici@sunucu:/yol)  BACKUP_SSH_KEY  BACKUP_INTERVAL_MINUTES
#   BACKUP_CREATE (evet: yerel yedek dizini yoksa oluştur)
#   SYSLOG_PORT (DHCP kayıtları için syslog portu; 0 = kapalı)  SYSLOG_ALLOWED
#   NETIO_VERSION (--version ile aynı)  INSTALL_DIR (--install-dir ile aynı)

# Windows satır sonlarıyla kaydedilmişse kendini düzelt. "curl | bash" ile
# çalışınca $0 "bash" olur; bulunulan dizindeki aynı adlı dosyaya dokunulmaz.
if [ -f "$0" ] && [[ "$(head -n 3 "$0" 2>/dev/null)" == *'netio.logger kurulum ve yönetim scripti'* ]] &&
    grep -q $'\r$' "$0" 2>/dev/null; then
    sed -i 's/\r$//' "$0"
    exec bash "$0" "$@"
fi
set -Eeuo pipefail
umask 022

REPO="alptekinsunnetci/netio.logger"
SERVICE="netio-logger"
UNIT="/etc/systemd/system/${SERVICE}.service"
CONF_DIR="/etc/netio-logger"
CONF="$CONF_DIR/config.env"
PASS_FILE="$CONF_DIR/web_pass"
SMTP_PASS_PATH="$CONF_DIR/smtp_pass"
TLS_CRT="$CONF_DIR/tls.crt"
TLS_KEY="$CONF_DIR/tls.key"
FW_RECORD="$CONF_DIR/firewall.rules"
LE_HOOK="/etc/letsencrypt/renewal-hooks/deploy/netio-logger.sh"
BIN="/usr/local/bin/netio.logger"
SETUP_CMD="/usr/local/sbin/netio-logger-setup"
SETUP_URL="https://raw.githubusercontent.com/${REPO}/main/setup.sh"
BACKUP_ROOT="/var/backups/netio-logger"
LEGACY_ENV="/etc/netio-logger.env"
RUN_USER="netio"
DEFAULT_INSTALL_DIR="/home/netio"
SAFE_PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

# FILE bu scriptin bir kopyası mı?
is_setup_script() {
    [ -f "$1" ] && [[ "$(head -n 3 "$1" 2>/dev/null)" == *'netio.logger kurulum ve yönetim scripti'* ]]
}

# Bu scripti yeniden çalıştırmak için kullanıcıya gösterilecek komut.
self_cmd() {
    if [ -x "$SETUP_CMD" ]; then
        echo "sudo $SETUP_CMD"
    elif is_setup_script "$0"; then
        echo "sudo bash $0"
    else
        echo "curl -fsSL $SETUP_URL | sudo bash -s --"
    fi
}

if [ -t 1 ]; then
    RED=$'\033[0;31m' GREEN=$'\033[0;32m' YELLOW=$'\033[1;33m' CYAN=$'\033[0;36m' BOLD=$'\033[1m' NC=$'\033[0m'
else
    RED="" GREEN="" YELLOW="" CYAN="" BOLD="" NC=""
fi

ok()      { echo "  ${GREEN}[OK]${NC} $*"; }
info()    { echo "  ${CYAN}-->${NC} $*"; }
warn()    { echo "  ${YELLOW}[UYARI]${NC} $*"; }
die()     { echo "${RED}HATA: $*${NC}" >&2; exit 1; }
section() { echo ""; echo "${BOLD}${CYAN}--- $* ---${NC}"; }
trim()    { local s="$1"; s="${s#"${s%%[![:space:]]*}"}"; printf '%s' "${s%"${s##*[![:space:]]}"}"; }

# Beklenmeyen bir hatada sessizce çıkma; güncelleme sürüyorsa geri al.
IN_TRANSACTION=0
on_error() { # SATIR KOMUT
    local rc=$?
    [ "${BASH_SUBSHELL:-0}" -eq 0 ] || return 0
    echo "${RED}HATA: beklenmeyen bir hata oluştu (satır $1, kod $rc): $2${NC}" >&2
    echo "Ayrıntı için 'bash -x setup.sh ...' çıktısıyla bir hata kaydı açabilirsiniz: https://github.com/${REPO}/issues" >&2
    if [ "$IN_TRANSACTION" = 1 ]; then
        IN_TRANSACTION=0
        rollback "Beklenmeyen hata."
    fi
}
trap 'on_error "$LINENO" "$BASH_COMMAND"' ERR

# ------------------------------------------------------------------ seçenekler
COMMAND=""
OPT_VERSION="${NETIO_VERSION:-latest}"
OPT_BINARY=""
OPT_INSTALL_DIR="${INSTALL_DIR:-}"
OPT_YES=0
OPT_FIREWALL=1
OPT_PURGE=0

need_arg() { [ -n "${2:-}" ] || die "$1 bir değer bekliyor"; }

while [ $# -gt 0 ]; do
    case "$1" in
        install | update | upgrade | reconfigure | configure | status | uninstall | remove | help)
            [ -z "$COMMAND" ] || die "Yalnızca bir komut verilebilir: $COMMAND, $1"
            COMMAND="$1"
            ;;
        --version) need_arg "$1" "${2:-}"; OPT_VERSION="$2"; shift ;;
        --version=*) OPT_VERSION="${1#*=}" ;;
        --binary) need_arg "$1" "${2:-}"; OPT_BINARY="$2"; shift ;;
        --binary=*) OPT_BINARY="${1#*=}" ;;
        --install-dir) need_arg "$1" "${2:-}"; OPT_INSTALL_DIR="$2"; shift ;;
        --install-dir=*) OPT_INSTALL_DIR="${1#*=}" ;;
        -y | --yes | --non-interactive) OPT_YES=1 ;;
        --no-firewall) OPT_FIREWALL=0 ;;
        --purge) OPT_PURGE=1 ;;
        -h | --help) COMMAND="help" ;;
        *) die "Bilinmeyen parametre: $1 (yardım için: $(self_cmd) help)" ;;
    esac
    shift
done
case "$COMMAND" in
    upgrade) COMMAND="update" ;;
    configure) COMMAND="reconfigure" ;;
    remove) COMMAND="uninstall" ;;
esac
if [ "$OPT_VERSION" != "latest" ] && [[ "$OPT_VERSION" != v* ]]; then
    OPT_VERSION="v$OPT_VERSION"
fi

# Sorular terminalden okunur; "curl | sudo bash" ile çalışırken stdin scriptin kendisidir.
TTY=""
if [ "$OPT_YES" -eq 0 ] && (exec </dev/tty) 2>/dev/null; then
    TTY="/dev/tty"
fi
interactive() { [ -n "$TTY" ]; }

usage() {
    if is_setup_script "$0"; then
        sed -n '2,/^$/{s/^# \{0,1\}//;p}' "$0"
    else
        echo "Yardım: https://github.com/${REPO}#kurulum"
    fi
}

banner() {
    echo "${CYAN}"
    echo " ██████   █████ ██████████ ███████████  ███"
    echo "░██████ ░░███ ░░███░░░░░█░█░░░███░░░█ ░░░"
    echo "░███░███ ░███  ░███  █ ░ ░   ░███  ░  ████   ██████"
    echo "░███░░███░███  ░██████       ░███    ░░███  ███░░███"
    echo "░███ ░░██████  ░███░░█       ░███     ░███ ░███ ░███"
    echo "░███  ░░█████  ░███ ░   █    ░███     ░███ ░███ ░███"
    echo " █████  ░░█████ ██████████    █████    █████░░██████"
    echo "░░░░░    ░░░░░ ░░░░░░░░░░    ░░░░░    ░░░░░  ░░░░░░"
    echo ""
    echo "      netio.logger · 5651 log sunucusu · kurulum"
    echo "${NC}"
}

# ---------------------------------------------------------------- doğrulayıcılar
# Her doğrulayıcı geçersiz değerde HINT değişkenine bir açıklama bırakır.
HINT=""
valid_system_id() { HINT="1-64 karakter: harf, rakam, nokta, alt çizgi, tire."; [[ "$1" =~ ^[A-Za-z0-9._-]{1,64}$ ]] && [[ "$1" =~ [^.] ]]; }
valid_user()      { HINT="1-64 karakter: harf, rakam, nokta, alt çizgi, tire, @."; [[ "$1" =~ ^[A-Za-z0-9._@-]{1,64}$ ]]; }
valid_port()      { HINT="1-65535 arası bir sayı."; [[ "$1" =~ ^[0-9]{1,5}$ ]] && [ "$1" -ge 1 ] && [ "$1" -le 65535 ]; }
valid_workers()   { HINT="1-1024 arası bir sayı."; [[ "$1" =~ ^[0-9]{1,4}$ ]] && [ "$1" -ge 1 ] && [ "$1" -le 1024 ]; }
valid_days()      { HINT="0 (silme) veya 1-36500 arası gün sayısı."; [[ "$1" =~ ^[0-9]{1,5}$ ]] && [ "$1" -le 36500 ]; }
valid_abs_path()  { HINT="Boşluk içermeyen mutlak bir yol (/ ile başlamalı)."; [[ "$1" =~ ^/[A-Za-z0-9._/@+-]*$ ]] && [[ "$1" != *..* ]]; }
valid_url()       { HINT="http:// veya https:// ile başlayan bir adres."; [[ "$1" =~ ^https?://[A-Za-z0-9.-]+(:[0-9]+)?(/[A-Za-z0-9._~/-]*)?$ ]]; }
valid_zuser()     { HINT="Harf, rakam, nokta, alt çizgi, tire, @."; [[ "$1" =~ ^[A-Za-z0-9._@-]{1,128}$ ]]; }
valid_ip() {
    local ip="$1" IFS=. o
    if [[ "$ip" == *:* ]]; then
        [[ "$ip" =~ ^[0-9A-Fa-f:.]{2,45}$ ]]
        return
    fi
    [[ "$ip" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || return 1
    for o in $ip; do [ "$o" -le 255 ] || return 1; done
}
valid_cidr() {
    local addr="${1%/*}" bits=""
    [[ "$1" == */* ]] && bits="${1#*/}"
    valid_ip "$addr" || return 1
    [ -z "$bits" ] && return 0
    [[ "$bits" =~ ^[0-9]{1,3}$ ]] || return 1
    if [[ "$addr" == *:* ]]; then [ "$bits" -le 128 ]; else [ "$bits" -le 32 ]; fi
}
valid_cidr_list() {
    HINT="Virgülle ayrılmış IP veya CIDR (örn. 192.168.1.1,10.0.0.0/24); boş bırakılabilir."
    [[ "$1" =~ ^[0-9A-Fa-f:./,\ ]*$ ]] || return 1
    local item
    for item in $(split_list "$1"); do valid_cidr "$item" || return 1; done
}
valid_bind() { HINT="Bir IP adresi (127.0.0.1 = yalnızca bu sunucu, 0.0.0.0 = tüm ağlar)."; [ -z "$1" ] || valid_ip "$1"; }
valid_email()     { HINT="Bir e-posta adresi (örn. noc@ornek.com.tr)."; [[ "$1" =~ ^[A-Za-z0-9._+-]{1,64}@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$ ]]; }
valid_email_list() {
    local a
    [ -n "$1" ] || { HINT="En az bir e-posta adresi girin."; return 1; }
    for a in $(split_list "$1"); do valid_email "$a" || return 1; done
    HINT="Virgülle ayrılmış e-posta adresleri."
}
valid_host()      { HINT="Bir alan adı veya IP adresi (örn. smtp.ornek.com.tr)."; [[ "$1" =~ ^[A-Za-z0-9.-]{1,253}$ ]] || valid_ip "$1"; }
valid_opt_user()  { HINT="Harf, rakam, nokta, alt çizgi, tire, @, +; boş bırakılabilir."; [[ "$1" =~ ^[A-Za-z0-9._@+-]{0,128}$ ]]; }
# Webhook adresi yapılandırma dosyasına tırnaksız yazılır: boşluk, tırnak, $,
# \ ve # içeremez (systemd EnvironmentFile bunları farklı yorumlar).
valid_webhook() {
    HINT="http:// veya https:// ile başlayan bir adres; boşluk, tırnak, \$, \\ ve # içeremez. Boş bırakılabilir."
    local re='^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~:/?@&+,;=%-]*)?$'
    [ -z "$1" ] || [[ "$1" =~ $re ]]
}
valid_tg_token()  { HINT="BotFather'ın verdiği token (örn. 123456789:AAF...); boş bırakılabilir."; [ -z "$1" ] || [[ "$1" =~ ^[0-9]{3,20}:[A-Za-z0-9_-]{20,100}$ ]]; }
valid_tg_chat()   { HINT="Sayısal sohbet kimliği (örn. 123456789, grup için -100...) veya @kanaladi."; [[ "$1" =~ ^-?[0-9]{1,20}$ ]] || [[ "$1" =~ ^@[A-Za-z0-9_]{5,64}$ ]]; }
valid_minutes()   { HINT="0 (kapalı) veya 1-10080 arası dakika."; [[ "$1" =~ ^[0-9]{1,5}$ ]] && [ "$1" -le 10080 ]; }
valid_hours()     { HINT="0 (kapalı) veya 1-8760 arası saat."; [[ "$1" =~ ^[0-9]{1,4}$ ]] && [ "$1" -le 8760 ]; }
valid_backup_minutes() { HINT="5-10080 arası dakika."; [[ "$1" =~ ^[0-9]{1,5}$ ]] && [ "$1" -ge 5 ] && [ "$1" -le 10080 ]; }
# Yerel dizin (@ ve : içeremez) veya kullanici@sunucu:/yol.
valid_backup_target() {
    HINT="Mutlak bir dizin (örn. /mnt/yedek/netio) veya kullanici@sunucu:/yol (SSH + rsync); boş bırakılabilir."
    [ -z "$1" ] && return 0
    [[ "$1" != *..* ]] || return 1
    { [[ "$1" =~ ^/[A-Za-z0-9._/+-]*$ ]] && [[ "$1" =~ [A-Za-z0-9._+-] ]]; } ||
        [[ "$1" =~ ^[A-Za-z0-9._-]{1,64}@[A-Za-z0-9.-]{1,253}:/[A-Za-z0-9._/-]*$ ]]
}
# path_within YOL DİZİN -> YOL, DİZİN'in kendisi veya altındaysa 0
path_within() { case "${1%/}/" in "${2%/}"/*) return 0 ;; esac; return 1; }
split_list() { local -a a; read -r -a a <<<"${1//,/ }"; echo "${a[*]}"; }
to_bool() {
    case "${1,,}" in
        1 | true | yes | y | on | evet | e) echo true ;;
        0 | false | no | n | off | hayir | hayır | h) echo false ;;
        *) return 1 ;;
    esac
}
# yn_default ORTAM_DEĞERİ VARSAYILAN(e|h) -> e|h
yn_default() {
    local b
    if b="$(to_bool "${1:-}")"; then
        if [ "$b" = true ]; then echo e; else echo h; fi
    else
        echo "$2"
    fi
}

# ------------------------------------------------------------------- sorular
# ask DEĞİŞKEN "Soru" VARSAYILAN [DOĞRULAYICI]
ask() {
    local __var="$1" __prompt="$2" __def="$3" __check="${4:-}" __val
    if ! interactive; then
        __val="$__def"
        if [ -n "$__check" ] && ! "$__check" "$__val"; then
            die "$__var için geçersiz değer: '$__val'. $HINT"
        fi
        printf -v "$__var" '%s' "$__val"
        echo "  $__prompt: ${__val:-(boş)}"
        return
    fi
    while true; do
        if [ -n "$__def" ]; then
            read -r -p "  $__prompt [$__def]: " __val <"$TTY" || __val=""
        else
            read -r -p "  $__prompt: " __val <"$TTY" || __val=""
        fi
        __val="$(trim "${__val:-$__def}")"
        if [ "$__val" = "-" ]; then __val=""; fi
        if [ -z "$__check" ] || "$__check" "$__val"; then break; fi
        echo "  ${RED}Geçersiz değer.${NC} $HINT"
    done
    printf -v "$__var" '%s' "$__val"
}

# ask_yn "Soru" VARSAYILAN(e|h) -> 0 evet, 1 hayır
ask_yn() {
    local prompt="$1" def="$2" ans hint="[E/h]"
    if ! interactive; then
        if [ "$def" = e ]; then echo "  $prompt evet"; return 0; fi
        echo "  $prompt hayır"
        return 1
    fi
    [ "$def" = h ] && hint="[e/H]"
    while true; do
        read -r -p "  $prompt $hint: " ans <"$TTY" || ans=""
        ans="$(trim "${ans:-$def}")"
        case "${ans,,}" in
            e | evet | y | yes) return 0 ;;
            h | hayir | hayır | n | no) return 1 ;;
        esac
    done
}

# ask_secret DEĞİŞKEN "Soru" EN_AZ_UZUNLUK BOŞ_OLABİLİR(0|1)
ask_secret() {
    local __var="$1" __prompt="$2" __min="$3" __empty="$4" __a __b
    while true; do
        read -r -s -p "  $__prompt: " __a <"$TTY" || __a=""
        echo "" >"$TTY"
        if [ -z "$__a" ] && [ "$__empty" = 1 ]; then break; fi
        if [ "${#__a}" -lt "$__min" ]; then
            echo "  ${RED}En az $__min karakter olmalı.${NC}"
            continue
        fi
        read -r -s -p "  Tekrar: " __b <"$TTY" || __b=""
        echo "" >"$TTY"
        [ "$__a" = "$__b" ] && break
        echo "  ${RED}Girilenler eşleşmiyor.${NC}"
    done
    printf -v "$__var" '%s' "$__a"
}

# ask_choice DEĞİŞKEN "Soru" VARSAYILAN "değer:açıklama"...
ask_choice() {
    local __var="$1" __prompt="$2" __def="$3"
    shift 3
    local __opts=("$@") __i __val __defn=1
    if ! interactive; then
        for __i in "${__opts[@]}"; do
            if [ "${__i%%:*}" = "$__def" ]; then
                printf -v "$__var" '%s' "$__def"
                echo "  $__prompt ${__i#*:}"
                return
            fi
        done
        die "$__var için geçersiz değer: '$__def' (geçerli: $(printf '%s ' "${__opts[@]%%:*}"))"
    fi
    echo "  $__prompt"
    for __i in "${!__opts[@]}"; do
        echo "    $((__i + 1))) ${__opts[$__i]#*:}"
        if [ "${__opts[$__i]%%:*}" = "$__def" ]; then __defn=$((__i + 1)); fi
    done
    while true; do
        read -r -p "  Seçiminiz [$__defn]: " __val <"$TTY" || __val=""
        __val="$(trim "${__val:-$__defn}")"
        if [[ "$__val" =~ ^[0-9]+$ ]] && [ "$__val" -ge 1 ] && [ "$__val" -le "${#__opts[@]}" ]; then
            printf -v "$__var" '%s' "${__opts[$((__val - 1))]%%:*}"
            return
        fi
        for __i in "${__opts[@]}"; do
            if [ "${__i%%:*}" = "$__val" ]; then
                printf -v "$__var" '%s' "$__val"
                return
            fi
        done
    done
}

random_password() {
    local p=""
    while [ "${#p}" -lt 20 ]; do
        p+="$(head -c 64 /dev/urandom | tr -dc 'A-Za-z0-9' || true)"
    done
    printf '%s' "${p:0:20}"
}

# ------------------------------------------------------------------ sistem
OS_NAME="Linux"
PKG="none"
ARCH=""

preflight() {
    command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ] ||
        die "systemd bulunamadı. netio.logger servisi systemd ile çalışır."
    if [ -r /etc/os-release ]; then
        # shellcheck source=/dev/null
        OS_NAME="$(. /etc/os-release && echo "${PRETTY_NAME:-Linux}")"
    fi
    if command -v apt-get >/dev/null 2>&1; then
        PKG="apt"
    elif command -v dnf >/dev/null 2>&1; then
        PKG="dnf"
    elif command -v yum >/dev/null 2>&1; then
        PKG="yum"
    fi
    case "$(uname -m)" in
        x86_64 | amd64) ARCH="amd64" ;;
        aarch64 | arm64) ARCH="arm64" ;;
        *) die "Desteklenmeyen mimari: $(uname -m). Kaynak koddan derleyip --binary ile kurabilirsiniz." ;;
    esac
    ok "$OS_NAME ($ARCH), paket yöneticisi: $PKG"
}

APT_UPDATED=0
apt_update_once() {
    if [ "$APT_UPDATED" -eq 0 ]; then
        apt-get update -qq >/dev/null
        APT_UPDATED=1
    fi
}

pkg_install() {
    case "$PKG" in
        apt)
            apt_update_once
            DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends "$@" >/dev/null
            ;;
        dnf) dnf install -y -q "$@" >/dev/null ;;
        yum) yum install -y -q "$@" >/dev/null ;;
        *) return 1 ;;
    esac
}

pkg_available() {
    local cand
    case "$PKG" in
        apt)
            apt_update_once
            cand="$(apt-cache policy "$1" 2>/dev/null | awk '/Candidate:/ {print $2}')"
            [ -n "$cand" ] && [ "$cand" != "(none)" ]
            ;;
        dnf | yum) "$PKG" -q info "$1" >/dev/null 2>&1 ;;
        *) return 1 ;;
    esac
}

ensure_tools() {
    local missing=() cmd
    for cmd in curl sha256sum ss openssl runuser; do
        command -v "$cmd" >/dev/null 2>&1 || missing+=("$cmd")
    done
    if [ ${#missing[@]} -eq 0 ]; then
        ok "Gerekli araçlar mevcut"
        return
    fi
    info "Eksik araçlar kuruluyor: ${missing[*]}"
    case "$PKG" in
        apt) pkg_install curl ca-certificates coreutils iproute2 openssl util-linux ;;
        dnf | yum) pkg_install curl ca-certificates coreutils iproute openssl util-linux ;;
        *) die "Şu araçları kurun ve tekrar deneyin: ${missing[*]}" ;;
    esac
    for cmd in "${missing[@]}"; do
        command -v "$cmd" >/dev/null 2>&1 || die "$cmd kurulamadı"
    done
    ok "Gerekli araçlar kuruldu"
}

# SSH ile yedekleme için rsync ve ssh istemcisi. Kurulamazsa yalnızca uyarır.
ensure_backup_tools() {
    local missing=() cmd
    for cmd in rsync ssh ssh-keygen; do
        command -v "$cmd" >/dev/null 2>&1 || missing+=("$cmd")
    done
    [ ${#missing[@]} -gt 0 ] || return 0
    info "Yedekleme için kuruluyor: ${missing[*]}"
    case "$PKG" in
        apt) pkg_install rsync openssh-client || true ;;
        dnf | yum) pkg_install rsync openssh-clients || true ;;
    esac
    for cmd in "${missing[@]}"; do
        command -v "$cmd" >/dev/null 2>&1 || warn "$cmd kurulamadı; yedekleme çalışmaz. Elle kurun."
    done
}

is_installed() { [ -f "$UNIT" ]; }
is_legacy()    { is_installed && [ ! -f "$CONF" ]; }

# --------------------------------------------------------------- binary edinme
TMP_DIR=""
NEW_BIN=""
NEW_VERSION=""
cleanup() {
    if [ -n "$TMP_DIR" ]; then rm -rf "$TMP_DIR"; fi
}
trap cleanup EXIT

# Bu scripti $SETUP_CMD olarak kurar; böylece "curl | bash" ile kurulan
# sistemlerde de status/update/reconfigure çalışır. Yerel bir dosyadan
# çalıştırıldıysa o dosya, aksi halde (curl | bash veya kurulu kopya)
# GitHub'daki güncel script kurulur. İndirilemezse kurulum yine sürer.
install_self() {
    local src="" new tmp
    new="$(mktemp)"
    if is_setup_script "$0" && [ "$(readlink -f "$0")" != "$SETUP_CMD" ]; then
        src="$0"
    elif [ -z "$OPT_BINARY" ] &&
        curl -fsSL --retry 2 --connect-timeout 10 -o "$new" "$SETUP_URL" 2>/dev/null &&
        is_setup_script "$new" && bash -n "$new" 2>/dev/null; then
        src="$new"
    elif [ ! -f "$SETUP_CMD" ]; then
        warn "Yönetim komutu kurulamadı ($SETUP_CMD); bakım için setup.sh dosyasını saklayın."
    fi
    if [ -n "$src" ] && ! { [ -f "$SETUP_CMD" ] && [ "$(sha256sum <"$src")" = "$(sha256sum <"$SETUP_CMD")" ]; }; then
        mkdir -p "$(dirname "$SETUP_CMD")"
        tmp="$(mktemp "$SETUP_CMD.XXXXXX")"
        cat "$src" >"$tmp"
        chmod 0755 "$tmp"
        mv -f "$tmp" "$SETUP_CMD"
        ok "Yönetim komutu: $SETUP_CMD"
    fi
    rm -f "$new"
}

no_release_help() {
    die "GitHub'da ${OPT_VERSION} için yayınlanmış bir sürüm (veya ${ARCH} dosyası) bulunamadı.
  Kaynak koddan derleyip --binary ile kurabilirsiniz:
    git clone https://github.com/${REPO}.git && cd netio.logger
    CGO_ENABLED=0 GOOS=linux GOARCH=${ARCH} go build -trimpath -ldflags \"-s -w\" -o netio.logger .
    $(self_cmd) install --binary ./netio.logger"
}

fetch_binary() {
    TMP_DIR="$(mktemp -d)"
    if [ -n "$OPT_BINARY" ]; then
        [ -f "$OPT_BINARY" ] || die "Dosya bulunamadı: $OPT_BINARY"
        cp "$OPT_BINARY" "$TMP_DIR/netio.logger"
        info "Yerel dosya kullanılıyor: $OPT_BINARY"
    else
        local asset="netio.logger-linux-${ARCH}" base code line
        if [ "$OPT_VERSION" = "latest" ]; then
            base="https://github.com/${REPO}/releases/latest/download"
        else
            base="https://github.com/${REPO}/releases/download/${OPT_VERSION}"
        fi
        info "İndiriliyor: $base/$asset"
        code="$(curl -sSL --retry 3 --connect-timeout 15 -w '%{http_code}' -o "$TMP_DIR/$asset" "$base/$asset" 2>/dev/null)" || true
        case "$code" in
            200) ;;
            404) no_release_help ;;
            *) die "İndirme başarısız (HTTP ${code:-?}). İnternet erişimini kontrol edin veya --binary kullanın." ;;
        esac
        code="$(curl -sSL --retry 3 --connect-timeout 15 -w '%{http_code}' -o "$TMP_DIR/checksums.txt" "$base/checksums.txt" 2>/dev/null)" || true
        [ "$code" = 200 ] || die "checksums.txt indirilemedi (HTTP ${code:-?})"
        # Satırlar "<sha256>  <dosya>" ya da ikili modda "<sha256> *<dosya>" biçimindedir.
        line="$(awk -v f="$asset" '{n = $2; sub(/^\*/, "", n); if (n == f) print $1 "  " n}' "$TMP_DIR/checksums.txt")"
        [ -n "$line" ] || die "checksums.txt içinde $asset bulunamadı"
        (cd "$TMP_DIR" && printf '%s\n' "$line" | sha256sum -c --quiet - >/dev/null 2>&1) ||
            die "SHA-256 doğrulaması başarısız: indirilen dosya bozuk veya değiştirilmiş."
        ok "SHA-256 doğrulandı"
        mv "$TMP_DIR/$asset" "$TMP_DIR/netio.logger"
    fi
    chmod 0755 "$TMP_DIR/netio.logger"
    NEW_VERSION="$(timeout 10 "$TMP_DIR/netio.logger" -version 2>/dev/null | awk 'NR==1{print $2}')" ||
        die "Program bu sistemde çalışmıyor (mimari: $ARCH). Doğru dosyayı seçtiğinizden emin olun."
    [ -n "$NEW_VERSION" ] || die "Program bu sistemde çalışmıyor (mimari: $ARCH)."
    NEW_BIN="$TMP_DIR/netio.logger"
    ok "netio.logger $NEW_VERSION hazır"
}

# ---------------------------------------------------------- yapılandırma dosyası
# Değerler bilerek basit bir karakter kümesiyle sınırlıdır: dosya hem systemd
# (EnvironmentFile) hem de bu script tarafından tırnak gerektirmeden okunur.
CONF_KEYS="SYSTEM_ID LISTEN_PORT ALLOWED_EXPORTERS LOG_IPV6 WORKER_COUNT LOG_DIR ARCHIVE_DIR RETENTION_DAYS WEB_PORT WEB_USER WEB_PASS_FILE WEB_TLS_CERT WEB_TLS_KEY METRICS_BIND METRICS_PORT
EXPORTER_SILENCE_MINUTES ALERT_REPEAT_HOURS ALERT_EMAIL_TO SMTP_HOST SMTP_PORT SMTP_TLS SMTP_FROM SMTP_USER SMTP_PASS_FILE ALERT_WEBHOOK_URL ALERT_TELEGRAM_TOKEN ALERT_TELEGRAM_CHAT
VERIFY_INTERVAL_HOURS VERIFY_FULL_DAYS BACKUP_TARGET BACKUP_SSH_KEY BACKUP_INTERVAL_MINUTES SYSLOG_PORT SYSLOG_ALLOWED SETUP_WEB_TLS SETUP_WEB_ALLOWED"

# Web arayüzünden değiştirilebilen ayarlar (internal/config/panel.go: PanelKeys).
# Servis bunları çalışma dizinindeki panel_settings.env dosyasına yazar (SMTP
# şifresini panel_smtp_pass dosyasına); oradaki değerler config.env'dekilerin
# yerine geçer. reconfigure onları config.env'e taşır ve bu dosyaları siler.
PANEL_KEYS=" ALLOWED_EXPORTERS LOG_IPV6 WORKER_COUNT RETENTION_DAYS EXPORTER_SILENCE_MINUTES ALERT_REPEAT_HOURS
ALERT_EMAIL_TO SMTP_HOST SMTP_PORT SMTP_TLS SMTP_FROM SMTP_USER ALERT_WEBHOOK_URL ALERT_TELEGRAM_TOKEN ALERT_TELEGRAM_CHAT
VERIFY_INTERVAL_HOURS VERIFY_FULL_DAYS BACKUP_INTERVAL_MINUTES SYSLOG_ALLOWED "
panel_file() { echo "${INSTALL_DIR:-}/panel_settings.env"; }
panel_pass_file() { echo "${INSTALL_DIR:-}/panel_smtp_pass"; }

# panel_get KEY: web arayüzünde değiştirilmişse değeri yazar; değilse (veya
# değer geçersizse) 1 döner.
panel_get() {
    local f val
    [[ "$PANEL_KEYS" == *[[:space:]]"$1"[[:space:]]* ]] || return 1
    f="$(panel_file)"
    if [ -z "${INSTALL_DIR:-}" ] || [ ! -f "$f" ] || ! grep -q "^$1=" "$f"; then return 1; fi
    val="$(sed -n "s/^$1=//p" "$f" | tail -n 1)"
    if [ "$1" = ALERT_WEBHOOK_URL ]; then
        valid_webhook "$val" || return 1
    elif ! [[ "$val" =~ ^[A-Za-z0-9._,:/@+-]*$ ]]; then
        return 1
    fi
    printf '%s\n' "$val"
}

# panel_keys: web arayüzünde değiştirilmiş (geçerli) ayarların adları.
panel_keys() {
    local key
    [ -f "$(panel_file)" ] || return 0
    for key in $PANEL_KEYS; do
        if panel_get "$key" >/dev/null; then printf '%s ' "$key"; fi
    done
}

conf_has() { panel_get "$1" >/dev/null || { [ -f "$CONF" ] && grep -q "^$1=" "$CONF"; }; }
conf_get() { # KEY -> değer (yoksa boş); web arayüzündeki değer önce gelir
    if panel_get "$1"; then return 0; fi
    if [ -f "$CONF" ]; then sed -n "s/^$1=//p" "$CONF" | tail -n 1; fi
}

# Uygulamaya verilecek ortam: SETUP_ ile başlayanlar yalnızca bu scripte aittir.
conf_env() { grep -E '^[A-Z][A-Z0-9_]*=' "$CONF" | grep -v '^SETUP_' || true; }

# conf_opt ANAHTAR...: yalnızca değeri olan anahtarları yazar.
conf_opt() {
    local key
    for key in "$@"; do
        if [ -n "${!key-}" ]; then echo "$key=${!key}"; fi
    done
}

write_conf() {
    local key val tmp
    for key in $CONF_KEYS; do
        val="${!key-}"
        if [ "$key" = ALERT_WEBHOOK_URL ]; then
            valid_webhook "$val" || die "$key desteklenmeyen karakter içeriyor. $HINT"
        elif ! [[ "$val" =~ ^[A-Za-z0-9._,:/@+-]*$ ]]; then
            die "$key değeri desteklenmeyen karakter içeriyor: '$val'"
        fi
    done
    install -d -m 0750 -o root -g "$RUN_USER" "$CONF_DIR"
    tmp="$(mktemp "$CONF_DIR/.config.XXXXXX")"
    {
        echo "# netio.logger yapılandırması (setup.sh tarafından yazıldı: $(date '+%Y-%m-%d %H:%M'))"
        echo "# Değiştirmek için: sudo $SETUP_CMD reconfigure"
        echo "# Elle düzenlerseniz değerleri tırnaksız ve boşluksuz yazın, sonra:"
        echo "#   sudo systemctl restart ${SERVICE}"
        echo "# Tüm ayarlar: https://github.com/${REPO}#yapılandırma"
        echo ""
        echo "SYSTEM_ID=$SYSTEM_ID"
        echo "LISTEN_PORT=$LISTEN_PORT"
        echo "ALLOWED_EXPORTERS=$ALLOWED_EXPORTERS"
        echo "LOG_IPV6=$LOG_IPV6"
        echo "WORKER_COUNT=$WORKER_COUNT"
        echo ""
        echo "LOG_DIR=$LOG_DIR"
        echo "ARCHIVE_DIR=$ARCHIVE_DIR"
        echo "# Bu süreden (gün) eski arşivler silinir; 0 = hiç silme."
        echo "RETENTION_DAYS=$RETENTION_DAYS"
        echo ""
        echo "WEB_PORT=$WEB_PORT"
        echo "WEB_USER=$WEB_USER"
        echo "WEB_PASS_FILE=$WEB_PASS_FILE"
        echo "WEB_TLS_CERT=$WEB_TLS_CERT"
        echo "WEB_TLS_KEY=$WEB_TLS_KEY"
        echo ""
        echo "# /metrics ve /health. 127.0.0.1: yalnızca bu sunucudan; boş: tüm ağlar."
        echo "METRICS_BIND=$METRICS_BIND"
        echo "METRICS_PORT=$METRICS_PORT"
        echo ""
        echo "# Bildirimler. Bir cihazdan bu kadar dakika akış gelmezse uyarı (0 = kapalı);"
        echo "# süren bir sorun ALERT_REPEAT_HOURS saatte bir yeniden bildirilir (0 = bir kez)."
        echo "EXPORTER_SILENCE_MINUTES=${EXPORTER_SILENCE_MINUTES:-15}"
        echo "ALERT_REPEAT_HOURS=${ALERT_REPEAT_HOURS:-24}"
        conf_opt ALERT_EMAIL_TO SMTP_HOST SMTP_PORT SMTP_TLS SMTP_FROM SMTP_USER SMTP_PASS_FILE
        conf_opt ALERT_WEBHOOK_URL ALERT_TELEGRAM_TOKEN ALERT_TELEGRAM_CHAT
        echo ""
        echo "# Arşivler arka planda VERIFY_INTERVAL_HOURS saatte bir doğrulanır (0 = kapalı);"
        echo "# doğrulanmış bir arşiv VERIFY_FULL_DAYS günde bir yeniden doğrulanır."
        echo "VERIFY_INTERVAL_HOURS=${VERIFY_INTERVAL_HOURS:-24}"
        echo "VERIFY_FULL_DAYS=${VERIFY_FULL_DAYS:-30}"
        echo "# Yedekleme: yerel dizin veya kullanici@sunucu:/yol (rsync + SSH); yoksa kapalı."
        conf_opt BACKUP_TARGET BACKUP_SSH_KEY BACKUP_INTERVAL_MINUTES
        echo ""
        echo "# DHCP kayıtları için syslog alıcısı (UDP ve TCP); 0 = kapalı."
        echo "SYSLOG_PORT=${SYSLOG_PORT:-0}"
        conf_opt SYSLOG_ALLOWED
        echo ""
        echo "# Yalnızca setup.sh kullanır:"
        echo "SETUP_WEB_TLS=$SETUP_WEB_TLS"
        echo "SETUP_WEB_ALLOWED=$SETUP_WEB_ALLOWED"
    } >"$tmp"
    chown root:"$RUN_USER" "$tmp"
    chmod 0640 "$tmp"
    mv -f "$tmp" "$CONF"
    ok "$CONF"
}

write_secret_file() { # DOSYA İÇERİK AÇIKLAMA
    local tmp
    install -d -m 0750 -o root -g "$RUN_USER" "$CONF_DIR"
    tmp="$(mktemp "$CONF_DIR/.secret.XXXXXX")"
    printf '%s\n' "$2" >"$tmp"
    chown root:"$RUN_USER" "$tmp"
    chmod 0640 "$tmp"
    mv -f "$tmp" "$1"
    ok "$1 ($3; yalnızca root ve $RUN_USER okuyabilir)"
}

write_pass_file() { write_secret_file "$PASS_FILE" "$1" "web şifresi"; }

# run_as_service KOMUT...: komutu servis kullanıcısıyla, servisin çalışma
# dizininde ve temiz bir ortamla çalıştırır.
run_as_service() {
    (cd "$INSTALL_DIR" && runuser -u "$RUN_USER" -- env -i PATH="$SAFE_PATH" HOME="$INSTALL_DIR" LANG=C.UTF-8 "$@")
}

check_config() { # [BINARY] -> 0 geçerli
    local bin="${1:-$BIN}" out rc=0
    local -a envs=()
    # Satır satır okunur: webhook adresindeki ? veya * dosya adı olarak genişletilmesin.
    mapfile -t envs < <(conf_env)
    out="$(run_as_service ${envs[@]+"${envs[@]}"} "$bin" -check-config 2>&1)" || rc=$?
    printf '%s\n' "$out" | sed 's/^/      /'
    return $rc
}

# ------------------------------------------------------------------- sorular
# Varsayılanlar: ortam değişkeni > mevcut yapılandırma (reconfigure) > öntanımlı.
dflt() { # KEY ÖNTANIMLI
    local env="${!1-}"
    if [ -n "$env" ]; then
        echo "$env"
    elif [ "$ASK_MODE" = reconfigure ] && conf_has "$1"; then
        conf_get "$1"
    else
        echo "$2"
    fi
}

ASK_MODE="install"
ask_all() { # MOD: install|reconfigure
    ASK_MODE="$1"
    local cores v6 def_port cur_crt cur_key
    cores="$(nproc 2>/dev/null || echo 2)"
    [ "$cores" -gt 4 ] && cores=4

    section "Genel"
    ask SYSTEM_ID "Sistem kimliği (arşiv dosya adlarında kullanılır)" "$(dflt SYSTEM_ID netio-01)" valid_system_id

    section "NetFlow / IPFIX"
    ask LISTEN_PORT "Akışların alınacağı UDP portu" "$(dflt LISTEN_PORT 2055)" valid_port
    if interactive; then
        echo "  Akış gönderecek cihazların (router, firewall) adresleri. Boş bırakılırsa her adres kabul edilir."
    fi
    ask ALLOWED_EXPORTERS "İzin verilen cihazlar (IP/CIDR, virgülle; temizlemek için -)" "$(dflt ALLOWED_EXPORTERS "")" valid_cidr_list
    ALLOWED_EXPORTERS="$(split_list "$ALLOWED_EXPORTERS" | tr ' ' ',')"
    v6="$(to_bool "$(dflt LOG_IPV6 true)" || echo true)"
    if ask_yn "IPv6 akışları da kaydedilsin mi?" "$(yn_default "$v6" e)"; then LOG_IPV6=true; else LOG_IPV6=false; fi
    ask WORKER_COUNT "Çözümleyici iş parçacığı sayısı" "$(dflt WORKER_COUNT "$cores")" valid_workers

    section "Saklama"
    if interactive; then
        echo "  5651 kapsamındaki yönetmelikler trafik kayıtlarının en az 1 yıl, erişim sağlayıcılar"
        echo "  için en fazla 2 yıl saklanmasını öngörür; güncel mevzuatı kontrol edin."
        echo "  Bu süreden eski imzalı arşivler otomatik silinir. 0 = hiç silme."
    fi
    while true; do
        ask RETENTION_DAYS "Saklama süresi (gün)" "$(dflt RETENTION_DAYS 730)" valid_days
        if [ "$RETENTION_DAYS" -eq 0 ] || [ "$RETENTION_DAYS" -ge 365 ] || ! interactive; then break; fi
        if ask_yn "${RETENTION_DAYS} gün bir yıldan kısa; kayıtlar yasal süreden önce silinebilir. Emin misiniz?" h; then break; fi
    done
    if [ "$RETENTION_DAYS" -gt 0 ] && [ "$RETENTION_DAYS" -lt 365 ]; then
        warn "Saklama süresi bir yıldan kısa: $RETENTION_DAYS gün"
    fi
    LOG_DIR="$(dflt LOG_DIR "$INSTALL_DIR/logs")"
    valid_abs_path "$LOG_DIR" || die "LOG_DIR geçersiz: $LOG_DIR. $HINT"
    ask ARCHIVE_DIR "Arşiv dizini (imzalı ZIP dosyaları)" "$(dflt ARCHIVE_DIR "$INSTALL_DIR/archive")" valid_abs_path

    section "Web arayüzü"
    ask WEB_USER "Kullanıcı adı" "$(dflt WEB_USER admin)" valid_user
    WEB_PASS_NEW=""
    GENERATED_PASS=""
    if [ -n "${WEB_PASS:-}" ]; then
        [ "${#WEB_PASS}" -ge 8 ] || die "WEB_PASS en az 8 karakter olmalı."
        WEB_PASS_NEW="$WEB_PASS"
    elif interactive; then
        if [ "$ASK_MODE" = reconfigure ] && [ -s "$PASS_FILE" ]; then
            ask_secret WEB_PASS_NEW "Yeni şifre (boş bırakılırsa mevcut şifre korunur)" 8 1
        else
            ask_secret WEB_PASS_NEW "Şifre (en az 8 karakter; boş bırakılırsa rastgele oluşturulur)" 8 1
        fi
    fi
    if [ -z "$WEB_PASS_NEW" ] && ! { [ "$ASK_MODE" = reconfigure ] && [ -s "$PASS_FILE" ]; }; then
        GENERATED_PASS="$(random_password)"
        WEB_PASS_NEW="$GENERATED_PASS"
    fi

    ask_choice SETUP_WEB_TLS "HTTPS:" "${WEB_TLS:-$(dflt SETUP_WEB_TLS self-signed)}" \
        "self-signed:Otomatik, kendinden imzalı sertifika (önerilen; tarayıcı bir kez uyarır)" \
        "custom:Mevcut sertifika dosyalarımı kullan (ör. Let's Encrypt)" \
        "off:HTTPS kullanma (yalnızca HTTP; şifre ağda açık gider)"
    TLS_CERT_SRC=""
    TLS_KEY_SRC=""
    if [ "$SETUP_WEB_TLS" = custom ]; then
        cur_crt="${WEB_TLS_CERT_SRC:-}"
        cur_key="${WEB_TLS_KEY_SRC:-}"
        if [ -z "$cur_crt" ] && [ "$ASK_MODE" = reconfigure ] && [ -f "$TLS_CRT" ]; then
            cur_crt="$TLS_CRT"
            cur_key="$TLS_KEY"
        fi
        ask TLS_CERT_SRC "Sertifika dosyası (PEM, zincir dahil)" "$cur_crt" valid_abs_path
        ask TLS_KEY_SRC "Özel anahtar dosyası (PEM)" "$cur_key" valid_abs_path
        [ -r "$TLS_CERT_SRC" ] || die "Okunamadı: $TLS_CERT_SRC"
        [ -r "$TLS_KEY_SRC" ] || die "Okunamadı: $TLS_KEY_SRC"
    fi
    if [ "$SETUP_WEB_TLS" = off ]; then def_port=80; else def_port=443; fi
    if [ "$ASK_MODE" = reconfigure ] && [ "$(conf_get SETUP_WEB_TLS)" != "$SETUP_WEB_TLS" ] && [ -z "${WEB_PORT:-}" ]; then
        : # HTTPS tercihi değişti: yeni öntanımlı port önerilir
    else
        def_port="$(dflt WEB_PORT "$def_port")"
    fi
    ask WEB_PORT "Web portu" "$def_port" valid_port
    if interactive; then
        echo "  Web arayüzüne erişebilecek adresler (yalnızca güvenlik duvarı kuralları için). Boş = herkes."
    fi
    ask SETUP_WEB_ALLOWED "Web erişim izni (IP/CIDR, virgülle; temizlemek için -)" "${WEB_ALLOWED:-$(dflt SETUP_WEB_ALLOWED "")}" valid_cidr_list
    SETUP_WEB_ALLOWED="$(split_list "$SETUP_WEB_ALLOWED" | tr ' ' ',')"

    section "İzleme (Prometheus /metrics, /health)"
    if interactive; then
        echo "  127.0.0.1: yalnızca bu sunucudan. Prometheus başka bir sunucudaysa 0.0.0.0 veya bir arayüz IP'si."
    fi
    ask METRICS_BIND "Dinlenecek adres" "$(dflt METRICS_BIND 127.0.0.1)" valid_bind
    ask METRICS_PORT "Port" "$(dflt METRICS_PORT 8081)" valid_port

    WEB_PASS_FILE="$PASS_FILE"
    if [ "$SETUP_WEB_TLS" = off ]; then
        WEB_TLS_CERT=""
        WEB_TLS_KEY=""
    else
        WEB_TLS_CERT="$TLS_CRT"
        WEB_TLS_KEY="$TLS_KEY"
    fi

    ask_tsa
    ask_syslog
    ask_alerts
    ask_backup
}

# ------------------------------------------------------------------ bildirimler
ask_alerts() {
    local def tls_port
    section "Bildirimler"
    if interactive; then
        echo "  Sorunlar (zaman damgası hatası, susan cihaz, dolan disk, azalan Zamane kredisi,"
        echo "  bozuk arşiv, başarısız yedek...) e-posta, webhook veya Telegram ile bildirilir."
        echo "  Hepsi isteğe bağlıdır; uyarılar her durumda web arayüzünde görünür."
    fi
    ask EXPORTER_SILENCE_MINUTES "Bir cihazdan kaç dakika akış gelmezse uyarılsın (0 = kapalı)" "$(dflt EXPORTER_SILENCE_MINUTES 15)" valid_minutes
    ALERT_REPEAT_HOURS="$(dflt ALERT_REPEAT_HOURS 24)"
    valid_hours "$ALERT_REPEAT_HOURS" || die "ALERT_REPEAT_HOURS geçersiz: $ALERT_REPEAT_HOURS. $HINT"

    def="$(dflt ALERT_EMAIL_TO "")"
    SMTP_PASS_NEW=""
    if ask_yn "E-posta ile bildirim gönderilsin mi?" "$(if [ -n "$def" ]; then echo e; else echo h; fi)"; then
        ask ALERT_EMAIL_TO "Alıcılar (virgülle)" "$def" valid_email_list
        ALERT_EMAIL_TO="$(split_list "$ALERT_EMAIL_TO" | tr ' ' ',')"
        ask SMTP_HOST "SMTP sunucusu" "$(dflt SMTP_HOST "")" valid_host
        ask_choice SMTP_TLS "Bağlantı güvenliği:" "$(dflt SMTP_TLS starttls)" \
            "starttls:STARTTLS (çoğunlukla port 587)" \
            "tls:Doğrudan TLS (çoğunlukla port 465)" \
            "none:Şifrelemesiz (yalnızca güvenilir iç ağda, port 25)"
        case "$SMTP_TLS" in tls) tls_port=465 ;; none) tls_port=25 ;; *) tls_port=587 ;; esac
        if [ "$ASK_MODE" = reconfigure ] && [ "$(conf_get SMTP_TLS)" != "$SMTP_TLS" ] && [ -z "${SMTP_PORT:-}" ]; then
            : # bağlantı türü değişti: ona uygun port önerilir
        else
            tls_port="$(dflt SMTP_PORT "$tls_port")"
        fi
        ask SMTP_PORT "SMTP portu" "$tls_port" valid_port
        ask SMTP_FROM "Gönderen adresi" "$(dflt SMTP_FROM "")" valid_email
        ask SMTP_USER "SMTP kullanıcı adı (kimlik doğrulama yoksa boş; temizlemek için -)" "$(dflt SMTP_USER "")" valid_opt_user
        if [ -n "$SMTP_USER" ]; then
            if [ -n "${SMTP_PASS:-}" ]; then
                SMTP_PASS_NEW="$SMTP_PASS"
            elif [ -n "${PANEL_SMTP_PASS:-}" ]; then
                # Web arayüzünde girilen şifre SMTP şifre dosyasına taşınır.
                if interactive; then
                    ask_secret SMTP_PASS_NEW "SMTP şifresi (boş bırakılırsa web arayüzünde girilen şifre korunur)" 1 1
                fi
                SMTP_PASS_NEW="${SMTP_PASS_NEW:-$PANEL_SMTP_PASS}"
            elif interactive && [ -s "$SMTP_PASS_PATH" ]; then
                ask_secret SMTP_PASS_NEW "SMTP şifresi (boş bırakılırsa mevcut şifre korunur)" 1 1
            elif interactive; then
                ask_secret SMTP_PASS_NEW "SMTP şifresi" 1 0
            elif [ ! -s "$SMTP_PASS_PATH" ]; then
                die "SMTP_USER verildi ama SMTP_PASS yok."
            fi
            SMTP_PASS_FILE="$SMTP_PASS_PATH"
        else
            SMTP_PASS_FILE=""
        fi
        if [ "$SMTP_TLS" = none ] && [ -n "$SMTP_USER" ]; then
            warn "SMTP şifresi ağda şifrelenmeden gidecek; mümkünse STARTTLS kullanın."
        fi
    else
        # shellcheck disable=SC2034 # write_conf okur (conf_opt, dolaylı)
        ALERT_EMAIL_TO="" SMTP_HOST="" SMTP_PORT="" SMTP_TLS="" SMTP_FROM="" SMTP_USER="" SMTP_PASS_FILE=""
    fi

    if interactive; then
        echo "  Webhook: \"text\" alanı olan bir JSON POST gönderilir (Slack, Mattermost, Rocket.Chat ve"
        echo "  Google Chat doğrudan kabul eder; n8n, Node-RED gibi araçlar diğer alanları da okuyabilir)."
    fi
    ask ALERT_WEBHOOK_URL "Webhook adresi (kullanmayacaksanız boş; temizlemek için -)" "$(dflt ALERT_WEBHOOK_URL "")" valid_webhook

    if interactive; then
        echo "  Telegram: @BotFather ile bir bot oluşturun, botu gruba ekleyin; sohbet kimliği için"
        echo "  https://api.telegram.org/bot<TOKEN>/getUpdates adresine bakın."
    fi
    ask ALERT_TELEGRAM_TOKEN "Telegram bot token (kullanmayacaksanız boş; temizlemek için -)" "$(dflt ALERT_TELEGRAM_TOKEN "")" valid_tg_token
    if [ -n "$ALERT_TELEGRAM_TOKEN" ]; then
        ask ALERT_TELEGRAM_CHAT "Telegram sohbet kimliği (chat id)" "$(dflt ALERT_TELEGRAM_CHAT "")" valid_tg_chat
    else
        # shellcheck disable=SC2034 # write_conf okur (conf_opt, dolaylı)
        ALERT_TELEGRAM_CHAT=""
    fi
    if interactive && [ -n "$ALERT_EMAIL_TO$ALERT_WEBHOOK_URL$ALERT_TELEGRAM_TOKEN" ]; then
        echo "  Kurulumdan sonra web arayüzünde Durum > Bildirimler > Test gönder ile deneyebilirsiniz."
    fi
}

alert_summary() {
    local out=()
    if [ -n "${ALERT_EMAIL_TO:-}" ]; then out+=("e-posta ($ALERT_EMAIL_TO)"); fi
    if [ -n "${ALERT_WEBHOOK_URL:-}" ]; then out+=("webhook ($(sed -E 's#^(https?://[^/?]*).*#\1#' <<<"$ALERT_WEBHOOK_URL"))"); fi
    if [ -n "${ALERT_TELEGRAM_TOKEN:-}" ]; then out+=("Telegram"); fi
    if [ ${#out[@]} -eq 0 ]; then
        echo "yalnızca web arayüzünde"
    else
        local IFS=, joined
        joined="${out[*]}"
        echo "${joined//,/, }"
    fi
}

# --------------------------------------------------------------------- yedekleme
BACKUP_MKDIR=0
BACKUP_CHOWN=0
ask_backup() {
    local same=""
    # Sorulmaz; mevcut değer (veya web arayüzünde değiştirilen) korunur.
    VERIFY_INTERVAL_HOURS="$(dflt VERIFY_INTERVAL_HOURS 24)"
    valid_hours "$VERIFY_INTERVAL_HOURS" || die "VERIFY_INTERVAL_HOURS geçersiz: $VERIFY_INTERVAL_HOURS. $HINT"
    VERIFY_FULL_DAYS="$(dflt VERIFY_FULL_DAYS 30)"
    valid_days "$VERIFY_FULL_DAYS" || die "VERIFY_FULL_DAYS geçersiz: $VERIFY_FULL_DAYS. $HINT"
    BACKUP_MKDIR=0
    BACKUP_CHOWN=0
    section "Yedekleme"
    if interactive; then
        echo "  İmzalı arşivler ve denetim kaydı düzenli aralıklarla ikinci bir yere kopyalanır:"
        echo "  yerel bir dizin (ör. bağlı NAS/USB diski: /mnt/yedek/netio) veya SSH ile"
        echo "  kullanici@sunucu:/yol (rsync). Yedekteki arşivlerin üzerine hiçbir zaman yazılmaz."
    fi
    while true; do
        ask BACKUP_TARGET "Yedek hedefi (kullanmayacaksanız boş; temizlemek için -)" "$(dflt BACKUP_TARGET "")" valid_backup_target
        while [[ "$BACKUP_TARGET" == ?*/ && "$BACKUP_TARGET" != *:/ ]]; do BACKUP_TARGET="${BACKUP_TARGET%/}"; done
        if [ -z "$BACKUP_TARGET" ] || [[ "$BACKUP_TARGET" != /* ]]; then break; fi
        if path_within "$BACKUP_TARGET" "$ARCHIVE_DIR" || path_within "$ARCHIVE_DIR" "$BACKUP_TARGET" ||
            path_within "$BACKUP_TARGET" "$LOG_DIR" || path_within "$LOG_DIR" "$BACKUP_TARGET" ||
            path_within "$INSTALL_DIR" "$BACKUP_TARGET" || path_within "$BACKUP_TARGET" "$INSTALL_DIR/audit"; then
            warn "Yedek dizini arşiv, log, denetim kaydı veya kurulum dizininin içinde ya da üstünde olamaz."
        elif [ -d "$BACKUP_TARGET" ]; then
            break
        elif ask_yn "$BACKUP_TARGET yok. Oluşturulsun mu? (bir disk bağlayacaksanız önce onu bağlayın)" "$(yn_default "${BACKUP_CREATE:-}" h)"; then
            BACKUP_MKDIR=1
            break
        fi
        interactive || die "Yedek dizini kullanılamıyor: $BACKUP_TARGET (dizini oluşturun/bağlayın veya BACKUP_CREATE=evet verin)"
    done
    if [ -z "$BACKUP_TARGET" ]; then
        BACKUP_SSH_KEY=""
        BACKUP_INTERVAL_MINUTES=""
        return
    fi
    if [[ "$BACKUP_TARGET" == /* ]]; then
        BACKUP_SSH_KEY=""
        if [ -d "$BACKUP_TARGET" ] && [ -d "$ARCHIVE_DIR" ] &&
            [ "$(stat -c %d "$BACKUP_TARGET")" = "$(stat -c %d "$ARCHIVE_DIR")" ]; then
            same=1
        fi
        if [ -n "$same" ]; then
            warn "Yedek dizini arşivle aynı disk bölümünde; disk arızasına karşı korumaz."
        fi
        if [ -d "$BACKUP_TARGET" ] && ! { id "$RUN_USER" >/dev/null 2>&1 && runuser -u "$RUN_USER" -- test -w "$BACKUP_TARGET"; }; then
            if ask_yn "$RUN_USER kullanıcısı $BACKUP_TARGET dizinine yazamıyor. Dizinin sahibi $RUN_USER yapılsın mı?" e; then
                BACKUP_CHOWN=1
            else
                warn "Yedekleme, dizine yazma izni verilene kadar başarısız olur."
            fi
        fi
    else
        ask BACKUP_SSH_KEY "SSH özel anahtarı (yoksa oluşturulur)" "$(dflt BACKUP_SSH_KEY "$INSTALL_DIR/backup_ed25519")" valid_abs_path
        if [ -f "$BACKUP_SSH_KEY" ] && id "$RUN_USER" >/dev/null 2>&1 && ! runuser -u "$RUN_USER" -- test -r "$BACKUP_SSH_KEY"; then
            die "$RUN_USER kullanıcısı $BACKUP_SSH_KEY dosyasını okuyamıyor. Anahtarı $INSTALL_DIR altına kopyalayıp sahibini $RUN_USER yapın (chmod 600)."
        fi
    fi
    ask BACKUP_INTERVAL_MINUTES "Yedekleme aralığı (dakika)" "$(dflt BACKUP_INTERVAL_MINUTES 60)" valid_backup_minutes
}

# Seçilen yedek hedefini hazırlar: yerel dizini oluşturur ya da SSH için
# rsync'i kurar ve gerekirse anahtar üretir. Doğrulamadan önce çalışır.
BACKUP_KEY_NEW=0
prepare_backup() {
    BACKUP_KEY_NEW=0
    [ -n "${BACKUP_TARGET:-}" ] || return 0
    if [[ "$BACKUP_TARGET" == /* ]]; then
        if [ "$BACKUP_MKDIR" = 1 ] && [ ! -d "$BACKUP_TARGET" ]; then
            mkdir -p "$BACKUP_TARGET"
            BACKUP_CHOWN=1
        fi
        if [ "$BACKUP_CHOWN" = 1 ] && [ -d "$BACKUP_TARGET" ]; then
            chown "$RUN_USER:$RUN_USER" "$BACKUP_TARGET"
            chmod 0750 "$BACKUP_TARGET"
        fi
        ok "Yedek dizini: $BACKUP_TARGET"
        return 0
    fi
    ensure_backup_tools
    if [ ! -f "$BACKUP_SSH_KEY" ] && command -v ssh-keygen >/dev/null 2>&1; then
        mkdir -p "$(dirname "$BACKUP_SSH_KEY")"
        ssh-keygen -q -t ed25519 -N "" -C "netio.logger@$(hostname -s 2>/dev/null || echo sunucu)" -f "$BACKUP_SSH_KEY"
        chown "$RUN_USER:$RUN_USER" "$BACKUP_SSH_KEY" "$BACKUP_SSH_KEY.pub"
        chmod 0600 "$BACKUP_SSH_KEY"
        BACKUP_KEY_NEW=1
        ok "Yedekleme için SSH anahtarı oluşturuldu: $BACKUP_SSH_KEY"
    fi
}

backup_ssh() { # KOMUT: yedek sunucusunda servis kullanıcısının anahtarıyla çalıştırır
    run_as_service ssh -F /dev/null -o BatchMode=yes -o ConnectTimeout=15 -o StrictHostKeyChecking=accept-new \
        -o UserKnownHostsFile="$INSTALL_DIR/backup_known_hosts" -o IdentitiesOnly=yes -i "$BACKUP_SSH_KEY" \
        "${BACKUP_TARGET%%:*}" "$1"
}

# SSH hedefi için anahtarı gösterir ve isteğe bağlı olarak bağlantıyı dener.
finish_backup() {
    local dir out
    [ -n "${BACKUP_TARGET:-}" ] && [[ "$BACKUP_TARGET" != /* ]] || return 0
    section "Yedek sunucusu"
    dir="${BACKUP_TARGET#*:}"
    if [ -f "$BACKUP_SSH_KEY.pub" ]; then
        echo "  Yedek sunucusunda ${BACKUP_TARGET%%@*} kullanıcısının ~/.ssh/authorized_keys dosyasına"
        echo "  şu satırı ekleyin (restrict: yalnızca komut çalıştırabilir, tünel/terminal açamaz):"
        echo ""
        echo "    restrict $(cat "$BACKUP_SSH_KEY.pub")"
        echo ""
        echo "  Yedek sunucusunda rsync kurulu olmalı ve $dir dizini bu kullanıcıya yazılabilir olmalı."
    fi
    interactive || return 0
    while ask_yn "Bağlantı şimdi denensin mi? (anahtarı ekledikten sonra)" "$(if [ "$BACKUP_KEY_NEW" = 1 ]; then echo h; else echo e; fi)"; do
        if out="$(backup_ssh "mkdir -p '$dir' && test -w '$dir' && command -v rsync >/dev/null || { echo 'rsync yok veya $dir yazılamıyor' >&2; exit 1; }" 2>&1)"; then
            ok "Yedek sunucusuna bağlanıldı: ${BACKUP_TARGET%%:*} ($dir yazılabilir, rsync var)"
            return 0
        fi
        warn "Bağlantı başarısız: $(tail -n 2 <<<"$out" | tr '\n' ' ')"
    done
    info "Bağlantıyı daha sonra web arayüzünde Durum > Şimdi yedekle ile deneyebilirsiniz."
}

# ------------------------------------------------------------------ DHCP syslog
ask_syslog() {
    local def
    section "DHCP kayıtları (syslog)"
    if interactive; then
        echo "  DHCP sunucularınızın (ISC dhcpd, Kea, dnsmasq, MikroTik, FortiGate) syslog kayıtları"
        echo "  alınırsa, bir IP adresinin o anda hangi cihaza (MAC, cihaz adı) verildiği de kayda geçer"
        echo "  ve trafik sorgularında gösterilir. DHCP kayıtları ayrı bir saatlik arşivde imzalanır:"
        echo "  Zamane kullanıyorsanız saatte bir ek zaman damgası harcanır."
    fi
    def="$(dflt SYSLOG_PORT 0)"
    if ask_yn "DHCP syslog alıcısı açılsın mı?" "$(if [ "${def:-0}" != 0 ]; then echo e; else echo h; fi)"; then
        if [ "${def:-0}" = 0 ]; then def=514; fi
        while true; do
            ask SYSLOG_PORT "Syslog portu (UDP ve TCP)" "$def" valid_port
            case "$SYSLOG_PORT" in
                "$LISTEN_PORT" | "$WEB_PORT" | "$METRICS_PORT") ;;
                *) break ;;
            esac
            interactive || die "Syslog portu NetFlow, web veya izleme portuyla aynı olamaz: $SYSLOG_PORT"
            echo "  ${RED}Bu port NetFlow, web veya izleme için kullanılıyor.${NC}"
            def=5514
        done
        if interactive; then
            echo "  Yalnızca kendi DHCP sunucularınıza izin verin; aksi halde herkes sahte DHCP kaydı gönderebilir."
        fi
        ask SYSLOG_ALLOWED "İzin verilen DHCP sunucuları (IP/CIDR, virgülle; temizlemek için -)" "$(dflt SYSLOG_ALLOWED "")" valid_cidr_list
        SYSLOG_ALLOWED="$(split_list "$SYSLOG_ALLOWED" | tr ' ' ',')"
        if [ -z "$SYSLOG_ALLOWED" ]; then
            warn "Syslog her adresten kabul edilecek; SYSLOG_ALLOWED ile sınırlamanız önerilir."
        fi
    else
        SYSLOG_PORT=0
        SYSLOG_ALLOWED=""
    fi
}

# ------------------------------------------------------------------ zaman damgası
tsa_file() { echo "$INSTALL_DIR/tsa_settings.json"; }

tsa_current() { # ANAHTAR -> tsa_settings.json'daki değer
    local f
    f="$(tsa_file)"
    if [ -f "$f" ]; then
        sed -n "s/^ *\"$1\": *\"\\([^\"]*\\)\".*/\\1/p" "$f" | head -n 1
    fi
}

ask_tsa() {
    local cur_provider cur_jar cur_server cur_port
    cur_provider="$(tsa_current provider)"
    section "Zaman damgası (TSA)"
    if interactive; then
        echo "  Her saatlik log dosyası, saat kapanınca bir zaman damgası sunucusuna imzalatılır."
    fi
    ask_choice TSA_PROVIDER_SEL "Sağlayıcı:" "${TSA_PROVIDER:-${cur_provider:-freetsa}}" \
        "freetsa:FreeTSA (ücretsiz, internet erişimi yeterli)" \
        "zamane:TÜBİTAK Kamu SM Zamane (ücretli hesap ve Java gerekir)"
    if [ "$TSA_PROVIDER_SEL" != zamane ]; then return; fi

    if interactive; then
        echo "  Zamane istemcisi (JAR) Kamu SM sitesinden indirilir:"
        echo "    https://yazilim.kamusm.gov.tr/sites/all/modules/pubdlcnt/pubdlcnt.php?fid=114"
        echo "  ZIP içindeki .jar dosyasını sunucuya kopyalayıp yolunu girin."
    fi
    cur_jar="$(tsa_current zamane_jar_path)"
    ask ZAMANE_JAR_SEL "JAR dosyası" "${ZAMANE_JAR:-$cur_jar}" valid_abs_path
    if [[ "$ZAMANE_JAR_SEL" != *.jar ]] || [ ! -f "$ZAMANE_JAR_SEL" ]; then
        if interactive && ask_yn "JAR dosyası bulunamadı: $ZAMANE_JAR_SEL. FreeTSA ile devam edilsin mi?" e; then
            TSA_PROVIDER_SEL="freetsa"
            return
        fi
        die "Zamane JAR dosyası bulunamadı: $ZAMANE_JAR_SEL"
    fi
    ask ZAMANE_USER_SEL "Müşteri numarası / kullanıcı adı" "${ZAMANE_USER:-$(tsa_current zamane_user)}" valid_zuser
    ZAMANE_PASS_SEL="${ZAMANE_PASS:-}"
    if [ -z "$ZAMANE_PASS_SEL" ] && interactive; then
        if [ -n "$(tsa_current zamane_pass)" ]; then
            ask_secret ZAMANE_PASS_SEL "Zamane şifresi (boş bırakılırsa mevcut şifre korunur)" 1 1
        else
            ask_secret ZAMANE_PASS_SEL "Zamane şifresi" 1 0
        fi
    fi
    if [ -z "$ZAMANE_PASS_SEL" ] && [ -z "$(tsa_current zamane_pass)" ]; then
        die "Zamane şifresi gerekli (ZAMANE_PASS)."
    fi
    cur_server="$(tsa_current zamane_server)"
    cur_port="$(tsa_current zamane_port)"
    ask ZAMANE_SERVER_SEL "Zamane sunucusu" "${ZAMANE_SERVER:-${cur_server:-http://zd.kamusm.gov.tr}}" valid_url
    ask ZAMANE_PORT_SEL "Zamane portu" "${ZAMANE_PORT:-${cur_port:-80}}" valid_port
}

ensure_java() {
    if command -v java >/dev/null 2>&1; then
        ok "Java mevcut: $(java -version 2>&1 | head -n 1)"
        return 0
    fi
    if ! ask_yn "Zamane için Java gerekli ama kurulu değil. Şimdi kurulsun mu?" "$(yn_default "${INSTALL_JAVA:-}" e)"; then
        return 1
    fi
    local candidates=() p
    case "$PKG" in
        apt) candidates=(openjdk-8-jre-headless default-jre-headless) ;;
        dnf | yum) candidates=(java-1.8.0-openjdk-headless java-21-openjdk-headless java-17-openjdk-headless java-11-openjdk-headless) ;;
        *) return 1 ;;
    esac
    for p in "${candidates[@]}"; do
        if pkg_available "$p"; then
            info "Java kuruluyor: $p"
            if pkg_install "$p" && command -v java >/dev/null 2>&1; then
                ok "Java kuruldu: $(java -version 2>&1 | head -n 1)"
                return 0
            fi
        fi
    done
    return 1
}

apply_tsa() {
    local file jar_dir jar
    file="$(tsa_file)"
    if [ "$TSA_PROVIDER_SEL" = zamane ] && ! ensure_java; then
        warn "Java yok; Zamane kullanılamaz. FreeTSA ile devam ediliyor (sonra: sudo $SETUP_CMD reconfigure)."
        TSA_PROVIDER_SEL="freetsa"
    fi
    if [ "$TSA_PROVIDER_SEL" = zamane ]; then
        # JAR'ı servis kullanıcısının okuyabileceği bir yere kopyala.
        jar_dir="$INSTALL_DIR/zamane"
        jar="$jar_dir/$(basename "$ZAMANE_JAR_SEL")"
        install -d -m 0750 -o root -g "$RUN_USER" "$jar_dir"
        if [ "$(readlink -f "$ZAMANE_JAR_SEL")" != "$(readlink -f "$jar" 2>/dev/null || true)" ]; then
            install -m 0640 -o root -g "$RUN_USER" "$ZAMANE_JAR_SEL" "$jar"
        fi
        printf '%s\n' "$ZAMANE_PASS_SEL" | run_as_service "$BIN" tsa-config -file "$file" -provider zamane \
            -jar "$jar" -user "$ZAMANE_USER_SEL" -server "$ZAMANE_SERVER_SEL" -port "$ZAMANE_PORT_SEL" >/dev/null ||
            die "Zamane ayarları kaydedilemedi."
        ok "Zaman damgası: TÜBİTAK Zamane ($ZAMANE_SERVER_SEL:$ZAMANE_PORT_SEL), JAR: $jar"
    else
        run_as_service "$BIN" tsa-config -file "$file" -provider freetsa >/dev/null ||
            die "TSA ayarları kaydedilemedi."
        ok "Zaman damgası: FreeTSA"
    fi
}

# ------------------------------------------------------------------------ TLS
san_list() {
    local san="DNS:localhost,IP:127.0.0.1" h ip
    h="$(hostname -f 2>/dev/null || hostname)"
    if [ -n "$h" ] && [ "$h" != localhost ]; then san="DNS:$h,$san"; fi
    for ip in $(hostname -I 2>/dev/null || true); do
        if valid_ip "$ip" && [ "$ip" != 127.0.0.1 ]; then san="$san,IP:$ip"; fi
    done
    echo "$san"
}

is_self_signed() { # SERTİFİKA
    local s i
    s="$(openssl x509 -in "$1" -noout -subject 2>/dev/null | sed 's/^subject=//')" || return 1
    i="$(openssl x509 -in "$1" -noout -issuer 2>/dev/null | sed 's/^issuer=//')" || return 1
    [ -n "$s" ] && [ "$s" = "$i" ]
}

apply_tls() {
    local tmpk tmpc cn pub_c pub_k live
    case "$SETUP_WEB_TLS" in
        off)
            rm -f "$LE_HOOK"
            ;;
        self-signed)
            if [ -s "$TLS_CRT" ] && [ -s "$TLS_KEY" ] && is_self_signed "$TLS_CRT" &&
                openssl x509 -in "$TLS_CRT" -noout -checkend 2592000 >/dev/null 2>&1; then
                ok "Mevcut kendinden imzalı sertifika kullanılıyor"
            else
                cn="$(hostname -f 2>/dev/null || hostname)"
                tmpk="$(mktemp "$CONF_DIR/.tls.key.XXXXXX")"
                tmpc="$(mktemp "$CONF_DIR/.tls.crt.XXXXXX")"
                openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \
                    -keyout "$tmpk" -out "$tmpc" -subj "/CN=${cn:-netio.logger}/O=netio.logger" \
                    -addext "subjectAltName=$(san_list)" >/dev/null 2>&1 ||
                    die "Sertifika oluşturulamadı (OpenSSL 1.1.1 veya üstü gerekir)."
                chown root:"$RUN_USER" "$tmpk" "$tmpc"
                chmod 0640 "$tmpk"
                chmod 0644 "$tmpc"
                mv -f "$tmpk" "$TLS_KEY"
                mv -f "$tmpc" "$TLS_CRT"
                ok "Kendinden imzalı sertifika oluşturuldu (10 yıl): $TLS_CRT"
            fi
            rm -f "$LE_HOOK"
            ;;
        custom)
            pub_c="$(openssl x509 -in "$TLS_CERT_SRC" -noout -pubkey 2>/dev/null)" || die "Sertifika okunamadı: $TLS_CERT_SRC"
            pub_k="$(openssl pkey -in "$TLS_KEY_SRC" -pubout 2>/dev/null)" || die "Özel anahtar okunamadı: $TLS_KEY_SRC"
            [ "$pub_c" = "$pub_k" ] || die "Sertifika ile özel anahtar birbirine ait değil."
            if [ "$(readlink -f "$TLS_CERT_SRC")" != "$(readlink -f "$TLS_CRT" 2>/dev/null || true)" ]; then
                install -m 0644 -o root -g "$RUN_USER" "$TLS_CERT_SRC" "$TLS_CRT"
                install -m 0640 -o root -g "$RUN_USER" "$TLS_KEY_SRC" "$TLS_KEY"
            fi
            ok "Sertifika kuruldu: $TLS_CRT"
            if [[ "$(readlink -f "$TLS_CERT_SRC")" == /etc/letsencrypt/* ]]; then
                # certbot sertifikayı yenilediğinde kopyalayıp servisi yeniden başlatan kanca.
                live="$(dirname "$TLS_CERT_SRC")"
                install -d -m 0755 "$(dirname "$LE_HOOK")"
                cat >"$LE_HOOK" <<EOF
#!/bin/sh
# netio.logger: certbot sertifikayı yenilediğinde kopyalar ve servisi yeniden başlatır.
install -m 0644 -o root -g ${RUN_USER} "${live}/$(basename "$TLS_CERT_SRC")" "${TLS_CRT}"
install -m 0640 -o root -g ${RUN_USER} "${live}/$(basename "$TLS_KEY_SRC")" "${TLS_KEY}"
systemctl try-restart ${SERVICE}
EOF
                chmod 0755 "$LE_HOOK"
                ok "Let's Encrypt yenileme kancası: $LE_HOOK"
            fi
            ;;
    esac
}

# ------------------------------------------------------------- saat / NTP
setup_time() {
    if ! command -v timedatectl >/dev/null 2>&1 || ! timedatectl show >/dev/null 2>&1; then
        warn "Saat ayarları okunamadı (timedatectl). Saat diliminin ve NTP'nin doğru olduğundan emin olun."
        return
    fi
    local tz ntp synced
    tz="$(timedatectl show -p Timezone --value 2>/dev/null || true)"
    if [ -n "${TIMEZONE:-}" ] && [ "$TIMEZONE" != "$tz" ]; then
        if timedatectl set-timezone "$TIMEZONE"; then ok "Saat dilimi: $TIMEZONE"; else warn "Saat dilimi ayarlanamadı: $TIMEZONE"; fi
    elif [ "$tz" != "Europe/Istanbul" ] && interactive; then
        echo "  Log dosyalarındaki saatler sunucunun yerel saatiyle yazılır."
        if ask_yn "Saat dilimi '${tz:-bilinmiyor}'. Europe/Istanbul olarak ayarlansın mı?" e; then
            if timedatectl set-timezone Europe/Istanbul; then ok "Saat dilimi: Europe/Istanbul"; else warn "Saat dilimi ayarlanamadı"; fi
        fi
    else
        ok "Saat dilimi: ${tz:-bilinmiyor}"
    fi

    synced="$(timedatectl show -p NTPSynchronized --value 2>/dev/null || true)"
    ntp="$(timedatectl show -p NTP --value 2>/dev/null || true)"
    if [ "$synced" = yes ]; then
        ok "Saat NTP ile senkronize"
        return
    fi
    if [ "$ntp" = yes ]; then
        ok "NTP etkin (senkronizasyon bekleniyor)"
        return
    fi
    if ! ask_yn "NTP saat senkronizasyonu etkin değil. Etkinleştirilsin mi? (doğru saat 5651 kayıtları için zorunludur)" "$(yn_default "${ENABLE_NTP:-}" e)"; then
        warn "NTP etkin değil; sunucu saatinin doğruluğunu sağlamak sizin sorumluluğunuzda."
        return
    fi
    if ! timedatectl set-ntp true >/dev/null 2>&1; then
        case "$PKG" in
            apt) pkg_install systemd-timesyncd >/dev/null 2>&1 || pkg_install chrony >/dev/null 2>&1 || true ;;
            dnf | yum) pkg_install chrony >/dev/null 2>&1 && systemctl enable --now chronyd >/dev/null 2>&1 || true ;;
        esac
        timedatectl set-ntp true >/dev/null 2>&1 || true
    fi
    if [ "$(timedatectl show -p NTP --value 2>/dev/null || true)" = yes ]; then
        ok "NTP etkinleştirildi"
    else
        warn "NTP etkinleştirilemedi; chrony veya systemd-timesyncd kurup etkinleştirin."
    fi
}

# ------------------------------------------------------------ güvenlik duvarı
FW="none"
fw_detect() {
    FW="none"
    if command -v ufw >/dev/null 2>&1 && [[ "$(ufw status 2>/dev/null || true)" == *"Status: active"* ]]; then
        FW="ufw"
    elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
        FW="firewalld"
    fi
}

fw_remove_recorded() {
    [ -s "$FW_RECORD" ] || return 0
    local kind spec reload=0
    while IFS='|' read -r kind spec; do
        case "$kind" in
            ufw)
                # shellcheck disable=SC2086 # kural kelimelere bölünmeli
                if command -v ufw >/dev/null 2>&1; then ufw delete $spec >/dev/null 2>&1 || true; fi
                ;;
            firewalld-port)
                firewall-cmd --permanent --remove-port="$spec" >/dev/null 2>&1 || true
                reload=1
                ;;
            firewalld-rich)
                firewall-cmd --permanent --remove-rich-rule="$spec" >/dev/null 2>&1 || true
                reload=1
                ;;
        esac
    done <"$FW_RECORD"
    if [ "$reload" = 1 ]; then firewall-cmd --reload >/dev/null 2>&1 || true; fi
    : >"$FW_RECORD"
}

fw_allow() { # PROTO PORT [KAYNAK]
    local proto="$1" port="$2" src="${3:-}" spec out family rule
    case "$FW" in
        ufw)
            if [ -n "$src" ]; then spec="allow proto $proto from $src to any port $port"; else spec="allow $port/$proto"; fi
            # shellcheck disable=SC2086
            out="$(ufw $spec 2>&1)" || { warn "ufw kuralı eklenemedi: $spec ($out)"; return 0; }
            # Önceden var olan kuralı kaydetme: kaldırırken yöneticinin kuralı silinmesin.
            if [[ "${out,,}" != *skipping* ]]; then echo "ufw|$spec" >>"$FW_RECORD"; fi
            ;;
        firewalld)
            if [ -n "$src" ]; then
                family="ipv4"
                if [[ "$src" == *:* ]]; then family="ipv6"; fi
                rule="rule family=\"$family\" source address=\"$src\" port port=\"$port\" protocol=\"$proto\" accept"
                out="$(firewall-cmd --permanent --add-rich-rule="$rule" 2>&1)" || { warn "firewalld kuralı eklenemedi: $rule ($out)"; return 0; }
                if [[ "$out" != *ALREADY_ENABLED* ]]; then echo "firewalld-rich|$rule" >>"$FW_RECORD"; fi
            else
                out="$(firewall-cmd --permanent --add-port="$port/$proto" 2>&1)" || { warn "firewalld portu açılamadı: $port/$proto ($out)"; return 0; }
                if [[ "$out" != *ALREADY_ENABLED* ]]; then echo "firewalld-port|$port/$proto" >>"$FW_RECORD"; fi
            fi
            ;;
    esac
}

# Dışarıdan erişilmesi gereken portlar (bilgi mesajları için).
needed_ports() {
    local p="${LISTEN_PORT}/udp (NetFlow), ${WEB_PORT}/tcp (web)"
    if [ "${SYSLOG_PORT:-0}" -gt 0 ]; then p="$p, ${SYSLOG_PORT}/udp+tcp (DHCP syslog)"; fi
    echo "$p"
}

apply_firewall() {
    local src proto
    if [ "$OPT_FIREWALL" -eq 0 ]; then
        info "Güvenlik duvarı atlandı (--no-firewall)"
        return
    fi
    fw_detect
    if [ "$FW" = none ]; then
        info "Etkin bir güvenlik duvarı (ufw/firewalld) bulunamadı; kural eklenmedi."
        info "Gerekli portlar: $(needed_ports)"
        return
    fi
    if ! ask_yn "$FW etkin. netio.logger için kurallar eklensin mi?" "$(yn_default "${CONFIGURE_FIREWALL:-}" e)"; then
        warn "Kural eklenmedi. Gerekli portlar: $(needed_ports)"
        return
    fi
    touch "$FW_RECORD"
    chmod 0640 "$FW_RECORD"
    fw_remove_recorded
    if [ -n "$ALLOWED_EXPORTERS" ]; then
        for src in $(split_list "$ALLOWED_EXPORTERS"); do fw_allow udp "$LISTEN_PORT" "$src"; done
    else
        fw_allow udp "$LISTEN_PORT"
    fi
    if [ -n "$SETUP_WEB_ALLOWED" ]; then
        for src in $(split_list "$SETUP_WEB_ALLOWED"); do fw_allow tcp "$WEB_PORT" "$src"; done
    else
        fw_allow tcp "$WEB_PORT"
    fi
    if [ "${SYSLOG_PORT:-0}" -gt 0 ]; then
        for proto in udp tcp; do
            if [ -n "${SYSLOG_ALLOWED:-}" ]; then
                for src in $(split_list "$SYSLOG_ALLOWED"); do fw_allow "$proto" "$SYSLOG_PORT" "$src"; done
            else
                fw_allow "$proto" "$SYSLOG_PORT"
            fi
        done
    fi
    if [ "$FW" = firewalld ]; then firewall-cmd --reload >/dev/null 2>&1 || true; fi
    ok "$FW kuralları eklendi (kayıt: $FW_RECORD)"
    case "${METRICS_BIND:-}" in
        127.* | ::1) ;;
        *) info "İzleme portu ${METRICS_PORT}/tcp için kural eklenmedi; Prometheus sunucusuna elle izin verin." ;;
    esac
}

# -------------------------------------------------------------- port ve disk
port_busy() { # PROTO(t|u) PORT -> başka bir program dinliyorsa 0
    local out
    out="$(ss -H -lnp -"$1" "sport = :$2" 2>/dev/null || true)"
    [ -n "$out" ] && [[ "$out" != *netio.logger* ]]
}

check_ports() {
    local busy=()
    if port_busy u "$LISTEN_PORT"; then busy+=("${LISTEN_PORT}/udp"); fi
    if port_busy t "$WEB_PORT"; then busy+=("${WEB_PORT}/tcp"); fi
    if port_busy t "$METRICS_PORT"; then busy+=("${METRICS_PORT}/tcp"); fi
    if [ "${SYSLOG_PORT:-0}" -gt 0 ]; then
        if port_busy u "$SYSLOG_PORT"; then busy+=("${SYSLOG_PORT}/udp"); fi
        if port_busy t "$SYSLOG_PORT"; then busy+=("${SYSLOG_PORT}/tcp"); fi
    fi
    if [ ${#busy[@]} -eq 0 ]; then
        ok "Portlar uygun: $(needed_ports), ${METRICS_PORT}/tcp (izleme)"
        return
    fi
    warn "Şu portlar başka bir program tarafından kullanılıyor: ${busy[*]}"
    if [ "${SYSLOG_PORT:-0}" -gt 0 ] && [[ " ${busy[*]} " == *" ${SYSLOG_PORT}/"* ]]; then
        info "Syslog portunu bu sunucudaki rsyslog/syslog-ng kullanıyor olabilir; başka bir port (ör. 5514) seçebilirsiniz."
    fi
    if interactive; then
        ask_yn "Yine de devam edilsin mi? (servis başlayamayabilir)" h || die "İptal edildi."
    else
        die "Port çakışması: ${busy[*]}"
    fi
}

check_disk() {
    local dir="$1" avail
    while [ ! -d "$dir" ]; do dir="$(dirname "$dir")"; done
    avail="$(df -Pk "$dir" | awk 'NR == 2 {print $4}')"
    avail="${avail:-0}"
    if [ "$avail" -lt $((10 * 1024 * 1024)) ]; then
        warn "$dir üzerinde yalnızca $((avail / 1024)) MB boş alan var; en az 10 GB önerilir."
    else
        ok "Boş disk alanı: $((avail / 1024 / 1024)) GB ($dir)"
    fi
}

# ---------------------------------------------------------- kullanıcı, dizinler
ensure_user() {
    local shell
    if ! id "$RUN_USER" >/dev/null 2>&1; then
        shell="$(command -v nologin || echo /usr/sbin/nologin)"
        useradd --system --user-group --home-dir "$INSTALL_DIR" --no-create-home --shell "$shell" "$RUN_USER"
        ok "Sistem kullanıcısı oluşturuldu: $RUN_USER"
    fi
}

ensure_dirs() {
    local d
    install -d -m 0750 -o "$RUN_USER" -g "$RUN_USER" "$INSTALL_DIR"
    for d in "$LOG_DIR" "$ARCHIVE_DIR"; do
        mkdir -p "$d"
        chown "$RUN_USER:$RUN_USER" "$d"
        chmod 0750 "$d"
    done
    install -d -m 0750 -o root -g "$RUN_USER" "$CONF_DIR"
    ok "Dizinler: $INSTALL_DIR, $LOG_DIR, $ARCHIVE_DIR"
}

# --------------------------------------------------------------- systemd
write_unit() {
    local protect_home="yes" rw="$INSTALL_DIR" d tmp
    for d in "$INSTALL_DIR" "$LOG_DIR" "$ARCHIVE_DIR"; do
        case "$d" in /home/* | /root/* | /run/user/*) protect_home="read-only" ;; esac
        case "$d" in "$INSTALL_DIR" | "$INSTALL_DIR"/*) ;; *) rw="$rw $d" ;; esac
    done
    # Yerel yedek dizini: disk bağlı değilken de servis başlasın diye "-" ile.
    d="${BACKUP_TARGET:-}"
    if [[ "$d" == /* ]]; then
        case "$d" in /home/* | /root/* | /run/user/*) protect_home="read-only" ;; esac
        case "$d" in "$INSTALL_DIR" | "$INSTALL_DIR"/*) ;; *) rw="$rw -$d" ;; esac
    fi
    tmp="$(mktemp)"
    cat >"$tmp" <<EOF
# setup.sh tarafından yazıldı. Ayarlar: $CONF
[Unit]
Description=netio.logger - 5651 NetFlow/IPFIX log sunucusu
Documentation=https://github.com/${REPO}
After=network-online.target time-sync.target
Wants=network-online.target

[Service]
Type=simple
User=${RUN_USER}
Group=${RUN_USER}
WorkingDirectory=${INSTALL_DIR}
EnvironmentFile=${CONF}
ExecStart=${BIN}
Restart=always
RestartSec=5
TimeoutStopSec=90
LimitNOFILE=65536
UMask=0027

# 1024 altındaki portları (örn. 80, 443) root olmadan dinleyebilmek için
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE

# Sıkılaştırma. MemoryDenyWriteExecute kullanılmıyor: Zamane istemcisi Java'dır.
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectSystem=strict
ReadWritePaths=${rw}
ProtectHome=${protect_home}
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
ProtectClock=true
ProtectHostname=true
RestrictNamespaces=true
RestrictRealtime=true
RestrictSUIDSGID=true
LockPersonality=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
SystemCallArchitectures=native

[Install]
WantedBy=multi-user.target
EOF
    install -m 0644 "$tmp" "$UNIT"
    rm -f "$tmp"
    systemctl daemon-reload
    ok "$UNIT"
}

health_url() {
    local host="${METRICS_BIND:-}"
    case "$host" in
        "" | 0.0.0.0) host="127.0.0.1" ;;
        ::) host="[::1]" ;;
        *:*) host="[$host]" ;;
    esac
    echo "http://${host}:${METRICS_PORT}/health"
}

# wait_healthy, servis /health'ten UP dönene kadar bekler. Servis açılışta
# log dizininde bekleyen saatlik dosyaları denetler; uzun bir zaman damgası
# kesintisinden sonra veya eski bir kurulum taşınırken bu dakikalar sürebilir.
# Bu sırada /health STARTING ve ilerlemeyi döndürür (1.2.4 öncesi sürümler hiç
# yanıt vermez, yalnızca günlüğe yazar). Servis çalıştığı ve ilerlediği sürece
# beklenir; süreç durur veya yeniden başlarsa, ya da 5 dakika boyunca ne
# ilerleme ne günlük satırı gelirse başarısız sayılır.
wait_healthy() {
    local url body t0 now pid pid0="" lines state prev="" moved shown=0 cur total
    url="$(health_url)"
    t0="$(date +%s)"
    moved="$t0"
    while :; do
        body="$(curl -sS --max-time 2 "$url" 2>/dev/null || true)"
        if [[ "$body" == *'"status":"UP"'* ]]; then
            return 0
        fi
        now="$(date +%s)"
        pid="$(systemctl show -p MainPID --value "$SERVICE" 2>/dev/null || true)"
        if [ -z "$pid0" ] && [ "${pid:-0}" != 0 ]; then pid0="$pid"; fi
        if [ -n "$pid0" ] && [ "$pid" != "$pid0" ]; then
            warn "Servis açılırken durdu veya yeniden başladı."
            return 1
        fi
        cur="$(sed -n 's/.*"done":\([0-9]*\).*/\1/p' <<<"$body")"
        total="$(sed -n 's/.*"total":\([0-9]*\).*/\1/p' <<<"$body")"
        lines="$(journalctl -u "$SERVICE" --since "@$t0" -o cat --no-pager 2>/dev/null | wc -l)"
        state="${cur:-}/${total:-}/$lines"
        if [ "$state" != "$prev" ]; then
            prev="$state"
            moved="$now"
        fi
        if [ $((now - t0)) -ge 10 ] && [ $((now - shown)) -ge 30 ]; then
            shown="$now"
            if [ -n "$total" ] && [ "$total" -gt 0 ]; then
                info "Servis hazırlanıyor: bekleyen saatlik dosyalar denetleniyor ($cur/$total). Bu sırada gelen akışlar kaydedilemez."
            else
                info "Servis hazırlanıyor ($((now - t0)) sn). Bu sırada gelen akışlar kaydedilemez."
            fi
        fi
        if [ $((now - moved)) -ge 300 ]; then
            warn "Servis 5 dakikadır ilerleme göstermiyor."
            return 1
        fi
        if [ $((now - t0)) -ge 21600 ]; then
            warn "Servis 6 saatte hazır olmadı."
            return 1
        fi
        sleep 2
    done
}

show_journal() {
    echo "  Son servis kayıtları:"
    journalctl -u "$SERVICE" -n 25 --no-pager 2>/dev/null | sed 's/^/      /' || true
}

# -------------------------------------------------------------------- yedek
BACKUP_DIR=""
backup_current() {
    BACKUP_DIR="$BACKUP_ROOT/$(date +%Y%m%d-%H%M%S)"
    mkdir -p "$BACKUP_DIR"
    chmod 0700 "$BACKUP_ROOT" "$BACKUP_DIR"
    if [ -f "$UNIT" ]; then cp -p "$UNIT" "$BACKUP_DIR/unit"; fi
    if [ -f "$BIN" ]; then cp -p "$BIN" "$BACKUP_DIR/netio.logger"; fi
    if [ -d "$CONF_DIR" ]; then cp -a "$CONF_DIR" "$BACKUP_DIR/conf"; fi
    if [ -f "$(tsa_file)" ]; then cp -p "$(tsa_file)" "$BACKUP_DIR/"; fi
    if [ -f "$(panel_file)" ]; then cp -p "$(panel_file)" "$BACKUP_DIR/"; fi
    if [ -f "$(panel_pass_file)" ]; then cp -p "$(panel_pass_file)" "$BACKUP_DIR/"; fi
    # Yalnızca son 5 yedeği tut.
    find "$BACKUP_ROOT" -mindepth 1 -maxdepth 1 -type d -printf '%f\n' | sort -r | tail -n +6 |
        while read -r old; do rm -rf "${BACKUP_ROOT:?}/$old"; done
    ok "Yedek: $BACKUP_DIR"
}

# ------------------------------------------------------------------- özet
print_summary() {
    local ip scheme="http" port_suffix=""
    ip="$(hostname -I 2>/dev/null | awk '{print $1}')"
    ip="${ip:-SUNUCU_IP}"
    if [ "$SETUP_WEB_TLS" != off ]; then scheme="https"; fi
    if ! { [ "$scheme" = https ] && [ "$WEB_PORT" = 443 ]; } && ! { [ "$scheme" = http ] && [ "$WEB_PORT" = 80 ]; }; then
        port_suffix=":$WEB_PORT"
    fi
    echo ""
    echo "${CYAN}============================================================${NC}"
    echo "${GREEN}  $1${NC}"
    echo "${CYAN}============================================================${NC}"
    echo ""
    echo "  Web arayüzü:   ${scheme}://${ip}${port_suffix}/"
    echo "  Kullanıcı:     $WEB_USER"
    if [ -n "${GENERATED_PASS:-}" ]; then
        echo "  Şifre:         ${BOLD}${GENERATED_PASS}${NC}   (oluşturuldu; güvenli bir yere not edin)"
    fi
    if [ "$SETUP_WEB_TLS" = self-signed ]; then
        echo "  Sertifika:     kendinden imzalı; tarayıcı uyarısını bir kez onaylayın. SHA-256 parmak izi:"
        echo "                 $(openssl x509 -in "$TLS_CRT" -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2)"
    fi
    echo "  NetFlow/IPFIX: ${ip}:${LISTEN_PORT}/udp"
    if [ "${SYSLOG_PORT:-0}" -gt 0 ]; then
        echo "  DHCP syslog:   ${ip}:${SYSLOG_PORT} (udp/tcp)"
    fi
    echo "  Sağlık:        $(health_url)"
    echo ""
    echo "  Program:       $BIN ($("$BIN" -version 2>/dev/null | awk 'NR==1{print $2}'))"
    echo "  Ayarlar:       $CONF"
    echo "  Loglar:        $LOG_DIR"
    echo "  Arşiv:         $ARCHIVE_DIR"
    if [ "$RETENTION_DAYS" -gt 0 ]; then
        echo "  Saklama:       $RETENTION_DAYS gün"
    else
        echo "  Saklama:       süresiz (arşivler silinmez)"
    fi
    if [ -n "${BACKUP_TARGET:-}" ]; then
        echo "  Yedek:         $BACKUP_TARGET (${BACKUP_INTERVAL_MINUTES:-60} dakikada bir)"
    fi
    echo "  Bildirimler:   $(alert_summary)"
    echo ""
    echo "  ${YELLOW}Cihaz ayarı örnekleri${NC} (ayrıntılar README'de):"
    echo "    MikroTik:  /ip traffic-flow set enabled=yes"
    echo "               /ip traffic-flow target add dst-address=${ip} port=${LISTEN_PORT} version=ipfix"
    echo "    Cisco:     flow exporter NETIO"
    echo "                destination ${ip}"
    echo "                transport udp ${LISTEN_PORT}"
    if [ "${SYSLOG_PORT:-0}" -gt 0 ]; then
        echo "    DHCP (MikroTik): /system logging action add name=netio target=remote remote=${ip} remote-port=${SYSLOG_PORT}"
        echo "                     /system logging add topics=dhcp action=netio"
        echo "    DHCP (rsyslog):  if \$programname startswith 'dhcpd' or \$programname startswith 'kea' then @@${ip}:${SYSLOG_PORT}"
        echo "                     (dnsmasq, FortiGate ve diğerleri: web arayüzü > DHCP kayıtları)"
    fi
    echo ""
    echo "  ${YELLOW}Komutlar${NC}"
    local cmds=("sudo $SETUP_CMD status" "sudo $SETUP_CMD update" "sudo $SETUP_CMD reconfigure"
        "journalctl -u $SERVICE -f" "$BIN verify $ARCHIVE_DIR" "sudo $BIN audit-verify $INSTALL_DIR/audit")
    local descs=("durum" "güncelleme" "ayarları değiştir" "canlı log" "arşivleri doğrula" "denetim kaydını doğrula")
    local width=0 c i
    for c in "${cmds[@]}"; do
        if [ "${#c}" -gt "$width" ]; then width=${#c}; fi
    done
    for i in "${!cmds[@]}"; do
        printf '    %-*s  %s\n' "$width" "${cmds[$i]}" "${descs[$i]}"
    done
    echo ""
}

# ------------------------------------------------------------- uygula
# Ayarları yazar, doğrular ve servisi başlatır. Doğrulama veya sağlık
# kontrolü başarısız olursa APPLY_OK=0 olur. (Koşul içinde çağrılmaz: bash,
# "if fonksiyon" içinde set -e'yi devre dışı bırakır.)
APPLY_OK=1
apply_and_start() {
    APPLY_OK=1
    section "Uygulanıyor"
    ensure_dirs
    write_conf
    if [ -n "${WEB_PASS_NEW:-}" ]; then
        write_pass_file "$WEB_PASS_NEW"
    fi
    [ -s "$PASS_FILE" ] || die "Web şifre dosyası yok: $PASS_FILE"
    if [ -n "${SMTP_PASS_NEW:-}" ]; then
        write_secret_file "$SMTP_PASS_PATH" "$SMTP_PASS_NEW" "SMTP şifresi"
    elif [ -z "${SMTP_PASS_FILE:-}" ]; then
        rm -f "$SMTP_PASS_PATH"
    fi
    if [ -f "$(panel_file)" ] || [ -f "$(panel_pass_file)" ]; then
        rm -f "$(panel_file)" "$(panel_pass_file)"
        ok "Web arayüzünde değiştirilen ayarlar $CONF dosyasına taşındı"
    fi
    apply_tls
    apply_tsa
    prepare_backup
    write_unit

    section "Doğrulama"
    if ! check_config "$BIN"; then
        warn "Yapılandırma doğrulanamadı."
        APPLY_OK=0
        return 0
    fi

    section "Servis"
    systemctl enable --quiet "$SERVICE"
    systemctl restart "$SERVICE"
    if wait_healthy; then
        ok "$SERVICE çalışıyor ve sağlıklı"
    else
        warn "Servis sağlıklı başlamadı."
        show_journal
        APPLY_OK=0
    fi
}

confirm_settings() {
    interactive || return 0
    section "Özet"
    echo "  Sistem kimliği:   $SYSTEM_ID"
    echo "  NetFlow:          ${LISTEN_PORT}/udp, izinli: ${ALLOWED_EXPORTERS:-herkes}, IPv6: $LOG_IPV6"
    if [ "$RETENTION_DAYS" -gt 0 ]; then
        echo "  Saklama:          $RETENTION_DAYS gün"
    else
        echo "  Saklama:          süresiz"
    fi
    echo "  Dizinler:         $LOG_DIR, $ARCHIVE_DIR"
    echo "  Web:              $WEB_USER @ ${WEB_PORT}/tcp, HTTPS: $SETUP_WEB_TLS, izinli: ${SETUP_WEB_ALLOWED:-herkes}"
    echo "  İzleme:           ${METRICS_BIND:-tüm ağlar}:${METRICS_PORT}"
    echo "  Zaman damgası:    $TSA_PROVIDER_SEL"
    if [ "${SYSLOG_PORT:-0}" -gt 0 ]; then
        echo "  DHCP syslog:      ${SYSLOG_PORT}/udp+tcp, izinli: ${SYSLOG_ALLOWED:-herkes}"
    else
        echo "  DHCP syslog:      kapalı"
    fi
    echo "  Bildirimler:      $(alert_summary)"
    if [ -n "${BACKUP_TARGET:-}" ]; then
        echo "  Yedekleme:        $BACKUP_TARGET, ${BACKUP_INTERVAL_MINUTES} dakikada bir"
    else
        echo "  Yedekleme:        kapalı"
    fi
    echo ""
    ask_yn "Bu ayarlarla devam edilsin mi?" e || die "İptal edildi."
}

# ======================================================================= eski kurulum
# Lisanslı eski sürüm veya ayarları ExecStart parametrelerinde olan servis.
declare -A LEG=()
LEG_WORKDIR=""
LEG_BIN=""

legacy_set() { # ANAHTAR DEĞER
    local key="$1" val="$2"
    key="${key#-}"
    key="${key#-}"
    key="${key//-/_}"
    case "${key,,}" in
        system_id) LEG[SYSTEM_ID]="$val" ;;
        port | listen_port) LEG[LISTEN_PORT]="$val" ;;
        metrics_port) LEG[METRICS_PORT]="$val" ;;
        log_dir) LEG[LOG_DIR]="$val" ;;
        archive_dir) LEG[ARCHIVE_DIR]="$val" ;;
        worker_count | work_count) LEG[WORKER_COUNT]="$val" ;;
        web_port) LEG[WEB_PORT]="$val" ;;
        web_user) LEG[WEB_USER]="$val" ;;
        web_pass) LEG[WEB_PASS]="$val" ;;
        allowed_exporters) LEG[ALLOWED_EXPORTERS]="$val" ;;
    esac
}

unquote() { local v="$1"; v="${v#\"}"; v="${v%\"}"; v="${v#\'}"; v="${v%\'}"; printf '%s' "$v"; }

read_legacy() {
    local exec line val i
    local -a toks=()
    LEG_WORKDIR="$(sed -n 's/^WorkingDirectory=//p' "$UNIT" | tail -n 1)"
    exec="$(sed -n 's/^ExecStart=//p' "$UNIT" | tail -n 1)"
    read -r -a toks <<<"$exec"
    LEG_BIN="${toks[0]:-}"
    LEG_BIN="${LEG_BIN#[-@!+:]}"
    i=1
    while [ "$i" -lt "${#toks[@]}" ]; do
        case "${toks[$i]}" in
            -*=*) legacy_set "${toks[$i]%%=*}" "$(unquote "${toks[$i]#*=}")" ;;
            -*)
                legacy_set "${toks[$i]}" "$(unquote "${toks[$((i + 1))]:-}")"
                i=$((i + 1))
                ;;
        esac
        i=$((i + 1))
    done
    while IFS= read -r line; do
        line="$(unquote "${line#Environment=}")"
        if [[ "$line" == *=* ]]; then legacy_set "${line%%=*}" "$(unquote "${line#*=}")"; fi
    done < <(grep '^Environment=' "$UNIT" || true)
    if [ -f "$LEGACY_ENV" ]; then
        while IFS= read -r line; do
            case "$line" in '' | \#*) continue ;; esac
            [[ "$line" == *=* ]] || continue
            val="$(unquote "${line#*=}")"
            val="${val//\\\"/\"}"
            val="${val//\\\\/\\}"
            legacy_set "${line%%=*}" "$val"
        done <"$LEGACY_ENV"
    fi
}

legacy_install_dir() {
    local d="${OPT_INSTALL_DIR:-$LEG_WORKDIR}"
    if [ -z "$d" ] && [ -n "$LEG_BIN" ]; then d="$(dirname "$LEG_BIN")"; fi
    case "$d" in "" | / | /usr/* | /bin | /sbin) d="$DEFAULT_INSTALL_DIR" ;; esac
    echo "$d"
}

abs_path() { # YOL TABAN
    case "$1" in
        /*) echo "$1" ;;
        *) echo "${2%/}/${1#./}" ;;
    esac
}

legacy_pick() { # ANAHTAR ÖNTANIMLI DOĞRULAYICI
    local v="${LEG[$1]:-}"
    if [ -n "$v" ] && "$3" "$v"; then
        echo "$v"
    else
        if [ -n "$v" ]; then echo "  [UYARI] Eski $1 değeri kullanılamadı ('$v'), öntanımlı kullanılıyor: $2" >&2; fi
        echo "$2"
    fi
}

# Eski kurulumu yeni düzene taşır (/etc/netio-logger, ayrı servis kullanıcısı,
# /usr/local/bin). Eski dosyalar yalnızca yeni sürüm sağlıklı başlarsa silinir.
migrate_legacy() {
    local wd d jar esc_old esc_new
    section "Eski kurulumdan geçiş"
    wd="${LEG_WORKDIR:-/}"
    SYSTEM_ID="$(legacy_pick SYSTEM_ID netio-01 valid_system_id)"
    LISTEN_PORT="$(legacy_pick LISTEN_PORT 2055 valid_port)"
    METRICS_PORT="$(legacy_pick METRICS_PORT 8081 valid_port)"
    WEB_PORT="$(legacy_pick WEB_PORT 8080 valid_port)"
    WEB_USER="$(legacy_pick WEB_USER admin valid_user)"
    WORKER_COUNT="$(legacy_pick WORKER_COUNT 1 valid_workers)"
    ALLOWED_EXPORTERS="$(legacy_pick ALLOWED_EXPORTERS "" valid_cidr_list)"
    ALLOWED_EXPORTERS="$(split_list "$ALLOWED_EXPORTERS" | tr ' ' ',')"
    LOG_DIR="$(abs_path "${LEG[LOG_DIR]:-./logs}" "$wd")"
    ARCHIVE_DIR="$(abs_path "${LEG[ARCHIVE_DIR]:-./archive}" "$wd")"
    valid_abs_path "$LOG_DIR" || die "Eski log dizini desteklenmiyor: $LOG_DIR"
    valid_abs_path "$ARCHIVE_DIR" || die "Eski arşiv dizini desteklenmiyor: $ARCHIVE_DIR"
    # Yeni özellikler, mevcut davranışı değiştirmeyecek şekilde kapalı başlar.
    LOG_IPV6=true
    RETENTION_DAYS=0
    METRICS_BIND=""
    SETUP_WEB_TLS=off
    SETUP_WEB_ALLOWED=""
    WEB_PASS_FILE="$PASS_FILE"
    WEB_TLS_CERT=""
    WEB_TLS_KEY=""
    GENERATED_PASS=""
    WEB_PASS_NEW="${LEG[WEB_PASS]:-}"
    if [ -z "$WEB_PASS_NEW" ]; then
        GENERATED_PASS="$(random_password)"
        WEB_PASS_NEW="$GENERATED_PASS"
    fi
    ok "Eski ayarlar okundu: sistem $SYSTEM_ID, udp/$LISTEN_PORT, web $WEB_PORT, dizin $INSTALL_DIR"

    ensure_user
    # Eski sürüm root olarak çalışıyordu; verileri servis kullanıcısına devret.
    install -d -m 0750 -o "$RUN_USER" -g "$RUN_USER" "$INSTALL_DIR"
    for d in "$LOG_DIR" "$ARCHIVE_DIR"; do
        if [ -d "$d" ]; then chown -R "$RUN_USER:$RUN_USER" "$d"; fi
    done
    if [ -f "$(tsa_file)" ]; then chown "$RUN_USER:$RUN_USER" "$(tsa_file)"; fi
    # Zamane JAR'ı servis kullanıcısının okuyamadığı bir yerdeyse kopyala.
    jar="$(tsa_current zamane_jar_path)"
    if [ "$(tsa_current provider)" = zamane ] && [ -n "$jar" ] && [ -f "$jar" ] &&
        ! runuser -u "$RUN_USER" -- test -r "$jar"; then
        install -d -m 0750 -o root -g "$RUN_USER" "$INSTALL_DIR/zamane"
        install -m 0640 -o root -g "$RUN_USER" "$jar" "$INSTALL_DIR/zamane/$(basename "$jar")"
        esc_old="$(printf '%s' "$jar" | sed 's/[][\.*^$/]/\\&/g')"
        esc_new="$(printf '%s' "$INSTALL_DIR/zamane/$(basename "$jar")" | sed 's/[\&/]/\\&/g')"
        sed -i "s/\"zamane_jar_path\": *\"$esc_old\"/\"zamane_jar_path\": \"$esc_new\"/" "$(tsa_file)"
        ok "Zamane JAR dosyası $INSTALL_DIR/zamane/ altına kopyalandı"
    fi
    ensure_dirs
    write_conf
    write_pass_file "$WEB_PASS_NEW"
}

# ======================================================================= komutlar
WAS_LEGACY=0

rollback() { # SEBEP
    warn "$1 Önceki duruma dönülüyor..."
    systemctl stop "$SERVICE" 2>/dev/null || true
    if [ -f "$BACKUP_DIR/unit" ]; then cp -p "$BACKUP_DIR/unit" "$UNIT"; fi
    if [ -f "$BACKUP_DIR/netio.logger" ]; then
        cp -p "$BACKUP_DIR/netio.logger" "$BIN"
    elif [ "$WAS_LEGACY" = 1 ]; then
        rm -f "$BIN"
    fi
    rm -rf "$CONF_DIR"
    if [ -d "$BACKUP_DIR/conf" ]; then cp -a "$BACKUP_DIR/conf" "$CONF_DIR"; fi
    if [ -f "$BACKUP_DIR/tsa_settings.json" ]; then cp -p "$BACKUP_DIR/tsa_settings.json" "$(tsa_file)"; fi
    local f
    for f in "$(panel_file)" "$(panel_pass_file)"; do
        if [ -f "$BACKUP_DIR/$(basename "$f")" ]; then cp -p "$BACKUP_DIR/$(basename "$f")" "$f"; else rm -f "$f"; fi
    done
    systemctl daemon-reload
    systemctl start "$SERVICE" 2>/dev/null || true
    sleep 3
    if systemctl is-active --quiet "$SERVICE"; then
        ok "Önceki sürüm yeniden çalışıyor."
    else
        warn "Önceki sürüm de başlamadı: journalctl -u $SERVICE -n 50"
    fi
    die "İşlem geri alındı. Yedek: $BACKUP_DIR"
}

load_install_dir() {
    INSTALL_DIR=""
    if [ -f "$UNIT" ]; then
        INSTALL_DIR="$(sed -n 's/^WorkingDirectory=//p' "$UNIT" | tail -n 1)"
    fi
    INSTALL_DIR="${INSTALL_DIR:-${OPT_INSTALL_DIR:-$DEFAULT_INSTALL_DIR}}"
}

load_installed() {
    local key
    load_install_dir
    for key in $CONF_KEYS; do
        printf -v "$key" '%s' "$(conf_get "$key")"
    done
    SETUP_WEB_TLS="${SETUP_WEB_TLS:-off}"
    LOG_DIR="${LOG_DIR:-$INSTALL_DIR/logs}"
    ARCHIVE_DIR="${ARCHIVE_DIR:-$INSTALL_DIR/archive}"
    RETENTION_DAYS="${RETENTION_DAYS:-0}"
    METRICS_PORT="${METRICS_PORT:-8081}"
    GENERATED_PASS=""
}

cmd_install() {
    local what
    if is_installed; then
        warn "netio.logger zaten kurulu."
        if ! interactive; then
            cmd_update
            return
        fi
        ask_choice what "Ne yapılsın?" update \
            "update:Güncelle (ayarlar korunur)" \
            "reconfigure:Ayarları değiştir" \
            "exit:Çık"
        case "$what" in
            update) cmd_update ;;
            reconfigure) cmd_reconfigure ;;
        esac
        return
    fi
    if ! interactive && [ "$OPT_YES" -eq 0 ]; then
        die "Terminal bulunamadı. Etkileşimsiz kurulum için --yes kullanın (bkz. $(self_cmd) help)."
    fi
    INSTALL_DIR="${OPT_INSTALL_DIR:-$DEFAULT_INSTALL_DIR}"
    valid_abs_path "$INSTALL_DIR" || die "Kurulum dizini geçersiz: $INSTALL_DIR. $HINT"

    section "Ön kontroller"
    preflight
    ensure_tools
    fetch_binary
    check_disk "$INSTALL_DIR"

    ask_all install
    section "Port kontrolü"
    check_ports
    confirm_settings

    section "Kurulum"
    ensure_user
    install -m 0755 -o root -g root "$NEW_BIN" "$BIN"
    ok "$BIN ($NEW_VERSION)"
    install_self
    setup_time

    apply_and_start
    if [ "$APPLY_OK" = 0 ]; then
        die "Kurulum tamamlanamadı. Sorunu giderip 'sudo $SETUP_CMD reconfigure' çalıştırın."
    fi
    section "Güvenlik duvarı"
    apply_firewall
    finish_backup
    print_summary "KURULUM TAMAMLANDI"
}

cmd_update() {
    local old_bin old_version
    is_installed || die "Kurulum bulunamadı. Kurmak için: $(self_cmd) install"
    section "Güncelleme"
    preflight
    ensure_tools

    if is_legacy; then
        WAS_LEGACY=1
        read_legacy
        old_bin="$LEG_BIN"
        INSTALL_DIR="$(legacy_install_dir)"
        info "Eski düzende bir kurulum bulundu ($old_bin); yeni düzene taşınacak."
    else
        load_installed
        old_bin="$BIN"
        # Eski sürümler -version bilmeyebilir; yalnızca yeni düzende sorulur.
        old_version="$(timeout 10 "$old_bin" -version 2>/dev/null | awk 'NR==1{print $2}' || true)"
    fi
    fetch_binary
    info "Kurulu sürüm: ${old_version:-eski sürüm}, yeni sürüm: $NEW_VERSION"
    if [ "$WAS_LEGACY" = 0 ] && [ -z "$OPT_BINARY" ] && [ "${old_version:-}" = "$NEW_VERSION" ]; then
        if ! interactive || ! ask_yn "Zaten en güncel sürüm. Yine de yeniden kurulsun mu?" h; then
            ok "Zaten güncel ($NEW_VERSION)"
            install_self
            return
        fi
    fi

    backup_current
    if [ "$WAS_LEGACY" = 1 ] && [ -n "$old_bin" ] && [ -f "$old_bin" ]; then
        cp -p "$old_bin" "$BACKUP_DIR/legacy-netio.logger"
    fi

    IN_TRANSACTION=1
    info "Servis durduruluyor (birkaç saniye boyunca gelen akışlar kaydedilemez)..."
    systemctl stop "$SERVICE" || true
    if [ "$WAS_LEGACY" = 1 ]; then
        migrate_legacy
    fi
    install -m 0755 -o root -g root "$NEW_BIN" "$BIN"
    write_unit

    section "Doğrulama"
    if ! check_config "$BIN"; then
        IN_TRANSACTION=0
        rollback "Yapılandırma yeni sürümle doğrulanamadı."
    fi
    systemctl enable --quiet "$SERVICE"
    systemctl start "$SERVICE"
    if ! wait_healthy; then
        IN_TRANSACTION=0
        show_journal
        rollback "Yeni sürüm sağlıklı başlamadı."
    fi
    ok "$SERVICE $NEW_VERSION çalışıyor"
    IN_TRANSACTION=0
    install_self

    if [ "$WAS_LEGACY" = 1 ]; then
        # Düz metin şifre içeren eski dosyayı ve eski programı kaldır (yedekte duruyor).
        rm -f "$LEGACY_ENV" "$INSTALL_DIR/license_cache.json"
        if [ -n "$old_bin" ] && [ "$old_bin" != "$BIN" ] && [ -f "$old_bin" ]; then
            rm -f "$old_bin" "$old_bin.bak"
        fi
        ok "Eski kurulum dosyaları temizlendi (yedek: $BACKUP_DIR)"
        if [ -n "$GENERATED_PASS" ]; then
            warn "Eski kurulumda web şifresi bulunamadı; yeni bir şifre oluşturuldu."
        fi
        info "HTTPS ve arşiv saklama süresi kapalı başlar. Açmak için: sudo $SETUP_CMD reconfigure"
        print_summary "GÜNCELLEME VE GEÇİŞ TAMAMLANDI"
    else
        echo ""
        echo "${GREEN}  GÜNCELLEME TAMAMLANDI: ${old_version:-?} -> $NEW_VERSION${NC}"
        echo ""
    fi
}

cmd_reconfigure() {
    is_installed || die "Kurulum bulunamadı. Kurmak için: $(self_cmd) install"
    if is_legacy; then
        die "Bu kurulum eski düzende. Önce güncelleyin: $(self_cmd) update"
    fi
    interactive || [ "$OPT_YES" -eq 1 ] || die "Terminal bulunamadı. Etkileşimsiz kullanım için --yes ekleyin."
    section "Ön kontroller"
    preflight
    ensure_tools
    load_install_dir
    PANEL_SMTP_PASS=""
    if [ -s "$(panel_pass_file)" ]; then PANEL_SMTP_PASS="$(head -n 1 "$(panel_pass_file)" | tr -d '\r')"; fi
    if [ -n "$(panel_keys)" ]; then
        info "Web arayüzünde değiştirilen ayarlar varsayılan olarak sunulur ve $CONF dosyasına taşınır: $(panel_keys)"
    fi
    ask_all reconfigure
    section "Port kontrolü"
    check_ports
    confirm_settings
    backup_current
    IN_TRANSACTION=1
    apply_and_start
    IN_TRANSACTION=0
    if [ "$APPLY_OK" = 0 ]; then
        rollback "Yeni ayarlar uygulanamadı."
    fi
    install_self
    section "Güvenlik duvarı"
    apply_firewall
    finish_backup
    print_summary "AYARLAR GÜNCELLENDİ"
}

cmd_status() {
    local state since health pending last_zip
    is_installed || die "netio.logger kurulu değil."
    if is_legacy; then
        warn "Eski düzende bir kurulum. Güncellemek için: $(self_cmd) update"
    else
        load_installed
    fi
    section "Servis"
    state="$(systemctl is-active "$SERVICE" 2>/dev/null || true)"
    since="$(systemctl show -p ActiveEnterTimestamp --value "$SERVICE" 2>/dev/null || true)"
    if [ "$state" = active ]; then ok "$SERVICE: aktif (başlangıç: ${since:-?})"; else warn "$SERVICE: ${state:-bilinmiyor}"; fi
    if [ -x "$BIN" ]; then ok "Sürüm: $(timeout 10 "$BIN" -version 2>/dev/null | awk 'NR==1{print $2}')"; fi
    if [ ! -f "$CONF" ]; then
        echo ""
        return
    fi
    health="$(curl -sS --max-time 3 "$(health_url)" 2>/dev/null || true)"
    if [[ "$health" == *'"status":"UP"'* ]]; then
        ok "Sağlık: UP, çalışma süresi $(sed -n 's/.*"uptime":"\([^"]*\)".*/\1/p' <<<"$health")"
    elif [[ "$health" == *'"status":"STARTING"'* ]]; then
        warn "Sağlık: hazırlanıyor, bekleyen saatlik dosyalar denetleniyor ($(sed -n 's/.*"done":\([0-9]*\).*/\1/p' <<<"$health")/$(sed -n 's/.*"total":\([0-9]*\).*/\1/p' <<<"$health")); bu sırada akışlar kaydedilemez"
    else
        warn "Sağlık kontrolüne yanıt yok: $(health_url)"
    fi
    ok "Zaman damgası: $(tsa_current provider | sed 's/^$/freetsa/')"

    section "Dosyalar"
    if [ -d "$LOG_DIR" ]; then
        pending="$(find "$LOG_DIR" -path "$LOG_DIR/dhcp" -prune -o -name '[0-9][0-9].log' -type f -print 2>/dev/null | wc -l)"
        # Biri o an yazılan saattir.
        if [ "$pending" -gt 0 ]; then pending=$((pending - 1)); fi
        if [ "$pending" -gt 2 ]; then
            warn "İmzalanmayı/arşivlenmeyi bekleyen saatlik dosya: $pending (TSA erişimini kontrol edin)"
        else
            ok "İmzalanmayı/arşivlenmeyi bekleyen saatlik dosya: $pending"
        fi
    fi
    if [ -d "$ARCHIVE_DIR" ]; then
        last_zip="$(find "$ARCHIVE_DIR" -name '*.zip' -type f -printf '%T@ %p\n' 2>/dev/null | sort -n | tail -n 1 | cut -d' ' -f2-)"
        ok "Son arşiv: ${last_zip:-henüz yok}"
        ok "Arşiv sayısı: $(find "$ARCHIVE_DIR" -name '*.zip' -type f 2>/dev/null | wc -l)"
    fi
    if [ "${RETENTION_DAYS:-0}" -gt 0 ]; then ok "Saklama süresi: $RETENTION_DAYS gün"; else warn "Saklama süresi: süresiz"; fi
    if [ "${SYSLOG_PORT:-0}" -gt 0 ]; then ok "DHCP syslog: ${SYSLOG_PORT}/udp+tcp, izinli: ${SYSLOG_ALLOWED:-herkes}"; fi
    if [ -n "${BACKUP_TARGET:-}" ]; then ok "Yedek hedefi: $BACKUP_TARGET"; fi
    ok "Bildirimler: $(alert_summary)"
    if [ -n "$(panel_keys)" ] || [ -f "$(panel_pass_file)" ]; then
        info "Web arayüzünde değiştirilen ayarlar (config.env'dekilerin yerine geçer): $(panel_keys)$(if [ -f "$(panel_pass_file)" ]; then echo SMTP_PASS; fi)"
    fi

    section "Disk"
    du -sh "$LOG_DIR" "$ARCHIVE_DIR" 2>/dev/null | sed 's/^/      /' || true
    df -h "$ARCHIVE_DIR" 2>/dev/null | sed 's/^/      /' || true

    section "Son uyarı ve hatalar"
    journalctl -u "$SERVICE" -n 2000 --no-pager -o cat 2>/dev/null |
        grep -iE 'warning|error|fail|panic' | tail -n 5 | sed 's/^/      /' || true
    if [ -s "$FW_RECORD" ]; then
        section "Güvenlik duvarı kuralları"
        cut -d'|' -f2- "$FW_RECORD" | sed 's/^/      /'
    fi
    echo ""
}

cmd_uninstall() {
    local answer
    is_installed || [ -d "$CONF_DIR" ] || [ -f "$BIN" ] || die "netio.logger kurulu değil."
    LEG_BIN=""
    if is_legacy; then
        read_legacy
        INSTALL_DIR="$(legacy_install_dir)"
        LOG_DIR="$(abs_path "${LEG[LOG_DIR]:-./logs}" "${LEG_WORKDIR:-/}")"
        ARCHIVE_DIR="$(abs_path "${LEG[ARCHIVE_DIR]:-./archive}" "${LEG_WORKDIR:-/}")"
    else
        load_installed
    fi
    if ! interactive && [ "$OPT_YES" -eq 0 ]; then
        die "Onay için terminal yok. Kaldırmak için --yes ekleyin."
    fi
    section "Kaldırma"
    if [ "$OPT_PURGE" -eq 1 ]; then
        warn "--purge: loglar ($LOG_DIR), arşivler ($ARCHIVE_DIR), denetim kaydı, web kullanıcıları, ayarlar ve '$RUN_USER' kullanıcısı SİLİNECEK."
        warn "5651 kapsamındaki kayıtları yasal saklama süresi dolmadan silmek yükümlülük ihlali olabilir."
        if interactive; then
            read -r -p "  Onaylamak için büyük harflerle SIL yazın: " answer <"$TTY" || answer=""
            [ "$answer" = "SIL" ] || die "İptal edildi."
        fi
    else
        info "Program ve servis kaldırılacak; loglar, arşivler ve ayarlar korunacak."
        ask_yn "Devam edilsin mi?" e || die "İptal edildi."
    fi

    systemctl disable --now "$SERVICE" >/dev/null 2>&1 || true
    rm -f "$UNIT"
    systemctl daemon-reload
    ok "Servis kaldırıldı"
    fw_remove_recorded
    ok "Kayıtlı güvenlik duvarı kuralları kaldırıldı"
    rm -f "$BIN" "$LE_HOOK"
    if [ -n "$LEG_BIN" ] && [ "$LEG_BIN" != "$BIN" ]; then rm -f "$LEG_BIN"; fi
    ok "Program kaldırıldı"

    if [ "$OPT_PURGE" -eq 1 ]; then
        rm -rf "$CONF_DIR" "$LOG_DIR" "$ARCHIVE_DIR" "$LEGACY_ENV" "$SETUP_CMD"
        rm -rf "${INSTALL_DIR:?}/zamane" "${INSTALL_DIR:?}/tsa_settings.json" "${INSTALL_DIR:?}/license_cache.json" \
            "${INSTALL_DIR:?}/tsa_usage.json" "${INSTALL_DIR:?}/users.json" "${INSTALL_DIR:?}/audit" \
            "${INSTALL_DIR:?}/backup_known_hosts" "${INSTALL_DIR:?}/backup_ed25519" "${INSTALL_DIR:?}/backup_ed25519.pub" \
            "${INSTALL_DIR:?}/panel_settings.env" "${INSTALL_DIR:?}/panel_smtp_pass"
        rmdir "$INSTALL_DIR" 2>/dev/null || warn "$INSTALL_DIR boş değil; kalan dosyalar silinmedi."
        if id "$RUN_USER" >/dev/null 2>&1; then userdel "$RUN_USER" 2>/dev/null || true; fi
        ok "Veriler, ayarlar ve kullanıcı silindi"
    else
        echo ""
        info "Korunanlar: $CONF_DIR, $LOG_DIR, $ARCHIVE_DIR"
        info "Tümünü silmek için: $(self_cmd) uninstall --purge"
    fi
    echo ""
    echo "${GREEN}  KALDIRMA TAMAMLANDI${NC}"
    echo ""
}

# ======================================================================= ana
if [ -z "$COMMAND" ]; then
    if is_installed; then COMMAND="update"; else COMMAND="install"; fi
fi
if [ "$COMMAND" = help ]; then
    usage
    exit 0
fi
[ "$(id -u)" -eq 0 ] || die "Bu script root olarak çalıştırılmalı: $(self_cmd) $COMMAND"
if [ "$COMMAND" != status ]; then banner; fi
"cmd_$COMMAND"
