#!/bin/bash
# Renews the signature and installs Vigil on the connected iPhone. Run it in Terminal or double-click it in Finder.
# With a free Apple ID a signature lasts 7 days, and Xcode keeps using the old one until it expires;
# this sets the old profiles aside so every run gets the full period. App data on the phone is kept.
# Personal values (bundle ID, team) are read from Config/Local.xcconfig through the build settings.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

CACHE="$HOME/Library/Caches/VigilInstall"
DERIVED="$CACHE/DerivedData"
LOG="$CACHE/build.log"
PROFILES="$HOME/Library/Developer/Xcode/UserData/Provisioning Profiles"
TMP="$(mktemp -d)"
ASIDE="$TMP/profiles"
mkdir -p "$CACHE" "$ASIDE"
BUILT=0

cleanup() {
    # A failed build must not leave Xcode without the profiles it had.
    if [ "$BUILT" = 0 ]; then
        for f in "$ASIDE"/*.mobileprovision; do [ -f "$f" ] && mv -n "$f" "$PROFILES/"; done
    fi
    rm -rf "$TMP"
}
trap cleanup EXIT

fail() { echo; echo "HATA: $1" >&2; exit 1; }
profile_value() { security cms -D -i "$1" 2>/dev/null | plutil -extract "$2" raw -o - - 2>/dev/null; }

echo "1/4 iPhone aranıyor..."
xcrun devicectl list devices --json-output "$TMP/devices.json" >/dev/null 2>&1 || fail "Cihaz listesi alınamadı. Xcode kurulu mu?"
DEVICE=""
n="$(plutil -extract result.devices raw -o - "$TMP/devices.json" 2>/dev/null || echo 0)"
for ((i = 0; i < n; i++)); do
    get() { plutil -extract "result.devices.$i.$1" raw -o - "$TMP/devices.json" 2>/dev/null; }
    [ "$(get hardwareProperties.reality)" = physical ] || continue
    [ "$(get hardwareProperties.deviceType)" = iPhone ] || continue
    [ "$(get connectionProperties.pairingState)" = paired ] || continue
    id="$(get hardwareProperties.udid)"
    # A paired phone that is away is listed too; this call only succeeds when it can be reached.
    if xcrun devicectl device info details --device "$id" --timeout 20 >/dev/null 2>&1; then DEVICE="$id"; break; fi
done
[ -n "$DEVICE" ] || fail "Bağlı iPhone bulunamadı. Telefonu kabloyla bağla (ya da aynı Wi-Fi'ye al), kilidini aç ve yeniden dene."

BUNDLE_ID="$(xcodebuild -project Vigil.xcodeproj -target Vigil -showBuildSettings 2>/dev/null | awk '$1 == "PRODUCT_BUNDLE_IDENTIFIER" {print $3; exit}')"
[ -n "$BUNDLE_ID" ] || fail "Paket kimliği okunamadı. Config/Local.xcconfig dosyasını kontrol et."

echo "2/4 İmza yenileniyor ve uygulama derleniyor (birkaç dakika sürebilir)..."
for f in "$PROFILES"/*.mobileprovision; do
    [ -f "$f" ] || continue
    app="$(profile_value "$f" Entitlements.application-identifier)"
    case "${app#*.}" in
        "$BUNDLE_ID" | "$BUNDLE_ID".*) mv "$f" "$ASIDE/" ;;
    esac
done
xcodebuild build -project Vigil.xcodeproj -scheme Vigil -destination "id=$DEVICE" \
    -derivedDataPath "$DERIVED" -allowProvisioningUpdates >"$LOG" 2>&1 || {
    grep -E "error:" "$LOG" | sort -u | head -5 >&2
    fail "Derleme başarısız. İnternet bağlantısını ve Xcode > Settings > Accounts altındaki Apple hesabını kontrol et. Ayrıntılar: $LOG"
}
BUILT=1
APP="$DERIVED/Build/Products/Debug-iphoneos/Vigil.app"

echo "3/4 Telefona yükleniyor..."
xcrun devicectl device install app --device "$DEVICE" "$APP" >"$TMP/install.log" 2>&1 || {
    tail -5 "$TMP/install.log" >&2
    fail "Yükleme başarısız. Telefonun kilidini açıp yeniden dene."
}

echo "4/4 Uygulama açılıyor..."
xcrun devicectl device process launch --terminate-existing --device "$DEVICE" "$BUNDLE_ID" >/dev/null 2>&1 ||
    echo "   Yüklendi ama açılamadı (telefon kilitli olabilir); elle açabilirsin."

# The app and its widget are signed separately; the earlier date counts.
EXPIRES="$(find "$APP" -name embedded.mobileprovision | while read -r f; do profile_value "$f" ExpirationDate; done | sort | head -1)"
echo
if SECS="$(date -juf %Y-%m-%dT%H:%M:%SZ "$EXPIRES" +%s 2>/dev/null)"; then
    echo "Tamam. İmza $(date -r "$SECS" "+%d.%m.%Y %H:%M") tarihine kadar geçerli."
else
    echo "Tamam. İmzanın bitiş tarihi okunamadı."
fi
