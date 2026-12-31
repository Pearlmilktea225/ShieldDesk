set -euo pipefail
cd "$(dirname "$0")/.."
keys="${1:?用法：bash tools/release.sh 金鑰資料夾}"
version="$(sed -n 's/^const version = "\(.*\)"$/\1/p' windows/main.go)"
android="$(sed -n 's/.*versionName="\([^"]*\)".*/\1/p' android/AndroidManifest.xml)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
(cd windows
x86_64-w64-mingw32-windres app.rc -O coff -o app_windows_amd64.syso
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -buildvcs=false -trimpath -ldflags "-s -w -H windowsgui" -o "$work/plain.exe" .)
osslsigncode sign -certs release/signer.pem -key "$keys/codesign.key" -h sha256 -n "ShieldDesk $version" -i https://github.com/Pearlmilktea225/ShieldDesk -in "$work/plain.exe" -out "$work/ShieldDesk.exe"
osslsigncode extract-signature -in "$work/ShieldDesk.exe" -out "$work/signature.p7"
osslsigncode attach-signature -sigin "$work/signature.p7" -CAfile release/signer.pem -in "$work/plain.exe" -out "$work/again.exe"
cmp "$work/ShieldDesk.exe" "$work/again.exe"
mv "$work/signature.p7" release/ShieldDesk.p7
mv "$work/ShieldDesk.exe" ShieldDesk.exe
(cd tools/sign && go build -o "$work/sign" .)
"$work/sign" -key "$keys/shielddesk-update.key" -exe ShieldDesk.exe -version "$version" -android "$android" -out release/update.json
openssl smime -sign -nodetach -binary -outform der -md sha256 -signer release/signer.pem -inkey "$keys/codesign.key" -in apple/*.mobileconfig -out release/ShieldDesk-DNS.mobileconfig
cp -r android "$work/android"
cp "$keys/android-old.jks" "$work/android/key.jks"
(cd "$work/android" && bash build.sh)
apksigner sign --min-sdk-version 26 --lineage "$keys/android.lineage" --ks "$keys/android-old.jks" --ks-pass pass:shielddesk --next-signer --ks "$keys/android.jks" --ks-pass "file:$keys/android.pass" --out release/ShieldDesk.apk "$work/android/out/b.apk"
rm -f release/ShieldDesk.apk.idsig
apksigner verify --min-sdk-version 28 --print-certs release/ShieldDesk.apk
