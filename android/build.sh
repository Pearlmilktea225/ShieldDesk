set -e
J=/usr/lib/android-sdk/platforms/android-23/android.jar
rm -rf out && mkdir -p out/gen out/cls
aapt package -f -m -J out/gen -M AndroidManifest.xml -S res -I $J -F out/a.apk
javac -encoding UTF-8 -Xlint:-options -source 8 -target 8 -bootclasspath $J -d out/cls $(find src out/gen -name '*.java')
dalvik-exchange --dex --min-sdk-version=26 --output=out/classes.dex out/cls
(cd out && aapt add -k a.apk classes.dex >/dev/null)
zipalign -f 4 out/a.apk out/b.apk
[ -f key.jks ] || keytool -genkeypair -keystore key.jks -storepass shielddesk -alias k -keyalg RSA -keysize 3072 -validity 9125 -dname CN=ShieldDesk
apksigner sign --ks key.jks --ks-pass pass:shielddesk --min-sdk-version 26 --out ShieldDesk.apk out/b.apk
apksigner verify -v --min-sdk-version 26 ShieldDesk.apk | head -5
