set -e
: "${CLAVE_FIRMA:?Definir CLAVE_FIRMA con la contraseña de firma.keystore}"; export CLAVE_FIRMA
J=/usr/lib/android-sdk/platforms/android-23/android.jar
rm -rf out; mkdir -p out/cls
javac -nowarn --release 8 -encoding utf-8 -cp $J -d out/cls src/*.java
dalvik-exchange --dex --min-sdk-version=26 --output=out/classes.dex out/cls
aapt package -f -M AndroidManifest.xml -S res -A assets -I $J -F out/u.apk --min-sdk-version 26 --target-sdk-version 34 --version-code 10 --version-name 10.0
(cd out && aapt add u.apk classes.dex >/dev/null)
zipalign -f 4 out/u.apk out/a.apk
apksigner sign --ks firma.keystore --ks-pass env:CLAVE_FIRMA --out out/ControlPC.apk out/a.apk
apksigner verify --min-sdk-version 26 out/ControlPC.apk
