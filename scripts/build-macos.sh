#!/bin/bash
# Сборка System Kill Switch.app (arm64 + x86_64) и релизных архивов macOS:
#   dist/System-Kill-Switch-macos.dmg — образ: System Kill Switch.app и ярлык «Программы»;
#   dist/System-Kill-Switch-macos.zip — тот же .app архивом.
#
# bash scripts/build-macos.sh [ВЕРСИЯ]
set -euo pipefail
cd "$(dirname "$0")/.."

VER=${1:-1.0.0}
VER=${VER#v}
source scripts/license-flags.sh
APP="build/System Kill Switch.app"
rm -rf "$APP" build/dmg build/dmg-bg*.png dist/System-Kill-Switch-macos.dmg dist/System-Kill-Switch-macos.zip
mkdir -p build dist "$APP/Contents/MacOS" "$APP/Contents/Resources"

EXTRA_CORE_FLAGS="${SKS_LDFLAGS:-}"
for arch in arm64 amd64; do
  CGO_ENABLED=0 GOOS=darwin GOARCH=$arch go build -trimpath -ldflags="-s -w $core_flags $EXTRA_CORE_FLAGS" -o build/systemkillswitch-$arch .
  (cd gui && CGO_ENABLED=1 GOOS=darwin GOARCH=$arch go build -trimpath -ldflags="-s -w $license_flags" -o ../build/app-$arch .)
done
lipo -create -output "$APP/Contents/MacOS/systemkillswitch-app" build/app-arm64 build/app-amd64
lipo -create -output "$APP/Contents/MacOS/systemkillswitch" build/systemkillswitch-arm64 build/systemkillswitch-amd64

ICONSET=build/icon.iconset
rm -rf "$ICONSET" && mkdir "$ICONSET"
for s in 16 32 128 256 512; do
  sips -z $s $s gui/Icon.png --out "$ICONSET/icon_${s}x${s}.png" >/dev/null
  sips -z $((s*2)) $((s*2)) gui/Icon.png --out "$ICONSET/icon_${s}x${s}@2x.png" >/dev/null
done
iconutil -c icns "$ICONSET" -o "$APP/Contents/Resources/icon.icns"

cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleName</key><string>System Kill Switch</string>
  <key>CFBundleDisplayName</key><string>System Kill Switch</string>
  <key>CFBundleIdentifier</key><string>io.github.systemkillswitch</string>
  <key>CFBundleExecutable</key><string>systemkillswitch-app</string>
  <key>CFBundleIconFile</key><string>icon</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$VER</string>
  <key>CFBundleVersion</key><string>$VER</string>
  <key>LSMinimumSystemVersion</key><string>11.0</string>
  <key>NSHighResolutionCapable</key><true/>
</dict></plist>
PLIST
plutil -lint "$APP/Contents/Info.plist" >/dev/null

# Подпись: сначала вложенное ядро, затем сам .app.
if [ -n "${MACOS_SIGN_IDENTITY:-}" ]; then
  for f in "$APP/Contents/MacOS/systemkillswitch" "$APP"; do
    codesign --force --options runtime --timestamp -s "$MACOS_SIGN_IDENTITY" "$f"
  done
else
  echo "MACOS_SIGN_IDENTITY не задан — ad-hoc подпись (без Developer ID)"
  codesign --force --deep -s - "$APP"
fi
codesign --verify --deep --strict "$APP"

ditto -c -k --keepParent "$APP" dist/System-Kill-Switch-macos.zip

# Образ DMG: System Kill Switch.app + ярлык на /Applications.
STAGE=build/dmg
mkdir -p "$STAGE/.background"
ditto "$APP" "$STAGE/System Kill Switch.app"
ln -s /Applications "$STAGE/Applications"
go run ./scripts/dmgbg build/dmg-bg.png 1
go run ./scripts/dmgbg build/dmg-bg@2x.png 2
tiffutil -cathidpicheck build/dmg-bg.png build/dmg-bg@2x.png -out "$STAGE/.background/background.tiff" >/dev/null
RW=build/sks-rw.dmg
rm -f "$RW"
SIZE=$(( $(du -sm "$STAGE" | cut -f1) + 20 ))
VOL="System Kill Switch"
hdiutil create -quiet -volname "$VOL" -srcfolder "$STAGE" -fs HFS+ -format UDRW -size ${SIZE}m -ov "$RW"
if [ "${DMG_LAYOUT:-0}" = 1 ]; then
  [ -e "/Volumes/$VOL" ] && { echo "уже подключён том /Volumes/$VOL — отключите его" >&2; exit 1; }
  DEV=$(hdiutil attach -readwrite -noverify -noautoopen -mountpoint "/Volumes/$VOL" "$RW" | awk '/Apple_HFS/{print $1}')
  osascript <<'OSA'
tell application "Finder"
  tell disk "System Kill Switch"
    open
    set current view of container window to icon view
    set toolbar visible of container window to false
    set statusbar visible of container window to false
    set the bounds of container window to {200, 120, 740, 528}
    set opts to the icon view options of container window
    set arrangement of opts to not arranged
    set icon size of opts to 112
    set text size of opts to 13
    set background picture of opts to file ".background:background.tiff"
    set position of item "System Kill Switch.app" of container window to {140, 170}
    set position of item "Applications" of container window to {400, 170}
    close
    open
    update without registering applications
    delay 2
    close
  end tell
end tell
OSA
  for _ in $(seq 1 20); do [ -s "/Volumes/$VOL/.DS_Store" ] && break; sleep 0.5; done
  [ -s "/Volumes/$VOL/.DS_Store" ] || { hdiutil detach -quiet "$DEV"; echo "Finder не сохранил раскладку окна" >&2; exit 1; }
  rm -rf "/Volumes/$VOL/.fseventsd"
  sync
  hdiutil detach -quiet "$DEV"
fi
hdiutil convert -quiet "$RW" -format UDZO -imagekey zlib-level=9 -o dist/System-Kill-Switch-macos.dmg
rm -f "$RW"
[ -n "${MACOS_SIGN_IDENTITY:-}" ] && codesign --force --timestamp -s "$MACOS_SIGN_IDENTITY" dist/System-Kill-Switch-macos.dmg

notary=()
if [ -n "${MACOS_NOTARY_PROFILE:-}" ]; then
  notary=(--keychain-profile "$MACOS_NOTARY_PROFILE")
elif [ -n "${MACOS_NOTARY_KEY:-}" ]; then
  notary=(--key "$MACOS_NOTARY_KEY" --key-id "$MACOS_NOTARY_KEY_ID" --issuer "$MACOS_NOTARY_ISSUER")
fi
if [ ${#notary[@]} -gt 0 ]; then
  [ -n "${MACOS_SIGN_IDENTITY:-}" ] || { echo "нотаризация требует MACOS_SIGN_IDENTITY" >&2; exit 1; }
  xcrun notarytool submit dist/System-Kill-Switch-macos.dmg "${notary[@]}" --wait
  xcrun stapler staple dist/System-Kill-Switch-macos.dmg
  spctl -a -t open --context context:primary-signature -v dist/System-Kill-Switch-macos.dmg
fi

hdiutil verify -quiet dist/System-Kill-Switch-macos.dmg
ls -l dist/System-Kill-Switch-macos.dmg dist/System-Kill-Switch-macos.zip
