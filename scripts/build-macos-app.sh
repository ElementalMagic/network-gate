#!/bin/sh
# Builds dist/macos/Netgate.app — the one-click launcher for macOS.
#   scripts/build-macos-app.sh            build
#   scripts/build-macos-app.sh --install  build and copy to /Applications
# First click asks for the administrator password once (installs the
# netgate service); every click opens the web UI.
set -eu
cd "$(dirname "$0")/.."
VERSION=$(sed -n 's/^const version = "\(.*\)"/\1/p' cmd/netgate/daemon.go)
APP=dist/macos/Netgate.app
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
CGO_ENABLED=1 GOOS=darwin GOARCH=arm64 go build -trimpath -o "$TMP/netgate-arm64" ./cmd/netgate
CGO_ENABLED=1 GOOS=darwin GOARCH=amd64 go build -trimpath -o "$TMP/netgate-amd64" ./cmd/netgate
lipo -create -output "$APP/Contents/MacOS/netgate" "$TMP/netgate-arm64" "$TMP/netgate-amd64"

go run ./scripts/icon "$TMP/icon.png"
mkdir "$TMP/AppIcon.iconset"
for s in 16 32 128 256 512; do
	sips -z $s $s "$TMP/icon.png" --out "$TMP/AppIcon.iconset/icon_${s}x${s}.png" >/dev/null
	d=$((s * 2))
	sips -z $d $d "$TMP/icon.png" --out "$TMP/AppIcon.iconset/icon_${s}x${s}@2x.png" >/dev/null
done
iconutil -c icns -o "$APP/Contents/Resources/AppIcon.icns" "$TMP/AppIcon.iconset"

cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleExecutable</key><string>netgate</string>
	<key>CFBundleIdentifier</key><string>com.netgate.app</string>
	<key>CFBundleName</key><string>netgate</string>
	<key>CFBundleDisplayName</key><string>netgate</string>
	<key>CFBundleIconFile</key><string>AppIcon</string>
	<key>CFBundlePackageType</key><string>APPL</string>
	<key>CFBundleShortVersionString</key><string>$VERSION</string>
	<key>CFBundleVersion</key><string>$VERSION</string>
	<key>LSMinimumSystemVersion</key><string>12.0</string>
	<key>LSUIElement</key><true/>
</dict>
</plist>
PLIST
codesign --force --deep --sign - "$APP" >/dev/null 2>&1 || true
echo "built $APP ($VERSION)"

if [ "${1:-}" = "--install" ]; then
	rm -rf /Applications/Netgate.app
	cp -R "$APP" /Applications/
	echo "installed /Applications/Netgate.app — open it from Launchpad or drag it to the Dock"
fi
