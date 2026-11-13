#!/bin/sh
# Downloads the signed WinDivert 2.2.2 x64 driver and DLL into dist/windows/,
# where they must sit next to netgate.exe. Safe to run repeatedly.
set -eu

VERSION=2.2.2
NAME="WinDivert-$VERSION-A"
URL="https://github.com/basil00/WinDivert/releases/download/v$VERSION/$NAME.zip"
ZIP_SHA256=63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15
DLL_SHA256=c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2
SYS_SHA256=8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2

root=$(cd "$(dirname "$0")/.." && pwd)
dest="$root/dist/windows"

sha256() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | cut -d ' ' -f 1
	elif command -v shasum >/dev/null 2>&1; then
		shasum -a 256 "$1" | cut -d ' ' -f 1
	else
		openssl dgst -sha256 -r "$1" | cut -d ' ' -f 1
	fi
}

# verified FILE SHA256: FILE exists and has that hash.
verified() { [ -f "$1" ] && [ "$(sha256 "$1")" = "$2" ]; }

if verified "$dest/WinDivert.dll" "$DLL_SHA256" && verified "$dest/WinDivert64.sys" "$SYS_SHA256"; then
	echo "WinDivert $VERSION already in $dest"
	exit 0
fi

command -v unzip >/dev/null 2>&1 || { echo "unzip is required" >&2; exit 1; }

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
trap 'exit 1' HUP INT TERM

echo "downloading $URL"
if command -v curl >/dev/null 2>&1; then
	curl -fsSL --retry 3 -o "$tmp/$NAME.zip" "$URL"
else
	wget -q -O "$tmp/$NAME.zip" "$URL"
fi

got=$(sha256 "$tmp/$NAME.zip")
if [ "$got" != "$ZIP_SHA256" ]; then
	echo "SHA-256 mismatch for $NAME.zip: got $got, want $ZIP_SHA256" >&2
	exit 1
fi

unzip -q -o "$tmp/$NAME.zip" "$NAME/x64/WinDivert.dll" "$NAME/x64/WinDivert64.sys" "$NAME/LICENSE" -d "$tmp"
verified "$tmp/$NAME/x64/WinDivert.dll" "$DLL_SHA256" || { echo "WinDivert.dll hash mismatch" >&2; exit 1; }
verified "$tmp/$NAME/x64/WinDivert64.sys" "$SYS_SHA256" || { echo "WinDivert64.sys hash mismatch" >&2; exit 1; }

mkdir -p "$dest"
cp "$tmp/$NAME/x64/WinDivert.dll" "$tmp/$NAME/x64/WinDivert64.sys" "$dest/"
# WinDivert is LGPLv3/GPLv2: ship its license with the binaries.
cp "$tmp/$NAME/LICENSE" "$dest/WinDivert-LICENSE.txt"
echo "WinDivert $VERSION (x64) installed in $dest"
