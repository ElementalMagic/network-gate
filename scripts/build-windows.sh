#!/bin/sh
# Builds dist/windows/ for Windows x64:
#   netgate-app.exe  — double-click / desktop shortcut: installs the service once (UAC), opens the web UI,
#                      shows the state icon in the notification area (also at every logon)
#   netgate.exe      — the same program for the command line
#   WinDivert.dll, WinDivert64.sys — the packet driver (fetched and verified)
set -eu
cd "$(dirname "$0")/.."
sh scripts/fetch-windivert.sh
GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-H=windowsgui" -o dist/windows/netgate-app.exe ./cmd/netgate
GOOS=windows GOARCH=amd64 go build -trimpath -o dist/windows/netgate.exe ./cmd/netgate
echo "built dist/windows: copy the folder to the PC and double-click netgate-app.exe"
