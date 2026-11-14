#!/bin/sh
# Diagnoses the macOS redirect of rules limited to apps (pf route-to lo0 +
# rdr to netgate's relay). Run from the repo root:
#   go build -o netgate ./cmd/netgate && sudo scripts/redirect-diag.sh
# Stops the netgate service for ~40 s (started again at the end), runs
# netgate with one rule "curl only from AQ" and records what pf and the
# loopback interface do with curl's connections. Send the whole output.
set -u
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
[ -x ./netgate ] || { echo "build first: go build -o netgate ./cmd/netgate"; exit 1; }
USER_NAME=${SUDO_USER:-nobody}
DIR=$(mktemp -d /tmp/netgate-diag.XXXXXX)
ANCHOR=com.apple/netgate
SERVICE=/Library/LaunchDaemons/com.netgate.daemon.plist
restart_service=0
if launchctl print system/com.netgate.daemon >/dev/null 2>&1; then
	launchctl bootout system/com.netgate.daemon 2>/dev/null
	restart_service=1
	sleep 3
fi
PID=
TD=
finish() {
	[ -n "$TD" ] && kill "$TD" 2>/dev/null
	[ -n "$PID" ] && { kill -INT "$PID" 2>/dev/null; wait "$PID" 2>/dev/null; }
	pfctl -a "$ANCHOR" -F all >/dev/null 2>&1
	[ $restart_service = 1 ] && launchctl bootstrap system "$SERVICE" && echo "(netgate service started again)"
	restart_service=0
}
trap 'finish; exit 1' INT TERM

cat > "$DIR/netgate.yaml" <<YAML
listen: 127.0.0.1:18899
expected_countries: [AQ]
firewall: {enabled: true}
ui: {listen: "off"}
log: {level: debug}
rules:
  - name: curl-only-from-AQ
    apps: [curl]
    countries: [AQ]
YAML

echo "=== system"
sw_vers 2>/dev/null | tr '\n' ' '; echo
echo "pf.conf anchors: $(grep -E '^[a-z-]*anchor' /etc/pf.conf | tr '\n' ';')"
echo "pf.conf skip: $(grep -n 'skip' /etc/pf.conf || echo none)"
echo "ip.forwarding=$(sysctl -n net.inet.ip.forwarding)"
for i in $(ifconfig -l); do
	a=$(ifconfig "$i" 2>/dev/null | awk '/inet / {print $2}' | head -1)
	[ -n "$a" ] && echo "iface $i inet $a -> route to it: $(route -n get "$a" 2>/dev/null | awk '/interface:/ {print $2}')"
done
echo "default route: $(route -n get default 2>/dev/null | awk '/interface:/ {print $2}')"

./netgate run -config "$DIR/netgate.yaml" > "$DIR/run.log" 2>&1 &
PID=$!
sleep 12
PORT=$(lsof -nP -a -p "$PID" -iTCP@127.0.0.1 -sTCP:LISTEN 2>/dev/null | awk 'NR>1 && $9 !~ /18899/ {sub(/.*:/, "", $9); print $9; exit}')
echo "=== netgate pid $PID, relay port ${PORT:-NOT FOUND}"
echo "--- main ruleset, translation (must contain rdr-anchor \"com.apple/*\"):"
pfctl -s nat 2>/dev/null | sed 's/^/    /'
echo "--- main ruleset, filter:"
pfctl -s rules 2>/dev/null | sed 's/^/    /'
echo "--- anchor $ANCHOR translation:"
pfctl -a "$ANCHOR" -s nat 2>/dev/null | sed 's/^/    /'
echo "--- interfaces pf skips:"
pfctl -s Interfaces -v 2>/dev/null | grep -i skip | sed 's/^/    /' || true

echo "=== tests: with this rule curl must be BLOCKED by netgate (fast, logged); perl must CONNECT"
tcpdump -nni lo0 -c 80 -l "tcp port 443 or tcp port ${PORT:-1}" > "$DIR/lo0.txt" 2>/dev/null &
TD=$!
sleep 1
EN0=$(ipconfig getifaddr en0 2>/dev/null)
for t in "curl via-VPN" "curl via-en0" "perl via-VPN" "perl via-en0"; do
	start=$(date +%s)
	case "$t" in
	"curl via-VPN") sudo -u "$USER_NAME" curl --noproxy '*' -s -m 6 -o /dev/null -w 'HTTP %{http_code}' https://github.com > "$DIR/r" 2>&1 & ;;
	"curl via-en0") sudo -u "$USER_NAME" curl --interface en0 --noproxy '*' -s -m 6 -o /dev/null -w 'HTTP %{http_code}' https://github.com > "$DIR/r" 2>&1 & ;;
	"perl via-VPN") sudo -u "$USER_NAME" perl -MIO::Socket::INET -e "print(IO::Socket::INET->new(PeerAddr => 'github.com:443', Timeout => 6) ? 'connected' : 'failed: '.\$@)" > "$DIR/r" 2>&1 & ;;
	"perl via-en0") sudo -u "$USER_NAME" perl -MIO::Socket::INET -e "print(IO::Socket::INET->new(PeerAddr => 'github.com:443', LocalAddr => '$EN0', Timeout => 6) ? 'connected' : 'failed: '.\$@)" > "$DIR/r" 2>&1 & ;;
	esac
	C=$!
	sleep 1
	states=$(pfctl -s state 2>/dev/null | grep -E ":443 |:${PORT:-NONE} " | head -4 | tr '\n' '|')
	wait $C
	echo "--- $t: $(cat "$DIR/r") in $(( $(date +%s) - start ))s"
	echo "    pf states: ${states:-none}"
done
sleep 1
kill "$TD" 2>/dev/null; TD=
echo "=== packets seen on lo0 (first 40)"
head -40 "$DIR/lo0.txt" | cut -c1-150 | sed 's/^/    /'
finish
echo "=== netgate log: relay and verdicts"
grep -E 'redirect|BLOCK|ALLOW|msg=pass' "$DIR/run.log" | grep -v 'anchor ruleset' | cut -c1-230 | head -40 | sed 's/^/    /'
echo "=== done; files in $DIR"
