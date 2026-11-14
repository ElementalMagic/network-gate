#!/bin/sh
# End-to-end check of the macOS pf backend. Run from the repo root:
#   go build -o netgate ./cmd/netgate && sudo scripts/pf-selftest.sh
# It starts netgate with two test rules for ~30s, checks that pf blocks a
# direct (non-proxy) connection to a watched domain whose country is wrong and
# lets an allowed one through, checks a rule limited to one program (curl)
# through the relay, then stops netgate and checks the cleanup.
set -u
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
[ -x ./netgate ] || { echo "build first: go build -o netgate ./cmd/netgate"; exit 1; }
USER_NAME=${SUDO_USER:-nobody}
DIR=$(mktemp -d /tmp/netgate-selftest.XXXXXX)
MMDB="$(pwd)/data/country.mmdb"
ANCHOR=com.apple/netgate
SERVICE=/Library/LaunchDaemons/com.netgate.daemon.plist
fail=0
# The installed service uses the same pf anchor: stop it for the test and
# start it again at the end (also on Ctrl-C).
restart_service=0
if launchctl print system/com.netgate.daemon >/dev/null 2>&1; then
	echo "stopping the netgate service for the test (it is started again at the end)"
	launchctl bootout system/com.netgate.daemon 2>/dev/null
	restart_service=1
	sleep 3
fi
restore_service() {
	if [ $restart_service = 1 ]; then
		restart_service=0
		launchctl bootstrap system "$SERVICE" && echo "netgate service started again"
	fi
}
ok()  { echo "  PASS  $*"; }
bad() { echo "  FAIL  $*"; fail=1; }

cat > "$DIR/netgate.yaml" <<EOF
listen: 127.0.0.1:18899
expected_countries: [AQ]
firewall: {enabled: true}
ui: {listen: "off"}
geo: {mmdb: $MMDB}
rules:
  - name: must-block
    countries: [AQ]
    match: [example.com]
EOF

VIS=$(./netgate status -config "$DIR/netgate.yaml" 2>/dev/null | awk '/^visible \(IPv4\):/ {print $3}')
case "$VIS" in [A-Z][A-Z]) ;; *) echo "cannot determine the current visible country (got '$VIS')"; restore_service; exit 1 ;; esac
echo "current visible country: $VIS"
cat >> "$DIR/netgate.yaml" <<EOF
  - name: must-pass
    countries: [$VIS]
    match: [example.org]
  # Rule limited to a program, with no addresses: every TCP connection of
  # curl goes through netgate's relay and is blocked (country must be AQ);
  # other programs (perl below) must not be affected.
  - name: curl-only-from-AQ
    apps: [curl]
    countries: [AQ]
EOF

./netgate run -config "$DIR/netgate.yaml" > "$DIR/run.log" 2>&1 &
PID=$!
trap 'kill -INT $PID 2>/dev/null; sleep 3; pfctl -a $ANCHOR -F all >/dev/null 2>&1; restore_service; exit 1' INT TERM
echo "netgate pid $PID, waiting for probes and pf…"
sleep 12

echo "--- pf rules in $ANCHOR"
pfctl -a "$ANCHOR" -sr 2>/dev/null | sed 's/^/    /'
for t in $(pfctl -a "$ANCHOR" -sT 2>/dev/null); do
	echo "--- table $t: $(pfctl -a "$ANCHOR" -t "$t" -T show 2>/dev/null | wc -l | tr -d ' ') addresses"
done
pfctl -a "$ANCHOR" -sr 2>/dev/null | grep -q "block drop out log quick" && ok "block rules loaded" || bad "no block rules in $ANCHOR"

code=$(sudo -u "$USER_NAME" curl --noproxy '*' -sS -m 8 -o /dev/null -w '%{http_code}' https://example.com 2>/dev/null)
[ "$code" = "000" ] && ok "direct https://example.com blocked (country $VIS, rule wants AQ)" || bad "example.com was NOT blocked (HTTP $code)"
code=$(sudo -u "$USER_NAME" curl --noproxy '*' -sS -m 8 -o /dev/null -w '%{http_code}' https://example.org 2>/dev/null)
case "$code" in 2*|3*) ok "direct https://example.org allowed (HTTP $code)" ;; *) bad "example.org did not load (HTTP $code)" ;; esac
pfctl -a "$ANCHOR" -sn 2>/dev/null | grep -q "rdr on lo0" && ok "redirect rules for programs loaded" || bad "no rdr rules in $ANCHOR (programs' rules not enforced)"
code=$(sudo -u "$USER_NAME" curl --noproxy '*' -sS -m 8 -o /dev/null -w '%{http_code}' https://github.com 2>/dev/null)
[ "$code" = "000" ] && ok "curl to https://github.com blocked by the rule for curl (program detected)" || bad "curl was NOT blocked by its program rule (HTTP $code)"
if sudo -u "$USER_NAME" perl -MIO::Socket::INET -e 'exit(IO::Socket::INET->new(PeerAddr => "github.com:443", Timeout => 8) ? 0 : 1)'; then
	ok "another program (perl) reaches github.com: the rule for curl does not touch it"
else
	bad "perl could not connect to github.com:443 (the relay broke other programs)"
fi
sleep 2
grep -q '"backend":"redirect"' "$DIR/logs/events.jsonl" 2>/dev/null && ok "relay decisions recorded in the event log (backend redirect)" || bad "no redirect event in $DIR/logs/events.jsonl"

echo "--- stopping netgate"
kill -INT $PID; wait $PID 2>/dev/null
[ -z "$(pfctl -a "$ANCHOR" -sr 2>/dev/null)$(pfctl -a "$ANCHOR" -sn 2>/dev/null)" ] && ok "anchor flushed on exit" || bad "rules left in $ANCHOR (remove: sudo pfctl -a $ANCHOR -F all)"

restore_service

echo "--- netgate log (last 25 lines)"
tail -25 "$DIR/run.log" | cut -c1-240 | sed 's/^/    /'
echo
[ $fail = 0 ] && echo "ALL PASSED" || echo "SOME CHECKS FAILED — send me the output above; files in $DIR"
exit $fail
