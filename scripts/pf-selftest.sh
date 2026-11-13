#!/bin/sh
# End-to-end check of the macOS pf backend. Run from the repo root:
#   go build -o netgate ./cmd/netgate && sudo scripts/pf-selftest.sh
# It starts netgate with two test rules for ~30s, checks that pf blocks a
# direct (non-proxy) connection to a watched domain whose country is wrong and
# lets an allowed one through, then stops netgate and checks the cleanup.
set -u
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
[ -x ./netgate ] || { echo "build first: go build -o netgate ./cmd/netgate"; exit 1; }
USER_NAME=${SUDO_USER:-nobody}
DIR=$(mktemp -d /tmp/netgate-selftest.XXXXXX)
MMDB="$(pwd)/data/country.mmdb"
ANCHOR=com.apple/netgate
fail=0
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
case "$VIS" in [A-Z][A-Z]) ;; *) echo "cannot determine the current visible country (got '$VIS')"; exit 1 ;; esac
echo "current visible country: $VIS"
cat >> "$DIR/netgate.yaml" <<EOF
  - name: must-pass
    countries: [$VIS]
    match: [example.org]
EOF

./netgate run -config "$DIR/netgate.yaml" > "$DIR/run.log" 2>&1 &
PID=$!
trap 'kill -INT $PID 2>/dev/null; sleep 3; pfctl -a $ANCHOR -F all >/dev/null 2>&1' INT TERM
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
code=$(sudo -u "$USER_NAME" curl --noproxy '*' -sS -m 8 -o /dev/null -w '%{http_code}' https://github.com 2>/dev/null)
case "$code" in 2*|3*) ok "unlisted https://github.com unaffected (HTTP $code)" ;; *) bad "github.com did not load (HTTP $code)" ;; esac
sleep 2
grep -q '"backend":"pf"' "$DIR/logs/events.jsonl" 2>/dev/null && ok "pf block recorded in the event log" || bad "no pf event in $DIR/logs/events.jsonl"

echo "--- stopping netgate"
kill -INT $PID; wait $PID 2>/dev/null
[ -z "$(pfctl -a "$ANCHOR" -sr 2>/dev/null)" ] && ok "anchor flushed on exit" || bad "rules left in $ANCHOR (remove: sudo pfctl -a $ANCHOR -F all)"

echo "--- netgate log (last 25 lines)"
tail -25 "$DIR/run.log" | cut -c1-240 | sed 's/^/    /'
echo
[ $fail = 0 ] && echo "ALL PASSED" || echo "SOME CHECKS FAILED — send me the output above; files in $DIR"
exit $fail
