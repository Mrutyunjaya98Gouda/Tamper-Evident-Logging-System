#!/usr/bin/env bash
# Installs both services as docs/OPERATIONS.md says and tests them under a real systemd.
# It changes the system, so run it only on a throwaway machine: sudo tests/scripts/service.sh
set -euo pipefail
cd "$(dirname "$0")/../.."
say() { echo "== $*"; }
fail() { echo "FAILED: $*"; journalctl -u tamperlog -u tamperlog-witness --no-pager | tail -40; exit 1; }
wait_for() { for _ in $(seq 60); do curl -sf "$1" >/dev/null && return; sleep 0.5; done; fail "no answer from $1"; }

say "set-up as in docs/OPERATIONS.md"
sed -n '/<!-- setup -->/,/<!-- end -->/p' docs/OPERATIONS.md | sed -n '/^```bash$/,/^```$/{/^```/d;p}' > /tmp/setup.sh
[[ -s /tmp/setup.sh ]] || fail "docs/OPERATIONS.md has no set-up"
bash -euxo pipefail /tmp/setup.sh
wait_for http://127.0.0.1:8000/health
wait_for http://127.0.0.1:8001/health

write=$(cat /etc/tamperlog/write.token)
post() { curl -sf http://127.0.0.1:8000/entries -H "Authorization: Bearer $write" -H 'Content-Type: application/json' -d '{"event_type":"TEST","actor":"ci"}' >/dev/null; }
verify() { /opt/tamperlog/bin/tamperlog verify /var/lib/tamperlog/audit.log --key /etc/tamperlog/mac.key "$@"; }
for _ in $(seq 20); do post; done

say "the service cannot read the key files themselves, and others cannot read the log"
sudo -u tamperlog cat /etc/tamperlog/mac.key 2>/dev/null && fail "the key is readable"
sudo -u nobody cat /var/lib/tamperlog/audit.log 2>/dev/null && fail "the log is readable"

say "killed during writes, it comes back and nothing confirmed is lost"
count=0
( for _ in $(seq 500); do post && echo x >> /tmp/confirmed || true; done ) &
loader=$!
for _ in 1 2 3; do sleep 1; systemctl kill -s KILL tamperlog; done
wait $loader
wait_for http://127.0.0.1:8000/health
size=$(verify --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["size"])')
confirmed=$(wc -l < /tmp/confirmed)
echo "confirmed $confirmed, in the log $((size - 20))"
[[ $confirmed -gt 0 && $((size - 20)) -ge $confirmed ]] || fail "entries are missing"

say "a normal stop anchors the last entry"
systemctl stop tamperlog
verify --anchor /var/lib/tamperlog-witness/audit.jsonl
last=$(tail -1 /var/lib/tamperlog-witness/audit.jsonl | python3 -c 'import json,sys; print(json.load(sys.stdin)["head"]["size"])')
[[ $last == "$size" ]] || fail "the witness has $last entries, the log $size"

say "messages are JSON"
journalctl -u tamperlog -o cat --no-pager | grep '"logger"' | tail -1 | python3 -m json.tool >/dev/null
say "all service tests passed"
