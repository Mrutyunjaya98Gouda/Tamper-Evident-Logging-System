#!/usr/bin/env bash
# Upgrade and rollback with a real older version: tests/scripts/upgrade.sh OLD_COMMIT
# Needs the package with its extras in the current Python, and the Git history.
set -euo pipefail
old=$1
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/old" "$work/logs"
git archive "$old" src | tar x -C "$work/old"

old_version() { PYTHONPATH=$work/old/src python -P -m tamperlog.cli "$@"; }
new_version() { tamperlog "$@"; }
log=$work/logs/audit.log
write=(--key "$work/keys/mac.key" --signing-key "$work/keys/signing.pem")
check=(--key "$work/keys/mac.key" --public-key "$work/keys/signing.pub.pem")
loaded=$(PYTHONPATH=$work/old/src python -P -c 'import tamperlog; print(tamperlog.__file__)')
[[ $loaded == "$work/old/"* ]] || { echo "the old version was not used: $loaded"; exit 1; }

old_version init "$log" --key-dir "$work/keys" --sign
old_version append "$log" "${write[@]}" LOGIN old
cp "$log" "$work/before"
old_version head "$log" > "$work/anchor"

echo "== upgrade"
new_version verify "$log" "${check[@]}" --anchor "$work/anchor"
new_version append "$log" "${write[@]}" LOGIN new
cmp -n "$(stat -c %s "$work/before")" "$log" "$work/before"

echo "== rollback"
old_version verify "$log" "${check[@]}" --anchor "$work/anchor"
old_version append "$log" "${write[@]}" LOGIN old-again
new_version verify "$log" "${check[@]}" --anchor "$work/anchor"

echo "== after a rotation, the old version can still check every file"
new_version rotate "$log" "${write[@]}"
new_version append "$log" "${write[@]}" LOGIN new
old_version verify "$log" "${check[@]}"
old_version verify "$log.000002" "${check[@]}"
echo "upgrade and rollback work"
