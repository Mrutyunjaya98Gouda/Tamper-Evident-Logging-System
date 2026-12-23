#!/usr/bin/env bash
# Runs the first commands of the README exactly as written, in an empty home directory.
# The clone comes from this repository instead of GitHub, so that a change is tested itself.
set -euo pipefail
repository=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
sed -n '/^## Try it$/,/^```$/p' "$repository/README.md" | sed '1,/^```bash$/d;/^```$/d' > "$work/commands"
[[ $(wc -l < "$work/commands") -ge 8 ]] || { echo "the README has no quick start"; exit 1; }
export HOME=$work
git config --global url."file://$repository".insteadOf \
    https://github.com/Mrutyunjaya98Gouda/Tamper-Evident-Logging-System.git
git config --global --add safe.directory '*'
cd "$work"
source "$work/commands"
echo "== the README then says: delete the last line, and the status is 1"
sed -i.bak '$d' logs/audit.log
status=0
output=$(tamperlog verify logs/audit.log --key ~/.tamperlog/mac.key) || status=$?
echo "$output"
[[ $status == 1 && $output == *"removed from the end"* ]]
echo "the quick start works"
