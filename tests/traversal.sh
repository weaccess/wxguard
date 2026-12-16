#!/usr/bin/env bash
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/in/app" "$tmp/in/vendor" "$tmp/in/cache"
printf '<?php echo "ok";\n' > "$tmp/in/app/main.php"
cp "$tmp/in/app/main.php" "$tmp/in/vendor/a.php"
cp "$tmp/in/app/main.php" "$tmp/in/cache/a.php"
ln -s missing "$tmp/in/broken"
ln -s .. "$tmp/in/app/loop"
printf 'cache/\n' > "$tmp/in/.wxguardignore"
encoder/wxguard_encoder "$tmp/in" "$tmp/out" test-secret --exclude=vendor > "$tmp/log"
test -f "$tmp/out/app/main.php"
test ! -e "$tmp/out/vendor"
test ! -e "$tmp/out/cache"
grep -q '^symlinks_skipped: 2$' "$tmp/log"
grep -q '^excluded_skipped: 2$' "$tmp/log"
grep -q '^errors: 0$' "$tmp/log"
