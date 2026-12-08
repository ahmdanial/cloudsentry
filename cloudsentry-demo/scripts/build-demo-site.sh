#!/usr/bin/env bash
# Build cloudsentry-demo/site/, a static copy of the public demo page for any
# static host (Netlify Drop, GitHub Pages, Cloudflare Pages). It holds only the
# landing page, its assets and the docs it links to: no scanner, no scan data.
#
# The page lives at the site root (index.html). In the repository it links
# assets/, ../cloudsentry/branding/ and ../docs/ so it opens from disk; the
# copy at the root has those paths rewritten to cloudsentry-demo/assets/,
# cloudsentry/branding/ and docs/. The assets keep their repository layout, so
# the font URLs inside the CSS (../../cloudsentry/branding/fonts/) still work.
# cloudsentry-demo/ holds a redirect to the root for old links.
#
# Usage:  bash cloudsentry-demo/scripts/build-demo-site.sh
set -euo pipefail

DEMO="$(cd "$(dirname "$0")/.." && pwd)"
ROOT="$(cd "$DEMO/.." && pwd)"
OUT="$DEMO/site"

rm -rf "$OUT"
mkdir -p "$OUT/cloudsentry-demo" "$OUT/cloudsentry/branding/fonts" "$OUT/docs"

sed -e 's#\(href\|src\)="\.\./#\1="#g' \
    -e 's#\(href\|src\)="assets/#\1="cloudsentry-demo/assets/#g' \
    "$DEMO/index.html" > "$OUT/index.html"
if grep -qE '(href|src)="(\.\./|assets/)' "$OUT/index.html"; then
  echo "build-demo-site: a relative path was not rewritten" >&2; exit 1
fi
cp -r "$DEMO/assets" "$OUT/cloudsentry-demo/"
cp "$ROOT"/cloudsentry/branding/*.svg "$ROOT/cloudsentry/branding/tokens.css" "$OUT/cloudsentry/branding/"
cp "$ROOT"/cloudsentry/branding/fonts/* "$OUT/cloudsentry/branding/fonts/"
cp "$ROOT/README.md" "$OUT/"
for doc in README.md user-guide.md 02-check-catalogue.md 10-final-evaluation.md; do
  cp "$ROOT/docs/$doc" "$OUT/docs/"
done

# Old links to /cloudsentry-demo/ forward to the root.
cat > "$OUT/cloudsentry-demo/index.html" <<'HTML'
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>CloudSentry</title>
<meta http-equiv="refresh" content="0; url=../" />
<link rel="canonical" href="../" />
</head>
<body><p><a href="../">CloudSentry</a></p></body>
</html>
HTML

echo "Built $OUT ($(find "$OUT" -type f | wc -l) files)"
