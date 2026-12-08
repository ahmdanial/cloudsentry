#!/usr/bin/env bash
# Build cloudsentry-demo/site/, a static copy of the public demo page for any
# static host (Netlify Drop, GitHub Pages, Cloudflare Pages). It holds only the
# landing page, its assets and the docs it links to: no scanner, no scan data.
#
# The page links ../cloudsentry/branding/ and ../docs/ so it opens from disk in
# the repository. site/ keeps that same layout, so no path is rewritten; the
# site root holds a small redirect to cloudsentry-demo/.
#
# Usage:  bash cloudsentry-demo/scripts/build-demo-site.sh
set -euo pipefail

DEMO="$(cd "$(dirname "$0")/.." && pwd)"
ROOT="$(cd "$DEMO/.." && pwd)"
OUT="$DEMO/site"

rm -rf "$OUT"
mkdir -p "$OUT/cloudsentry-demo" "$OUT/cloudsentry/branding/fonts" "$OUT/docs"

cp "$DEMO/index.html" "$OUT/cloudsentry-demo/"
cp -r "$DEMO/assets" "$OUT/cloudsentry-demo/"
cp "$ROOT"/cloudsentry/branding/*.svg "$ROOT/cloudsentry/branding/tokens.css" "$OUT/cloudsentry/branding/"
cp "$ROOT"/cloudsentry/branding/fonts/* "$OUT/cloudsentry/branding/fonts/"
cp "$ROOT/README.md" "$OUT/"
for doc in README.md user-guide.md 02-check-catalogue.md 10-final-evaluation.md; do
  cp "$ROOT/docs/$doc" "$OUT/docs/"
done

cat > "$OUT/index.html" <<'HTML'
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>CloudSentry</title>
<meta http-equiv="refresh" content="0; url=cloudsentry-demo/" />
<link rel="canonical" href="cloudsentry-demo/" />
</head>
<body><p><a href="cloudsentry-demo/">CloudSentry demo page</a></p></body>
</html>
HTML

echo "Built $OUT ($(find "$OUT" -type f | wc -l) files)"
