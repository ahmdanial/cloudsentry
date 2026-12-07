#!/usr/bin/env bash
# Build site/, a static copy of the public demo page for any static host
# (Netlify Drop, GitHub Pages, Cloudflare Pages). It holds only the landing
# page, its assets and the docs it links to: no scanner, no scan data.
#
# Usage:  bash scripts/build-demo-site.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/site"

rm -rf "$OUT"
mkdir -p "$OUT/docs" "$OUT/branding/fonts"

cp "$ROOT/cloudsentry-demo.html" "$OUT/index.html"
cp -r "$ROOT/cloudsentry-demo-assets" "$OUT/"
cp "$ROOT"/branding/*.svg "$ROOT/branding/tokens.css" "$OUT/branding/"
cp "$ROOT"/branding/fonts/* "$OUT/branding/fonts/"
cp "$ROOT/README.md" "$OUT/"
for doc in README.md user-guide.md 02-check-catalogue.md 10-final-evaluation.md; do
  cp "$ROOT/docs/$doc" "$OUT/docs/"
done

echo "Built $OUT ($(find "$OUT" -type f | wc -l) files)"
