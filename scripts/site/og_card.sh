#!/usr/bin/env bash
# Renders the link preview, site/og.png (1200x630), from scripts/site/og-card.html with a
# headless Chrome or Chromium. Run it again after changing the card; commit the PNG.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
chrome=${CHROME:-$(command -v google-chrome || command -v chromium || command -v chromium-browser || true)}
[ -n "$chrome" ] || { echo "og_card.sh: no Chrome or Chromium found (set CHROME)" >&2; exit 1; }
python3 -I -c "import PIL" 2>/dev/null || { echo "og_card.sh: needs Pillow (python3 -m pip install Pillow)" >&2; exit 1; }
profile=$(mktemp -d)
trap 'rm -rf "$profile"' EXIT
# Headless Chrome's page is shorter than its window (by about 90 px), so the window is made
# taller and the shot cropped to the card's 1200x630.
"$chrome" --headless=new --disable-gpu --no-first-run --user-data-dir="$profile" \
  --hide-scrollbars --force-device-scale-factor=1 --window-size=1200,800 --virtual-time-budget=2000 \
  --screenshot="$profile/shot.png" "file://$here/og-card.html" >/dev/null 2>&1
python3 -I -c 'import sys; from PIL import Image; Image.open(sys.argv[1]).crop((0, 0, 1200, 630)).save(sys.argv[2], optimize=True)' \
  "$profile/shot.png" "$root/site/og.png"
echo "wrote $root/site/og.png"
