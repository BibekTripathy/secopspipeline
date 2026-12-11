#!/usr/bin/env bash
# Records docs/media/push.gif (terminal) and docs/media/dashboard.gif
# (reviewer dashboard) against a real, throwaway `gateway serve`.
# Needs: go git curl vhs ttyd ffmpeg node, and playwright (see below).
# Never installs anything. Tokens are throwaway and never shown.
#
# Tunables (environment): FPS (12), GIF_WIDTH (900), MAX_GIF_BYTES (5242880),
# DEMO_GIT_PORT (18080), DEMO_ADMIN_PORT (19090), PW_CHROMIUM_PATH.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
FPS="${FPS:-12}"
GIF_WIDTH="${GIF_WIDTH:-900}"
MAX_GIF_BYTES="${MAX_GIF_BYTES:-5242880}"

missing=0
need() { # <command> <hint>
  command -v "$1" >/dev/null 2>&1 && return 0
  echo "missing: $1 ($2)" >&2
  missing=1
}
need go "install Go"
need git "install git"
need curl "install curl"
need vhs "Arch: sudo pacman -S vhs ttyd ffmpeg nodejs npm"
need ttyd "Arch: sudo pacman -S vhs ttyd ffmpeg nodejs npm"
need ffmpeg "Arch: sudo pacman -S vhs ttyd ffmpeg nodejs npm"
need node "Arch: sudo pacman -S vhs ttyd ffmpeg nodejs npm"
if command -v node >/dev/null 2>&1; then
  if ! (cd "$ROOT/web" && node --input-type=module -e "
import { createRequire } from 'node:module'
try { createRequire(process.cwd() + '/package.json').resolve('playwright') }
catch { await import('playwright') }
") >/dev/null 2>&1; then
    echo "missing: playwright (cd web && npm ci && npx playwright install chromium)" >&2
    missing=1
  fi
fi
[ "$missing" = 0 ] || { echo "demo-gif: install the missing prerequisites above and run again" >&2; exit 1; }

cd "$ROOT"
mkdir -p docs/media
DEMO_DIR="$(mktemp -d "${TMPDIR:-/tmp}/demo-gif.XXXXXX")"
export DEMO_DIR
cleanup() { "$HERE/teardown.sh" "$DEMO_DIR" || true; }
trap cleanup EXIT

"$HERE/setup.sh" "$DEMO_DIR"
# Read what setup wrote (no tokens in it).
ADMIN_URL="$(sed -n "s/^export ADMIN_URL='\(.*\)'$/\1/p" "$DEMO_DIR/env")"
export ADMIN_URL

echo "demo-gif: recording the terminal (vhs)"
vhs "$HERE/push.tape"

echo "demo-gif: recording the dashboard (playwright)"
VIDEO_DIR="$DEMO_DIR/video"
mkdir -p "$VIDEO_DIR"
VIDEO="$(REVIEW_TOKEN_FILE="$DEMO_DIR/review.token" VIDEO_DIR="$VIDEO_DIR" node "$HERE/dashboard.mjs")"
[ -f "$VIDEO" ] || { echo "demo-gif: no video was recorded" >&2; exit 1; }

echo "demo-gif: converting $(basename "$VIDEO") to docs/media/dashboard.gif (${FPS} fps, ${GIF_WIDTH}px)"
PALETTE="$DEMO_DIR/palette.png"
FILTER="fps=$FPS,scale=$GIF_WIDTH:-1:flags=lanczos"
ffmpeg -v error -y -i "$VIDEO" -vf "$FILTER,palettegen=stats_mode=diff" "$PALETTE"
ffmpeg -v error -y -i "$VIDEO" -i "$PALETTE" \
  -lavfi "$FILTER [x]; [x][1:v] paletteuse=dither=bayer:bayer_scale=5" docs/media/dashboard.gif

status=0
for f in docs/media/push.gif docs/media/dashboard.gif; do
  [ -f "$f" ] || { echo "demo-gif: $f was not produced" >&2; status=1; continue; }
  size="$(wc -c < "$f")"
  echo "demo-gif: $f $size bytes"
  if [ "$size" -ge "$MAX_GIF_BYTES" ]; then
    echo "demo-gif: $f is $size bytes, over the $MAX_GIF_BYTES limit; lower FPS / GIF_WIDTH (dashboard) or shorten the tape (push)" >&2
    status=1
  fi
done
exit "$status"
