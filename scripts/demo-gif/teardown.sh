#!/usr/bin/env bash
# Stops the demo's `gateway serve` (by its pid file only) and removes the demo
# dir, but only if it carries the marker file. Safe to run twice.
set -euo pipefail
[ $# -eq 1 ] || { echo "usage: $0 <demo-dir>" >&2; exit 2; }
DEMO="$1"
[ -d "$DEMO" ] || exit 0
DEMO="$(cd "$DEMO" && pwd)"

if [ -f "$DEMO/serve.pid" ]; then
  pid="$(cat "$DEMO/serve.pid")"
  if [[ "$pid" =~ ^[0-9]+$ ]] && kill -0 "$pid" 2>/dev/null; then
    kill "$pid" 2>/dev/null || true
    for _ in $(seq 1 100); do
      kill -0 "$pid" 2>/dev/null || break
      sleep 0.1
    done
    kill -0 "$pid" 2>/dev/null && kill -9 "$pid" 2>/dev/null || true
  fi
fi

if [ -e "$DEMO/.demo-gif-marker" ]; then
  rm -rf "$DEMO"
else
  echo "teardown: $DEMO has no marker file; not removing it" >&2
fi
