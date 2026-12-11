#!/usr/bin/env bash
# Builds a throwaway gateway demo environment under <demo-dir>: a real
# `gateway serve`, a bare upstream, users with throwaway tokens and a working
# repo that pushes through the gateway. Tokens are written to 0600 files and
# never printed. See docs/development.md, "Demo GIFs".
set -euo pipefail

usage() { echo "usage: $0 <demo-dir>" >&2; exit 2; }
[ $# -eq 1 ] || usage

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mkdir -p "$1"
DEMO="$(cd "$1" && pwd)"
MARKER="$DEMO/.demo-gif-marker"

if [ -n "$(ls -A "$DEMO")" ] && [ ! -e "$MARKER" ]; then
  echo "setup: $DEMO is not empty and has no marker file; refusing to use it" >&2
  exit 1
fi

PORT="${DEMO_GIT_PORT:-18080}"
ADMIN_PORT="${DEMO_ADMIN_PORT:-19090}"

port_in_use() {
  (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null
}
for p in "$PORT" "$ADMIN_PORT"; do
  if port_in_use "$p"; then
    echo "setup: port $p is already in use (set DEMO_GIT_PORT / DEMO_ADMIN_PORT)" >&2
    exit 1
  fi
done

mkdir -p "$DEMO/bin" "$DEMO/data"
touch "$MARKER"

echo "setup: building the gateway"
(cd "$ROOT" && go build -o "$DEMO/bin/gateway" ./cmd/gateway)
GW="$DEMO/bin/gateway"

UPSTREAM="$DEMO/upstream/api.git"
git init --bare --quiet --initial-branch=main "$UPSTREAM"

cat > "$DEMO/gateway.yaml" <<YAML
listen: 127.0.0.1:$PORT
admin_listen: 127.0.0.1:$ADMIN_PORT
data_dir: $DEMO/data
policy_file: $ROOT/configs/policy.example.yaml
dashboard:
  enabled: true
scan:
  workers: 4
  timeout: 1m
  dependencies:
    enabled: false
upstream:
  forward_retry_interval: 1s
repos:
  acme/api:
    url: $UPSTREAM
log:
  level: info
  format: text
YAML

# Issue a token and write it to a 0600 file without echoing it.
issue_token() { # <user> <name> <scopes> <file> [repos]
  local out tok
  local args=(token -user "$1" -issue "$2" -scopes "$3" -config "$DEMO/gateway.yaml")
  [ -n "${5:-}" ] && args+=(-repos "$5")
  out="$("$GW" "${args[@]}" 2>/dev/null)"
  tok="$(printf '%s\n' "$out" | sed -nE 's/^[[:space:]]+(sqg_[A-Za-z0-9_-]+)[[:space:]]*$/\1/p' | head -1)"
  [ -n "$tok" ] || { echo "setup: no token in the output of 'gateway token' (not shown)" >&2; exit 1; }
  (umask 077; printf '%s\n' "$tok" > "$4")
  chmod 600 "$4"
}
"$GW" user -create alice -config "$DEMO/gateway.yaml" >/dev/null
"$GW" user -create bob -config "$DEMO/gateway.yaml" >/dev/null
issue_token alice alice-push push "$DEMO/push.token"
issue_token bob bob-review review "$DEMO/review.token" acme/api

nohup "$GW" serve -config "$DEMO/gateway.yaml" >>"$DEMO/serve.log" 2>&1 &
echo $! > "$DEMO/serve.pid"

ADMIN_URL="http://127.0.0.1:$ADMIN_PORT"
for _ in $(seq 1 150); do
  if curl -fsS "$ADMIN_URL/healthz" >/dev/null 2>&1; then ready=1; break; fi
  if ! kill -0 "$(cat "$DEMO/serve.pid")" 2>/dev/null; then
    echo "setup: gateway serve exited during startup; see $DEMO/serve.log" >&2
    exit 1
  fi
  sleep 0.1
done
[ "${ready:-0}" = 1 ] || { echo "setup: $ADMIN_URL/healthz never became ready" >&2; exit 1; }

WORK="$DEMO/work/api"
mkdir -p "$WORK"
git init --quiet -b main "$WORK"
git -C "$WORK" config user.name "Demo Dev"
git -C "$WORK" config user.email "dev@example.invalid"
git -C "$WORK" config commit.gpgsign false
# A global push.negotiate=true makes git probe the gateway with a fetch (403).
git -C "$WORK" config push.negotiate false
git -C "$WORK" remote add origin "http://127.0.0.1:$PORT/acme/api.git"
git -C "$WORK" config credential.helper \
  "!f() { test \"\$1\" = get || exit 0; echo username=token; echo \"password=\$(cat '$DEMO/push.token')\"; }; f"

cat > "$DEMO/env" <<ENV
export DEMO_DIR='$DEMO'
export UPSTREAM='$UPSTREAM'
export ADMIN_URL='$ADMIN_URL'
export GIT_TERMINAL_PROMPT=0
export PS1='\[\e[1;36m\]acme/api\[\e[0m\] \$ '
ENV

echo "setup: demo ready in $DEMO"
echo "  git      http://127.0.0.1:$PORT/acme/api.git"
echo "  admin    $ADMIN_URL (dashboard at /dashboard/)"
echo "  review token file: $DEMO/review.token (not printed)"
