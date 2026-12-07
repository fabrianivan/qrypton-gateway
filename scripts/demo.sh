#!/usr/bin/env bash
# Runs the whole demo stack on the loopback interface:
#
#   echo upstream  <-  gateway  <-  three tunnels (alice/envelope, alice/session, bob/envelope)
#
#   scripts/demo.sh up     start the stack from ./demo and keep it running until Ctrl-C
#   scripts/demo.sh e2e    start a throwaway stack, exercise it, stop it, report the result
#
# Ports can be moved with GATEWAY_PORT, ECHO_PORT, TUNNEL_PORT, SESSION_TUNNEL_PORT and
# BOB_TUNNEL_PORT.
set -euo pipefail

MODE="${1:-up}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="$ROOT/bin/qgw"
GATEWAY_PORT="${GATEWAY_PORT:-8443}"
ECHO_PORT="${ECHO_PORT:-9001}"
TUNNEL_PORT="${TUNNEL_PORT:-9090}"
SESSION_TUNNEL_PORT="${SESSION_TUNNEL_PORT:-9091}"
BOB_TUNNEL_PORT="${BOB_TUNNEL_PORT:-9092}"
GATEWAY="http://127.0.0.1:$GATEWAY_PORT"
TUNNEL="http://127.0.0.1:$TUNNEL_PORT"
SESSION_TUNNEL="http://127.0.0.1:$SESSION_TUNNEL_PORT"
BOB_TUNNEL="http://127.0.0.1:$BOB_TUNNEL_PORT"

# Everything here talks to 127.0.0.1; never send that through a proxy.
export NO_PROXY="127.0.0.1,localhost${NO_PROXY:+,$NO_PROXY}"
export no_proxy="$NO_PROXY"

[ -x "$BIN" ] || { echo "bin/qgw is missing: run 'make build' first" >&2; exit 1; }

case "$MODE" in
  up)
    DIR="$ROOT/demo"
    LOGS="$DIR/logs"
    if [ ! -f "$DIR/gateway.json" ]; then
      "$BIN" init -dir "$DIR" -listen "127.0.0.1:$GATEWAY_PORT" -upstream "http://127.0.0.1:$ECHO_PORT"
    fi
    ;;
  e2e)
    # A throwaway directory: it holds freshly generated secret keys and is removed on exit.
    DIR="$(mktemp -d "${TMPDIR:-/tmp}/qgw-e2e.XXXXXX")"
    LOGS="$DIR/logs"
    "$BIN" init -dir "$DIR" -listen "127.0.0.1:$GATEWAY_PORT" -upstream "http://127.0.0.1:$ECHO_PORT" >/dev/null
    ;;
  *)
    echo "usage: scripts/demo.sh [up|e2e]" >&2
    exit 2
    ;;
esac
mkdir -p "$LOGS"

PIDS=()
cleanup() {
  for pid in "${PIDS[@]:-}"; do
    [ -n "$pid" ] && kill "$pid" 2>/dev/null || true
  done
  wait 2>/dev/null || true
  if [ "$MODE" = e2e ]; then
    rm -rf "$DIR"
  fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM

start() { # name, command...
  local name="$1"
  shift
  "$@" >"$LOGS/$name.log" 2>&1 &
  PIDS+=("$!")
}

wait_for() { # url
  for _ in $(seq 1 100); do
    if curl --noproxy '*' -s -o /dev/null "$1"; then
      return 0
    fi
    sleep 0.1
  done
  echo "nothing answers on $1; logs are in $LOGS" >&2
  tail -n 20 "$LOGS"/*.log >&2 || true
  return 1
}

KEYS=(-gateway "$GATEWAY" -gateway-pub "$DIR/keys/gateway.pub.json")
start echo    "$BIN" echo -listen "127.0.0.1:$ECHO_PORT"
start gateway "$BIN" serve -config "$DIR/gateway.json"
wait_for "http://127.0.0.1:$ECHO_PORT/"
wait_for "$GATEWAY/healthz"
start tunnel-alice         "$BIN" tunnel "${KEYS[@]}" -key "$DIR/keys/alice.key.json" -listen "127.0.0.1:$TUNNEL_PORT"
start tunnel-alice-session "$BIN" tunnel "${KEYS[@]}" -key "$DIR/keys/alice.key.json" -listen "127.0.0.1:$SESSION_TUNNEL_PORT" -mode session
start tunnel-bob           "$BIN" tunnel "${KEYS[@]}" -key "$DIR/keys/bob.key.json" -listen "127.0.0.1:$BOB_TUNNEL_PORT"
wait_for "$TUNNEL/api/echo/ready"
wait_for "$SESSION_TUNNEL/api/echo/ready"
wait_for "$BOB_TUNNEL/api/echo/ready"

if [ "$MODE" = up ]; then
  cat <<EOF
The stack is up. Logs: $LOGS

  gateway                      $GATEWAY   (speaks qrypton only)
  echo upstream                http://127.0.0.1:$ECHO_PORT
  tunnel, alice, envelope mode $TUNNEL
  tunnel, alice, session mode  $SESSION_TUNNEL
  tunnel, bob, envelope mode   $BOB_TUNNEL

Try:
  curl -i '$TUNNEL/api/echo/hello?name=you'
  curl -i '$BOB_TUNNEL/api/admin/users'          # 403: bob may not use this route
  curl -i '$GATEWAY/api/echo/hello'              # 404: the gateway serves no plaintext
  bin/qgw call -session -n 5 /api/echo/hello
  make postman

Ctrl-C stops everything.
EOF
  wait
  exit 0
fi

# ---------------------------------------------------------------------------------
# e2e: exercise the stack from the outside, the way a user would.
# ---------------------------------------------------------------------------------
FAILED=0
check() { # description, command...
  local what="$1"
  shift
  if "$@" >"$LOGS/check.out" 2>&1; then
    echo "  ok    $what"
  else
    echo "  FAIL  $what"
    sed 's/^/        /' "$LOGS/check.out"
    FAILED=1
  fi
}
status_is() { # expected status, curl arguments...
  local want="$1" got
  shift
  got="$(curl --noproxy '*' -s -o "$LOGS/body.out" -w '%{http_code}' "$@")"
  [ "$got" = "$want" ] || { echo "status $got, want $want"; cat "$LOGS/body.out"; return 1; }
}
body_has() { # text
  grep -q -- "$1" "$LOGS/body.out" || { echo "body does not contain: $1"; cat "$LOGS/body.out"; return 1; }
}
call_has() { # text, qgw call arguments...
  local want="$1"
  shift
  "$BIN" call "${KEYS[@]}" "$@" >"$LOGS/call.out" 2>&1 || { cat "$LOGS/call.out"; return 1; }
  grep -q -- "$want" "$LOGS/call.out" || { echo "output does not contain: $want"; cat "$LOGS/call.out"; return 1; }
}
alice=(-key "$DIR/keys/alice.key.json")
bob=(-key "$DIR/keys/bob.key.json")

echo "qgw call (speaks qrypton directly)"
check "envelope mode reaches the upstream as alice"     call_has '"X-Qgw-Client":\["alice"\]' "${alice[@]}" /api/echo/hello
check "envelope mode carries a body"                    call_has '"body":"ping"' "${alice[@]}" -X POST -d ping /api/echo/in
check "session mode, 6 requests, KEM ratchet steps"     call_has 'session epoch 3' "${alice[@]}" -session -n 6 -ratchet-every 3 /api/echo/hello
check "bob is refused on alice's route"                 call_has 'HTTP 403 from gateway' "${bob[@]}" /api/admin/users
check "alice is served on her route"                    call_has 'HTTP 200 from upstream' "${alice[@]}" /api/admin/users

echo "curl through the tunnels (plaintext in, qrypton on the wire)"
check "envelope tunnel"                                 status_is 200 "$TUNNEL/api/echo/hello?name=curl"
check "  the upstream saw the stripped path and query"  body_has '"path":"/hello","query":"name=curl"'
check "session tunnel"                                  status_is 200 "$SESSION_TUNNEL/api/echo/hello"
check "  the upstream saw session mode"                 body_has '"X-Qgw-Mode":\["session"\]'
check "bob's tunnel is refused on /api/admin"           status_is 403 "$BOB_TUNNEL/api/admin/users"
check "upstream status codes pass through"              status_is 418 "$TUNNEL/api/echo/status/418"

echo "curl straight at the gateway (no keys)"
check "plaintext to a routed path is not served"        status_is 404 "$GATEWAY/api/echo/hello"
check "junk on the envelope endpoint is refused"        status_is 401 -X POST -H 'Content-Type: application/vnd.qgw.envelope' \
                                                          -H 'X-Qgw-Client: alice' -H "X-Qgw-Timestamp: $(($(date +%s) * 1000))" -d junk "$GATEWAY/v1/envelope"
check "  with the uniform refusal"                      body_has '"error":"unauthorized"'

if [ "${SKIP_POSTMAN:-0}" != 1 ] && command -v postman >/dev/null 2>&1; then
  echo "Postman collection"
  if postman collection run "$ROOT/postman/qrypton-gateway.postman_collection.json" \
      --env-var "gateway=$GATEWAY" --env-var "tunnel=$TUNNEL" \
      --env-var "tunnel_session=$SESSION_TUNNEL" --env-var "tunnel_bob=$BOB_TUNNEL" >"$LOGS/postman.out" 2>&1; then
    echo "  ok    $(grep -E 'assertions' "$LOGS/postman.out" | head -1 | tr -s ' ' || echo 'collection passed')"
  else
    echo "  FAIL  Postman collection"
    tail -n 60 "$LOGS/postman.out" | sed 's/^/        /'
    FAILED=1
  fi
else
  echo "Postman collection skipped (postman CLI not found or SKIP_POSTMAN=1)"
fi

if [ "$FAILED" = 0 ]; then
  echo "e2e: all checks passed"
else
  echo "e2e: FAILED; gateway log follows" >&2
  tail -n 40 "$LOGS/gateway.log" >&2 || true
fi
exit "$FAILED"
