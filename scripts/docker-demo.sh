#!/bin/bash
# The Docker demo end to end: keys, a server in a container, a vault, a backup,
# a verify, a restore that matches, and a tampered object that is refused.
# Uses host port 18040 only, and removes its containers and volumes on exit.
set -euo pipefail

cd "$(dirname "$0")/.."
export COMPOSE_PROJECT_NAME=krypt-demo KRYPTD_PORT=18040
export KRYPT_PASSPHRASE='a long demo passphrase'

ok() { echo "ok: $*"; }
die() { echo "FAIL: $*" >&2; exit 1; }
dc() { docker compose --progress quiet "$@"; }
krypt() { dc --profile tools run --rm -T krypt "$@"; }
as() { local tok="$1"; shift; KRYPT_TOKEN="$tok" dc --profile tools run --rm -T -e KRYPT_TOKEN krypt "$@"; }

cleanup() { dc --profile tools --profile setup down -v --remove-orphans >/dev/null 2>&1 || true; }
trap cleanup EXIT

if lsof -nP -iTCP:"$KRYPTD_PORT" -sTCP:LISTEN >/dev/null 2>&1; then die "port $KRYPTD_PORT is in use"; fi
cleanup

dc --profile tools build >/dev/null 2>&1 || dc --profile tools build
krypt --version | grep -q '^krypt ' || die "the client image has no version"
ok "the images are built: $(krypt --version)"

# Keys, certificates and a policy, in the keys volume (a demo: the root key belongs offline).
krypt keygen root      -out /keys/root.key   >/dev/null
krypt keygen signer    -out /keys/signer.key >/dev/null
krypt keygen recipient -out /keys/ops.key    >/dev/null
krypt keygen recipient -out /keys/escrow.key >/dev/null
krypt cert -root /keys/root.key -key /keys/signer.key.pub -usage sign      -subject "demo signer" -out /keys/signer.crt >/dev/null
krypt cert -root /keys/root.key -key /keys/ops.key.pub    -usage recipient -subject "ops"         -out /keys/ops.crt    >/dev/null
krypt cert -root /keys/root.key -key /keys/escrow.key.pub -usage recipient -subject "escrow"      -out /keys/escrow.crt >/dev/null
krypt policy -root /keys/root.key -out /keys/policy.krypt >/dev/null
ok "keys, certificates and a policy"

dc --profile setup run --rm -T setup
dc up -d kryptd >/dev/null
for _ in $(seq 1 60); do
	[ "$(dc ps --format '{{.Health}}' kryptd)" = "healthy" ] && break
	sleep 1
done
[ "$(dc ps --format '{{.Health}}' kryptd)" = "healthy" ] || { dc logs kryptd >&2; die "kryptd did not become healthy"; }
ok "kryptd is healthy"

eval "$(dc --profile tools run --rm -T --entrypoint cat krypt /config/demo.env)"
STORE="https://kryptd:7900/v1/vaults/$VAULT"
C=(-store "$STORE" -root /keys/root.key.pub -state /keys/state.json -vault "$VAULT" -pin "$PIN")

as "$WRITER" init "${C[@]}" -policy /keys/policy.krypt -signer /keys/signer.key -signer-cert /keys/signer.crt \
	-recipient /keys/ops.crt -recipient /keys/escrow.crt -name "demo"
dc --profile tools run --rm -T --entrypoint sh krypt -c 'mkdir -p /work/files/reports && echo "quarterly figures" > /work/files/reports/q3.txt && head -c 200000 /dev/urandom > /work/files/archive.bin'
as "$WRITER" backup "${C[@]}" -signer /keys/signer.key -signer-cert /keys/signer.crt -lock 1h -name "files" /work/files
as "$READER" verify "${C[@]}" -deep
as "$READER" restore "${C[@]}" -backup 2 -key /keys/escrow.key -to /work/restored
dc --profile tools run --rm -T --entrypoint sh krypt -c 'diff -r /work/files /work/restored' || die "the restored files differ"
ok "a restore with the escrow key matches the source"

if dc exec -T kryptd sh -c 'grep -rq "quarterly figures" /data'; then die "plaintext found in the server's data"; fi
ok "the server's data holds no plaintext"

dc exec -T kryptd sh -c 'f=$(find /data -path "*objects*" -type f | head -1); printf "\377" | dd of="$f" bs=1 seek=40 conv=notrunc 2>/dev/null'
if out="$(as "$READER" verify "${C[@]}" -deep 2>&1)"; then die "a tampered object passed verify"; fi
echo "$out" | grep -E "PROBLEM|krypt:" | head -3
ok "a tampered object is found"

cleanup
trap - EXIT
if lsof -nP -iTCP:"$KRYPTD_PORT" -sTCP:LISTEN >/dev/null 2>&1; then die "something is still listening on $KRYPTD_PORT"; fi
[ -z "$(docker ps -aq --filter label=com.docker.compose.project=krypt-demo)" ] || die "a demo container is left"
[ -z "$(docker volume ls -q --filter label=com.docker.compose.project=krypt-demo)" ] || die "a demo volume is left"
ok "nothing is left running"
echo "all checks passed"
