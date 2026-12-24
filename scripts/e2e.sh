#!/bin/bash
# End to end with the real binaries: a vault on a kryptd over post-quantum TLS.
# Backs up, verifies, restores and compares, then checks that a tampered
# object, a rolled-back server and a wrong pin are each refused.
# Uses port 17901 only.
set -euo pipefail

PORT=17901
HERE="$(cd "$(dirname "$0")/.." && pwd)"
T="$(mktemp -d)"
KPID=""

cleanup() {
	[ -n "$KPID" ] && kill "$KPID" 2>/dev/null || true
	wait 2>/dev/null || true
	rm -rf "$T"
}
trap cleanup EXIT

ok() { echo "ok: $*"; }
die() { echo "FAIL: $*" >&2; exit 1; }
expect_fail() { # expect_fail "message that must appear" cmd...
	local want="$1"; shift
	local out
	if out="$("$@" 2>&1)"; then die "expected a refusal ($want), but it succeeded: $*"; fi
	case "$out" in *"$want"*) ;; *) die "refused, but not with '$want': $out" ;; esac
}

if lsof -nP -iTCP:"$PORT" -sTCP:LISTEN >/dev/null 2>&1; then die "port $PORT is in use"; fi

mkdir -p "$T/bin"
(cd "$HERE" && go build -o "$T/bin/krypt" ./cmd/krypt && go build -o "$T/bin/kryptd" ./cmd/kryptd)
KRYPT="$T/bin/krypt"; KRYPTD="$T/bin/kryptd"
export KRYPT_PASSPHRASE='an end to end passphrase'

# Keys, certificates, policy.
"$KRYPT" keygen root      -out "$T/root.key"   >/dev/null
"$KRYPT" keygen signer    -out "$T/signer.key" >/dev/null
"$KRYPT" keygen recipient -out "$T/ops.key"    >/dev/null
"$KRYPT" keygen recipient -out "$T/escrow.key" >/dev/null
"$KRYPT" cert -root "$T/root.key" -key "$T/signer.key.pub" -usage sign      -subject "e2e signer" -out "$T/signer.crt" >/dev/null
"$KRYPT" cert -root "$T/root.key" -key "$T/ops.key.pub"    -usage recipient -subject "ops"        -out "$T/ops.crt"    >/dev/null
"$KRYPT" cert -root "$T/root.key" -key "$T/escrow.key.pub" -usage recipient -subject "escrow"     -out "$T/escrow.crt" >/dev/null
"$KRYPT" policy -root "$T/root.key" -out "$T/policy.krypt" >/dev/null
ok "keys, certificates and a policy"

# A server for one vault.
ID="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
WRITER="writer-$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')"
READER="reader-$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')"
cp "$T/root.key.pub" "$T/server-root.pub"
printf '[{"id":"%s","root":"server-root.pub","reader":"%s","writer":"%s"}]\n' "$ID" "$READER" "$WRITER" > "$T/vaults.json"
chmod 600 "$T/vaults.json"
PIN="$("$KRYPTD" init-cert -cert "$T/server.crt" -key "$T/server.key" -host 127.0.0.1 | awk '{print $2}')"

start_server() {
	"$KRYPTD" -dir "$T/data" -vaults "$T/vaults.json" -cert "$T/server.crt" -key "$T/server.key" -listen "127.0.0.1:$PORT" >"$T/kryptd.log" 2>&1 &
	KPID=$!
	for _ in $(seq 1 100); do
		lsof -nP -iTCP:"$PORT" -sTCP:LISTEN >/dev/null 2>&1 && return 0
		kill -0 "$KPID" 2>/dev/null || { cat "$T/kryptd.log" >&2; die "kryptd stopped"; }
		sleep 0.1
	done
	die "kryptd did not start"
}
stop_server() { kill "$KPID" 2>/dev/null || true; wait "$KPID" 2>/dev/null || true; KPID=""; }
start_server
ok "kryptd is listening on port $PORT"

STORE="https://127.0.0.1:$PORT/v1/vaults/$ID"
common=(-store "$STORE" -root "$T/root.key.pub" -state "$T/state.json" -vault "$ID" -pin "$PIN")
as_writer() { KRYPT_TOKEN="$WRITER" "$KRYPT" "$@"; }
as_reader() { KRYPT_TOKEN="$READER" "$KRYPT" "$@"; }

as_writer init "${common[@]}" -policy "$T/policy.krypt" -signer "$T/signer.key" -signer-cert "$T/signer.crt" \
	-recipient "$T/ops.crt" -recipient "$T/escrow.crt" -name "e2e vault" >/dev/null
ok "a vault is created, rooted in the operator's root"

# Something to back up.
mkdir -p "$T/src/docs/deep" "$T/src/bin"
echo "alpha" > "$T/src/a.txt"
head -c 300000 /dev/urandom > "$T/src/bin/blob"
echo "deep" > "$T/src/docs/deep/file.md"
echo "empty next" > "$T/src/docs/note"; : > "$T/src/empty"
chmod 600 "$T/src/bin/blob"; chmod 755 "$T/src/docs"

as_writer backup "${common[@]}" -signer "$T/signer.key" -signer-cert "$T/signer.crt" -name "first" -lock 1h "$T/src" >/dev/null
ok "a backup, locked for an hour"
as_reader verify "${common[@]}" -deep >/dev/null
ok "the chain and every object verify"
as_reader restore "${common[@]}" -backup 2 -key "$T/escrow.key" -to "$T/restored" >/dev/null
diff -r "$T/src" "$T/restored" >/dev/null || die "the restored tree differs from the source"
ok "a restore with the escrow key matches the source"
[ "$(stat -f %Lp "$T/restored/bin/blob" 2>/dev/null || stat -c %a "$T/restored/bin/blob")" = "600" ] || die "a mode was not restored"
ok "modes are restored"

# The server holds no plaintext.
if grep -rq "alpha" "$T/data" 2>/dev/null; then die "plaintext found in the server's data"; fi
ok "the server's data holds no plaintext"

OBJ="$(find "$T/data/$ID/objects" -type f | head -1)"

# A tampered object.
cp "$OBJ" "$T/object.orig"
printf '\xff' | dd of="$OBJ" bs=1 seek=40 conv=notrunc 2>/dev/null
expect_fail "" as_reader verify "${common[@]}" -deep
expect_fail "" as_reader restore "${common[@]}" -backup 2 -key "$T/ops.key" -to "$T/never"
[ ! -e "$T/never" ] || die "a failed restore left a target"
ok "a tampered object is found by verify -deep and refused by restore, with no target left"
cp "$T/object.orig" "$OBJ"
as_reader verify "${common[@]}" -deep >/dev/null
ok "and the vault is good again once it is put back"

# A locked backup cannot be deleted.
expect_fail "locked" as_writer delete "${common[@]}" -backup 2 -signer "$T/signer.key" -signer-cert "$T/signer.crt"
ok "a locked backup cannot be deleted"

# A wrong pin.
expect_fail "pinned" env KRYPT_TOKEN="$READER" "$KRYPT" verify -store "$STORE" -root "$T/root.key.pub" -state "$T/other-state.json" -vault "$ID" -pin "$(printf '%064d' 0)"
ok "a wrong certificate pin is refused"

# A rolled-back server.
cp -R "$T/data" "$T/data.snapshot"
as_writer backup "${common[@]}" -signer "$T/signer.key" -signer-cert "$T/signer.crt" -name "second" "$T/src" >/dev/null
as_reader verify "${common[@]}" >/dev/null
stop_server
rm -rf "$T/data"; cp -R "$T/data.snapshot" "$T/data"
start_server
expect_fail "rolled back" as_reader verify "${common[@]}"
ok "a server rolled back to an earlier state is noticed"
stop_server

# A server rooted elsewhere will not take the vault.
printf '[{"id":"%s","root":"other-root.pub","reader":"%s","writer":"%s"}]\n' "$ID" "$READER" "$WRITER" > "$T/vaults-other.json"
"$KRYPT" keygen root -out "$T/other-root.key" >/dev/null
cp "$T/other-root.key.pub" "$T/other-root.pub"
chmod 600 "$T/vaults-other.json"
if "$KRYPTD" -dir "$T/data" -vaults "$T/vaults-other.json" -cert "$T/server.crt" -key "$T/server.key" -listen "127.0.0.1:$PORT" >"$T/other.log" 2>&1; then
	die "kryptd started a vault under a root its chain does not have"
fi
ok "a server given another root for an existing vault refuses to start"

if lsof -nP -iTCP:"$PORT" -sTCP:LISTEN >/dev/null 2>&1; then die "something is still listening on $PORT"; fi
ok "nothing is left running"
echo "all checks passed"
