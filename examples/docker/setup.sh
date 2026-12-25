#!/bin/sh
# One-time setup for the Docker demo: a server certificate, and a vaults file
# for one vault rooted in the root key you made. Runs inside the kryptd image.
set -eu

[ -f /keys/root.key.pub ] || { echo "make the root key first: krypt keygen root -out /keys/root.key" >&2; exit 1; }
if [ -e /config/vaults.json ]; then echo "already set up: /config/vaults.json exists"; exit 0; fi

rand() { head -c "$1" /dev/urandom | od -An -tx1 | tr -d ' \n'; }

cp /keys/root.key.pub /config/root.pub
PIN=$(kryptd init-cert -cert /config/server.crt -key /config/server.key -host kryptd -host localhost -host 127.0.0.1 | awk '{print $2}')
ID=$(rand 16)
READER="reader-$(rand 12)"
WRITER="writer-$(rand 12)"

umask 077
printf '[{"id":"%s","root":"root.pub","reader":"%s","writer":"%s"}]\n' "$ID" "$READER" "$WRITER" > /config/vaults.json
printf 'VAULT=%s\nPIN=%s\nREADER=%s\nWRITER=%s\n' "$ID" "$PIN" "$READER" "$WRITER" > /config/demo.env

echo "vault   $ID"
echo "pin     $PIN"
echo "reader  $READER"
echo "writer  $WRITER"
