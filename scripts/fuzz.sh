#!/bin/bash
# Runs every fuzzer for a few seconds each: scripts/fuzz.sh [seconds]
set -euo pipefail
cd "$(dirname "$0")/.."
secs="${1:-20}"
while read -r pkg name; do
	echo "== $pkg $name"
	go test -run xxx -fuzz "^${name}\$" -fuzztime "${secs}s" "$pkg"
done <<'LIST'
./internal/armor FuzzDecode
./internal/wire FuzzReader
./sign FuzzParseKeys
./sign FuzzVerify
./kem FuzzParseAndUnwrap
./keyfile FuzzOpen
./stream FuzzOpen
./cert FuzzParse
./chain FuzzParse
./vault FuzzDecodeTree
./vault FuzzValidPath
./store/remote FuzzParseRecords
LIST
