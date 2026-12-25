#!/bin/bash
# A scheduled KRYPT backup: back up a directory, locked against deletion, then
# check the vault's history. Settings come from the environment, usually
# /etc/krypt/backup.env (see examples/backup.env) through systemd or cron.
set -euo pipefail

: "${KRYPT_STORE:?}" "${KRYPT_VAULT:?}" "${KRYPT_PIN:?}" "${KRYPT_ROOT:?}"
: "${KRYPT_SIGNER_KEY:?}" "${KRYPT_SIGNER_CERT:?}" "${KRYPT_WRITER_TOKEN:?}" "${KRYPT_SOURCE:?}"

common=(-store "$KRYPT_STORE" -root "$KRYPT_ROOT" -vault "$KRYPT_VAULT" -pin "$KRYPT_PIN"
        -state "${KRYPT_STATE:-/var/lib/krypt/state.json}")

export KRYPT_TOKEN="$KRYPT_WRITER_TOKEN"
krypt backup "${common[@]}" -signer "$KRYPT_SIGNER_KEY" -signer-cert "$KRYPT_SIGNER_CERT" \
      -lock "${KRYPT_LOCK:-90d}" -name "$(hostname -s)-$(date -u +%F)" "$KRYPT_SOURCE"

# The chain check needs only what a writer may read; it notices a server that
# has been rolled back since the last run.
krypt verify "${common[@]}"
