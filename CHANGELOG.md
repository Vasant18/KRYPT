# Changelog

## 0.1.1

Release files are named like the other products: `krypt-v0.1.1-linux-arm64.tar.gz`,
with a `SHA256SUMS` file beside them. Each tarball holds `krypt`, `kryptd`, the
examples and the project's top-level documents.

## 0.1.0

The first release.

- Backups encrypted under a per-backup data key, wrapped to each recipient with
  the hybrid X25519 and ML-KEM-768 exchange; AES-256-GCM in 64 KiB segments.
- A hash-chained history signed with ML-DSA and Ed25519 together, with
  certificates, revocation and a published policy of accepted algorithms.
- Retention locks, rotation of recipients and signers without re-encrypting
  data, and a takeover when a signer key is stolen.
- `kryptd`, a blind store that checks every record, over TLS 1.3 with the hybrid
  key exchange only and a pinned certificate; `kryptd health` for monitors.
- `krypt` for keys, certificates, vaults, backups, restores and checks, and
  `--version` on both programs.
- Release tarballs (`make dist`), container images and a compose file.
