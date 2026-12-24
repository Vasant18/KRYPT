# KRYPT

A backup vault built for the post-quantum transition.

Someone who records encrypted traffic or stored backups today can keep them
until a quantum computer can read them ("harvest now, decrypt later"). KRYPT
encrypts backups so that recording them gains nothing, and signs them so that
a forged or altered backup is refused even by an attacker who controls the
storage. Both use **hybrid** schemes: breaking a backup needs ML-KEM-768 **and**
X25519 broken, and forging one needs ML-DSA **and** Ed25519 broken. If a new
scheme turns out weak, the old one still holds.

It is written entirely with Go's standard library (`crypto/mlkem`,
`crypto/hpke`, `crypto/mldsa`, `crypto/tls`). No primitive is implemented here.
What is here is the protocol around them: the formats, the key management, the
signed history, and the checks, which is where real systems break.

- **Backups** are cut into encrypted objects in 64 KiB authenticated segments,
  each backup under its own key, each key wrapped to every recipient with HPKE
  and the X25519 + ML-KEM-768 hybrid.
- **History** is a hash-linked chain of records signed with ML-DSA and Ed25519
  together, rooted in a key kept offline. A server stores the chain and checks
  every record, but can read no data.
- **Keys rotate** without touching data: a recipient key is replaced by
  wrapping each backup's key anew, a stolen signing key is revoked from a record
  number, and a new algorithm can be introduced by policy.
- **The connection** is TLS 1.3 with the hybrid key exchange and nothing else,
  to a pinned certificate.

## Quick start

```sh
export KRYPT_PASSPHRASE='a long passphrase'      # or let krypt ask

krypt keygen root      -out root.key             # offline; also writes root.key.pub
krypt keygen signer    -out signer.key
krypt keygen recipient -out ops.key
krypt cert -root root.key -key signer.key.pub -usage sign      -subject "alice signer" -out signer.crt
krypt cert -root root.key -key ops.key.pub    -usage recipient -subject "ops"          -out ops.crt
krypt policy -root root.key -out policy.krypt

krypt init -store dir:/backups/vault -root root.key.pub -policy policy.krypt \
    -signer signer.key -signer-cert signer.crt -recipient ops.crt -name "alice's vault"
#   vault 7f6e…  created      (use it with: -vault 7f6e…)

V="-store dir:/backups/vault -root root.key.pub -vault 7f6e…"
krypt backup $V -signer signer.key -signer-cert signer.crt -lock 30d ~/Documents
krypt list   $V
krypt verify $V -deep
krypt restore $V -backup 2 -key ops.key -to ~/restored
```

Against a server, `-store https://host:7900/v1/vaults/ID`, the certificate pin
in `KRYPT_PIN` (or `-pin`), and the token in `KRYPT_TOKEN`. See
[docs/server-and-tls.md](docs/server-and-tls.md).

## Documentation

| | |
|---|---|
| [docs/formats.md](docs/formats.md) | Every structure that is signed or hashed, byte by byte |
| [docs/keys-and-trust.md](docs/keys-and-trust.md) | The root, certificates, recipients, revocation |
| [docs/chain.md](docs/chain.md) | What a record has to be; untrusted records; rollback and fork |
| [docs/backup-and-restore.md](docs/backup-and-restore.md) | Objects, keys and restore checks |
| [docs/rotation.md](docs/rotation.md) | Rotating recipients and signers, changing algorithms |
| [docs/server-and-tls.md](docs/server-and-tls.md) | The blind store and its connection |
| [docs/threat-model.md](docs/threat-model.md) | Attackers, defences, and the limits |
| [docs/numbers.md](docs/numbers.md) | Sizes and timings |
| [DESIGN.md](DESIGN.md) | The design the code follows |
| [RUNNING.md](RUNNING.md) | Running the tests and scripts |

## Status

| Part | Status |
|---|---|
| Hybrid signatures, recipient keys, sealed key files | done |
| Segmented encryption | done |
| Certificates, revocation and suite policy | done |
| The signed chain and its verification | done |
| Backup and restore against a directory | done |
| Key rotation, signer takeover, retention locks, deletion | done |
| Server over post-quantum TLS | done |
| Command-line tools | done |
| Fuzzers, tamper tests, crash tests, benchmarks | done |
