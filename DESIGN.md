# KRYPT — design

KRYPT is a backup vault built for the post-quantum transition. It encrypts
backups so that a recording made today cannot be decrypted by a quantum
computer later ("harvest now, decrypt later"), and it signs them so that a
forged or altered backup is refused even by an attacker with one. It does
both with hybrid schemes, so security never drops below today's classical
algorithms if a new post-quantum scheme turns out weak.

The server stores ciphertext it cannot read, and it refuses anything that is
not correctly signed and correctly chained. The client trusts nothing the
server says without checking it.

Everything is in the Go standard library (Go 1.27): `crypto/mlkem`,
`crypto/hpke`, `crypto/mldsa`, `crypto/ed25519`, `crypto/aes`,
`crypto/cipher`, `crypto/sha256`, `crypto/hkdf`, `crypto/pbkdf2` and
`crypto/tls`. No cryptographic primitive is written here. What is written
here is the protocol around them: formats, key management, chains and
verification. That is where real systems break.

## Algorithms

| Job | Scheme | Why |
|---|---|---|
| Wrap a backup's data key to a recipient | HPKE (RFC 9180) with the X-Wing-style hybrid KEM `MLKEM768X25519`, `HKDF-SHA256`, `AES-256-GCM` | Breaking it needs both ML-KEM-768 and X25519 broken |
| Encrypt data | AES-256-GCM in 64 KiB segments, STREAM construction | 256-bit keys keep a margin against Grover's algorithm. Segments allow streaming and catch truncation and reordering. |
| Sign manifests and chain records | Composite ML-DSA-65 + Ed25519: both signatures over the same message, both must verify | ML-DSA-65 is FIPS 204 level 3, and Ed25519 is the classical fallback |
| Sign certificates and revocations (root) | Composite ML-DSA-87 + Ed25519 | The root key lives longest, so it gets the strongest parameter set |
| Hash | SHA-256 | Content addresses, chain links |
| Protect private key files | PBKDF2-HMAC-SHA256 (600,000 iterations) → AES-256-GCM | A standard-library choice. `docs/` says why scrypt or Argon2 would be better. |
| Transport | TLS 1.3 with only `X25519MLKEM768`, and a pinned server certificate | A connection that negotiates anything else is refused |

Every algorithm has an identifier (a **suite**), and the suite is written
under the signature. A verifier holds a policy of accepted suites, so a
backup cannot be quietly downgraded to a weaker scheme, and an old scheme
can be retired by refusing it.

## Keys and trust

```
            root key (ML-DSA-87 + Ed25519)        kept offline
              │ issues certificates, signs revocations
      ┌───────┴──────────────┬───────────────────────┐
      ▼                      ▼                       ▼
 signer cert            recipient cert          recipient cert
 (ML-DSA-65+Ed25519)    (MLKEM768X25519)        (MLKEM768X25519)
 signs manifests        "ops" key, online       "escrow" key, offline
```

- **Certificates** are KRYPT's own small format, because X.509 has no
  standard library support for ML-DSA yet. A certificate holds a serial, a
  subject, a usage (`sign` or `recipient`), the public keys, a validity
  period, the issuer's key ID and the issuer's composite signature. A key ID
  is the SHA-256 of the canonical public key encoding, truncated to 16 bytes.
- **Revocation list:** signed by the root, numbered, and only ever growing.
  An entry is a certificate serial plus a reason:
  - `retired`: valid for chain records before the point it names;
  - `compromised`: no signature by the key is trusted after the last chain
    record the revocation names, and records after it must be re-signed.
- **Key files:** private keys are stored sealed with a passphrase (from
  `KRYPT_PASSPHRASE`, or a prompt), mode 0600. `krypt keygen` refuses to
  overwrite an existing file.

## Vault chain

A vault is an append-only hash chain of records. Each record is signed by a
current signer certificate:

| Record | Holds |
|---|---|
| `genesis` | The vault ID, the root key ID, the accepted suites, the first signer and recipient certificates |
| `backup` | One backup's manifest (below) |
| `rewrap` | New wrapped data keys for earlier backups, to a new recipient. Lets a recipient key rotate, or a KEM be replaced, without touching data. |
| `signer` | A new signer certificate takes over; the old one is retired from here |
| `recipients` | A changed set of recipients for future backups |
| `revocation` | A copy of the root's latest revocation list, so the chain carries it |
| `delete` | Backups whose retention lock has passed and which may be removed from storage |

Every record has a sequence number, the hash of the previous record, a time,
a body, the signer's certificate serial and the composite signature. A
signature covers a domain-separated encoding: `"KRYPT record v1\0"` ‖ the
canonical bytes. It therefore cannot be replayed as any other kind of
signed object.

Verification walks the chain from genesis:

- every link matches;
- every signature verifies under a certificate that was valid, was meant for
  signing, was issued by the vault's root, and was not revoked for that
  record;
- every suite is accepted;
- sequence numbers have no gaps.

The client remembers the newest head it has verified (`state.json`). If a
server shows an older head (rollback) or a different record at a known
sequence number (fork), the client refuses and says which.

## Backups

```
 directory ──walk──▶ files ──segments──▶ AES-256-GCM (data key) ──▶ objects (ciphertext)
                                                                       │
     data key ──HPKE X-Wing──▶ wrapped key per recipient               │
                                                                       ▼
 manifest: clear header (objects: id, size, sha256 of ciphertext; recipients; suites)
           sealed body (paths, modes, sizes, sha256 of plaintext) under the data key
           signed into the chain as a backup record
```

- Every backup has its own random 32-byte **data key**. From it, HKDF
  derives a key per file object and a key for the sealed body. A leaked data
  key therefore exposes one backup, and a leaked derived key one object.
- **Segments** (STREAM): a file's plaintext is cut into 64 KiB segments. The
  nonce for segment *i* is a 7-byte random prefix, *i* as 4 bytes, and one
  byte set to 1 on the last segment. The AAD binds the object ID. Reordered,
  dropped, duplicated or truncated segments all fail to open. So does moving
  an object into another backup.
- **Objects** are named by the SHA-256 of their ciphertext. The server can
  check what it stores without any key. Identical plaintext in two backups
  encrypts differently, so the server learns nothing about equality.
- The **sealed body** holds the file tree: relative paths, modes, sizes and
  plaintext SHA-256. It is opened only by a recipient. On restore every path
  is checked: relative, no `..`, no absolute paths, no duplicates. Restore
  writes through `os.Root`, so a hostile manifest cannot write outside the
  target.
- **Restore** checks the chain, then each object's ciphertext hash, then
  each segment's tag, then each file's plaintext hash. It writes into a
  temporary directory and renames it into place, so a failed restore leaves
  nothing half-written.

## Rotation and crypto-agility

- **Recipient rotation:** `krypt rotate recipient` makes a new recipient key.
  The root certifies it, and a `rewrap` record wraps every live backup's data
  key to it. Data is untouched, so rotation costs one KEM operation per
  backup. The old private key can then be destroyed.
- **Signer rotation:** the root certifies a new signer. A `signer` record,
  signed by the old signer, hands over, and the old certificate is marked
  retired from that point.
- **Suite migration:** if ML-KEM-768 were broken, a new suite would be
  added to the accepted list (a record signed by the current signer, carrying
  a root-signed policy). Then a `rewrap` to the new KEM, then retiring the
  old suite.
- **Compromised signer:** the root revokes it as `compromised` from a
  record onward. Records after that must be re-signed by a new signer, or
  verification stops there.

## Server (`kryptd`)

A blind store with an HTTP API:

| Route | Who | What |
|---|---|---|
| `PUT /v1/vaults/{id}/objects/{sha256}` | a writer | Stores an object. The body must hash to the name. Put-only: no overwrite, no delete. |
| `HEAD /v1/vaults/{id}/objects/{sha256}` | a writer | Tells whether an object is present |
| `GET /v1/vaults/{id}/objects/{sha256}` | a reader | Reads an object |
| `POST /v1/vaults/{id}/records` | a writer | Appends a record. The server checks the signature and certificate against the vault's root, checks `seq = head + 1` and `prev = head hash`, checks every object a backup lists is present with the right hash, and checks the retention lock on `delete` records. |
| `GET /v1/vaults/{id}/records?from=N` | a reader or a writer | Reads chain records |
| `GET /v1/vaults/{id}/head` | a reader or a writer | The newest record's sequence number and hash |

- The server holds no private keys and cannot decrypt. It refuses an
  unsigned, mis-signed, forked or out-of-order record. A stolen writer token
  therefore cannot rewrite history; it can only add correctly signed
  records, which needs the signer key too.
- **Retention:** a backup may carry `lock_until`. The server refuses a
  `delete` record for it before then, and frees objects only after an
  accepted `delete`.
- **TLS:** `kryptd` serves TLS 1.3 with `CurvePreferences = [X25519MLKEM768]`
  and no other group. The client pins the server certificate's SHA-256, and
  after the handshake it checks the negotiated group. A connection that is
  not post-quantum is refused even if the certificate matches.
- **Tokens:** separate reader and writer tokens per vault, compared in
  constant time.

The client can also use a plain directory as its store (`-store dir:PATH`),
for tests and for air-gapped copies. The same checks run in the client
either way.

## Interfaces

| Command | What it does |
|---|---|
| `krypt keygen root\|signer\|recipient -out FILE` | Make a key, sealed with a passphrase |
| `krypt cert -root KEY -key PUB -usage sign\|recipient -days N` | Issue a certificate |
| `krypt revoke -root KEY -serial S -reason retired\|compromised -from SEQ` | Add to the revocation list |
| `krypt init -store S -root PUB -signer KEY -recipients CERT…` | Write the genesis record |
| `krypt backup -store S DIR [-lock 30d]` | Back up a directory |
| `krypt list -store S` | Verified chain, one line per record |
| `krypt verify -store S [-deep]` | Check the chain. `-deep` also downloads and checks every object. |
| `krypt restore -store S -backup N -key RECIPIENT -to DIR [-path P]` | Restore all of a backup, or part of it |
| `krypt rotate recipient\|signer …` | Rotate keys as above |
| `krypt inspect FILE` | Print a key, certificate or record, without secrets |
| `kryptd -root DIR -listen ADDR -cert … -key …` | Run the server |
| `krypt bench` | Measure the operations below |

## Threat model

| Attacker | What they can do | What KRYPT ensures |
|---|---|---|
| Records traffic now, has a quantum computer later | Breaks X25519 and Ed25519 | Data keys stay safe: ML-KEM-768 still protects them. TLS used ML-KEM too. |
| Controls the storage server | Reads, drops, reorders or replaces stored bytes; serves old heads | Ciphertext only. Any change, drop or rollback is detected by the client. |
| Has a writer token | Uploads garbage, tries to append records | Records without a valid signer signature are refused. Objects are content-addressed. |
| Steals an online recipient key | Decrypts backups wrapped to it | Rotate the recipient (rewrap) and destroy the old key. The escrow recipient stays offline. |
| Steals the signer key | Signs forged records | The root revokes it as compromised. The root is offline. |
| Sends a hostile manifest to a restoring client | Path traversal, huge sizes, zip bombs | Paths checked, writes confined with `os.Root`, sizes bounded by the signed header |
| A future weakness in one PQ scheme | — | Hybrid everywhere. Suites under signature. Rewrap migrates keys without re-encrypting data. |

Not covered: a compromised client host while it holds keys, side channels
in the standard library, and denial of service by a server that refuses to
serve.

## Tests

- **Golden vectors:** formats are pinned with `testing/cryptotest`'s
  deterministic randomness. Each encoding (key, certificate, record,
  segment) has a fixed expected byte string.
- **Tamper suite:**
  - flip each byte of a record, a certificate and an object, and expect a
    precise refusal;
  - drop, reorder, duplicate or truncate segments;
  - swap objects between backups;
  - roll back or fork a head;
  - downgrade a suite;
  - use a revoked, expired or wrong-usage certificate;
  - put path traversal in a sealed body.
- **Property tests:** backup then restore gives back the tree byte for byte,
  across random trees (empty files, deep paths, large files, Unicode names).
- **Crash tests:** kill the client during backup and during restore. The
  store stays consistent, and the target is either the old state or the full
  new one.
- **Fuzzers:** every decoder (key, certificate, record, manifest, segment
  stream, revocation list).
- **Benchmarks:** key generation, sign and verify, and encapsulation and
  decapsulation for classical, PQ and composite schemes. Also encryption
  throughput, and backup and restore MB/s. Size overhead per record and per
  recipient is printed in `docs/numbers.md`.

## Parts

| Part | Status |
|---|---|
| Suites, composite signatures, recipient keys, sealed key files | done |
| Segmented encryption | done |
| Certificates and revocation | done |
| Records, chain and verification | done |
| Backup and restore against a directory store | done |
| Rotation: recipient rewrap, signer hand-over, compromise | done |
| Server: blind store, record checks, retention, PQ-only TLS | done |
| CLI | done |
| Hardening: golden vectors, tamper suite, fuzzers, crash tests, benchmarks | done |

## What changed from the first design

The design above is what was planned. These are the places where building it,
and the reviews of it, changed it. The documents under `docs/` describe the
code as built.

- **Untrusted records, not a stopped chain.** A record signed by a revoked or
  handed-over certificate, or that breaks a rule of the vault (a locked delete,
  a wrap to a recipient outside the set), still links into the chain and
  changes nothing. The first design said verification would stop there, which
  would have let one bad record shut a vault. `krypt verify` lists such records
  and exits 3 unless told to accept them. Only a record that cannot be
  attributed to anyone, or whose signature or link is wrong, is a hard error.
- **A policy record and a takeover signer record.** The record kinds gained
  `policy` (the root's suite policy) and a `signer` record may carry the root's
  revocation list, so a server learns of the revocation from the record that
  needs it. A certificate the vault does not know is accepted in no other way.
- **Replay from genesis.** There is no checkpoint to start from. A client
  verifies the whole chain, and remembers the newest head it has seen.
- **Writers read the chain, not the objects.** A writer token can read the
  head and the records it appends to, because it cannot build a record without
  them; only a reader token reads stored objects.
- **A client knows which vault it expects.** A client is told the vault ID, or
  binds a store's location to a vault the first time on purpose (`-first-use`).
  The remembered head is looked up under an identity the store cannot choose.
- **Remembered revocations are per root,** kept as one entry per certificate
  (the strictest seen), and a client refuses rather than forgets when its state
  file is full.
- **One object, one backup.** A record that lists an object another backup
  already lists is untrusted, and a delete frees only objects no live backup
  lists. Without this, deleting an unlocked backup could free a locked one's data.
- **A vault is provisioned with its root.** The server is given each vault's
  root key by the operator and accepts only a genesis rooted in it; no request
  creates a vault.
- **Pacing and shares.** Every transfer is held to a minimum rate, and
  concurrency is shared per vault as well as globally, instead of one global
  semaphore.
- **The server checks times on its own clock,** both for a record's date and
  for retention locks.
- **The TLS connection pins the server's self-signed certificate** and checks
  the version and key exchange again after the handshake. The certificate's
  signature is ECDSA, which the standard library's TLS cannot yet replace.
- **Commands.** `publish list|policy` puts the root's list or policy into a
  vault; `revoke` makes a list offline; `rotate signer -takeover` installs a new
  signer when the old one is revoked; `-vault` and `-first-use` say which vault
  to expect.
