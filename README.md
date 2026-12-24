# KRYPT

Someone who copies your encrypted backups today can keep them until a quantum
computer can read them: *harvest now, decrypt later*. A forged or swapped backup
is the other half of the problem, because a restore trusts whatever the store
hands back.

KRYPT is a backup vault built for that. Every backup is encrypted under a hybrid
key that needs **ML-KEM-768 and X25519** both broken before it opens. Every
record in the vault's history is signed with **ML-DSA and Ed25519** together, and
a client checks both halves. The storage server holds ciphertext it cannot read,
and a client trusts nothing it says without checking.

It is Go's standard library and nothing else (`crypto/mlkem`, `crypto/hpke`,
`crypto/mldsa`, `crypto/tls`): no primitive is written here. What is written here
is the protocol around them, which is where backup tools tend to break.

![KRYPT: the keys, the vault and the server](docs/diagrams/krypt-architecture.svg)

## Try it

Go 1.27 or later. Everything below happens in a scratch directory and leaves
nothing behind.

```sh
go build -o /tmp/krypt-bin/ ./cmd/krypt ./cmd/kryptd
export PATH=/tmp/krypt-bin:$PATH KRYPT_PASSPHRASE='a long passphrase'
mkdir /tmp/kd && cd /tmp/kd && mkdir docs && echo "quarterly figures" > docs/report.txt

krypt keygen root      -out root.key        # also writes root.key.pub
krypt keygen signer    -out signer.key
krypt keygen recipient -out ops.key
krypt cert -root root.key -key signer.key.pub -usage sign      -subject "alice signer" -out signer.crt
krypt cert -root root.key -key ops.key.pub    -usage recipient -subject "ops"          -out ops.crt
krypt policy -root root.key -out policy.krypt

ID=$(krypt init -state state.json -store dir:vault -root root.key.pub -policy policy.krypt \
       -signer signer.key -signer-cert signer.crt -recipient ops.crt -name "demo" | awk '/^vault/{print $2}')
V=(-state state.json -store dir:vault -root root.key.pub -vault "$ID")

krypt backup  "${V[@]}" -signer signer.key -signer-cert signer.crt -lock 30d docs
#  backup 8f47…  as record 2: 1 files, 0 directories, 18 B read, 134 B stored
krypt verify  "${V[@]}" -deep
#  chain verified: 2 records, 1 live backups, head 7dc7…
#  objects: 2 checked (134 B), every one read and hashed
krypt restore "${V[@]}" -backup 2 -key ops.key -to restored
```

Now break it. Flip a byte in a stored object and the vault says so; delete the
backup and the lock says no:

```sh
printf '\xff' | dd of="$(find vault -type f -path '*objects*' | head -1)" bs=1 seek=40 conv=notrunc
krypt verify "${V[@]}" -deep
#  PROBLEM: backup 8f47…, object 1 (0d62e5…): vault: an object is not what the signed manifest says: its hash differs
krypt restore "${V[@]}" -backup 2 -key ops.key -to again
#  krypt: vault: "report.txt": vault: an object is not what the signed manifest says: its hash differs   (nothing is written)
krypt delete "${V[@]}" -backup 2 -signer signer.key -signer-cert signer.crt
#  krypt: vault: the record would not be trusted: backup 8f47… is locked until 2027-01-23T22:24:25Z
cd / && rm -rf /tmp/kd /tmp/krypt-bin
```

`krypt` remembers the newest history it has seen for each vault (in
`~/.krypt/state.json`, or the `-state` file), which is how it notices a server
that has been rolled back. `scripts/e2e.sh` runs the same story against a real
`kryptd` over post-quantum TLS: a tampered object, a rolled-back server and a
wrong certificate pin are each refused.

## Three keys, three jobs

| Key | Scheme | Lives | It does | If it is stolen |
|---|---|---|---|---|
| **Root** | ML-DSA-87 + Ed25519 | offline | Certifies every other key, signs revocations and the policy of accepted algorithms | It is the trust anchor, so it never goes online. A client is told the root explicitly and never learns it from the vault it is checking |
| **Signer** | ML-DSA-65 + Ed25519 | with the backup job | Signs every record in the vault's history | The root revokes it from a record number; later records by it are untrusted and a new signer takes over. Until then it can add backups and delete any that are not locked |
| **Recipient** | ML-KEM-768 + X25519 | ops online, escrow offline | Opens backups: each backup's data key is wrapped to every recipient | Opens every backup wrapped to it. A copied key cannot be recalled |

Signatures are *composite*: both halves are always checked, and a record with one
good half is refused. Every algorithm is named in a *suite* that sits under the
signature, and the root publishes a policy of the suites a vault accepts, so a
backup cannot be quietly downgraded and a weak scheme can be retired.

## What the server can and cannot do

`kryptd` keeps each vault's objects and record chain.

| It can | It cannot |
|---|---|
| Store ciphertext and check every record it is given: signature, place in the chain, objects it holds, retention locks | Read data, file names or keys |
| Refuse to delete a backup while its lock runs, by its own clock | Forge a record: that needs the signer's key |
| Serve an old but genuine history | Hide that from a client that has seen the vault before: a shorter chain is a rollback, a different one a fork |

A vault exists only because the operator listed it with its root key, so a stolen
writer token cannot claim a new one. The connection is TLS 1.3 with the hybrid
key exchange `X25519MLKEM768` and nothing else; the client pins the server
certificate and checks the group that was negotiated. **The server's certificate
is classical (ECDSA P-256), because Go's TLS has no post-quantum certificates
yet.** It authenticates the server; recorded traffic does not depend on it.

## Rotating a key without re-encrypting

![Rotating a recipient key](docs/diagrams/rotation.svg)

A recipient key is replaced by unwrapping each backup's data key and wrapping it
to the new key: one key operation per backup, about 0.2 ms, and the data is never
touched. It stops the old key receiving *new* backups. It does not recall what the
old key could already open, because the old wrapped key stays in the signed
record: treat anything a possibly copied key reached as exposed. A new algorithm
goes in the same way, by policy and a rotation, if one is ever broken.

## What it does not cover

- **First connection.** A client that has never seen a vault cannot tell whether
  the chain is the newest, so the first connection is an explicit act
  (`-vault ID` or `-first-use`).
- **A stolen signer** can delete unlocked backups until it is revoked. Lock the
  ones that matter.
- **Key files** are sealed with PBKDF2 (600,000 iterations), the standard
  library's choice; a memory-hard function would be better. Key material in
  memory is not zeroed.
- **No deduplication**: each backup encrypts everything anew, so the server
  learns nothing about what repeats, at a cost in space. File sizes are visible;
  names, modes and contents are not.
- **A writer can fill the disk** with objects no record lists; the server has no
  quotas. Times, owners, links and special files are not backed up.

[docs/threat-model.md](docs/threat-model.md) has every attacker and what each
defence rests on.

## Numbers

Apple silicon laptop, one run each; [docs/numbers.md](docs/numbers.md) has the
rest and how to repeat them.

| | |
|---|---|
| Sign / verify a record (ML-DSA-65 + Ed25519) | 414 µs / 144 µs; 3,375 B signature |
| Wrap / unwrap a data key (X25519 + ML-KEM-768) | 122 µs / 84 µs |
| Backup / restore of a directory | about 210 / 470 MB/s |
| Upload / download over pinned TLS | about 470 / 950 MB/s |
| TLS 1.3 handshake, classical / hybrid | 1.4 ms / 1.9 ms |

## Reading further

| | |
|---|---|
| [docs/keys-and-trust.md](docs/keys-and-trust.md) | The root, certificates, recipients, revocation |
| [docs/chain.md](docs/chain.md) | What a record must be; untrusted records; rollback and fork |
| [docs/backup-and-restore.md](docs/backup-and-restore.md) | Objects, keys and the restore checks |
| [docs/rotation.md](docs/rotation.md) | Recipients, signers, algorithms |
| [docs/server-and-tls.md](docs/server-and-tls.md) | The blind store and its connection |
| [docs/formats.md](docs/formats.md) | Every structure that is signed or hashed, byte by byte |
| [docs/diagrams](docs/diagrams) | The backup and restore sequence, and the sources of every diagram |
| [RUNNING.md](RUNNING.md) | Tests, fuzzers, crash tests and the end-to-end script |

`go test -short ./...` runs in under a minute and needs no network.
