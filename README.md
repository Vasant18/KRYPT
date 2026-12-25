# KRYPT

**A backup vault that stays secret against a quantum computer, and cannot be
forged.**

Someone who copies your encrypted backups today can keep them until a quantum
computer can read them: *harvest now, decrypt later*. Backups are exactly the data
that has to stay secret for years. And a restore trusts whatever the storage hands
back, so a backup that was quietly altered or swapped is as dangerous as one that
was stolen.

KRYPT is a backup vault built for both problems. Each backup is encrypted under a
key that needs **ML-KEM-768 and X25519** both broken before it opens. Every entry in
the vault's history is signed with **ML-DSA and Ed25519** together, and every client
checks both. The storage server holds ciphertext it cannot read, and refuses
anything that is not correctly signed and correctly chained.

It is for a small or mid-size company, or an IT services provider, that has to
keep its own or its clients' data safely for years, and wants a backup target that
a stolen password or a compromised storage box cannot rewrite or read. KRYPT is
written in Go, uses nothing but Go's standard library for cryptography, and ships
as two small programs: `krypt` (keys and clients) and `kryptd` (the server).

![Where KRYPT sits: your servers, the vault server and the key holders](docs/diagrams/where-it-sits.png)

## How you use it

**Day 1: set it up.** On a trusted machine you make a root key, a signer key and two
recipient keys, and put the root and the escrow key in a safe. You run `kryptd` on a
small server, create a vault, and back up your file share. The [deployment
guide](docs/deploy.md) takes this from nothing to a scheduled nightly backup.

**Day 30: it runs itself.** A systemd timer runs `krypt backup` every night and then
`krypt verify`, which also notices a server that has been rolled back. Each month
you restore something and run `krypt verify -deep`; each year you renew the keys. The
[operations guide](docs/operate.md) has the routine and what to alert on.

**The bad day.** The backup host is breached and the signer key is stolen? You bring
the root key out of the safe, revoke the signer from the next record, and a new
signer takes over; the thief cannot touch a locked backup. The storage server was
rolled back to hide a deletion? Your client remembers the newest history it saw and
refuses the older one. You need a file? Any recipient key restores it, and a
restore checks everything before it writes a byte.

## Quick start

With Docker, on any machine (the first run builds the images, which takes a few minutes; later runs take about 40 seconds):

```sh
git clone https://github.com/Vasant18/KRYPT && cd KRYPT
scripts/docker-demo.sh
```

```
ok: the images are built: krypt dev, go1.27.4 linux/arm64
ok: keys, certificates and a policy
vault   fe449eb4dd7e9087f9ba4a8546233e2d
pin     e47ac927b034d489edf5cfe22dba35edcc8703d8a2b159082533e8989f79fa46
ok: kryptd is healthy
backup d789f266202b6c28ce1ee9e638b2fdf4 as record 2: 2 files, 1 directories, 195.3 KiB read, 195.6 KiB stored
chain verified: 2 records, 1 live backups, head 8e6027f9d865ab2d7c86ffa600e4ac70300e40ad5ed6a8bbf895ecbc1254e3d0
objects: 3 checked (195.6 KiB), every one read and hashed
ok: a restore with the escrow key matches the source
ok: the server's data holds no plaintext
  PROBLEM: backup d789f266202b6c28ce1ee9e638b2fdf4, object 0 (f5d327f58a33): vault: an object is not what the signed manifest says: its hash differs
ok: a tampered object is found
all checks passed
```

That script builds the two images, starts `kryptd` in a container, makes a vault,
backs up, verifies, restores and compares, then changes one byte of a stored object
and shows that it is caught. It removes everything when it ends.

Or with Go 1.27 or later, no Docker, in a scratch directory:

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
krypt verify  "${V[@]}" -deep
krypt restore "${V[@]}" -backup 2 -key ops.key -to restored
```

```
backup ac10fe2e3ffc3b0436913776dc5a4a34 as record 2: 1 files, 0 directories, 18 B read, 134 B stored
chain verified: 2 records, 1 live backups, head 5656779460e0e979b645309172123ac6fd7f9a25a5b6461565ddfa4ecd2d04fc
objects: 2 checked (134 B), every one read and hashed
restored 1 files and 0 directories (18 B) to restored
```

Now break it. Change one byte of a stored object, and the vault says so and a
restore refuses; try to delete the locked backup and the lock says no:

```sh
printf '\xff' | dd of="$(find vault -type f -path '*objects*' | head -1)" bs=1 seek=40 conv=notrunc
krypt verify "${V[@]}" -deep
krypt restore "${V[@]}" -backup 2 -key ops.key -to again
krypt delete "${V[@]}" -backup 2 -signer signer.key -signer-cert signer.crt
```

```
  PROBLEM: backup ac10fe2e3ffc3b0436913776dc5a4a34, object 1 (676fe9269cde): vault: an object is not what the signed manifest says: its hash differs
krypt: 1 objects are missing or wrong
krypt: vault: "report.txt": vault: an object is not what the signed manifest says: its hash differs   # nothing is written
krypt: vault: the record would not be trusted: backup ac10fe2e3ffc3b0436913776dc5a4a34 is locked until 2027-01-24T06:17:18Z
```

`scripts/e2e.sh` runs the same story against a real `kryptd` over post-quantum TLS:
a tampered object, a rolled-back server and a wrong certificate pin are each
refused.

## How it works

Three ideas, each of which you can check.

**1. Hybrid everywhere.** Every backup has its own random data key, wrapped to each
recipient with HPKE using the hybrid `X25519 + ML-KEM-768` key exchange. Data is
AES-256-GCM in 64 KiB segments, with the position and the last segment in the nonce,
so a reordered, dropped or cut segment fails to open. Every signature is *composite*:
ML-DSA and Ed25519 over the same bytes, and a record with one good half is refused.
Every algorithm is named in a *suite* that sits under the signature, and the root
publishes a policy of the suites a vault accepts, so a backup cannot be quietly
downgraded and a weak scheme can be retired.

![A backup, the server's checks, and a restore](docs/diagrams/backup-and-restore.png)

**2. A signed history nobody can rewrite.** The vault is a hash chain of records:
`genesis`, `backup`, `rewrap`, `signer`, `delete`. Each is signed by the current
signer, whose certificate was issued by the root. A client remembers the newest head
it has verified, so a server that shows an older history is a *rollback* and a
different history at the same place is a *fork*, and both are refused. A backup can
carry a retention lock, enforced by the server's own clock, that nobody can shorten,
the signer included.

**3. A server that cannot read or forge.** `kryptd` stores ciphertext and checks every
record it is given: the signature, its place in the chain, the objects it lists, the
retention locks. It holds no keys. A vault exists only because the operator listed it
with its root key, so a stolen token cannot claim a new one. The connection is TLS 1.3
with the hybrid key exchange and nothing else, and the client pins the certificate.

### Three keys, three jobs

![The keys, the vault's history, and what a theft costs](docs/diagrams/keys-and-trust.png)

| Key | Scheme | Lives | It does |
|---|---|---|---|
| **Root** | ML-DSA-87 + Ed25519 | Offline, in a safe | Certifies every other key; signs revocations and the policy of accepted algorithms |
| **Signer** | ML-DSA-65 + Ed25519 | On the backup host | Signs every record in the history |
| **Recipient** | ML-KEM-768 + X25519 | Ops: on the admin's laptop. Escrow: offline | Opens backups |

A recipient key can be **rotated** without re-encrypting anything: each backup's
data key is unwrapped and wrapped to the new key, about 0.2 ms per backup. It stops
the old key receiving new backups. It cannot recall what the old key could already
open, because the old wrapped key stays in the signed history: treat anything a
possibly copied key reached as exposed. A new algorithm goes in the same way, by
policy and a rotation, if one is ever broken.

## What you get

| Capability | Status |
|---|---|
| Encrypted backups, hybrid post-quantum key wrapping, AES-256-GCM | ready |
| Signed, hash-chained history; composite ML-DSA + Ed25519 signatures | ready |
| Own certificates and revocation; a published policy of accepted algorithms | ready |
| Retention locks; deletion only after a lock ends | ready |
| Recipient and signer rotation; a takeover when a signer key is stolen | ready |
| `kryptd`, a blind store that checks every record, over pinned TLS 1.3 with the hybrid exchange only | ready |
| Rollback and fork detection, per-vault roots, per-vault tokens | ready |
| Directory store (for air-gapped copies and tests) | ready |
| Release tarballs, container images, compose file, systemd units | ready |
| Replication of a vault to a second server | planned |
| Per-vault quotas and a metrics endpoint | planned |
| A post-quantum certificate for the server | planned (waits for Go's TLS) |

## Configuration

`krypt` takes flags and two environment variables; `kryptd` takes flags and a vaults
file. The settings you will actually change:

| Setting | Where | Default | Meaning |
|---|---|---|---|
| `KRYPT_PASSPHRASE` | environment | prompt | Passphrase of the sealed key files |
| `KRYPT_TOKEN` | environment | none | Reader or writer token for a server |
| `-store` | `krypt` | none | `dir:PATH` or `https://HOST:7900/v1/vaults/ID` |
| `-pin` | `krypt` | none | The server certificate's SHA-256; required over https |
| `-lock` | `krypt backup` | none | How long a backup cannot be deleted, such as `90d` |
| `-state` | `krypt` | `~/.krypt/state.json` | What the client remembers: heads, revocations, bindings |
| `-listen` | `kryptd` | `127.0.0.1:7900` | Where the server listens |
| `-days` | `kryptd init-cert` | 365 | Server certificate lifetime; a new certificate has a new pin |
| the vaults file | `kryptd` | none | Each vault's ID, root public key, reader and writer token |

Everything is in [docs/configure.md](docs/configure.md).

## Running it for real

![A small company's deployment](docs/diagrams/deployment.png)

- **Roles.** A backup host (reads your files, holds the signer key), a small separate
  vault server, an admin laptop, and a safe for the root and escrow keys. The server
  needs TCP 7900 open to the first and the third and a correct clock.
- **Install.** A release tarball (Linux and macOS, amd64 and arm64) or the container
  images; both programs are single static files. `krypt --version` and
  `kryptd --version` say what you have.
- **Size it.** There is no deduplication: each backup stores everything again, so the
  server learns nothing about what repeats. Plan for the size of the data times the
  backups you keep: 300 GB kept as twelve weekly backups is about 3.6 TB. Memory is
  about 40 bytes per stored file.
- **Run it.** A systemd unit for `kryptd` and a service and timer for the backup are
  in `examples/`; `kryptd health` is what a monitor or a container health check runs.
- **Keep a copy.** The vault directory is ciphertext, so copy it offsite (objects
  first, then records) with no key at risk, and test the copy every quarter.
- **Upgrade and renew.** Formats carry a version; certificates are renewed yearly;
  the server certificate's pin changes when it is renewed.

[docs/deploy.md](docs/deploy.md) walks through all of it with real output, and
[docs/operate.md](docs/operate.md) is the routine, the alerts and the playbooks for
a stolen signer, a leaked token, a lost recipient key and a rolled-back server.

## What it protects against, and what it does not

| Attacker | What KRYPT ensures |
|---|---|
| Records your traffic now, has a quantum computer later | Backups and connections stay confidential: data keys are wrapped with ML-KEM-768 as well as X25519, and TLS used the same hybrid |
| Controls the storage server | Sees ciphertext only. A changed, swapped, cut or reordered object fails its tag and its signed hash; a changed or dropped record breaks a signature or a link; a shorter chain is a rollback |
| Holds a writer or reader token | Cannot forge a record (that needs the signer's key) or read plaintext |
| Steals the signer key | The root revokes it from a record number and a new signer takes over; locked backups cannot be deleted in the meantime |
| Sends a malicious manifest to a restore | Paths are checked, writes are confined to a staging directory, modes and sizes are held to the signed values |

[docs/threat-model.md](docs/threat-model.md) has every attacker and what each
defence rests on. These are the limits, stated plainly:

- **The server's TLS certificate is classical** (ECDSA P-256), because Go's TLS has no
  post-quantum certificates yet. It authenticates the server; recorded traffic does not
  depend on it, and the vault's integrity does not rest on it.
- **A stolen recipient key cannot be recalled.** Rotation stops it receiving new
  backups; what it could already open stays open to whoever holds it.
- **A stolen signer can delete unlocked backups** until it is revoked. Lock the ones
  that matter.
- **First connection.** A client that has never seen a vault cannot tell whether the
  history it is shown is the newest. Over https the URL names the vault; for a
  directory store the first use is an explicit act (`-vault ID` or `-first-use`).
- **Key files** use PBKDF2 (600,000 iterations), the standard library's choice; a
  memory-hard function would be better. Key material in memory is not zeroed.
- **No deduplication, no quotas.** Space is the cost of the first; a writer can fill
  the disk with unlisted objects until the second exists. Times, owners, symbolic
  links and special files are not backed up.
- **One server, one directory.** Copy the vault offsite yourself until replication
  exists.

## Measured

Apple silicon laptop, one run each; [docs/numbers.md](docs/numbers.md) has the rest
and how to repeat them.

| | |
|---|---|
| Sign / verify a record (ML-DSA-65 + Ed25519) | 414 µs / 144 µs; 3,375 B signature |
| Wrap / unwrap a data key (X25519 + ML-KEM-768) | 122 µs / 84 µs |
| Backup / restore of a directory | about 210 / 470 MB/s |
| Upload / download over pinned TLS | about 470 / 950 MB/s |
| TLS 1.3 handshake, classical / hybrid | 1.4 ms / 1.9 ms |

Over two hundred tests, and a fuzzer for every decoder. Bugs were planted on purpose to
check that each important rule is really tested. `make check` runs the suite in under
a minute with no network.

## Works with

KRYPT stands alone today: its store is a directory or `kryptd`. It sits beside the
other tools from the same author as one layer of a small-company security stack:
**ARK** is an immutable, self-repairing backup cluster, **Haven** finds a ransomware
attack in backups and restores the last clean copy, **Rewind** records and undoes an
AI agent's actions, **VEIL** is a firewall for AI traffic, **WAYNE** runs agents, and
**Inquest** investigates incidents from logs. Using ARK as a storage backend for
KRYPT's encrypted objects is a natural next step; it is not built.

## Status and support

Version 0.1.0, an early release. It has been tested hard and reviewed repeatedly
(see the threat model), but it has **not had an independent audit**, and its formats
may still change before 1.0: do not make it the only copy of data you cannot lose.
Report a security problem through the Security tab, as described in
[SECURITY.md](SECURITY.md); other problems are ordinary issues. Contributions are in
[CONTRIBUTING.md](CONTRIBUTING.md); changes are in [CHANGELOG.md](CHANGELOG.md).
MIT licence.

## Reading further

| | |
|---|---|
| [docs/deploy.md](docs/deploy.md) | From nothing to a nightly backup: keys, server, schedule, containers, sizing |
| [docs/operate.md](docs/operate.md) | The routine, alerts, drills, rotation, playbooks, renewal, upgrades |
| [docs/configure.md](docs/configure.md) | Every flag, variable, file and limit |
| [docs/keys-and-trust.md](docs/keys-and-trust.md) | The root, certificates, recipients, revocation |
| [docs/chain.md](docs/chain.md) | What a record must be; untrusted records; rollback and fork |
| [docs/backup-and-restore.md](docs/backup-and-restore.md) | Objects, keys and the restore checks |
| [docs/rotation.md](docs/rotation.md) | Recipients, signers, algorithms |
| [docs/server-and-tls.md](docs/server-and-tls.md) | The blind store and its connection |
| [docs/formats.md](docs/formats.md) | Every structure that is signed or hashed, byte by byte |
| [docs/threat-model.md](docs/threat-model.md) | Attackers, defences and known limits |
| [RUNNING.md](RUNNING.md) | Tests, fuzzers, crash tests and the scripts, with their ports |
