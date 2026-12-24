# Threat model

What KRYPT defends against, what each defence rests on, and what it does not
cover.

## Assumptions

- The root key is kept offline, and its passphrase is not guessed.
- Go's standard library implements ML-KEM, ML-DSA, X25519, Ed25519, AES-GCM,
  HKDF and TLS correctly. KRYPT writes no primitive.
- A client's state file (`state.json`) is as safe as the client's own
  account: an attacker who can edit it can make the client forget a head.
- The first connection to a store is made once, on purpose (see below).

## By attacker

| Attacker | What they can do | What KRYPT ensures | Rests on |
|---|---|---|---|
| Records traffic now, has a quantum computer later | Breaks X25519 and Ed25519 | Backups and connections stay confidential: the data key is wrapped with ML-KEM-768 as well as X25519, and TLS used the same hybrid | hybrid KEM, AES-256 |
| Controls the storage server | Reads, drops, reorders, replaces or serves old stored bytes | Ciphertext only. A changed, swapped, cut or reordered object fails its tag and its signed hash. A changed or dropped record breaks a signature or a link. A shorter chain is a rollback, a different one a fork, to a client that has seen the vault before | AEAD, composite signatures, the remembered head |
| Holds a writer token | Uploads objects, tries to append records | Records need the signer's signature and must follow the head, list objects the server holds, and break no lock. It adds orphan objects at worst | server checks |
| Holds a reader token | Reads ciphertext and records | Nothing of use without a recipient key | encryption |
| Steals a recipient key | Opens every backup wrapped to it | It stops receiving new backups once rotated out. Backups it could already open **stay open to whoever has the key**: a copied key cannot be recalled | key hygiene |
| Steals the signer key | Signs records until the root revokes it | The root revokes it from a record number; later records by it are untrusted and change nothing; a new signer takes over; earlier backups restore. Until then it can add backups, and **delete any backup not under a retention lock** | revocation, retention locks |
| Presents a malicious manifest to a restore | Path traversal, setuid files, wrong sizes, huge trees | Paths checked, writes confined with `os.Root` to a staging directory, modes limited to permission bits, sizes and hashes held to the signed values, a tree of more than 512 MiB refused | restore checks |
| Plays one backup's objects or keys against another | Moves objects or wrapped keys between backups or vaults | Streams and wrapped keys are bound to their vault, backup and position; one object belongs to one backup | binding, chain rule |
| Serves a different vault with a clean history | Swaps in another vault under the same root | The client expects a vault ID, or a binding it recorded for the location, and refuses another | vault ID, binding |
| A future weakness in one scheme | | Hybrid everywhere; suites are under signature and policy; rewrap moves keys to a new scheme without re-encrypting data | crypto-agility |

## Known limits

- **Freshness on the first run.** A client that has never seen a vault cannot tell whether the chain it is shown is the newest. The first connection to a store is an explicit decision (`-vault`, or `-first-use`), and after it the head is remembered. Until then a server can show an old but genuine chain.
- **A stolen signer can delete unlocked backups** between the theft and the revocation. Lock backups that matter; a lock cannot be undone by anyone, including the signer, until its time passes (by the server's clock, which is the one more thing to protect).
- **A stolen recipient key** exposes what it could open (above).
- **The server certificate is classical** (ECDSA P-256), because Go's TLS has no post-quantum certificates yet. It authenticates the server to the client; it does not expose recorded data later, and the vault's integrity does not depend on it.
- **Key material in memory** is not zeroed: Go gives no way to promise that. A host that is compromised while it holds a key has lost it.
- **Passphrase hashing** is PBKDF2 (600,000 iterations), the standard library's choice. A memory-hard function such as scrypt or Argon2 would be a better one, and would need a package from outside the standard library.
- **No deduplication.** Each backup encrypts everything anew, so the server learns nothing about what repeats between backups, and pays for it in space.
- **File sizes are visible.** The signed header lists each object's size. Names, modes and contents are not.
- **Time and owners are not stored.** A restore does not set modification times or owners, and symbolic links and special files are not backed up.
- **Memory.** A client or server holds every manifest of a vault in memory (about 40 bytes for each object), and a restore holds the file tree (up to 512 MiB).
- **Resources a writer can use.** A writer token can fill a server's disk with objects no record lists. There are no quotas.
- **Revocations are kept for a million certificates.** Past that a client refuses to go on, rather than forget one.
- **A client whose state file is lost** starts from first use again.

## What was reviewed

Three questions came up in review and changed the design:

- *Can one backup's deletion free another's data?* Not now: a record that lists an object any earlier backup listed is untrusted, and a delete frees only objects no live backup lists.
- *Can a store choose which vault a client believes it is talking to?* Not now: a client names the vault it expects, or binds a location to one the first time, on purpose.
- *Can what one root revoked affect another root's vaults, or be forgotten?* Not now: a client keeps every revocation, per root, and refuses rather than dropping one.

On the server: a vault belongs to the root its operator gave it, and every transfer is held to a pace with a share of the concurrency per vault.
