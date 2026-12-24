# Formats

Every structure KRYPT signs or hashes has one encoding. A decoder reads a value
and checks that nothing is left over, so an input that decodes is the input the
encoder would have written. Fuzzers hold every decoder to that.

## Basics

Integers are big-endian and fixed width. A byte string is a 4-byte length and
the bytes, with a limit that depends on where it appears. Strings are UTF-8 and
are checked. A bool is 0 or 1; any other byte is refused. A list is a 4-byte
count, with a limit, and the items.

Keys, certificates, revocation lists and policies are stored as PEM text, one
block per file, so they can be read, copied and told apart by their header
line. The block holds the binary encoding below.

## Algorithms

A scheme has a 16-bit identifier. Identifiers are written inside signed
structures, so a verifier knows exactly what protected a record.

| Kind | Identifier | Scheme |
|---|---|---|
| Signature | `0x0100` | Ed25519 alone (never accepted by default) |
| Signature | `0x0201` | ML-DSA-65 and Ed25519 together |
| Signature | `0x0202` | ML-DSA-87 and Ed25519 together |
| Key encapsulation | `0x0020` | DHKEM(X25519) (never accepted by default) |
| Key encapsulation | `0x647a` | MLKEM768-X25519 |
| Cipher | `0x0001` | AES-256-GCM in 64 KiB segments |

## Composite signatures

A composite signature holds an ML-DSA signature and an Ed25519 signature, and
**both must verify**. Each half signs the same message:

```
"KRYPT composite v1\0" | scheme (2 bytes) | purpose length (1) | purpose | message
```

The scheme is inside what is signed, so one half cannot be cut off and passed
as a signature of another scheme. The purpose names what is being signed
(`krypt record`, `krypt certificate`, `krypt revocation list`,
`krypt suite policy`), so a signature made for one cannot be used for another.
The ML-DSA half also carries the purpose as its FIPS 204 context string.

A signature is `scheme (2) | ML-DSA signature | Ed25519 signature`. A key ID is
the first 16 bytes of the SHA-256 of `"KRYPT key id v1\0"` and the key's
encoding.

## Key files

A private key file holds the public key in the clear, so it can be read without
the passphrase, and the private key sealed with AES-256-GCM under a key from
PBKDF2-HMAC-SHA256 (600,000 iterations). The whole header, salt and iteration
count included, is the cipher's additional data. A file cannot be given another
key's header, or a weaker iteration count, without failing to open.

## Segments

A sealed object is `version (1) | nonce prefix (7) | segments`. A segment is
the ciphertext of up to 65,536 plaintext bytes and a 16-byte tag. The nonce of
segment *i* is the prefix, *i* as 4 bytes, and one byte that is 1 only for the
last segment. The additional data is `"KRYPT segment v1\0"` and what the object
is bound to (see [backup-and-restore.md](backup-and-restore.md)).

The last segment is the one that ends the stream, so a stream cut at a segment
boundary does not open: its final segment was not sealed as the last.

## Certificates

```
certificate = bytes(tbs) | bytes(signature)
tbs         = version | serial (16) | subject | usage | not before | not after
              | issuer key ID (16) | public key encoding
```

Usage is `1` (sign) or `2` (recipient). Times are Unix seconds. The signature
is the root's, with the purpose `krypt certificate`.

## Revocation lists

```
list = bytes(tbs) | bytes(signature)
tbs  = version | number | time | count | entries
entry = serial (16) | reason (1: retired, 2: compromised) | from (8)
```

Entries are in strictly ascending serial order, which makes the encoding
canonical. An entry means the certificate may not sign, or be wrapped to, any
record numbered `from` or later.

## Suite policies

A policy lists the signature schemes, key encapsulations and ciphers a vault
accepts, under the root's signature, with a number that only rises.

## Records

```
record = bytes(tbs) | bytes(signature)
tbs    = version | vault ID (16) | seq (8) | previous hash (32) | time (8)
         | kind (1) | bytes(body) | signer serial (16)
```

A record's hash is the SHA-256 of `"KRYPT record hash v1\0"` and the whole
encoding, signature included, so the next record links to the signature too.

| Kind | Body |
|---|---|
| 1 genesis | name, root public key, policy, first signer certificate, recipient certificates |
| 2 backup | a manifest |
| 3 rewrap | a recipient certificate and a list of (backup ID, wrapped key) |
| 4 signer | a signing certificate, and optionally the root's revocation list |
| 5 recipients | the certificates of the recipients of future backups |
| 6 revocation | a revocation list |
| 7 delete | backup IDs |
| 8 policy | a policy |

## Manifests

```
manifest = version | backup ID (16) | name | lock until (8) | cipher (2)
           | wraps: count, (recipient serial (16), bytes(wrapped key))
           | objects: count, (SHA-256 of ciphertext (32), size (8))
```

The first object is the sealed file tree. The others are file contents, in the
order of the files in the tree.

## File trees

```
tree  = version | count | entries
entry = path | type (1 file, 2 directory) | mode (4) | size (8) | SHA-256 (32) | object (4)
```

Entries are in strictly ascending byte order of their paths, which makes the
encoding canonical and rules out repeats. The *k*-th file names object *k*.
A mode is permission bits only (no setuid, setgid or sticky bit). A directory
has no size, hash or object.
