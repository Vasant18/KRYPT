# Numbers

Measured on an Apple silicon laptop, Go 1.27, one run each, no other load. They
show relative costs and sizes; timings on other machines will differ. `krypt
bench` prints the same table, and the server figures come from
`go test -run xxx -bench . ./server`.

## Signatures

| Scheme | Key generation | Sign | Verify | Public key | Signature |
|---|---|---|---|---|---|
| Ed25519 (classical, not accepted by default) | 15 µs | 19 µs | 39 µs | 34 B | 66 B |
| ML-DSA-65 + Ed25519 (signer) | 170 µs | 414 µs | 144 µs | 1,986 B | 3,375 B |
| ML-DSA-87 + Ed25519 (root) | 224 µs | 506 µs | 217 µs | 2,626 B | 4,693 B |

Signing with a composite costs about 20 times a classical signature and verifying
about 4 times, and the signature is about 50 times larger. Both are far below anything a backup notices: a record is signed once,
and a client verifies a record in a fraction of a millisecond.

## Key wrapping

| Scheme | Key generation | Wrap a 32-byte key | Unwrap | Public key | Wrapped key |
|---|---|---|---|---|---|
| DHKEM(X25519) (classical) | 34 µs | 75 µs | 41 µs | 34 B | 80 B |
| MLKEM768-X25519 (hybrid) | 79 µs | 122 µs | 84 µs | 1,218 B | 1,168 B |

Rotating a recipient costs one unwrap and one wrap per live backup: about
0.2 ms each, so 10,000 backups rotate in about 2 seconds of computation. The
rewrap records hold about 1.2 KB per backup.

## Encryption

Segmented AES-256-GCM over 16 MiB in memory: about 5.4 GB/s to seal and 5.1 GB/s
to open. The cipher is not what limits a backup.

## A whole vault

64 files, 256 MiB, into and out of a directory store on local disk:

| | Rate |
|---|---|
| Backup | about 210 MB/s |
| Restore | about 470 MB/s |
| Deep verify (read and hash every object) | about 1.6 GB/s |

Backup reads each file once, hashes the plaintext and the ciphertext, encrypts
into a temporary file, then copies it into the store with a final hash and a
sync: that second pass and the syncs are most of its time. Restore decrypts
straight into place.

## Through the server

Over pinned TLS 1.3 to `kryptd` on the same machine, 16 MiB objects:

| | Rate |
|---|---|
| Upload | about 470 MB/s |
| Download | about 950 MB/s |

| TLS 1.3 handshake, with a new connection | Time |
|---|---|
| X25519 (classical) | 1.4 ms |
| X25519MLKEM768 (hybrid) | 1.9 ms |

The hybrid key exchange costs about half a millisecond more per connection, and
adds about 2 KB to the handshake. A client reuses connections, so a backup pays
it a few times.

## Sizes

| | Size |
|---|---|
| Genesis record (root key, policy, one signer and two recipient certificates) | about 29.6 KB |
| A backup record of 64 files, wrapped to 2 recipients | about 8.5 KB |
| One more recipient on a backup | about 1.2 KB |
| One more file in a backup | 40 B in the record, about 55 B plus its path in the tree |
| A signing certificate | 6.8 KB |
| A recipient certificate | 6.0 KB |
| Overhead of encryption | 16 B per 64 KiB segment, and 8 B per object |

Certificates are large because they carry a post-quantum public key and a
composite signature. They appear in the genesis record and once for each change
of signer or recipient, not in every record.

## What the tests take

On the same machine, `go test -short ./...` takes under a minute and
`go test ./...` about 25 seconds of wall time with the packages running in
parallel (the command-line tests are the longest, because each opens real sealed
key files). The race detector over the concurrent packages takes about 70
seconds.
