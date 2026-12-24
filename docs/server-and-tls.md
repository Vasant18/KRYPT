# The server and its connection

`kryptd` is a blind store. It keeps each vault's encrypted objects and record
chain, and can read none of the data. What it does check is the chain.

## Provisioning

A vault exists only because the operator listed it. A vaults file names, for each
vault, its ID, its **root public key**, and a reader and a writer token. No
request creates a vault, and a first record (a genesis) is accepted only if it
names that root. Otherwise anyone holding a writer token for an unused ID could
post a genesis under their own root and own the vault. A server restarted with a
different root for a vault that already has a chain refuses to serve it.

## Tokens

- A **writer** can add objects and records, and read the chain it appends to
  (the head and the records). It cannot read stored objects, so a host that only
  backs up can send data without being able to read any of it back.
- A **reader** can read everything.

A token is 16 characters or more, a vault's two differ, and no token is shared
by two vaults. Tokens are compared in constant time, and an unknown vault looks
the same as a wrong token.

## What the server checks on every record

Everything the client checks (see [chain.md](chain.md)), by the same code:

- the record follows the head, and is for this vault;
- it verifies under the vault's root, signer and policy, and is trusted;
- a backup lists only objects the server holds, at the sizes the manifest
  says, and none that another backup already lists;
- its time is within ten minutes of the server's own clock;
- a delete names no backup still under its retention lock, **by the server's
  clock**, whatever the client's says.

A refused record is not stored, and the vault's state does not move. After an
accepted delete the server frees the objects that no live backup still lists.

## Load

Every transfer, in either direction, is held to a pace: it may never stall for a
whole window (10 s), and over each window it must move at least 16 KiB/s. A
client that is slower is dropped. Each write has a deadline, so a client that
does not read cannot hold a connection. There is no overall read or write
timeout, because objects are large.

Concurrency is shared out: each vault may have 16 requests at once, and all
vaults together 64, so one vault's credentials, or one slow client, cannot take
every slot. Beyond that a request gets a 503. Headers are limited to 16 KiB and
must arrive in 10 s; idle connections are closed after 60 s. Objects are limited
to 16 TiB, records to 64 MiB.

## The connection

TLS 1.3, with one key exchange offered and accepted: the hybrid of X25519 and
ML-KEM-768 (`X25519MLKEM768`). A client that cannot do it is not served, and the
client in turn offers only that exchange. Recording the traffic now and
decrypting it later with a quantum computer finds a key exchange that needs
both X25519 and ML-KEM-768 broken.

The server's certificate is self-signed (`kryptd init-cert`), and clients trust
it by its pin, the SHA-256 of the certificate, given with the address. There is
no certificate authority to ask. After the handshake the client checks again
that the certificate is the pinned one, that the version is 1.3 and that the
group is the hybrid one, so a connection set up any other way is refused.

The certificate itself is an ECDSA P-256 certificate: Go's TLS has no
post-quantum signatures yet. That is the one classical part of the connection.
It protects against an attacker who can impersonate the server **now**; it does
not expose recorded traffic later. What it authenticates is only the server:
the data's integrity and authenticity rest on the vault's own signatures.

## What remains

- **No quotas.** A writer token can fill the disk with objects nobody
  references. Objects that no record lists stay until the operator removes them.
- **Memory.** The server holds every vault's state, including every manifest,
  in memory: about 40 bytes for each object. A vault of a hundred backups of a
  hundred thousand files each needs about 400 MB.
- **One process, one host.** There is no replication or failover; `kryptd` keeps
  its data in a directory.
- **Clock.** Retention and record times depend on the server's clock. A server
  whose clock is set forward can be made to accept a delete early.
- **The certificate's signature is classical** (above).
