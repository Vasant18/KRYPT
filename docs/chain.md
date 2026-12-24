# The chain

A vault's history is an append-only chain of signed records. The same code
verifies it in the client and in the server.

## What a record has to be

A record is accepted if all of these hold:

- it is the next one: the sequence number follows the head, and it names the
  head's hash;
- it is for this vault;
- its time is not earlier than the one before it, and not more than ten
  minutes ahead of the verifier's clock;
- it is signed by a certificate the vault knows, whose composite signature
  verifies;
- the certificate was issued by the vault's root, uses accepted schemes, and
  was valid at the record's time;
- the schemes the record uses are in the vault's policy and the client's.

Failing the first, second or fourth is a hard error: the verifier stops, and
`krypt` reports the last record that did verify. A record that is well formed
and linked but should not count is **untrusted**: it is kept in the chain and
changes nothing.

## Untrusted records

A record is untrusted when:

- its signer was revoked as of that record, or handed over from, or its
  certificate had expired;
- a backup is wrapped to a recipient outside the current set, to a revoked
  one, or to the same one twice, or uses a cipher the policy does not accept;
- a backup lists an object that an earlier backup, live or deleted, already
  lists;
- a delete names a backup still under its retention lock;
- a rewrap names a backup that is gone or already wrapped to that recipient;
- a recipients or signer record names a certificate that is not valid;
- a policy record is not the next number, or not signed by the root;
- a revocation record's list is not signed by the root.

## One object, one backup

Objects are named by the hash of their ciphertext, and a client makes fresh
ones for every backup, so no two honest backups list the same object. A record
that does is untrusted. Without this rule a signer could list a locked
backup's objects in a backup of its own, delete that one (it has no lock), and
have the server free the locked data.

A deleted backup's hashes stay spoken for, so they cannot be listed again.
Whatever frees objects after a delete, the client or the server, also frees only
those that no live backup lists.

## Walking the chain

`chain.Verify` first collects every revocation list the chain carries, so a
revocation can reach back. Then it applies the records in order, building the
state: the current signer and recipients, every backup with the keys wrapped
to each recipient, the revocations, the policy and the head.

`Prepare` checks a record against the state and changes nothing, and
`Commit` applies it. A server prepares, checks what only a server can
(its clock, the objects it holds), stores the record, then commits.

## Remembering the head

A client keeps the newest head it has verified for each vault, and every
revocation list it has seen (`state.json`, mode 0600). On the next run the chain
must still contain that head. A shorter chain is a **rollback**, and a
different record at a remembered number is a **fork**; either is refused with
a message that says which.

A client with no memory of a vault cannot tell a rollback from the truth. The
first run trusts the server once, as far as freshness goes. The root and the
signatures need no such trust.

## Times

A signer sets a record's time, so a time alone proves little. Times only
move forward along the chain, so a signer cannot slip a record in before
earlier ones, and the server accepts a record only within ten minutes of its
own clock. A signer whose certificate has expired therefore cannot backdate a
record to use it, and cannot make a retention lock end early by more than the
allowed clock difference.
