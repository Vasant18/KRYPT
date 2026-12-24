# Keys and trust

```
              root key  (ML-DSA-87 + Ed25519, kept offline)
                 |  issues certificates, signs revocation lists and policies
      +----------+-----------------+
      v                            v
 signing certificate          recipient certificates
 (ML-DSA-65 + Ed25519)        (MLKEM768-X25519)
 signs vault records          backup keys are wrapped to them
```

## The root

The root key signs everything that grants trust: certificates, revocation
lists and the suite policy. It uses the strongest parameter set, because it
lives longest. It is not needed to back up or to restore. It is needed to
issue or revoke, so it can stay offline.

A client is always told the root explicitly (`-root root.pub`). It never learns
the root from the vault it is checking: a vault is trusted because it chains to
a root the client chose.

## Certificates

A certificate says that a public key belongs to a subject and may be used for
one thing, for a period. There are two uses:

- **sign**: the key signs vault records;
- **recipient**: the key is one that backup keys are wrapped to.

A signing key cannot be certified as a recipient or the reverse. A certificate
is accepted only if the root issued it, its schemes are in the policy, and the
time of the record that uses it falls inside its validity.

## Recipients

A recipient is whoever can open backups. A vault has a current set of
recipients, each backup's data key is wrapped to every one of them, and any one
can restore it. A typical set is an online key for routine restores and an
offline escrow key.

## Revocation

The root revokes a certificate by signing a list with an entry for it. An
entry carries a sequence number, `from`. The certificate is trusted for
records before that number and not for it or later. The list only grows: a
later list must keep every earlier entry, and can only make one stricter (an
earlier `from`, or a retirement made a compromise).

A record signed by a revoked certificate still links into the chain, because
the chain has to stay one chain, but it is **untrusted**: nothing in it takes
effect. `krypt verify` lists such records and exits non-zero unless told to
accept them.

A client remembers every revocation it has seen, one entry per certificate with
the strictest of what it has been shown (the earliest `from`, the stronger
reason), in its state file. Entries are kept **per root**, under the key ID of the
root that signed the list, and only the current vault's root's entries reach
the verifier: what one root revoked says nothing about another root's
vaults, and a list is checked against the root it is filed under before it is
kept. The file also keeps the highest list number seen from each root; it is
shown to the operator and nothing depends on it, because lists only add to
what is revoked. Nothing is forgotten to make room: past about a
million revoked certificates the client refuses to go on, and says so, because
a revocation it dropped is one a rolled-back or substituted vault could hide.
A new revocation that cannot be remembered is refused before it is appended.

Revocations reach back. A list carried by record 50 can say a signer is
revoked from record 40, and records 40 to 49 become untrusted. This is the
point: it is how a stolen signing key is shut out of the history it wrote.

## When the signing key is stolen

1. The root revokes the signer as compromised, from the first record that is
   not trusted.
2. The root certifies a new signer.
3. The new signer appends a `signer` record that carries the revocation list.
   Because the current signer is revoked, the vault accepts the record signed
   by the new one (a takeover). A vault accepts a certificate it does not know
   in no other way.

From then on the thief's records are untrusted, and the old backups before
`from` still restore.

## Suites

A vault's policy says which algorithms it accepts. A client has its own policy
too, and the vault is trusted only for what both accept: a vault cannot
widen what a client allows. Retiring an algorithm means publishing a policy
without it and refusing it in the client.

## Key files

Private keys are sealed with a passphrase (`KRYPT_PASSPHRASE`, or asked for at
the terminal). `krypt keygen` refuses to overwrite a file. The public key is
stored beside the sealed private key in the same file and in its own `.pub`
file.
