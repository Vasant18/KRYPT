# Rotation

## Recipients

`krypt rotate recipient` adds a recipient and, if asked, drops others.

1. The root certifies the new recipient key (`krypt cert`).
2. The holder of an existing recipient key runs the rotation. For every live
   backup it opens the data key and wraps it to the new recipient. The data is
   not touched: the cost is one key encapsulation per backup.
3. The wraps go into `rewrap` records, up to 1,024 backups each.
4. A `recipients` record makes the new set the one future backups are wrapped
   to.

If it stops half way, run it again: backups already wrapped to the new key are
skipped.

Dropping a recipient stops it receiving **new** backups. It does not close
anything it could already open: a key that has been copied can still open the
backups it was wrapped to. If a recipient key may be in someone else's hands,
the backups it could open must be treated as exposed, whatever is done to the
vault.

## Signers

A signer changes by **handover**: the current signer signs a `signer` record
for the new certificate. From the next record on, the old certificate is
retired; a record signed with it is untrusted.

When the old signer cannot be asked, because its key was stolen, the root
revokes it and the new signer takes over (see [keys-and-trust.md](keys-and-trust.md)).

## Algorithms

A new suite is introduced by the root publishing a policy that accepts it, in
a `policy` record. Backups made after that can use it. To move old backups, the
recipients are rotated to a key of the new scheme, which rewraps every data
key without re-encrypting any data. Then the root publishes a policy without
the old scheme, and clients refuse it.

If ML-KEM were broken, this is the procedure: certify an X25519-based or other
recipient, rotate, retire the old scheme. The hybrid design means that until
then the data was still protected by X25519, and that if X25519 falls the data
is still protected by ML-KEM.

## Deleting

A `delete` record says backups may go. The server refuses it for a backup
whose retention lock has not ended by the server's clock, and then frees the
objects. A client against a plain directory frees them itself.
