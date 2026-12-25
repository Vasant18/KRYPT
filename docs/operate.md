# Running KRYPT

What to watch, what to do on a schedule, and what to do when something goes
wrong. The commands and outputs below were run against a real `kryptd`.

## What a healthy vault looks like

- `kryptd` answers its health check and the service has not been restarting.
- The backup job succeeded last night: `krypt backup` exited 0 and so did the
  `krypt verify` after it.
- `krypt list` shows a backup from last night, and every recent backup is locked.
- A restore drill passed this month.

## Health

```sh
kryptd health -addr vault.example.com:7900 -pin $PIN
# ok
```

`kryptd health` makes the same pinned, post-quantum-only connection a client makes
and asks `GET /healthz`. It exits 0 and prints `ok`, or exits 1 with the reason. It
is what the container health check runs. A monitor can run it every minute from
the admin network and alert when it fails twice in a row. (`/healthz` is the only
route that needs no token; it answers `ok` and nothing about the vaults.)

To see the vault from a client:

```sh
krypt list $COMMON            # with the reader token
```

```
vault 8c90e7d2193c78060a72205e853e8cf0 ("file server"), root ea12b72425af78608d72c9820150283d
head: record 3  policy 1  signer 506362de89c5e092f6162a76c0aa8033

records
     1  genesis     2026-12-25 05:53:45Z
     2  backup      2026-12-25 05:53:47Z
     3  backup      2026-12-25 05:53:48Z

backups
  97ef5166b36575bf55abb284990be588  record 2    2026-12-25 05:53:47Z  225 B  "fileserver-2026-12-25"  locked until 2027-01-24 05:53:47Z
  085ea3f95863b217afa2f3816d6ae0eb  record 3    2026-12-25 05:53:48Z  230 B  "fileserver-2026-12-25"  locked until 2027-01-24 05:53:48Z
```

### What to alert on

| Signal | Why | Where it comes from |
|---|---|---|
| `kryptd health` fails | The server is down or is not the server you pinned | A monitor |
| The backup job fails | A night without a backup | `systemd` `OnFailure=`, or the job's exit code |
| `krypt verify` exits 3 | The vault holds records that are not trusted: a stolen or revoked signer, or a tampered history | The job's exit code |
| `krypt verify` says the server was **rolled back** | The server's state is older than one this client has seen | The job's output |
| The newest backup is more than a day old | The timer did not run | `krypt list` compared with the date |
| The vault disk is above 80% | Backups stop when it fills | The vault server |
| The server's clock is off | Retention locks and record times use it | NTP monitoring |

## Logs

`kryptd` writes to standard error (`journalctl -u kryptd`, or `docker compose logs
kryptd`). It prints a start line, and one line for each refused request or server
error; it does not log successful requests. Typical lines:

```
kryptd listening on 0.0.0.0:7900, 1 vaults, pin 285be22a33ee670c755a0a0eba3be05be78f1d08450173bbd2fb54449f1572a6
http: TLS handshake error from 192.0.2.10:63054: remote error: tls: bad certificate
kryptd: vault 8c90e7d2193c78060a72205e853e8cf0: refused record 4: <the reason>
```

A burst of handshake errors from one address is a client with the wrong pin or a
scanner. A refused record from your own backup host is a real problem: see the
table below. `krypt` writes its errors to standard error and sets its exit code
(0, 1, 2, 3; see [configure.md](configure.md#exit-codes-krypt)).

## The routine

| When | What | Who |
|---|---|---|
| Every night | `krypt backup`, then `krypt verify` (the scheduled job) | The backup host |
| Every week | Look at `krypt list`: is there a backup for each night, are they locked? Check disk space | Admin |
| Every month | A **restore drill** (below) and `krypt verify -deep` | Admin |
| Every quarter | Check the offsite copy restores (below); check that the offline keys can be found and opened | Admin, with the key holders |
| Every year | The **ceremony**: new signer and ops recipient keys and certificates, rotate to them, and renew the server certificate if it is near its end | Admin, with the root key from the safe |
| When someone with a key leaves | Rotate that key (below) | Admin |

The yearly ceremony matters: a certificate is checked against the time of the record
that uses it. When the signer's certificate expires, new backups can no longer be
signed under it, and when a recipient certificate expires, new backups cannot be
wrapped to it. Make the certificates for a year and renew them with a month to
spare. (The escrow key in the examples is certified for five years because it is
needed rarely.)

## A restore drill

A backup you have never restored is not yet a backup. Once a month, on the admin
laptop, with the ops key (or the escrow key from the safe, every quarter):

```sh
krypt verify $COMMON -deep
```

```
chain verified: 3 records, 2 live backups, head c5f8ddb8109c4aeaa8318b9580c89a9c5c1adbb81ea2c44348f1f7ab3a7a0fdf
objects: 6 checked (455 B), every one read and hashed
```

```sh
krypt restore $COMMON -backup 2 -key ops.key -to /tmp/drill
diff -r /srv/files /tmp/drill          # compare a sample; today's files will have moved on
```

```
restored 2 files and 0 directories (18 B) to /tmp/drill
```

`verify` without `-deep` checks the chain and that every object is present at the
right size, which is cheap enough for every night. `-deep` reads and hashes every
object, so it moves the whole vault over the network; do it monthly. A restore
checks everything again on the way: the chain, each object's hash, each segment's
tag and each file's hash, and it writes into a staging directory that is moved into
place only when all of it passed. To restore one file, add `-path docs/report.txt`: only that file is written.

## Retention and deletion

A backup made with `-lock 90d` cannot be deleted for 90 days: the server refuses a
delete record before the lock ends, by its own clock, whoever signs it. After that:

```sh
krypt delete $COMMON -backup 879e321b3a485441c965aed4c838a271 -signer signer.key -signer-cert signer.crt
```

While the lock runs, this is refused:

```
krypt: vault: the record would not be trusted: backup 879e321b3a485441c965aed4c838a271 is locked until 2026-12-25T06:15:53Z
```

When it has ended:

```
1 backups deleted, 3 objects freed
```

The server frees the objects that no live backup still lists, and the history keeps
the record: `krypt list` shows the backup as `(deleted)`. There is no way to shorten
a lock. Choose the lock for the longest time you would need the backup to survive a
stolen signer key plus the time it takes you to notice: 90 days is a reasonable floor.

## Rotating keys

### A recipient (someone leaves, or the yearly ceremony)

The root certifies the new key; a holder of an existing recipient key rotates. The
data is not touched: the cost is one key operation per backup (about 0.2 ms).

```sh
krypt keygen recipient -out ops2.key
krypt cert -root root.key -key ops2.key.pub -usage recipient -subject "ops (rotated)" -days 365 -out ops2.crt
krypt rotate recipient $COMMON -old-key ops.key -new-cert ops2.crt -drop 5fa3558d7ce385c57979deffec8664f7 \
      -signer signer.key -signer-cert signer.crt
```

```
2 backups wrapped to 19806b2c815179538c0806d3ae8bee21; future backups go to the new set
```

This stops the old key receiving **new** backups. It cannot take back what the old
key could already open, because the old wrapped key stays in the signed history. If
a recipient key may have been copied, treat the backups it could open as exposed.

### The signer (the yearly ceremony, or a planned change)

```sh
krypt keygen signer -out signer2.key
krypt cert -root root.key -key signer2.key.pub -usage sign -subject "backup host signer 2027" -days 365 -out signer2.crt
krypt rotate signer $COMMON -new-key signer2.key -new-cert signer2.crt -signer signer.key -signer-cert signer.crt
```

The old signer signs the handover; from the next record on its certificate is
retired. Copy `signer2.key` and `signer2.crt` to the backup host and update
`/etc/krypt/backup.env`.

### An algorithm

If one scheme is ever broken, the root publishes a policy that stops accepting it,
recipients are rotated to a key of another scheme, and the old one is retired. The
hybrid design means the data was still protected by the other half in the
meantime. See [rotation.md](rotation.md).

## When something goes wrong

| What you see | What it means | What to do |
|---|---|---|
| `remote: the server's certificate is not the pinned one` | The pin does not match: a renewed certificate, a wrong address, or someone in the middle | Check the address; compare `kryptd pin -cert` on the server with what the client has; if the certificate was renewed, give clients the new pin |
| `remote: the server did not accept the token` | Wrong token, or a reader token used for a write | Use the writer token to write; check `vaults.json` |
| `dial tcp …: connect: connection refused` | `kryptd` is not running or a firewall is in the way | `systemctl status kryptd`; `kryptd health` from the server itself |
| `… rolled back …` | The server shows a history shorter than one this client has seen | Do not trust the server. Compare with the offsite copy; see "the server was rolled back" below |
| `krypt: vault: this is not the vault's current signing certificate` | A record was signed with a signer that has been replaced | The backup host still has the old signer: give it the new one |
| `krypt: vault: the record would not be trusted: backup … is locked until …` | A delete of a locked backup | Wait, or do not delete; this is the lock working |
| `an object is not what the signed manifest says: its hash differs` | A stored object is damaged or was altered | Restore the vault directory from the offsite copy, then `krypt verify -deep`; a restore refuses it |
| `krypt verify` exits 3 | Untrusted records | Read which records and why; see the stolen-signer steps |
| `http: TLS handshake error … bad certificate` (server log) | A client rejected the certificate, usually a wrong pin | As above |

### A signer key is stolen (or the backup host is)

The thief holds the signer key and (from the backup host) the writer token. Until
you act they can add backups and **delete backups that are not locked**; they
cannot touch a locked backup, read any data, or forge anything the root signs.

1. Bring the root key out of the safe. Make a new signer key and certificate.
2. Find the vault's head record number, and revoke the old signer **from the next
   record**:

```sh
krypt keygen signer -out signer2.key
krypt cert -root root.key -key signer2.key.pub -usage sign -subject "backup host signer (replacement)" -out signer2.crt
HEAD=$(krypt list $COMMON | awk '/^head:/{print $3}')
krypt revoke -root root.key -serial 506362de89c5e092f6162a76c0aa8033 -reason compromised -from $((HEAD+1)) -out revoke1.list
krypt inspect revoke1.list
```

```
revocation list 1, 2026-12-25T05:54:24Z
  506362de89c5e092f6162a76c0aa8033  compromised from record 6
```

3. The new signer takes over, since the old one cannot be asked:

```sh
krypt rotate signer $COMMON -new-key signer2.key -new-cert signer2.crt -takeover -list revoke1.list
```

```
signer 08cc8335447e64d6c0e1dccb0902aa32 installed
```

4. `krypt verify $COMMON -deep` now passes, and a record signed with the old key is
   refused:

```
chain verified: 6 records, 2 live backups, head 46921d6d…
revocation lists seen from this root: up to number 1
krypt: vault: this is not the vault's current signing certificate     # the thief's attempt
```

5. Give the new signer to the backup host; rotate the writer token (below). Put the
   root key back in the safe. If the thief deleted unlocked backups between the theft
   and the revocation, restore what is gone from the offsite copy.

Records the thief added **before** the revocation point were signed while the key
was good; the vault cannot tell them from yours. Review `krypt list` for backups you
did not make.

### A writer or reader token leaks

A writer can add data and read the chain; it cannot forge a record, because that
needs the signer key, and it cannot read objects. A reader reads ciphertext only.
Edit the tokens in `vaults.json` and restart `kryptd` (`systemctl restart kryptd`),
then update the clients. Check `krypt list` for records you did not make.

### A recipient key is lost

If another recipient (the escrow key) is still in the vault's recipient set, nothing
is lost: rotate to a new recipient with the escrow key as `-old-key`. If **every**
recipient key is lost, the backups cannot be opened by anyone, including KRYPT;
that is the guarantee working. This is why there is an escrow key, held by a second
person.

### A recipient key is stolen

Rotate to a new recipient and drop the old one (above) so it receives no new
backups, and treat everything it could open as exposed: rotating cannot recall a
copied key.

### The server was rolled back, or its disk is lost or damaged

The client remembers the newest head it has verified, so a server presenting an
older history is refused, and a different history at the same place is a fork.

1. Stop trusting that server. Do not let backup jobs append to it.
2. Restore the vault directory from the offsite copy (below) onto a clean machine
   under the same `vaults.json`, start `kryptd`, and run `krypt verify -deep`.
3. If the copy is older than a head a client has seen, the client will say so. The
   backups made after the copy are gone from the server; if the backup host still
   has the data, make a new backup. If you must accept the older history on purpose,
   connect with a new state file (`-state new.json -first-use`): a client with no
   memory of the vault takes it on trust, which is a decision for a person to make.

### The root key is lost

The vault keeps working: backups, restores and verification need the signer and the
recipient keys, not the root. What stops is everything the root alone can do:
certify a new signer or recipient, or revoke a stolen key. When the certificates
expire you can no longer make new backups. Back the root key up as carefully as
anything you own (two USB drives, two places) and keep its passphrase with the
owner. If it is truly lost, start a new vault under a new root and keep the old
vault for restores.

## Renewing the server certificate

`kryptd init-cert` refuses to overwrite a file, and every certificate has a new key,
so a new certificate has a new **pin**. Clients trust by pin, so the renewal is a
change you roll out:

```sh
kryptd init-cert -cert server.new.crt -key server.new.key -host vault.example.com -days 1825
# pin 9a1c…
```

1. Give every client the new pin (the environment files of the backup jobs, the
   admin laptops' scripts).
2. Replace `server.crt` and `server.key`, restart `kryptd`, and check
   `kryptd health -pin NEWPIN`.
3. Run one backup and one verify.

Choose a long lifetime (the examples use five years) and put the renewal date in a
calendar, since an expired certificate stops every client at once. The
certificate is classical (ECDSA P-256): it authenticates the server, and the data
and the vault's integrity do not rest on it (see [server-and-tls.md](server-and-tls.md)).

## Backing up the vault itself

The vault directory is all ciphertext and signed records, so it can go anywhere:
another disk, another site, a cloud bucket, with no key at risk. Every record lists
only objects the server already holds, so copy **`objects/` first, then
`records/`**: a copy taken that way is always a consistent vault (it may hold a few
objects no record lists yet, which are harmless).

```sh
rsync -a /var/lib/kryptd/VAULTID/objects/ offsite:/vaults/VAULTID/objects/
rsync -a /var/lib/kryptd/VAULTID/records/ offsite:/vaults/VAULTID/records/
```

To check a copy, point a client at it as a directory store and verify it:

```sh
krypt verify -store dir:/vaults/VAULTID -root root.key.pub -vault VAULTID -deep
```

Do that every quarter, and restore a backup from the copy at least once a year.
Keep the offsite copy under a different account from the vault server, so one
stolen password does not reach both.

## Upgrading

`krypt` and `kryptd` are single files; the formats carry a version in every signed
structure, and a program refuses a version it does not know rather than guessing.

1. Read [CHANGELOG.md](../CHANGELOG.md).
2. Copy the vault directory (above), then replace the `kryptd` binary and restart.
3. Replace `krypt` on the backup host and the admin laptop.
4. Run a backup, a `verify -deep` and a restore of one file.

Upgrade `kryptd` first, then the clients. The first public release is 0.1.0, and
formats may still change before 1.0: the changelog will say so, with a migration
step, if it happens.

## What is planned

These are not in 0.1.0; they are what a larger deployment will want.

| Planned | Why |
|---|---|
| Replication of a vault to a second `kryptd` | One machine is a single point of failure until you copy the directory yourself |
| Quotas per vault | A writer can fill the disk with objects no record lists |
| A metrics endpoint | Health is all that is exposed today |
| A post-quantum certificate for the server | Waits for the Go TLS library; the key exchange is already post-quantum |
| Deduplication across backups | Costs space today; it would reveal what repeats to the server, so it needs a design that does not |
| A memory-hard function for key files | PBKDF2 is the standard library's choice; scrypt or Argon2 would be better |
| Times, owners and links in a backup | Only contents, names, modes and sizes are kept today |
