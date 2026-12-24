# Backup and restore

## What a backup is

A backup is a set of encrypted objects in the store and one signed record in
the chain that names them. The store sees ciphertext only.

```
directory --walk--> files --> segments --> AES-256-GCM --> objects (ciphertext)
                                              ^
data key --HKDF, one key per object-----------+
data key --HPKE, MLKEM768-X25519--> one wrapped key per recipient
```

## Keys

Each backup has its own random 32-byte **data key**. From it HKDF derives one
key per object, so a leaked object key opens one object and not the backup.
The data key is wrapped to each recipient with HPKE (RFC 9180), using the
hybrid KEM and AES-256-GCM. The wrapping is bound to the vault, the backup and
the recipient, so a wrapped key moved to another backup does not open.

Each object's stream is bound to the vault, the backup and the object's
position, so an object moved to another backup, another vault, or another
place in the same backup does not open, even for someone who holds the key.

## Objects

An object is named by the SHA-256 of its ciphertext. A store can check what it
holds without a key. Two backups of the same file encrypt differently, so the
store learns nothing about what repeats. The cost is no deduplication.

The first object is the sealed file tree: relative paths, modes, sizes and the
SHA-256 of each file's plaintext. The others are the files.

Only regular files and directories are backed up. Symbolic links and special
files are left out and reported. So are names that cannot be restored safely:
not UTF-8, with a control character, or too long. Times and owners are not
kept; modes are, as permission bits only.

The directory is read through an `os.Root`, so a link cannot lead the walk
outside it. Each file is encrypted into a temporary file while it is hashed,
then uploaded, so a file of any size needs only its own size in temporary
space.

## Adding the record

The record lists the objects, wraps the data key to every current recipient,
and is signed by the current signer. The client checks it as any reader would
before sending it, and if another writer got in first, builds it again on the
new head. A killed backup leaves objects nobody references, and nothing else.

## Restore

Restore checks the chain first. Then, for the backup asked for:

1. it opens the data key with the recipient's key;
2. it reads the file tree, checking the object's length and hash as it reads
   and each segment's tag as it opens;
3. it checks the tree: every path relative and clean, entries in order,
   nothing under a file, modes that are permission bits, each file naming its
   own object;
4. for each file it reads the object, checks the ciphertext against the signed
   hash, decrypts, and checks the size and SHA-256 against the tree.

Files are written under an `os.Root` in a staging directory beside the target,
with each file created exclusively. Modes are applied last, children before
their directories. Only when everything has checked out is the staging
directory moved into place. A restore that fails, or is killed, leaves no
target. A killed one leaves a staging directory named
`<target>.krypt-restore-<id>`, which can be deleted.

The target must not exist, or must be an empty directory.

## What a hostile manifest cannot do

A manifest is signed, but a signer can be wrong or stolen. Restore does not
trust it for anything it can check:

- paths that leave the target, absolute paths, repeated or out-of-order
  entries, files under files, control characters: refused;
- setuid, setgid and sticky bits: refused;
- an object longer or shorter than the manifest says, or with another hash: refused;
- a file whose size or content differs from the tree: refused;
- a tree larger than 512 MiB: refused.
