# Deploying KRYPT

This is the whole path from nothing to a nightly backup that is encrypted for the
post-quantum era and checked on every run. It assumes a company of about fifty
people: one file server, one or two Linux machines to spare, one person who looks
after IT. Everything below was run for real.

![A small company's deployment](diagrams/deployment.png)

## What you need

| Role | What it is | Needs |
|---|---|---|
| **Backup host** | The machine that reads your files and runs `krypt backup`. Often the file server itself. | Linux or macOS, read access to the data, outbound TCP to the vault server |
| **Vault server** | Runs `kryptd` and keeps the encrypted vault. A small separate machine or cloud VM, ideally under a different admin account than the backup host. | Linux, a disk big enough (see sizing), TCP 7900 reachable from the backup host and the admin laptop, a correct clock |
| **Admin laptop** | Holds the day-to-day recipient key; does restores and drills. | Linux or macOS |
| **The safe** | Holds the root key and the escrow recipient key on offline media. | A USB drive each and a person each |

`krypt` and `kryptd` are single static binaries with no dependencies. There is
nothing to install on the machines but the binaries.

## Install

**Release tarball** (Linux and macOS, amd64 and arm64):

```sh
tar -xzf krypt_v0.1.0_linux_amd64.tar.gz
grep linux_amd64 SHA256SUMS | shasum -a 256 -c      # check the download first
sudo install -m 0755 krypt_v0.1.0_linux_amd64/krypt krypt_v0.1.0_linux_amd64/kryptd /usr/local/bin/
krypt --version
```

**Docker:** `docker compose` in the repository builds both images (`docker compose
build`); see [Containers](#containers).

**From source** (Go 1.27 or later): `make build` puts both programs in `./bin`.

## The key ceremony

Do this once, on a trusted machine that is not the vault server, preferably with
the network off. Keys are sealed with a passphrase (`KRYPT_PASSPHRASE`, or a
prompt) and written mode 0600; a key command never overwrites a file.

```sh
export KRYPT_PASSPHRASE='a long passphrase'          # or leave it unset and type it
krypt keygen root      -out root.key                 # writes root.key and root.key.pub
krypt keygen signer    -out signer.key
krypt keygen recipient -out ops.key
krypt keygen recipient -out escrow.key
```

```
root key ea12b72425af78608d72c9820150283d (ML-DSA-87+Ed25519)
signer key e5e1a7ec2cc39c0133857a471e17b38e (ML-DSA-65+Ed25519)
recipient key d653d7f9179c9899a8a7e8dad08b2715 (MLKEM768-X25519)
recipient key 44dc1194489cf3d14cd579fe8d8cc8b7 (MLKEM768-X25519)
```

The root certifies the other keys. A certificate says who the key belongs to, what
it may do, and how long it is valid:

```sh
krypt cert -root root.key -key signer.key.pub -usage sign      -subject "backup host signer" -days 365  -out signer.crt
krypt cert -root root.key -key ops.key.pub    -usage recipient -subject "ops"                -days 365  -out ops.crt
krypt cert -root root.key -key escrow.key.pub -usage recipient -subject "escrow (offline)"   -days 1825 -out escrow.crt
krypt policy -root root.key -out policy.krypt        # the algorithms a vault will accept
```

Now put each key where it belongs:

| File | Goes to | Never goes to |
|---|---|---|
| `root.key` | The safe, on a USB drive. Brought out for a ceremony (certifying a key, revoking one), then put back. | Any server, any laptop that stays online, any backup |
| `root.key.pub` | The vault server (in the vaults file), every backup host and admin laptop | |
| `signer.key`, `signer.crt` | The backup host | The vault server |
| `ops.key` | The admin laptop | The vault server, the backup host |
| `escrow.key` | A second USB drive, held by a second person | |
| `*.crt`, `policy.krypt` | Wherever they are used; they are public | |

A recipient key is the key that **reads** backups. The backup host does not hold
one: it can write a backup that only the recipients can open, and it cannot read
that backup back.

## The vault server

On the vault server, make a certificate for the server itself and a vaults file.

```sh
sudo useradd --system --home /var/lib/kryptd --shell /usr/sbin/nologin kryptd
sudo install -d -o kryptd -g kryptd -m 0700 /var/lib/kryptd /etc/kryptd

sudo -u kryptd kryptd init-cert -cert /etc/kryptd/server.crt -key /etc/kryptd/server.key \
     -host vault.example.com -days 1825
```

```
pin 285be22a33ee670c755a0a0eba3be05be78f1d08450173bbd2fb54449f1572a6
```

The **pin** is the SHA-256 of that certificate. Clients are given it and trust the
server by it: there is no certificate authority to ask. Write it down. Every
`kryptd init-cert` makes a new key, so a renewed certificate has a new pin and
every client must be given the new one. A five-year certificate (`-days 1825`)
keeps that to a rare event; see [operate.md](operate.md#renewing-the-server-certificate).

The vaults file lists each vault the server will keep: its ID, its root public key
and two tokens. A vault exists only because it is listed here, and accepts only
records signed under that root.

```sh
ID=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')             # 32 hex digits
sudo install -m 0600 -o kryptd -g kryptd root.key.pub /etc/kryptd/root.pub
cat <<EOF | sudo -u kryptd tee /etc/kryptd/vaults.json >/dev/null
[{"id":"$ID","root":"root.pub",
  "reader":"reader-$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')",
  "writer":"writer-$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"}]
EOF
sudo chmod 600 /etc/kryptd/vaults.json
```

- A **writer** token can add objects and records and read the chain. It cannot read
  stored objects. This is what the backup host gets.
- A **reader** token reads everything stored (still only ciphertext). This is what
  the admin laptop gets.
- Tokens are 16 characters or more, the two differ, and no token is shared by two
  vaults. `kryptd` refuses to start if the file is readable by anyone but its owner.

Install the service ([examples/systemd/kryptd.service](../examples/systemd/kryptd.service)):

```ini
[Unit]
Description=KRYPT vault server
After=network-online.target
Wants=network-online.target

[Service]
User=kryptd
Group=kryptd
ExecStart=/usr/local/bin/kryptd -dir /var/lib/kryptd -vaults /etc/kryptd/vaults.json \
    -cert /etc/kryptd/server.crt -key /etc/kryptd/server.key -listen 0.0.0.0:7900
Restart=on-failure
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ReadWritePaths=/var/lib/kryptd
CapabilityBoundingSet=
SystemCallArchitectures=native

[Install]
WantedBy=multi-user.target
```

```sh
sudo cp examples/systemd/kryptd.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now kryptd
kryptd health -addr vault.example.com:7900 -pin $PIN      # prints: ok
```

Open TCP 7900 to the backup host and the admin laptop only. The connection is
TLS 1.3 with the hybrid `X25519MLKEM768` key exchange and nothing else, so a client
or a scanner that cannot do it gets no connection.

## The first backup

On the admin laptop (or anywhere with `root.key`, `signer.key` and the certificates),
create the vault and note the ID you chose above. The `-store` address contains the
vault ID.

```sh
export KRYPT_TOKEN='writer-…'                                       # the writer token
STORE=https://vault.example.com:7900/v1/vaults/$ID
COMMON="-store $STORE -root root.key.pub -vault $ID -pin $PIN"

krypt init $COMMON -policy policy.krypt -signer signer.key -signer-cert signer.crt \
      -recipient ops.crt -recipient escrow.crt -name "file server"
```

```
vault 8c90e7d2193c78060a72205e853e8cf0 created
use it with: -vault 8c90e7d2193c78060a72205e853e8cf0
```

Both recipients are listed, so every backup can be opened by the ops key or by the
escrow key. Then copy `signer.key`, `signer.crt`, `root.key.pub` and the writer
token to the backup host and back up a directory:

```sh
krypt backup $COMMON -signer signer.key -signer-cert signer.crt -lock 90d -name first /srv/files
krypt verify $COMMON
```

```
backup 97ef5166b36575bf55abb284990be588 as record 2: 2 files, 0 directories, 18 B read, 225 B stored
chain verified: 2 records, 1 live backups, head 3b2ad3e01b9d402b71906fd3667c77984a30ed1672f377da3a8b979627cf1739
objects: 3 checked (225 B), by presence and size
```

`-lock 90d` keeps the backup from being deleted for 90 days, by the server's clock,
even by someone holding the signer key. Use it: it is what makes a stolen signer
key unable to erase your history.

## Scheduling

Use [examples/krypt-backup.sh](../examples/krypt-backup.sh) with a timer. The script
reads its settings from an environment file, backs up, and then checks the chain
(which also notices a server that has been rolled back).

```sh
sudo install -m 0755 examples/krypt-backup.sh /usr/local/bin/krypt-backup
sudo install -d -m 0700 -o krypt-backup /etc/krypt /var/lib/krypt
sudo install -m 0600 -o krypt-backup examples/backup.env /etc/krypt/backup.env     # then edit it
sudo cp examples/systemd/krypt-backup.service examples/systemd/krypt-backup.timer /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now krypt-backup.timer
systemctl list-timers krypt-backup.timer
```

The environment file holds the writer token and the **passphrase of the signer key**,
so that the job can run unattended. That protects the key against a stolen disk but
not against someone who is already on the backup host; this is why the signer key
is the one that can be revoked, why backups are locked, and why the root and the
recipient keys are not on that host. A job that must not hold a passphrase can run
under a hardware token or an interactive prompt; KRYPT does not require unattended
operation.

## Containers

The repository has a `Dockerfile` with two targets, `kryptd` and `krypt`, and a
`docker-compose.yml`. The images are Alpine with one static binary, run as an
unprivileged user, and `kryptd` has a built-in health check (`kryptd health`).

```sh
docker compose --profile tools run --rm krypt keygen root -out /keys/root.key   # and the other keys
docker compose --profile setup run --rm setup     # a server certificate and a vaults file, in a volume
docker compose up -d kryptd                       # 127.0.0.1:18040 by default (KRYPTD_PORT)
docker compose ps                                 # kryptd ... healthy
```

`scripts/docker-demo.sh` does the whole story and prints what it did; it is the
quickest way to see the containers work. The `keys` volume in the compose file is
for that demo only: in a real deployment the root key stays offline.

To run `kryptd` in a container in production, mount your own `/config` (the vaults
file, the root public key, the server certificate and key, all readable by user
65532) and a persistent volume or bind mount for `/data`.

## Several vaults, several clients

One `kryptd` can keep many vaults: list each in the vaults file with its own root
key and its own tokens. An IT services company can run one server and one vault
per customer, with each customer's root key held by the customer, so that the
service company can store and verify a customer's backups and can never read or
rewrite them.

## Sizing

- **Disk.** There is no deduplication: every backup stores everything again, so the
  server learns nothing about what repeats between backups. Plan for
  `size of the data × backups kept`. For 300 GB of files, a weekly full backup kept
  twelve weeks is about 3.6 TB; a nightly one kept thirty days is about 9 TB. A
  smaller, critical set (a database dump, the finance share) can be backed up nightly
  and the bulk weekly. Overhead is small: encryption adds 16 bytes per 64 KiB and 8 bytes per file, and the
  signed record and file tree add about 100 bytes per file and about 1.2 KB per
  recipient for each backup.
- **Memory.** Both the server and a client hold every manifest of a vault in memory:
  about 40 bytes per stored object, so a hundred backups of a hundred thousand
  files each need about 400 MB. A restore holds the file tree (up to 512 MiB).
- **Speed.** About 210 MB/s to back up a directory and 470 MB/s to restore on an Apple
  silicon laptop, 470 and 950 MB/s over the pinned TLS connection to the server
  (numbers in [numbers.md](numbers.md)); a nightly backup of a few hundred
  gigabytes is a matter of minutes on a local network.
- **Limits.** Objects up to 16 TiB, records up to 64 MiB, 16 concurrent requests per
  vault and 64 in all.

## What is not here yet

There is no built-in replication or failover: a vault is one directory on one
machine; copy it elsewhere ([operate.md](operate.md#backing-up-the-vault-itself)).
There are no storage quotas and no metrics endpoint beyond `/healthz`. See the
roadmap in [operate.md](operate.md#what-is-planned).
