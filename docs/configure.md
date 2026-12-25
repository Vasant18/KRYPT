# Configuration reference

Everything that can be set, in one place. KRYPT has no configuration file of its
own: `krypt` takes flags and two environment variables, and `kryptd` takes flags
and a vaults file.

## Environment

| Variable | Used by | Meaning |
|---|---|---|
| `KRYPT_PASSPHRASE` | `krypt` | The passphrase of every sealed key file the command opens or creates. When it is unset, `krypt` asks on the terminal. |
| `KRYPT_TOKEN` | `krypt` | The reader or writer token for an `https://` store. |

Nothing else is read from the environment, except `HOME`, which sets the default
location of the state file.

## Exit codes (`krypt`)

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | Failure: a refused operation, a bad file, a network error |
| 2 | Usage: a missing or wrong flag |
| 3 | `verify` found records it does not trust (see [chain.md](chain.md)) |

A scheduled job should treat anything other than 0 as a problem, and 3 as the most
serious.

## `kryptd`

```
kryptd -dir DIR -vaults FILE -cert FILE -key FILE [-listen ADDR]
kryptd init-cert -cert FILE -key FILE -host NAME... [-days N]
kryptd pin -cert FILE
kryptd health -addr ADDR (-pin HEX | -cert FILE) [-timeout 5s]
kryptd --version
```

| Flag | Default | Meaning |
|---|---|---|
| `-dir` | (required) | Where vaults are kept: one directory per vault, `objects/` and `records/` inside |
| `-vaults` | (required) | The vaults file (below). Must be readable by its owner only |
| `-cert`, `-key` | (required) | The server's TLS certificate and key (`kryptd init-cert`) |
| `-listen` | `127.0.0.1:7900` | The address to listen on. A service for other machines needs `0.0.0.0:7900` or a specific address |
| `init-cert -host` | (required, repeatable) | A name the server is reached by. Clients trust the pin, not the name |
| `init-cert -days` | 365 | How long the certificate is valid. A new certificate has a new pin |
| `health -addr` | `127.0.0.1:7900` | The server to ask |
| `health -pin` / `-cert` | (one is required) | The pin as 64 hex digits, or the certificate to compute it from |
| `health -timeout` | `5s` | How long to wait for an answer |

`kryptd` logs to standard error: a start line, and one line for each refused
request or error (see [operate.md](operate.md#logs)). It stops cleanly on `SIGINT` or
`SIGTERM`, allowing 30 seconds for requests in flight.

### The vaults file

JSON, mode 0600 or tighter, a list of vaults:

```json
[
  {
    "id": "0123456789abcdef0123456789abcdef",
    "root": "root.pub",
    "reader": "a-long-random-reader-token",
    "writer": "a-different-long-random-writer-token"
  }
]
```

| Field | Meaning |
|---|---|
| `id` | The vault's ID: 32 hexadecimal digits, chosen by you |
| `root` | The root public key (`root.key.pub`). A relative path is read from the vaults file's directory. The vault accepts only records signed under it |
| `reader` | A token that may read everything stored |
| `writer` | A token that may add objects and records, and read the chain |

Unknown fields are an error. Tokens are at least 16 characters, the two differ, and
no token appears in two vaults. A vault that already has a chain refuses to start
under a different root. Editing the file takes effect when `kryptd` restarts.

### Limits (not settings)

| | |
|---|---|
| Concurrent requests | 16 per vault, 64 in all; more get a 503 |
| Pace of a transfer | may not stall for a 10 s window, and must move at least 16 KiB/s over it |
| Headers | up to 16 KiB, in 10 s; idle connections closed after 60 s |
| An object | up to 16 TiB; a record up to 64 MiB |
| Record time | within ten minutes of the server's clock |

## `krypt`

```
krypt COMMAND [flags]
krypt --version
```

### Flags every vault command takes

| Flag | Meaning |
|---|---|
| `-store` | `dir:PATH` for a directory, or `https://HOST:PORT/v1/vaults/ID` for a server |
| `-root` | The root's public key file |
| `-vault` | The vault ID the client expects. An `https://` store already names it |
| `-first-use` | Trust the store's word, once, for which vault is at this location. After that the location is bound and a different vault is refused |
| `-pin` | The server certificate's SHA-256 (64 hex digits). Required for an `https://` store |
| `-state` | The state file (default `~/.krypt/state.json`): the newest head seen for each vault, the revocation lists seen for each root, and the location bindings. It is how a rolled-back server is noticed, so keep it; losing it makes the next connection a first use |
| `-revocations` | A revocation list known from outside the store (repeatable) |

### Keys and trust (offline)

| Command | Flags |
|---|---|
| `keygen root\|signer\|recipient` | `-out FILE`: writes the sealed private key to FILE and the public key to FILE.pub; refuses to overwrite |
| `cert` | `-root KEY` `-key PUB` `-usage sign\|recipient` `-subject NAME` `-days N` (365) `-out FILE` |
| `policy` | `-root KEY` `-number N` `-out FILE`: the algorithms a vault accepts |
| `revoke` | `-root KEY` `-serial S` `-reason retired\|compromised` `-from N` (the first record it is not trusted for) `-number N` `-previous FILE` (keeps earlier entries) `-out FILE` |
| `inspect FILE` | Describes a key, certificate, revocation list or policy |

### A vault

| Command | Flags |
|---|---|
| `init` | `-policy FILE` `-signer KEY` `-signer-cert FILE` `-recipient CERT` (repeat; 1 to 16) `-name NAME` |
| `backup DIR` | `-signer KEY` `-signer-cert FILE` `-lock 90d` (no deletion before this long; days, hours or minutes: `90d`, `12h`, `90m`) `-name LABEL` |
| `list` | `-key RECIPIENTKEY -backup ID`: with both, also the files in that backup |
| `verify` | `-deep` (read every object and check its hash), `-allow-untrusted` (exit 0 even if records are untrusted) |
| `restore` | `-backup ID\|N` `-key RECIPIENTKEY` `-to DIR` (the directory to restore into) `-path P` (repeatable: only these) |
| `rotate recipient` | `-old-key KEY` `-new-cert CERT` `-drop SERIAL` (repeatable) `-signer KEY` `-signer-cert FILE` |
| `rotate signer` | `-new-key KEY` `-new-cert FILE`, then either the current `-signer KEY -signer-cert FILE`, or `-takeover -list FILE` when the current signer was revoked |
| `publish list\|policy FILE` | `-signer KEY` `-signer-cert FILE`: put a revocation list or policy into the history |
| `delete` | `-backup ID` (repeatable) `-signer KEY` `-signer-cert FILE`: refused for a locked backup |
| `bench` | Times the primitives on this machine |

`-lock` takes a number and a unit: `90d`, `1.5d`, `12h` or `90m` (not weeks). A lock is
enforced by the server's clock, and no one, including the signer, can shorten it.

## Files

| File | Mode | Holds |
|---|---|---|
| `*.key` | 0600 | A private key, sealed with PBKDF2 (600,000 iterations) and AES-256-GCM |
| `*.key.pub`, `*.crt`, `*.list`, `policy.krypt` | any | Public keys, certificates, revocation lists and policies; PEM-like text, safe to share |
| `vaults.json` | 0600 | The server's vault list and tokens |
| `server.key` | 0600 | The server's TLS key |
| `~/.krypt/state.json` | 0600 | The client's remembered state |
| `<dir>/<vault>/objects`, `records` | 0700 | The vault: ciphertext objects named by hash, and one signed record per file |

## Containers

The images set `HOME=/keys` for `krypt` (so the default state file is
`/keys/.krypt/state.json`), work in `/work`, and run as user 65532. `kryptd` expects
`/data` for the vaults and `/config` for `vaults.json`, `server.crt`, `server.key`
and the root public key, and listens on 7900. Compose publishes it on
`127.0.0.1:${KRYPTD_PORT:-18040}`.
