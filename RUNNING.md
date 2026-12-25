# Running

Go 1.27 or later. No other dependency: `go.mod` lists none.

## Tests

`make check` runs vet, the short tests and the race detector in one go. By hand:

```sh
go vet ./...
go test -short ./...        # under a minute
go test ./...               # everything: key rotation through the CLI, longer tamper sweeps
go test -race ./server ./vault
```

The suites worth knowing:

| Package | What is in it |
|---|---|
| `stream`, `sign`, `kem`, `keyfile` | Golden vectors, every changed byte, both halves of a composite signature |
| `cert`, `chain` | Certificate and record checks, revocation reaching back, rollback and fork, the server's incremental view equal to a full replay |
| `store/dirstore` | One winner among racing appenders |
| `vault` | Round trips, hostile signed manifests, tampered objects, rotation, takeover, retention, concurrent writers, kill tests (below) |
| `store/remote`, `server` | Roles, refusals, post-quantum-only TLS, pinning, pacing and limits |
| `cmd/krypt`, `cmd/kryptd` | The commands end to end, with real sealed key files |

**Kill tests.** `vault/kill_test.go` re-runs the test binary as a child that
stops inside a backup or a restore (in the middle of an object's upload or
download), kills it there, and checks the vault is still good, the earlier
backups still restore, a new backup goes through, and a killed restore leaves no
target. They use no network ports.

**Fuzzers.** Each decoder has one: `go test -run xxx -fuzz FuzzParse -fuzztime 30s ./cert`,
and likewise `./chain`, `./stream` (`FuzzOpen`), `./vault` (`FuzzDecodeTree`,
`FuzzValidPath`). `KRYPT_GOLDEN=print go test -run Golden ./stream` prints the
digests to paste after a deliberate format change.

## Scripts

`scripts/e2e.sh` runs the real binaries: it makes a root, a signer and
recipients, starts `kryptd` over TLS, backs up, verifies, restores and compares,
then tampers with a stored object, rolls the server back, and uses a wrong pin,
and checks each is refused. It cleans up after itself.

`scripts/docker-demo.sh` does the same story with the container images and the
compose file: it makes keys in a volume, provisions a vault, starts `kryptd` in a
container and waits for its health check, backs up, verifies, restores and
compares, and tampers with a stored object. It needs Docker, and removes its
containers and volumes when it ends.

| Script | Ports |
|---|---|
| `scripts/e2e.sh` | 17901 (kryptd) |
| `scripts/docker-demo.sh` | 18040 on 127.0.0.1 (kryptd in a container) |

The ports 17900 to 17909 and 18040 to 18049 are KRYPT's. Each script checks its
port is free before it starts, stops what it started on exit, and checks nothing
is left listening. Go tests that need a server use `httptest` on random loopback
ports.

## Tools

`make build` puts both programs in `./bin`; `make dist` makes release tarballs for
Linux and macOS on amd64 and arm64; `make docker` builds the two images.

```sh
go build -o /tmp/krypt ./cmd/krypt
go build -o /tmp/kryptd ./cmd/kryptd
/tmp/krypt bench            # primitives, sizes and throughput on this machine
```
