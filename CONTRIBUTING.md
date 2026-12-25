# Contributing

Bug reports and focused pull requests are welcome. For anything that touches the
formats, the chain rules or the server's checks, open an issue first: those
changes need to be argued from the threat model (`docs/threat-model.md`).

## Build and test

Go 1.27 or later; nothing else is needed.

```sh
make check          # vet, go test -short, and the race detector on the concurrent packages
make build          # ./bin/krypt and ./bin/kryptd
scripts/e2e.sh      # the real binaries over TLS (port 17901)
```

`RUNNING.md` lists every suite, the fuzzers and the ports the scripts use.

## Rules of the house

- No cryptographic primitive is written here: use the standard library.
- A change to a signed or hashed structure updates `docs/formats.md` and its
  golden vector in the same commit.
- A check that matters comes with a test that fails without it.
- Commit subjects say what changed in plain words.
