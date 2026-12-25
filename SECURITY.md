# Security

KRYPT protects backups, so a flaw in it matters. Thank you for reporting one
carefully.

## Reporting a vulnerability

Please do not open a public issue for a security problem. Use the repository's
**Security** tab, then **Report a vulnerability**, which opens a private report.
If that is not available, write to vasantspujar018@gmail.com with "KRYPT security"
in the subject.

Say what you found, how to reproduce it, and what it lets an attacker do. You
will get an answer within a few days. A fix for a confirmed problem is made
before it is described in public, and the report is credited unless you prefer
otherwise.

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | yes |

KRYPT is an early release. It has been tested hard (see `docs/threat-model.md`
and `RUNNING.md`) but it has not had an independent audit, and its formats may
still change before 1.0. Do not use it as the only copy of data you cannot lose.

## What is in scope

The vault's cryptographic design and its checks (`docs/`), the `krypt` and
`kryptd` programs, and the build files. Weaknesses already listed in
`docs/threat-model.md` under "Known limits" are known; a way around a stated
guarantee is not.
