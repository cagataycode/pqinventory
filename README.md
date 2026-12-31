# pqinventory

Quantum computers will break RSA, elliptic-curve keys and today's key exchange.
pqinventory finds where you use them: on your computer, in a project and on live
servers. It ranks what it finds by urgency and says what to move to.

It only reads. It never changes a file or logs in anywhere, and it connects
only to the servers you ask it to probe.

## Install

You need [Go](https://go.dev/dl/) 1.27 or later.

```
go install github.com/cagataycode/pqinventory@latest
```

This puts `pqinventory` in `~/go/bin`. From a clone, `go install .` does the same,
or build it in place with `go build -o pqinventory .`.

## Scan your computer

```
pqinventory
```

With no path, pqinventory looks where keys and certificates usually live: `~/.ssh`,
`/etc/ssh`, the system's trust stores, Docker and Kubernetes folders, Java
keystores, mkcert and Let's Encrypt. This takes a second. To look further:

| Scope | What it reads | Time |
|---|---|---|
| `--scope common` (default) | The usual key locations | Seconds |
| `--scope home` | The usual key locations, plus every file in your home folder except `~/Library` and package caches | Seconds to minutes |
| `--scope disk` | Everything your account can read, except other mounted disks and system folders such as `/dev` | 15 minutes or more |

A long scan shows a running file count. Unlike a project scan, a computer scan
also reads files listed in `.gitignore`, since secrets often live there.

Files your account can't read are counted, not shown as errors, and
`--verbose` lists them. On macOS, your terminal needs Full Disk Access to read
folders such as Mail and Photos.

## Scan a project

```
pqinventory ./my-project
```

```
HIGH      RSA-2048          root CA                        config/server.crt, config/server.key
          Fix: Plan a post-quantum root (ML-DSA, FIPS 204) and start putting it on clients now, ...

MEDIUM    RSA-3072          SSH key                        id_rsa, id_rsa.pub
          Fix: OpenSSH 10.6 (Oct 2026) added a post-quantum key type, ssh-mldsa44-ed25519 (ML-DSA-44 with Ed25519). ...

-- For information (low / ok) --

LOW       ECDSA P-256       test private key               test/fixture.pem
          Fix: Plan migration to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) for signatures. ...

Scanned 6 files: 5 findings in 3 groups (2 high, 2 medium, 1 low).
Didn't read 1 file listed in .gitignore, where secrets are often kept (--verbose lists it, --no-gitignore reads it).
```

The riskiest findings come first. The same key in several files counts once.
Add `--verbose` to see why each finding got its rating, its fingerprint and
every file it's in.

**Files in `.gitignore` are skipped by default.** Secrets such as `.env` often
live there, so use `--no-gitignore` for a full audit.

## Check live servers

```
pqinventory probe example.com git@github.com 10.0.0.5:8443
```

**Only probe servers you own or have permission to test.** Even a handshake
read can break the law where you or the server are, or your employer's or
provider's rules, if you aren't allowed to scan that server.

A plain host name means TLS on port 443. Port 22, `user@host` or `ssh://` means
SSH. pqinventory reads the server's handshake and hangs up, the way a port check would.

Key exchange is the most urgent part, because traffic recorded today can be
decrypted once a large quantum computer exists. A server that offers a
post-quantum hybrid (`X25519MLKEM768` for TLS, `mlkem768x25519-sha256` for SSH)
is rated ok. Classical key exchange only is high. The probe also flags any ECDSA
P-256 CA in the server's chain to a public root, sent or not, because Chrome
blocks those chains from 15 March 2027. TLS 1.0 and 1.1, and SSH
servers that still accept `diffie-hellman-group1-sha1`, are critical.

## Use it in the browser

```
pqinventory ui
```

This opens the same scanner as a web page, with a choice of what to scan (key
locations, home folder, whole disk or one folder), risk filters, search, server
probes and JSON export. It scans the usual key locations as it opens, and
`pqinventory ui ./my-project` starts on a folder instead. A home or disk scan waits
until you press Scan.

Only your machine can reach it, and only through the link it prints, which
carries a new secret token each time it starts.

## Risk levels

| Risk | Meaning | Examples |
|---|---|---|
| critical | Broken today | RSA under 2048 bits, DSA, SHA-1 certificates |
| high | Breakable later, and urgent | Classical key exchange, keys that can encrypt, ECDSA P-256 and Ed25519 keys (NIST disallows signing with them after 2027), code-signing keys, your own root CAs, ECDSA P-256 CAs that chain to a public root (Chrome blocks them from 15 March 2027) |
| medium | Breakable later, less urgent | Other signing keys, such as ECDSA P-384 and RSA SSH keys |
| low | Someone else's, test-only or expired | `known_hosts`, CA bundles, test files, expired certificates |
| ok | Already post-quantum | ML-KEM, ML-DSA, SLH-DSA, LMS, XMSS |

Where a key is found can change its rating. A code-signing key or your own root
CA is high, because devices keep trusting them for years. The same algorithm in
a test folder is low. `--verbose` says when this happens and why.

## What it reads

- Certificates and keys in PEM, DER, PKCS #1, PKCS #8 and OpenSSH format, including encrypted keys
- Java keystores and PKCS #12 files, without the password (anything locked behind it is flagged for review)
- SSH files: `*.pub`, `authorized_keys`, `known_hosts`
- Keys pasted into source code, JSON, YAML and `.env` files

It skips `.git`, `node_modules`, Python virtualenvs and files over 2 MiB. The
report always says what it didn't read.

## Options

| Flag | What it does |
|---|---|
| `--scope home` | How much of your computer to scan when no path is given: `common`, `home` or `disk` |
| `--format json` | Machine-readable output, one entry per finding |
| `--min-risk high` | Hide findings below a level |
| `--fail-on high` | Exit with code 1 if anything is at or above a level (for CI) |
| `--no-gitignore` | Also scan files listed in a project's `.gitignore` |
| `--max-size 10` | Read files up to 10 MiB (default 2) |
| `-v`, `--verbose` | Reasons, fingerprints and every location |
| `--no-banner` | Skip the logo |

`pqinventory probe` takes `--format`, `--min-risk`, `--fail-on`, `-v` and `--timeout` (default 10s).
`pqinventory ui` takes `--port` and `--no-open`.

Exit codes: `0` done, `1` the `--fail-on` level was reached, `2` usage or scan error.

## Development

```
go test ./...
```

Planned next: checks for crypto in source code and config files (Go, Python,
JS/TS, Java, SSH, nginx), SARIF and CycloneDX output, and a GitHub Action.

## Security and license

To report a vulnerability, see [SECURITY.md](SECURITY.md). pqinventory is under the
[Apache License 2.0](LICENSE).
