# Security policy

## Reporting a vulnerability

Please report security problems privately, through GitHub: open the
repository's **Security** tab and choose **Report a vulnerability**. Don't
open a public issue for them.

Include what you found, how to reproduce it, and the pqaudit version or
commit. You'll get a reply as soon as possible, and credit in the fix
unless you'd rather not.

## Supported versions

Fixes go into `main`. There are no maintained release branches.

## What counts

pqaudit promises to only read: it never changes a file, never logs in
anywhere, and connects only to the servers you ask it to probe. The web UI
is reachable only from your machine, through a link carrying a secret
token. Anything that breaks one of these promises is a vulnerability, for
example:

- pqaudit writing, changing or sending files, or leaking key material
- the web UI being reachable without its token, or from another machine
- a crafted file, certificate or server response that crashes pqaudit or
  makes it run code

A finding pqaudit rates wrongly is a bug, not a vulnerability: open an
issue for it.
