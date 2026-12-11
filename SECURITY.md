# Security Policy

## Reporting a vulnerability

Please report security issues privately via
[GitHub private vulnerability reporting](https://github.com/steiner-dominik/tesla-dashcam-decrypt/security/advisories/new)
or by email to `contact@dominik.st`. Please do **not** open a public issue.

You can expect an initial response within a few days. Fixes ship as a new release
as soon as they are verified.

## Supported versions

Only the latest release is supported. Please update before reporting.

## Design notes

- Only key-escrow metadata is uploaded; footage never leaves your machine.
- The Tesla token is read from `token.txt` / the environment and never written elsewhere;
  `.env`, `token.txt`, `EncryptedClips/` and `DecryptedClips/` are gitignored.
- The source folder is only ever read, never modified.
