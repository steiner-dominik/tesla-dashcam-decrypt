# Changelog

All notable changes to this project. Versions follow CalVer `YYYY.M.N`
(earlier releases used SemVer `v1.0.x`).

## Unreleased

### Changed
- Versioning switched to CalVer `YYYY.M.N`; **Actions → Release → Run workflow** builds
  and publishes the binaries.
- Dependencies managed with uv (`pyproject.toml` + `uv.lock`); release binaries are built
  from the locked versions with the latest Python.

### Added
- CI on every PR: ruff, a `--help` smoke test and gitleaks; Dependabot patch/minor
  auto-merge after green CI; OpenSSF Scorecard; `SECURITY.md`.

## 1.0.1 — 2026-11-06
### Changed
- Release binaries built with Python 3.14 and current dependencies; Dependabot.

## 1.0.0
### Added
- First release.
