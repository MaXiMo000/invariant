# Changelog

## 0.3.0 - 2026-12-20

### Breaking

- A config that would prove nothing is refused before any check runs, with
  every problem listed and exit code 2: an empty file, `invariants: []`, an
  unknown check type, a misspelled or missing key (top level, per invariant,
  or inside a check's args), a duplicate name, a name that isn't a plain file
  name, a key left with no value (`must_equal:` or `timeout:`), or a
  `--check` naming no invariant. These used to pass green, run nothing, or
  wait forever.
- Exit codes: 0 every check passed, 1 any failed, 2 any unverified (and none
  failed) or the run could not happen. Unverified used to exit 1.
- `--json` prints one document, `{schema_version: 1, invariant_version,
  status, counts, errors, results}`, instead of a bare array; each result
  gains `check`.
- Proof bundle layout: results move to `evidence/<name>.json` and hold the
  full result; `manifest.json` has a new shape (`bundle_version: 1`).
- SQLite databases open read-only: a missing file is unverified instead of
  being created empty.
- `security_scan`: a carabiner scan that reports `ENGINE-ERROR`, `CI000` or
  `GL000` (a check that did not happen) is unverified, not a pass, even
  though carabiner exits 0. Unreadable carabiner output is unverified.
- `postgres_restore`: firedrill exiting 0 without a readable report is
  unverified, not a pass.
- `receipt`: a receipt whose own status is `unverified` is unverified, not
  a fail.
- A `${VAR}` that is set but empty makes the check unverified; it used to
  substitute `""` (for a path, the current directory).
- The Action installs invariant-verify 0.3.0 or later, the first version
  whose JSON it reads.

### Added

- `--allow-unverified`: unverified-only runs exit 0; never excuses a fail or
  an invalid config, and the report still says `unverified`.
- `invariant verify DIR`: re-checks a proof bundle (missing, edited or
  unlisted files, statuses that don't match, `--config` for the config it
  came from). Exit 0 intact, 1 mismatch, 2 could not check.
- `run --sign-key KEY` signs the manifest with `ssh-keygen -Y sign`;
  `verify --allowed-signers FILE` requires a valid signature and names the
  signer.
- The manifest records each result's SHA-256, the config's SHA-256, the
  invariant and Python versions, each wrapped tool's `--version`, and the
  run's start and finish time.
- Check type `network_allowlist` (drift): does each device contact only
  what it declared?
- Check type `scheduled_jobs` (escrow): are scheduled jobs still running?
  GitHub Actions schedules, Kubernetes CronJobs, cron jobs that ping in.
- Secrets are masked in every output and bundle file: `${VAR}` values,
  passwords in URLs and connection strings, token-like query parameters,
  including what wrapped tools print.
- Postgres queries run in read-only transactions.
- The proof bundle is never written through a symlink left in its
  directory.
- `invariant --version`.
- Action: `status` output and `allow-unverified` input; a refused config is
  listed in the job summary.

### Fixed

- The Action's `checks` input with no value failed under bash 3.2 (macOS
  runners).
- An exit code from a wrapped tool that contradicts its own report is
  unverified instead of being trusted.

## 0.2.1

- A GitHub Action: job-summary table, proof bundle artifact, unverified
  fails the build.

## 0.2.0

- `export_contains` check type (formerly the standalone portable-evidence).
