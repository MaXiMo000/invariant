# Security

## Reporting

Open a private security advisory on this repository (Security tab, "Report a
vulnerability"). Please don't file a public issue for anything exploitable.

## What invariant is trusted with

invariant runs checks against real systems, often production, with whatever
credentials its config is given, and writes what it found to disk. The
protections built in:

- **It never writes to a database it checks.** SQLite files are opened
  read-only and Postgres queries run in read-only transactions, so a write is
  refused by the database itself. For a hard guarantee, connect as a role
  that can only read.
- **Secrets stay out of everything it produces.** Credentials can come from
  environment variables rather than the config file, and every result is
  masked before anything is printed, hashed or written: environment values,
  passwords in URLs and connection strings, and token-like query parameters,
  including whatever a wrapped tool prints. A test runs every check type with
  a known secret and asserts it appears in no output and no file.
- **Nothing it couldn't check counts as a pass.** A missing tool, a timeout, an
  unreadable report or a config with a typo in it fails the run rather than
  passing it.
- **Evidence is tamper-evident.** Every result file is hashed into a manifest
  that `invariant verify` re-checks; signing it with an SSH key ties it to the
  key holder. Hashes alone show internal consistency, not authorship.
- **Config values are not code.** Table and column names are accepted only as
  plain identifiers, check names only as plain file names, and wrapped tools
  are run with an argument list, never through a shell.

## Supply chain

- GitHub Actions are pinned to full commit SHAs.
- invariant's only runtime dependency is PyYAML; Postgres support (psycopg)
  is optional.
- Releases are built by the release workflow from a tagged commit, after the
  test suite passes, and published to PyPI through trusted publishing (OIDC):
  no long-lived PyPI token is stored in this repository.
