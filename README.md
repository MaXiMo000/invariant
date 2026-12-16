# invariant

[![ci](https://github.com/MaXiMo000/invariant/actions/workflows/ci.yml/badge.svg)](https://github.com/MaXiMo000/invariant/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/invariant-verify.svg)](https://pypi.org/project/invariant-verify/)

**<https://maximo000.github.io/invariant/>**

**Declare what must stay true. Get more than pass/fail back.**

Most CI tells you a build is green. It rarely tells you *why* it trusts that,
or leaves anything behind for someone else to check without re-running it
themselves. `invariant` runs a list of named checks against real systems and
writes a proof bundle next to the report — evidence, not just a verdict.

```yaml
invariants:
  - name: no_negative_payments
    check: sql
    args: {dsn: prod.db, query: "SELECT COUNT(*) FROM payments WHERE amount < 0", must_equal: 0}

  - name: latest_backup_restores
    check: postgres_restore
    args: {dump: backups/latest.dump}

  - name: repo_security_controls_fire
    check: security_scan
    args: {repo: .}
```

```
$ invariant run invariant.yaml --evidence proof/
  [PASS] no_negative_payments               0.00s  'SELECT COUNT(*)...' = 0
  [FAIL] latest_backup_restores             4.31s  firedrill restored the archive and found problems
  [????] repo_security_controls_fire        0.00s  carabiner is not installed (pip install carabiner-sec)

  1 passed, 1 failed, 1 unverified

  evidence written to proof/
```

## Three statuses, not two

A check that could not run — the tool isn't installed, Docker is down, a
credential is missing — is not the same fact as a check that ran and found a
problem. Folding both into "fail" throws away the difference; folding the
first into "pass" is worse, because now the report is lying. `invariant`
keeps `unverified` as its own status everywhere, and **it fails the build**,
same rule as [firedrill](https://github.com/MaXiMo000/firedrill) and
[carabiner](https://github.com/MaXiMo000/carabiner): an invariant nobody
could check is not one you get to call satisfied.

## Why another one

Because the interesting part isn't the runner — it's what backs each check
type. `invariant` doesn't reimplement backup verification or security
scanning; it wraps tools that already do those honestly:

- **`postgres_restore`** shells out to
  [firedrill](https://github.com/MaXiMo000/firedrill), which restores a
  Postgres dump into a disposable, version-matched container and proves it's
  usable — rather than trusting that a backup job exiting 0 means anything.
- **`security_scan`** shells out to
  [carabiner](https://github.com/MaXiMo000/carabiner), which runs multiple
  scanners against a repo, ratchets existing findings, and reports only
  what's new.
- **`network_allowlist`** shells out to
  [drift](https://github.com/MaXiMo000/drift), which reads what every device
  actually contacted (a packet capture or Zeek logs) and checks it against
  each device's declared allow-list or its maker's MUD file.
  `args: {capture: capture.pcap, claims: claims.yaml}`.
- **`scheduled_jobs`** shells out to
  [escrow](https://github.com/MaXiMo000/escrow), which finds scheduled jobs
  that stopped running and told no one: GitHub Actions schedules (including
  the ones GitHub disabled), Kubernetes CronJobs, and cron jobs that ping in.
  `args: {command: [gha, --org, my-org]}`, or `[check, escrow.yaml, --state,
  escrow-state.json]`, or `[k8s, -n, batch]`.
- **`sql`** is the trivial case, built in: one query, one expected scalar.
  stdlib `sqlite3` needs nothing extra; a `postgres://` dsn uses `psycopg` if
  `pip install "invariant-verify[postgres]"` put it there, and reports
  `unverified` rather than crashing if it didn't. Connections are read-only
  (see [Secrets and read-only access](#secrets-and-read-only-access)). Not every invariant
  needs a whole tool behind it. See `examples/recur_invariants.yaml` for two
  real ones run
  against [recur](https://github.com/MaXiMo000/recur)'s actual Postgres
  schema — "no subscription has a negative amount" and "every logged price
  change actually changed the price" — neither enforced by a schema
  constraint, which is the point.
- **`http`** GETs a URL and asserts on its status code and/or a body
  substring — stdlib `urllib`, nothing else. The response body is never
  written whole into evidence, only its length; only what the check
  actually asserted (did it contain X) is evidence-worthy.
- **`filesystem`** asserts a path exists (or explicitly doesn't), and
  optionally its type and permission bits — environment/deploy
  verification with no cloud SDK. On Windows a `mode:` assertion reads
  `unverified`: Windows has no POSIX permission bits to compare.
- **`receipt`** reads a receipt file written by
  [receipt](https://github.com/MaXiMo000/receipt) and asserts its status —
  the concrete "receipt = evidence, invariant = policy" boundary: receipt
  produces the record of what a command touched, this check turns it into
  a pass/fail as part of a larger set of invariants, with no reimplementing
  of receipt's own snapshot/diff logic. A receipt that is itself
  `unverified` stays unverified.
- **`gdpr_erasure`** verifies a "right to be forgotten" request actually
  finished — given a subject id and a list of `{table, column}` stores
  their data could live in, asserts zero remaining rows in *all* of them
  as one pass/fail, instead of N separate `sql` checks a human has to
  mentally combine to know whether the erasure is actually complete. Table
  and column names are validated as plain identifiers before being built
  into a query (SQL can't parameterize an identifier the way it can a
  value) — a config value that isn't one is refused outright, not
  interpolated. This is infrastructure for verifying *your own* store
  after *your own* erasure implementation runs; it has no notion of, and
  makes no claim about, any specific company's actual compliance.
- **`migration_diff`** checks whether a value survived a data migration —
  a `source` `{dsn, query}` and a `destination` `{dsn, query}`, queried
  live, both sides, right now (not "does a query equal a number someone
  wrote down during the migration"). Source and destination can be
  completely different stores — a legacy schema and its replacement, or
  two different database engines entirely. An optional `tolerance` allows
  a small numeric difference (a currency/unit-conversion rounding), still
  exact-match by default. Row counts and business-invariant sums (`SELECT
  SUM(amount) FROM ...` on each side) are the two obvious uses.
- **`export_contains`** checks a data export actually contains every
  category it promises (formerly the standalone `portable-evidence`). Point
  it at a JSON file, a directory, or a `.zip` (Google-Takeout style), and
  declare each category as a `json_path` (`user.email`, `orders[0].id`,
  optional `min_count`) or a `file_glob` (optionally with a `csv_column`
  that must hold real values). Present-but-empty counts as missing: the
  point is proving real data landed. Zip extraction is capped at 2 GiB.

  ```yaml
  - name: export_has_everything_the_policy_promises
    check: export_contains
    args:
      export: exports/latest.zip
      categories:
        - {name: photos, file_glob: "Photos/*.jpg"}
        - {name: orders, file_glob: "Orders/*.csv", csv_column: order_id}
  ```

## How each proof tool's verdict is read

invariant never trusts a wrapped tool's exit code alone: it reads the tool's
own machine-readable report, takes the tool's verdict, and treats an exit
code that contradicts the report as `unverified`. A tool that is missing,
hangs past its `timeout`, or prints nothing readable is `unverified` too.

| check type | tool | pass | fail | unverified |
|---|---|---|---|---|
| `postgres_restore` | firedrill | `verified` and `ok`, exit 0 | `verified`, not `ok`, exit 1 | `verified: false` (Docker down, restore timed out...) |
| `security_scan` | carabiner | exit 0 and nothing it couldn't check | exit 1: a new finding at or above the threshold | exit 0 but `ENGINE-ERROR`, `CI000` or `GL000` in `new` (a scanner crashed, a file didn't parse); exit 2 |
| `network_allowlist` | drift | `status: pass`, exit 0 | `status: fail`, exit 1 | `status: unverified`, exit 2 (a declared device never appeared, no claims, an empty capture) |
| `scheduled_jobs` | escrow | every job `ok` | any job `failed`, `overdue` or `disabled` | any job `never_seen`; no job at all; exit 1 with nothing failing (a repository it couldn't read) |
| `receipt` | receipt | the expected status | another status | the receipt says `unverified` |

A job escrow marks as disabled on purpose is left out, as escrow leaves it
out. carabiner omits an engine whose scanner isn't installed from its JSON,
so `security_scan` vouches only for the engines that ran (`all: true` on a
machine with the scanners runs them all). The test suite replays recorded
runs of each tool (`tests/fixtures/`) and, in CI, runs the real ones.

## Secrets and read-only access

Any string arg on any check can reference an environment variable —
`dsn: ${PROD_DSN}` (whole value) or `dsn: postgresql://user:${PROD_PASSWORD}@host/db`
(embedded) — so a credential never has to be written into `invariant.yaml`
itself, which typically lives in the repo being checked.

Before anything is printed, hashed or written, every result's detail and
evidence is masked (`[REDACTED]`) for: every value substituted from a
`${VAR}`; the password in any `scheme://user:password@host`; and the value of
any `name=value` pair whose name looks like a credential (`password=`,
`token=`, `api_key=`, `sig=`...), which covers URL query strings and
`host=... password=...` connection strings. Encoded and decoded forms are
both masked; values under 4 characters are not. This happens once, in the
runner, so it also covers error messages and whatever a wrapped tool prints.
The test suite runs every check type with a known secret and asserts it is in
no output and no bundle file.

Database checks (`sql`, `gdpr_erasure`, `migration_diff`) never write:
SQLite files open with `mode=ro` (a mistyped path is an error, not a new
empty database) and every Postgres query runs in a `READ ONLY` transaction,
so a write is refused by the server. That stops a mistaken query, not a
hostile config; for a hard guarantee, give invariant a role that can only
`SELECT`. MySQL is not supported: a `mysql://` dsn is reported unverified.

Four repos that individually prove "this backup works" or "this repo is
secure" become one config file that proves all of it, with one report and one
evidence directory, and a fifth check type is one new file in `checks/`, not
a rewrite.

## Install

```bash
pip install invariant-verify    # PyPI blocks the plain name "invariant" --
                                 # see pyproject.toml -- the command and the
                                 # `invariant` import are unaffected
                                 # + `pip install firedrill` / `carabiner-sec`
                                 # for the checks that need them
```

## Use

```bash
python examples/make_demo_db.py         # or --break negative_payment / orphan_order
invariant run examples/invariant.yaml --evidence proof/
```

`--evidence DIR` writes a proof bundle (see below): every check's full
result — the exact command run, stdout/stderr, exit code, and the wrapped
tool's own report where there is one — and a manifest that fixes all of it.
Enough for someone else to see what actually happened without taking the
exit code's word for it.

`--check NAME` (repeatable) runs only the named invariants — everything
else in the config is skipped, not reported as unverified. A name that isn't
in the config is an error, not an empty run.

## The proof bundle

```
proof/
  manifest.json            run status, start/finish time (UTC), invariant and Python
                           versions, each external checker's --version, the config's
                           SHA-256, and per check: name, type, status, file, SHA-256
  manifest.json.sig        only with --sign-key
  evidence/<name>.json     one check's full result: status, detail, evidence
```

`invariant verify proof/` re-checks it: every listed file exists and
matches its hash, no unlisted file sits in `evidence/`, each file says
what the manifest says it does, and the run status follows from the check
statuses. `--config invariant.yaml` also requires that the bundle came from
that exact config. Exit 0 intact, 1 something doesn't match, 2 couldn't
check.

**What the hashes prove, and what they don't.** They prove the bundle is
internally consistent: nothing was edited, added or deleted *without also
rewriting the manifest*. They don't prove who produced it — anyone who can
edit the bundle can recompute every hash (the test suite does exactly that).
To close that gap, sign it:

```bash
invariant run invariant.yaml --evidence proof/ --sign-key ~/.ssh/ci_invariant
echo "ci@example.com $(cat ~/.ssh/ci_invariant.pub)" > allowed_signers
invariant verify proof/ --allowed-signers allowed_signers
```

Signing uses `ssh-keygen -Y sign` (OpenSSH 8.2+, no extra dependency) in
the `invariant-proof` namespace, with a key you supply: a private key file,
or a public key whose private half is in `ssh-agent`. A valid signature
proves the manifest — and through its hashes every result — is exactly what
the key holder's run wrote. It still doesn't prove the checks were honest
(a compromised runner can sign a lie), that the timestamps are true (they
are the runner's clock), or that the system is still in that state now.
Keep the signing key where only the job that runs invariant can use it.

## A config that proves nothing is refused

Before any check runs, the whole config is validated and every problem is
reported at once, with exit code 2:

```
$ invariant run invariant.yaml
invariant: invariant.yaml is not a valid config:
  - invariant 'no_negative_payments': args: unknown key 'must_equl' (did you mean 'must_equal'?)
  - invariants[1]: unknown key 'chek' (did you mean 'check'?)
```

An empty file, `invariants: []`, an unknown check type, a misspelled or
missing key (top level, per invariant, or inside a check's arguments), a
duplicate name and a name that isn't a plain file name are all errors. A
typo can't quietly turn a check into a no-op that passes.

## Exit codes

| code | meaning |
|---|---|
| `0` | every check passed |
| `1` | at least one check failed (a fail wins over unverified) |
| `2` | at least one check could not be verified and none failed, **or** the run could not happen (invalid config, unreadable file, internal error) |

`--allow-unverified` lets a run whose only problem is `unverified` exit 0.
It never excuses a fail or an invalid config, and the report still says
`unverified`.

## JSON output

`--json` prints one document to stdout (nothing else goes there):

```json
{
  "schema_version": 1,
  "invariant_version": "0.3.0",
  "status": "fail",
  "counts": {"pass": 1, "fail": 1, "unverified": 0},
  "errors": [],
  "results": [
    {"name": "no_negative_payments", "check": "sql", "status": "pass",
     "detail": "'SELECT COUNT(*) ...' = 0", "seconds": 0.002, "evidence": {"...": "..."}}
  ]
}
```

- `status` is `pass`, `fail`, `unverified`, or `error` (the config was
  refused: `errors` lists why and `results` is empty). It is the same with
  or without `--allow-unverified`; only the exit code changes.
- Each result's `status` is `pass`, `fail` or `unverified`; `evidence` is
  the check type's own record (see each check type above).
- The shape is a contract: fields may be added, but none is renamed or
  removed without a new `schema_version`.

## In GitHub Actions

```yaml
permissions:
  contents: read

jobs:
  invariants:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.13"
      - uses: MaXiMo000/invariant@v0.2.1
        with:
          config: invariant.yaml
          extras: postgres        # only if a check uses a postgres:// dsn
        env:
          PROD_DSN: ${{ secrets.PROD_DSN }}
```

Every check's result lands in the job summary as a table, the proof bundle
is uploaded as the `invariant-proof` artifact (`upload-evidence: "false"`
to skip), and the build fails unless every check passed -- `unverified`
fails it too, unless `allow-unverified: "true"`. A refused config fails it
and lists the problems in the summary. Outputs `ok`, `status`, `passed`,
`failed` and `unverified` are there for later steps. Run it on a `schedule:` and the invariants are checked
against production every night, not just when someone remembers.

The action runs in this repo's own CI against its own checkout -- a
passing config, one with a failure and an unverifiable check, and one with
no invariants at all -- and the outputs are asserted, so a broken action fails its own build first.

## Add a check type

A check is a module with `run(args: dict) -> (status, detail, evidence)`,
where `status` is `"pass"`, `"fail"`, or `"unverified"`, and `ARGS`, the
arguments it accepts (`{"dsn": "required", "timeout": "optional"}`), which
the config is validated against. Add the module under
`invariant/checks/`, register it in `invariant/checks/__init__.py`. That's
the whole extension point — the runner, evidence writer, and CLI don't change.

## What's deliberately not built

No plugin SDK, no dashboard, no trusted timestamping of the proof bundle
(its times are the runner's clock). No `reconcile` check type yet — added the same
way as the eight above, when there's a real invariant to run it against.

MIT licensed.
