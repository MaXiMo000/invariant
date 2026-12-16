# Recorded proof-tool runs

Each `<tool>/<case>.json` holds one run of a proof tool, as invariant sees
it: `exit_code`, `stdout`, `stderr`, and for firedrill the `report` it wrote
to its `--json` file. `tests/test_proof_tools.py` replays every one through
the matching check type. Local paths were replaced with `/home/user`.

Recorded on 2026-12-16 from each tool's source at the version below, with
relative paths, in an empty directory:

| tool | version | cases |
|---|---|---|
| drift | 0.5.0 | `drift check capture.pcap <claims> --json` on drift's own `tests/fixtures/http.cap`: every domain allowed (`pass`), one undeclared domain (`fail`), a declared device that never appears (`unverified`), a capture that isn't there (`could_not_run`) |
| escrow | 0.7.0 | `escrow check <config> --state <file> --json`: two jobs pinged in time (`check_ok`); one failed, one overdue, one never pinged (`check_mixed`); no state file yet (`check_never_seen`); a config that isn't there (`config_error`). `escrow gha --json` on public repositories: a failed and a GitHub-disabled schedule (`gha`), and one readable repository plus one that does not exist (`gha_unreadable`) |
| carabiner | 0.5.0 | `carabiner scan --root <repo> --json` on a one-workflow repository: least-privilege workflow (`clean`), `pull_request_target` checking out the PR head (`risky`), a workflow that is not valid YAML (`broken`), and `--engine secrets` with a `gitleaks` that exits 126 (`engine_error`) |
| firedrill | 0.7.0 | `firedrill run app.sql --json <file> --quiet` with Docker stopped (`unverified`), and the same dump without its completion footer (`truncated`). `pass` and `fail` need a real restore, so they were built with firedrill's own `Report.as_dict()`: every stage ok, and a restore whose smoke stage found every table empty |

`firedrill/app.sql` is the plain-SQL dump those runs used; the live test
restores it when firedrill is installed.
