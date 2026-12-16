"""Check registry. A check module has `run(args: dict) -> (status, detail,
evidence)` and ARGS, the arguments it accepts (see invariant/config.py).

Adding a new invariant type is adding one module here and one line below --
not touching the runner. That's the only extension point on purpose.
"""
from . import (
    export_contains, filesystem, gdpr_erasure, http, migration_diff, network_allowlist,
    postgres_restore, receipt, scheduled_jobs, security_scan, sql,
)

REGISTRY = {
    "sql": sql,
    "postgres_restore": postgres_restore,
    "security_scan": security_scan,
    "http": http,
    "filesystem": filesystem,
    "receipt": receipt,
    "gdpr_erasure": gdpr_erasure,
    "migration_diff": migration_diff,
    "export_contains": export_contains,
    "network_allowlist": network_allowlist,
    "scheduled_jobs": scheduled_jobs,
}
