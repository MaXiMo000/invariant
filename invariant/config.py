"""Load invariant.yaml and refuse anything that would make a run prove less
than it claims: an empty file, zero invariants, an unknown check type, a
misspelled key, a duplicate or unsafe name. Every problem is collected and
reported together, before any check runs.

Each check module declares the arguments it accepts as ARGS, a literal spec:
    {"key": "required" | "optional"}   a mapping with these keys
    {"key": {...}}                      a required nested mapping
    {"key": [{...}]}                    a required, non-empty list of mappings
A module may also define validate(args) -> list[str] for rules a key list
can't express.
"""
from __future__ import annotations

import difflib
import pathlib
import re

import yaml

from .checks import REGISTRY

# Names become evidence file names, so they must be plain and portable.
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$")
_ENTRY = {"name": "required", "check": "required", "args": "optional"}


class ConfigError(Exception):
    def __init__(self, errors: list[str]):
        super().__init__("\n".join(errors))
        self.errors = errors


def _unknown(key, known) -> str:
    hint = difflib.get_close_matches(str(key), list(known), n=1)
    return f"unknown key {key!r}" + (f" (did you mean {hint[0]!r}?)" if hint else "")


def check_shape(value, spec, where: str) -> list[str]:
    """Every way `value` departs from `spec`, as readable messages."""
    if isinstance(spec, list):
        if not isinstance(value, list) or not value:
            return [f"{where}: must be a non-empty list"]
        return [e for i, item in enumerate(value) for e in check_shape(item, spec[0], f"{where}[{i}]")]
    if not isinstance(value, dict):
        return [f"{where}: must be a mapping"]
    errors = []
    for key, sub in spec.items():
        if key not in value:
            if sub != "optional":
                errors.append(f"{where}: missing required key {key!r}")
        elif isinstance(sub, (dict, list)):
            errors += check_shape(value[key], sub, f"{where}.{key}")
    errors += [f"{where}: {_unknown(key, spec)}" for key in value if key not in spec]
    return errors


def validate(data) -> list[str]:
    if data is None:
        return ["the config is empty: declare at least one invariant under `invariants:`"]
    errors = check_shape(data, {"invariants": "required"}, "config")
    if errors:
        return errors
    if not isinstance(data["invariants"], list) or not data["invariants"]:
        return ["config.invariants: must be a non-empty list"]
    seen = set()
    for i, inv in enumerate(data["invariants"]):
        entry_errors = check_shape(inv, _ENTRY, f"invariants[{i}]")
        if entry_errors:
            errors += entry_errors
            continue
        name, check = inv["name"], inv["check"]
        where = f"invariant {name!r}" if isinstance(name, str) else f"invariants[{i}]"
        if not isinstance(name, str) or not _NAME.match(name):
            errors.append(f"{where}: name must be 1-100 letters, digits, '_', '-' or '.', "
                          "starting with a letter or digit")
        elif name.lower() in seen:
            errors.append(f"{where}: duplicate name (names are compared case-insensitively)")
        seen.add(str(name).lower())
        module = REGISTRY.get(check) if isinstance(check, str) else None
        if module is None:
            hint = difflib.get_close_matches(str(check), list(REGISTRY), n=1)
            errors.append(f"{where}: unknown check type {check!r}"
                          + (f" (did you mean {hint[0]!r}?)" if hint else "")
                          + f"; known: {', '.join(sorted(REGISTRY))}")
            continue
        args = {} if inv.get("args") is None else inv["args"]
        arg_errors = check_shape(args, module.ARGS, f"{where}: args")
        if not arg_errors and hasattr(module, "validate"):
            arg_errors = [f"{where}: args: {e}" for e in module.validate(args)]
        errors += arg_errors
    return errors


def load_config(path: str, only: list[str] | None = None) -> list[dict]:
    """The validated invariants, filtered to `only` if given. Raises ConfigError."""
    try:
        data = yaml.safe_load(pathlib.Path(path).read_text(encoding="utf-8"))
    except OSError as exc:
        raise ConfigError([f"cannot read {path}: {exc.strerror or exc}"]) from None
    except yaml.YAMLError as exc:
        raise ConfigError([f"{path} is not valid YAML: {exc}"]) from None
    errors = validate(data)
    if errors:
        raise ConfigError(errors)
    invariants = data["invariants"]
    if only is not None:
        names = {inv["name"] for inv in invariants}
        missing = [n for n in only if n not in names]
        if missing:
            raise ConfigError([f"--check {n!r}: no invariant by that name in {path}" for n in missing])
        invariants = [inv for inv in invariants if inv["name"] in only]
    return invariants
