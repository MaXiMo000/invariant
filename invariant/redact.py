"""Keep secrets out of everything invariant prints or writes.

The runner masks every result's detail and evidence before anything is
printed, hashed or written, so no check type has to get this right on its
own. What counts as a secret in a check's args:

- every value substituted for a ${VAR} reference: an environment variable is
  how a credential is kept out of invariant.yaml in the first place;
- the password in any `scheme://user:password@host` string;
- the value of any `name=value` pair whose name looks like a credential
  (password, token, key, secret, signature, auth...), which covers URL query
  strings and libpq-style `password=...` connection strings.

Each secret is also masked in its URL-encoded and decoded forms. Values
shorter than MIN_LENGTH characters are not masked: they would mask ordinary
text everywhere and protect nothing worth the name.
"""
from __future__ import annotations

import re
from urllib.parse import quote, unquote_plus

MASK = "[REDACTED]"
MIN_LENGTH = 4

_USERINFO_PASSWORD = re.compile(r"://[^/\s:@]*:([^/\s]+)@")
# A name=value pair, matched only from the start of a name and with a bounded
# name, so the scan stays linear on long values; the name is then tested.
_PAIR = re.compile(r"(?<![\w.-])([\w.-]{1,128})\s*=\s*(?:'([^']*)'|\"([^\"]*)\"|([^\s&;'\"]+))")
_SECRET_NAME = re.compile(r"(?i)pass|pwd|secret|token|key|auth|sig|credential")


def _walk_strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _walk_strings(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _walk_strings(item)


def secrets_in(args, env_values=()) -> set[str]:
    """Every secret in a check's (already ${VAR}-expanded) args."""
    found = set(env_values)
    for text in _walk_strings(args):
        found.update(_USERINFO_PASSWORD.findall(text))
        for name, *values in _PAIR.findall(text):
            if _SECRET_NAME.search(name):
                found.update(v for v in values if v)
    variants = {form for s in found for form in (s, unquote_plus(s), quote(s, safe=""))}
    return {s for s in variants if len(s) >= MIN_LENGTH}


def scrub(value, secrets: set[str]):
    """`value` with every secret replaced by MASK, in every string, at any depth."""
    if not secrets:
        return value
    if isinstance(value, str):
        for secret in sorted(secrets, key=len, reverse=True):
            value = value.replace(secret, MASK)
        return value
    if isinstance(value, dict):
        return {scrub(k, secrets): scrub(v, secrets) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [scrub(item, secrets) for item in value]
    return value
