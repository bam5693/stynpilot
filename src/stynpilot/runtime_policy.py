"""Dev67: typed, versioned runtime policy for StyNpilot's operational limits.

Every operational limit that is a TUNABLE (job slots, reserves, guest sizes, pressure thresholds, sampling intervals,
retry budgets, lease and retention lengths ...) is declared once here as a ``Tunable`` with a type, a unit, a safe
default and two nested ranges:

* the HARD range is a compiled safety invariant (BLACK). Nothing at runtime can leave it; changing it needs a reviewed
  release. Example: the connection retry budget can never exceed the owner's five-minute rule.
* the ENVELOPE is the owner-approved range (inside the hard range). Assistants may set values inside it directly
  (GREEN). Widening or moving the envelope is an owner decision (YELLOW: phone approval through the owner side), never
  an assistant operation.

A value may be ``"auto"`` where the tunable knows how to derive itself from measured hardware and workload facts (see
``resource_plan``), so a RAM or CPU upgrade changes the effective limit without a package or a setting change. Auto
results are always clamped into the envelope.

Changes are atomic (all or nothing), optimistic (``expected_version``), audited (who, when, what, why), bounded in
history, and reversible (reset to default, or roll back to an earlier version). A change affects NEW work only: running
jobs and guests keep the limits they were admitted with. The store fails safe: if the policy file is unreadable, every
effective value is its safe default and the status says why; nothing is widened by a damaged file.

Security invariants (identity, confinement, secret protection, approvals, hardware safety) are not tunables and never
appear here.
"""
from __future__ import annotations

import json
import math
import os
import re
import stat
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

SCHEMA = 1
MAX_HISTORY = 200
MAX_CHANGES = 32
AUTO = "auto"
KEY = re.compile(r"[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){1,3}")
ACTOR = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}")
APPLIES = ("next_admission", "next_start", "immediately")


class PolicyError(Exception):
    def __init__(self, code, detail=None):
        super().__init__(code)
        self.code, self.detail = code, detail


@dataclass(frozen=True)
class Tunable:
    key: str
    kind: str                      # int | float | bool | choice
    default: object                # a value, or AUTO when ``auto`` is given
    unit: str = ""
    hard: tuple = (None, None)     # BLACK invariant bounds (inclusive)
    envelope: tuple = (None, None)  # default owner-approved bounds (inclusive), inside ``hard``
    choices: tuple = ()
    category: str = ""
    doc: str = ""
    applies: str = "next_admission"
    auto: object = None            # callable(facts) -> value, or None
    fallback: object = None        # value used for AUTO when facts are missing (must be inside the envelope)

    def __post_init__(self):
        if not KEY.fullmatch(self.key) or self.kind not in ("int", "float", "bool", "choice"):
            raise ValueError("bad tunable " + self.key)
        if self.applies not in APPLIES:
            raise ValueError("bad applies " + self.key)
        if self.default == AUTO and (self.auto is None or self.fallback is None):
            raise ValueError("auto tunable needs auto and fallback " + self.key)
        if self.kind in ("int", "float"):
            lo, hi = self.hard
            elo, ehi = self.envelope
            if None in (lo, hi, elo, ehi) or not lo <= elo <= ehi <= hi:
                raise ValueError("bounds must nest: hard contains envelope " + self.key)
            for value in (self.default, self.fallback):
                if value not in (None, AUTO) and not elo <= value <= ehi:
                    raise ValueError("default outside envelope " + self.key)


REGISTRY: dict = {}


def register(tunable):
    if tunable.key in REGISTRY and REGISTRY[tunable.key] != tunable:
        raise ValueError("duplicate tunable " + tunable.key)
    REGISTRY[tunable.key] = tunable
    return tunable


from .network_policy import register_tunables as _register_network_tunables
_register_network_tunables(register, Tunable)


def _typed(tunable, value):
    """The value as the tunable's type, or PolicyError('bad_type')."""
    if value == AUTO:
        if tunable.auto is None:
            raise PolicyError("auto_not_supported", tunable.key)
        return AUTO
    if tunable.kind == "bool":
        if type(value) is not bool:
            raise PolicyError("bad_type", tunable.key)
        return value
    if tunable.kind == "choice":
        if type(value) is not str or value not in tunable.choices:
            raise PolicyError("bad_choice", tunable.key)
        return value
    if tunable.kind == "int":
        if type(value) is not int:
            raise PolicyError("bad_type", tunable.key)
        return value
    if type(value) not in (int, float) or not math.isfinite(value):
        raise PolicyError("bad_type", tunable.key)
    return float(value)


def _inside(tunable, value, bounds):
    if tunable.kind not in ("int", "float") or value == AUTO:
        return True
    lo, hi = bounds
    return lo <= value <= hi


class PolicyStore:
    """One private JSON file. Thread-safe within a process; file replacement is atomic."""

    def __init__(self, path, *, clock=time.time, registry=None):
        self.path, self.clock, self._lock = Path(path), clock, threading.RLock()
        self.registry = REGISTRY if registry is None else registry

    # -- persistence ------------------------------------------------------------------------
    def _empty(self):
        return {"schema": SCHEMA, "version": 0, "values": {}, "envelope": {}, "history": []}

    def _load(self):
        """(document, problem). A missing file is the default policy; an unreadable one is reported and IGNORED
        (every effective value falls back to its safe default)."""
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW)
        except FileNotFoundError:
            return self._empty(), None
        except OSError:
            return self._empty(), "policy_unreadable"
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077
                    or info.st_size > 1 << 20):
                return self._empty(), "policy_file_not_private"
            with os.fdopen(fd, "rb") as handle:
                fd = None
                doc = json.loads(handle.read().decode("utf-8"))
        except (OSError, ValueError, UnicodeDecodeError):
            return self._empty(), "policy_unreadable"
        finally:
            if fd is not None:
                os.close(fd)
        if (not isinstance(doc, dict) or doc.get("schema") != SCHEMA or type(doc.get("version")) is not int
                or not isinstance(doc.get("values"), dict) or not isinstance(doc.get("envelope"), dict)
                or not isinstance(doc.get("history"), list)):
            return self._empty(), "policy_unreadable"
        return doc, None

    def _save(self, doc):
        folder = self.path.parent
        info = os.lstat(folder)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise PolicyError("policy_folder_not_private")
        data = json.dumps(doc, sort_keys=True, allow_nan=False).encode()
        handle, temp = tempfile.mkstemp(dir=folder, prefix=".policy-")
        try:
            os.fchmod(handle, 0o600)
            os.write(handle, data)
            os.fsync(handle)
        finally:
            os.close(handle)
        try:
            os.replace(temp, self.path)
        except BaseException:
            os.unlink(temp)
            raise
        dir_fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)

    # -- resolution -------------------------------------------------------------------------
    def _envelope(self, doc, tunable):
        stored = doc["envelope"].get(tunable.key)
        if (tunable.kind in ("int", "float") and isinstance(stored, list) and len(stored) == 2
                and all(type(v) in (int, float) and math.isfinite(v) for v in stored)
                and tunable.hard[0] <= stored[0] <= stored[1] <= tunable.hard[1]):
            return tuple(stored)
        return tunable.envelope

    def _configured(self, doc, tunable):
        if tunable.key not in doc["values"]:
            return tunable.default, "default"
        try:
            return _typed(tunable, doc["values"][tunable.key]), "configured"
        except PolicyError:
            return tunable.default, "default_invalid_stored_value_ignored"

    def _resolve(self, doc, tunable, facts):
        configured, source = self._configured(doc, tunable)
        envelope = self._envelope(doc, tunable)
        value, reason = configured, source
        if configured == AUTO:
            try:
                value = tunable.auto(facts) if facts is not None else None
            except Exception:                              # noqa: BLE001 - unknown facts never widen anything
                value = None
            if value is None:
                value, reason = tunable.fallback, "auto_facts_missing_safe_fallback"
            else:
                value, reason = _typed(tunable, value), "auto_from_hardware"
        if tunable.kind in ("int", "float") and not envelope[0] <= value <= envelope[1]:
            value = min(max(value, envelope[0]), envelope[1])
            reason += "+clamped_to_envelope"
        return {"key": tunable.key, "configured": configured, "effective": value, "reason": reason,
                "envelope": list(envelope) if tunable.kind in ("int", "float") else None}

    def effective(self, key, facts=None):
        tunable = self.registry.get(key)
        if tunable is None:
            raise PolicyError("unknown_setting", key)
        with self._lock:
            doc, problem = self._load()
        if problem:
            doc = self._empty()
        return self._resolve(doc, tunable, facts)["effective"]

    def describe(self, facts=None, *, category=None):
        """Every tunable: type, unit, hard bounds, envelope, configured and effective value with the reason."""
        with self._lock:
            doc, problem = self._load()
        if problem:
            doc = self._empty()
        items = []
        for key in sorted(self.registry):
            tunable = self.registry[key]
            if category is not None and tunable.category != category:
                continue
            item = self._resolve(doc, tunable, facts)
            item.update(kind=tunable.kind, unit=tunable.unit, default=tunable.default, category=tunable.category,
                        doc=tunable.doc, applies=tunable.applies, auto_supported=tunable.auto is not None,
                        hard=list(tunable.hard) if tunable.kind in ("int", "float") else None,
                        choices=list(tunable.choices) or None)
            items.append(item)
        return {"schema": SCHEMA, "version": doc["version"], "status": problem or "ok", "settings": items,
                "changes_apply_to": "new work only; running jobs and guests keep their admitted limits",
                "grants_no_permissions": True}

    # -- changes ----------------------------------------------------------------------------
    def _network_valid(self, doc, facts=None):
        from .network_policy import FIELDS, Settings
        if not all(key in self.registry for key, *_ in FIELDS):
            return True
        try:
            Settings(*(self._resolve(doc, self.registry[key], facts)["effective"]
                       for key, *_ in FIELDS))
        except ValueError:
            return False
        return True

    def _check(self, doc, changes, facts):
        if not isinstance(changes, dict) or not 1 <= len(changes) <= MAX_CHANGES:
            raise PolicyError("bad_changes")
        accepted, refused, needs_owner = {}, [], []
        for key, raw in sorted(changes.items()):
            tunable = self.registry.get(key) if type(key) is str else None
            if tunable is None:
                refused.append({"key": key, "code": "unknown_setting"})
                continue
            try:
                value = tunable.default if raw == "default" else _typed(tunable, raw)
            except PolicyError as error:
                refused.append({"key": key, "code": error.code})
                continue
            if not _inside(tunable, value, tunable.hard):
                refused.append({"key": key, "code": "outside_safety_invariant", "hard": list(tunable.hard)})
            elif not _inside(tunable, value, self._envelope(doc, tunable)):
                needs_owner.append({"key": key, "requested": value,
                                    "envelope": list(self._envelope(doc, tunable)),
                                    "code": "outside_owner_approved_envelope"})
            else:
                accepted[key] = value
        trial = dict(doc, values={**doc["values"], **accepted})
        if any(key.startswith("network.") for key in accepted) and not self._network_valid(trial, facts):
            refused.append({"key": "network", "code": "invalid_network_policy_combination"})
        after = {key: self._resolve(trial, self.registry[key], facts) for key in accepted}
        return accepted, refused, needs_owner, after

    def preview(self, changes, facts=None):
        with self._lock:
            doc, problem = self._load()
            if problem:
                raise PolicyError(problem)
            accepted, refused, needs_owner, after = self._check(doc, changes, facts)
        return {"version": doc["version"], "would_apply": not refused and not needs_owner, "effective_after": after,
                "refused": refused, "needs_owner_approval": needs_owner, "changed_nothing": True}

    def apply(self, changes, *, actor, expected_version, reason="", facts=None):
        """GREEN: all changes inside the envelope, or nothing changes."""
        actor = self._actor(actor)
        with self._lock:
            doc, problem = self._load()
            if problem:
                raise PolicyError(problem)
            if expected_version != doc["version"]:
                raise PolicyError("policy_changed_since_read", doc["version"])
            accepted, refused, needs_owner, after = self._check(doc, changes, facts)
            if refused or needs_owner:
                raise PolicyError("change_refused", {"refused": refused, "needs_owner_approval": needs_owner})
            diff = {key: [doc["values"].get(key, self.registry[key].default), value]
                    for key, value in accepted.items() if doc["values"].get(key, self.registry[key].default) != value}
            if not diff:
                return {"version": doc["version"], "changed": {}, "effective_after": after}
            values = dict(doc["values"])
            for key, value in accepted.items():
                if value == self.registry[key].default:
                    values.pop(key, None)                    # defaults are not stored: they follow future releases
                else:
                    values[key] = value
            return self._commit(doc, values, doc["envelope"], actor, "apply", diff, reason, after)

    def reset(self, keys, *, actor, expected_version, reason="", facts=None):
        if type(keys) not in (list, tuple) or not 1 <= len(keys) <= MAX_CHANGES:
            raise PolicyError("bad_changes")
        return self.apply({key: "default" for key in keys}, actor=actor, expected_version=expected_version,
                          reason=reason or "reset", facts=facts)

    def rollback(self, to_version, *, actor, expected_version, reason="", facts=None):
        """Restore the values recorded at ``to_version`` (only values; the owner's envelope is not rolled back), as
        one GREEN change that must fit the CURRENT envelope."""
        with self._lock:
            doc, problem = self._load()
            if problem:
                raise PolicyError(problem)
            target = None
            if to_version == 0:
                target = {}
            for entry in doc["history"]:
                if entry.get("version") == to_version:
                    target = entry.get("values_after")
            if not isinstance(target, dict):
                raise PolicyError("version_not_in_history")
            changes = {key: target.get(key, "default") for key in set(target) | set(doc["values"])
                       if key in self.registry}
        if not changes:
            return {"version": doc["version"], "changed": {}}
        return self.apply(changes, actor=actor, expected_version=expected_version,
                          reason=reason or "rollback to version %d" % to_version, facts=facts)

    def set_envelope(self, envelopes, *, approval, expected_version, reason=""):
        """OWNER-SIDE ONLY (never an assistant tool): apply a phone-approved envelope change. ``approval`` is the
        owner-side approval receipt id. Envelopes must stay inside the hard bounds. Values outside a narrowed envelope
        stay stored but are clamped when resolved, and the reason says so."""
        if type(approval) is not str or not re.fullmatch(r"[0-9a-f]{16,64}", approval):
            raise PolicyError("owner_approval_required")
        if not isinstance(envelopes, dict) or not 1 <= len(envelopes) <= MAX_CHANGES:
            raise PolicyError("bad_changes")
        with self._lock:
            doc, problem = self._load()
            if problem and problem != "policy_unreadable":
                raise PolicyError(problem)
            if expected_version != doc["version"]:
                raise PolicyError("policy_changed_since_read", doc["version"])
            new_env, diff = dict(doc["envelope"]), {}
            for key, bounds in envelopes.items():
                tunable = self.registry.get(key)
                if tunable is None or tunable.kind not in ("int", "float"):
                    raise PolicyError("unknown_or_untunable_setting", key)
                if bounds == "default":
                    new_env.pop(key, None)
                    diff[key] = [list(self._envelope(doc, tunable)), list(tunable.envelope)]
                    continue
                if (not isinstance(bounds, (list, tuple)) or len(bounds) != 2
                        or any(type(v) not in (int, float) or not math.isfinite(v) for v in bounds)
                        or (tunable.kind == "int" and any(type(v) is not int for v in bounds))):
                    raise PolicyError("bad_envelope", key)
                lo, hi = bounds
                if not tunable.hard[0] <= lo <= hi <= tunable.hard[1]:
                    raise PolicyError("outside_safety_invariant", key)
                diff[key] = [list(self._envelope(doc, tunable)), [lo, hi]]
                new_env[key] = [lo, hi]
            if any(key.startswith("network.") for key in envelopes) and not self._network_valid(dict(doc, envelope=new_env)):
                raise PolicyError("invalid_network_policy_combination")
            return self._commit(doc, doc["values"], new_env, "owner:" + approval, "envelope", diff, reason, {})

    def history(self, limit=50):
        with self._lock:
            doc, problem = self._load()
        entries = [{k: v for k, v in entry.items() if k != "values_after"} for entry in doc["history"]]
        return {"version": doc["version"], "status": problem or "ok", "history": entries[-max(1, min(limit, 200)):]}

    # -- helpers ----------------------------------------------------------------------------
    @staticmethod
    def _actor(actor):
        if type(actor) is not str or not ACTOR.fullmatch(actor):
            raise PolicyError("bad_actor")
        return actor

    def _commit(self, doc, values, envelope, actor, kind, diff, reason, after):
        if type(reason) is not str or len(reason) > 300 or any(ord(c) < 32 for c in reason):
            raise PolicyError("bad_reason")
        version = doc["version"] + 1
        entry = {"version": version, "ts": self.clock(), "actor": actor, "kind": kind, "changes": diff,
                 "reason": reason, "values_after": values}
        history = (doc["history"] + [entry])[-MAX_HISTORY:]
        self._save({"schema": SCHEMA, "version": version, "values": values, "envelope": envelope,
                    "history": history})
        return {"version": version, "changed": diff, "effective_after": after,
                "applies_to": "new work only", "grants_no_permissions": True}
