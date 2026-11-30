"""Dev45: read-only inventory and status of system (root) systemd services.

Runs only fixed ``systemctl`` queries as the unprivileged owner service (systemd answers state queries for any
caller). Starting, stopping or changing system services is NOT delegated here; that needs a separately reviewed
privileged adapter. Output is parsed into enumerations and sanitized descriptions; raw output never leaves.
"""
from __future__ import annotations

import re
import subprocess

MAX_OUTPUT = 262144
MAX_UNITS = 600
UNIT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:@\\-]{0,127}\.service\Z")
_WORD = re.compile(r"[a-z][a-z0-9-]{0,31}\Z")
_TEXT = re.compile(r"[^\x00-\x1f\x7f]{0,120}")
PROPERTIES = ("Id", "Description", "LoadState", "ActiveState", "SubState", "UnitFileState", "Result",
              "ActiveEnterTimestampMonotonic", "NRestarts", "MemoryCurrent", "TasksCurrent")


class ServiceQueryError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def run_fixed(argv, timeout=10):
    try:
        result = subprocess.run(argv, cwd="/", env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "SYSTEMD_COLORS": "0"},
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError):
        raise ServiceQueryError("system_service_query_unavailable") from None
    if len(result.stdout) > MAX_OUTPUT:
        raise ServiceQueryError("system_service_query_too_large")
    return result.returncode, result.stdout.decode("utf-8", "replace")


def _word(value):
    return value if _WORD.fullmatch(value or "") else "other"


def _text(value):
    return _TEXT.match(value.strip()).group(0)


def discover(run=None):
    run = run or run_fixed
    code, units = run(["/usr/bin/systemctl", "--system", "list-units", "--type=service", "--all", "--no-legend",
                       "--plain", "--no-pager"])
    if code != 0:
        raise ServiceQueryError("system_service_query_failed")
    code, files = run(["/usr/bin/systemctl", "--system", "list-unit-files", "--type=service", "--no-legend",
                       "--no-pager"])
    startup = {}
    if code == 0:
        for line in files.splitlines():
            parts = line.split()
            if len(parts) >= 2 and UNIT.fullmatch(parts[0]):
                startup[parts[0]] = _word(parts[1])
    rows, truncated = [], False
    for line in units.splitlines():
        parts = line.split(None, 4)
        if len(parts) < 4 or not UNIT.fullmatch(parts[0]):
            continue
        if len(rows) >= MAX_UNITS:
            truncated = True
            break
        rows.append({"unit": parts[0], "load": _word(parts[1]), "active": _word(parts[2]), "sub": _word(parts[3]),
                     "startup": startup.get(parts[0], "unknown"),
                     "description": _text(parts[4]) if len(parts) > 4 else ""})
    listed = {row["unit"] for row in rows}
    installed_only = sorted(u for u, state in startup.items() if u not in listed and "@" not in u)[:MAX_UNITS]
    summary = {"active": sum(r["active"] == "active" for r in rows), "failed": sum(r["active"] == "failed" for r in rows),
               "loaded": len(rows), "installed_not_loaded": len(installed_only)}
    return {"services": rows, "installed_not_loaded": installed_only, "summary": summary, "truncated": truncated,
            "note": "Read-only system services. Changes need a separate privileged adapter (not in this build)."}


def status(unit, run=None):
    run = run or run_fixed
    if type(unit) is not str or not UNIT.fullmatch(unit):
        raise ServiceQueryError("system_service_name_invalid")
    code, out = run(["/usr/bin/systemctl", "--system", "show", "--no-pager",
                     "--property=" + ",".join(PROPERTIES), "--", unit])
    if code != 0:
        raise ServiceQueryError("system_service_query_failed")
    fields = {}
    for line in out.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            if key in PROPERTIES and key not in fields:
                fields[key] = value
    if fields.get("Id") != unit:
        raise ServiceQueryError("system_service_evidence_invalid")

    def number(key):
        value = fields.get(key, "")
        return int(value) if value.isdigit() and len(value) < 20 else None
    return {"unit": unit, "description": _text(fields.get("Description", "")),
            "load": _word(fields.get("LoadState")), "active": _word(fields.get("ActiveState")),
            "sub": _word(fields.get("SubState")), "startup": _word(fields.get("UnitFileState")),
            "result": _word(fields.get("Result")), "restarts": number("NRestarts"),
            "memory_bytes": number("MemoryCurrent"), "tasks": number("TasksCurrent")}
