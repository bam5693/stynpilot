"""Dev54: structured test results from a finished sandbox job (standard library).

Assistants used to read raw job output to learn whether tests passed. ``summarize`` turns the job's state, exit code
and (already redacted) output into one fixed record: complete or not, which tool, counts, duration and up to 50
failing test identifiers. It never decides more than the output says: anything it cannot recognise is reported as
``unrecognized`` with ``ok`` false, and a non-zero exit, a timeout or a cancelled job is never ``ok``.
"""
from __future__ import annotations

import re

MAX_FAILED = 50

# pytest: "== 3 failed, 1644 passed, 135 skipped, 2 errors, 943 subtests passed in 143.00s (0:02:23) =="
_PYTEST = re.compile(r"^=*\s*((?:\d+ [a-z]+(?: [a-z]+)?(?:, )?)+) in ([0-9.]+)s\b.*$", re.M)
_PYTEST_COUNT = re.compile(r"(\d+) (passed|failed|skipped|errors?|xfailed|xpassed|deselected|warnings?|"
                           r"subtests passed|subtests failed)")
_PYTEST_FAILED = re.compile(r"^(?:FAILED|ERROR) (\S+)", re.M)
_PYTEST_NONE = re.compile(r"^=*\s*no tests ran in ([0-9.]+)s", re.M)
# unittest: "Ran 12 tests in 0.004s" then "OK (skipped=2)" or "FAILED (failures=1, errors=2, skipped=1)"
_UNITTEST_RAN = re.compile(r"^Ran (\d+) tests? in ([0-9.]+)s$", re.M)
_UNITTEST_END = re.compile(r"^(OK|FAILED)(?: \(([^)]*)\))?\s*$", re.M)
_UNITTEST_FAILED = re.compile(r"^(?:FAIL|ERROR): (\S+) \(([^)]+)\)", re.M)
# node --test / TAP: "# pass 10" "# fail 1" "# skipped 2"
_TAP = re.compile(r"^# (tests|pass|fail|skipped|todo|cancelled) (\d+)$", re.M)
# cargo: "test result: ok. 10 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.20s"
_CARGO = re.compile(r"^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored;.*?(?:finished in ([0-9.]+)s)?$",
                    re.M)


def _counts(text):
    found = {}
    for number, label in _PYTEST_COUNT.findall(text):
        key = {"error": "errors", "warning": "warnings"}.get(label, label).replace(" ", "_")
        found[key] = found.get(key, 0) + int(number)
    return found


def _pytest(text):
    summaries = _PYTEST.findall(text)
    if not summaries:
        none = _PYTEST_NONE.findall(text)
        return {"tool": "pytest", "passed": 0, "failed": 0, "skipped": 0, "errors": 0,
                "duration_seconds": float(none[-1])} if none else None
    counts, duration = _counts(summaries[-1][0]), float(summaries[-1][1])
    failed = list(dict.fromkeys(_PYTEST_FAILED.findall(text)))
    return {"tool": "pytest", "passed": counts.get("passed", 0), "failed": counts.get("failed", 0),
            "skipped": counts.get("skipped", 0), "errors": counts.get("errors", 0),
            "subtests_passed": counts.get("subtests_passed", 0), "subtests_failed": counts.get("subtests_failed", 0),
            "duration_seconds": duration, "failed_tests": failed}


def _unittest(text):
    ran, end = _UNITTEST_RAN.findall(text), _UNITTEST_END.findall(text)
    if not ran or not end:
        return None
    total, duration = int(ran[-1][0]), float(ran[-1][1])
    details = dict(part.strip().split("=", 1) for part in end[-1][1].split(",") if "=" in part)
    failures, errors = int(details.get("failures", 0)), int(details.get("errors", 0))
    skipped = int(details.get("skipped", 0)) + int(details.get("expected failures", 0))
    failed = list(dict.fromkeys(cls if cls.endswith("." + name) else "%s.%s" % (cls, name)   # 3.11+ prints the full id
                                for name, cls in _UNITTEST_FAILED.findall(text)))
    return {"tool": "unittest", "passed": max(0, total - failures - errors - skipped), "failed": failures,
            "skipped": skipped, "errors": errors, "duration_seconds": duration, "failed_tests": failed}


def _tap(text):
    values = {key: int(value) for key, value in _TAP.findall(text)}
    if "pass" not in values and "fail" not in values:
        return None
    return {"tool": "node-test", "passed": values.get("pass", 0), "failed": values.get("fail", 0),
            "skipped": values.get("skipped", 0) + values.get("todo", 0), "errors": values.get("cancelled", 0)}


def _cargo(text):
    rows = _CARGO.findall(text)
    if not rows:
        return None
    return {"tool": "cargo", "passed": sum(int(r[1]) for r in rows), "failed": sum(int(r[2]) for r in rows),
            "skipped": sum(int(r[3]) for r in rows), "errors": 0,
            "duration_seconds": round(sum(float(r[4] or 0) for r in rows), 3)}


PARSERS = {"pytest": (_pytest,), "postgres-pytest": (_pytest,), "python-unittest": (_unittest,),
           "make": (_pytest, _unittest, _tap, _cargo), "npm-test": (_tap, _pytest), "postgres-npm-test": (_tap,),
           "cargo-test": (_cargo,)}


def summarize(status, text, *, truncated=False):
    """One fixed record from a job's status row and its redacted output text."""
    state, exit_code, recipe = status.get("state"), status.get("exit_code"), status.get("recipe")
    record = {"job_id": status.get("id"), "recipe": recipe, "state": state, "exit_code": exit_code,
              "complete": state in ("done", "failed"), "output_truncated": bool(truncated or status.get("truncated"))}
    if state == "running":
        return dict(record, ok=False, result="still_running")
    if state not in ("done", "failed"):
        return dict(record, ok=False, result=state or "unknown")          # timeout, cancelled, lost, abandoned
    parsed = None
    for parser in PARSERS.get(recipe, ()):
        parsed = parser(text or "")
        if parsed is not None:
            break
    if parsed is None:
        return dict(record, ok=exit_code == 0 and recipe not in PARSERS, result="unrecognized" if recipe in PARSERS
                    else "not_a_test_recipe")
    failed_tests = parsed.pop("failed_tests", [])
    clean = exit_code == 0 and parsed["failed"] == 0 and parsed["errors"] == 0
    if parsed["passed"] == 0 and parsed["failed"] == 0 and parsed["errors"] == 0:
        result = "no_tests_ran"
        clean = False
    else:
        result = "passed" if clean else "failed"
    return dict(record, **parsed, ok=clean, result=result, failed_tests=failed_tests[:MAX_FAILED],
                failed_tests_omitted=max(0, len(failed_tests) - MAX_FAILED))
