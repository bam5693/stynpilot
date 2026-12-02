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
_UNITTEST_KEYS = frozenset(("failures", "errors", "skipped", "expected failures"))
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
    if len(summaries) > 1:
        raise Ambiguous("mixed")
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
    if len(ran) > 1 or len(end) > 1:
        raise Ambiguous("mixed")
    total, duration = int(ran[-1][0]), float(ran[-1][1])
    pairs = [part.strip().split("=", 1) for part in end[-1][1].split(",") if part.strip()]
    if any(len(pair) != 2 or pair[0] not in _UNITTEST_KEYS for pair in pairs):
        raise ValueError("unknown unittest count")
    details = dict(pairs)
    if len(details) != len(pairs):
        raise ValueError("duplicate unittest count")
    failures, errors = int(details.get("failures", 0)), int(details.get("errors", 0))
    skipped = int(details.get("skipped", 0)) + int(details.get("expected failures", 0))
    if (end[-1][0] == "OK") != (failures == 0 and errors == 0) or failures + errors + skipped > total:
        raise ValueError("unittest counts disagree")
    failed = list(dict.fromkeys(cls if cls.endswith("." + name) else "%s.%s" % (cls, name)   # 3.11+ prints the full id
                                for name, cls in _UNITTEST_FAILED.findall(text)))
    return {"tool": "unittest", "passed": max(0, total - failures - errors - skipped), "failed": failures,
            "skipped": skipped, "errors": errors, "duration_seconds": duration, "failed_tests": failed}


def _tap(text):
    pairs = _TAP.findall(text)
    values = {key: int(value) for key, value in pairs}
    if len(values) != len(pairs):
        raise Ambiguous("mixed")
    if "pass" not in values and "fail" not in values:
        return None
    if "tests" in values and values["tests"] != sum(values.get(k, 0) for k in ("pass", "fail", "skipped", "todo",
                                                                                 "cancelled")):
        raise ValueError("TAP total disagrees with its parts")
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


class Ambiguous(ValueError):
    """The output holds more than one competing summary: never trusted."""


def _parse(recipe, text):
    """The one summary the output holds for this recipe, None when there is none. Output is untrusted: two parsers
    recognising it, or one parser seeing two final summaries, is ambiguous rather than 'the first one wins'."""
    found = []
    for parser in PARSERS.get(recipe, ()):
        try:
            parsed = parser(text)
        except Ambiguous:
            raise
        except (ValueError, TypeError, IndexError):
            raise Ambiguous("malformed") from None
        if parsed is not None:
            found.append(parsed)
    if len(found) > 1:
        raise Ambiguous("mixed")
    return found[0] if found else None


def summarize(status, text, *, truncated=False):
    """One fixed record from a job's status row and its redacted output text.

    ``ok`` means exactly one thing: the job finished (state ``done``, exit 0), the complete output holds one
    consistent test summary, at least one test passed and nothing failed (no failures, errors or failed subtests).
    Anything else is not ok: running, timed out, cancelled, lost, non-zero exit, missing or partial output, more than
    one summary, malformed counts, or counts that disagree with the exit code. ``job_succeeded`` separately says
    whether the job itself finished with exit 0 (useful for non-test recipes). This is a summary of untrusted log
    text: informational evidence for an assistant, never an approval by itself.
    """
    state, exit_code, recipe = status.get("state"), status.get("exit_code"), status.get("recipe")
    partial = bool(truncated or status.get("truncated"))
    record = {"job_id": status.get("id"), "recipe": recipe, "state": state, "exit_code": exit_code,
              "complete": state in ("done", "failed"), "job_succeeded": state == "done" and exit_code == 0,
              "output_truncated": partial, "evidence": "log_summary"}
    if state == "running":
        return dict(record, ok=False, result="still_running")
    if state not in ("done", "failed"):
        return dict(record, ok=False, result=state or "unknown")          # timeout, cancelled, lost, abandoned
    if recipe not in PARSERS:
        return dict(record, ok=False, result="not_a_test_recipe")
    try:
        parsed = _parse(recipe, text or "")
    except Ambiguous as error:
        return dict(record, ok=False, result="ambiguous_output" if str(error) == "mixed" else "malformed_output")
    if parsed is None:
        return dict(record, ok=False, result="output_incomplete" if partial else "unrecognized")
    failed_tests = parsed.pop("failed_tests", [])
    bad = parsed["failed"] + parsed["errors"] + parsed.get("subtests_failed", 0)
    record = dict(record, **parsed, failed_tests=failed_tests[:MAX_FAILED],
                  failed_tests_omitted=max(0, len(failed_tests) - MAX_FAILED))
    if bad == 0 and parsed["passed"] == 0:
        return dict(record, ok=False, result="no_tests_ran")
    clean_exit = state == "done" and exit_code == 0
    if bad and not clean_exit:
        return dict(record, ok=False, result="failed")
    if bad or not clean_exit:                       # the counts and the exit code disagree: trust neither
        return dict(record, ok=False, result="inconsistent")
    if partial:                                     # part of the output was not read or not recorded
        return dict(record, ok=False, result="output_incomplete")
    return dict(record, ok=True, result="passed")
