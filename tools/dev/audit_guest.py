"""Dev68 SMOKE: run a typed audit plan INSIDE the disposable guest_audit guest (never on the host).

The host already validated the plan (broker/lab_guest.audit_plan) and installed its verified Ubuntu packages offline.
Each step runs as root in the throwaway guest with its own time limit and process group. Every step runs even after
a failure, so one audit collects all the evidence. A step may declare ``expect: fail`` to prove a failure is detected
and recovered from. Step output is quoted line by line and can never forge the success marker; the marker is printed
only when every step met its expectation. Usage: audit_guest.py PLAN.json
"""
import json
import os
import signal
import subprocess
import sys
import time

MARKER = "STYNPILOT_AUDIT_OK"
TAIL = 64 << 10


def quote(text):
    text = text.replace(MARKER, "STYNPILOT_AUDIT_[quoted]")
    return "\n".join("| " + line for line in text.splitlines())


def run_step(step, cwd):
    started = time.monotonic()
    proc = subprocess.Popen(["/bin/bash", "-c", step["run"]], cwd=cwd, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, start_new_session=True)
    try:
        out, _ = proc.communicate(timeout=step.get("timeout", 600))
        code = proc.returncode
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, signal.SIGKILL)
        out, _ = proc.communicate()
        code = "timeout"
    return code, out[-TAIL:].decode("utf-8", "replace"), time.monotonic() - started


def main(argv):
    if len(argv) != 2:
        print("usage: audit_guest.py PLAN.json")
        return 2
    with open(argv[1], encoding="utf-8") as handle:
        plan = json.load(handle)
    cwd = os.path.dirname(os.path.dirname(os.path.abspath(argv[1])))
    steps, met = plan["steps"], 0
    print("STYNPILOT_AUDIT_PLAN %s steps=%d packages=%d" % (
        str(plan.get("name", "unnamed"))[:64], len(steps), len(plan.get("packages", []))), flush=True)
    for number, step in enumerate(steps, 1):
        expect = step.get("expect", "pass")
        print("STYNPILOT_AUDIT_STEP %d %s start" % (number, step["name"]), flush=True)
        code, out, seconds = run_step(step, cwd)
        if out:
            print(quote(out), flush=True)
        ok = (code == 0) if expect == "pass" else (code != 0)
        met += ok
        print("STYNPILOT_AUDIT_STEP %d %s exit=%s seconds=%.1f expect=%s ok=%s" % (
            number, step["name"], code, seconds, expect, "yes" if ok else "no"), flush=True)
    print("STYNPILOT_AUDIT_SUMMARY steps=%d met=%d" % (len(steps), met), flush=True)
    if met == len(steps):
        print(MARKER, flush=True)
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
