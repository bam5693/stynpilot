"""Inside the guest job's transient unit (Dev43 re-review 3): boot one disposable KVM guest and report.

The unit is a dynamic user in the ``kvm`` group with only ``/dev/kvm`` as a device and no network. The verified base
image and the two root-built ISOs are bound read-only under /run/stynpilot-lab; the copy-on-write overlay lives in
the unit's own state directory, which the installer deletes after the unit is proven idle. Prints one JSON result
line (commit, scenario, state, exit code, bounded serial output) to the installer's result file.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

from . import dev_lab_guest, dev_lab_policy
from .redact import redact

RUN = Path("/run/stynpilot-lab")
DISPATCH = Path("/run/stynpilot-lab-dispatch")
OUTPUT_LIMIT = 192 << 10
_ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8"}


def _result(commit, scenario, state, code, output):
    clean, _ = redact(output)
    print(json.dumps({"commit": commit, "scenario": scenario, "state": state, "exit_code": code,
                      "output": clean[-OUTPUT_LIMIT:]}), flush=True)


def main(commit, scenario, seconds, memory_mib="3072", vcpus="2", disk_gib="16", *, prepared=Path("/usr"),
         boot=dev_lab_guest.boot, run=subprocess.run):
    request = dev_lab_policy.scenario_request(commit, scenario)
    # Dev67: the trusted broker sizes the guest from runtime policy and passes it here (boot_command re-checks the
    # hard bounds); without arguments the base 3 GiB / 2 vCPU guest is used, exactly as before.
    # Dev68: the throwaway overlay's size is policy too (8..1024 GiB; 16 GiB when not given, as before).
    try:
        memory_mib, vcpus, disk_gib = int(memory_mib), int(vcpus), int(disk_gib)
    except (TypeError, ValueError):
        _result(commit, scenario, "failed", None, "invalid guest size")
        return 1
    if not 8 <= disk_gib <= 1024:
        _result(commit, scenario, "failed", None, "invalid guest size")
        return 1
    kind, _, marker = dev_lab_policy.SCENARIOS[request["scenario"]]
    if kind != "guest" or not marker:
        _result(commit, scenario, "failed", None, "not a guest scenario")
        return 1
    if not DISPATCH.exists():                       # revoked before launch: never boot
        _result(commit, scenario, "failed", None, "dispatch revoked")
        return 1
    state = Path(os.environ.get("STATE_DIRECTORY", ""))
    if not state.is_absolute() or not state.is_dir():
        _result(commit, scenario, "failed", None, "no private state directory")
        return 1
    overlay = state / "overlay.qcow2"
    try:
        run([str(prepared / "bin/qemu-img"), "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b",
             str(RUN / "base.img"), str(overlay)], env=_ENV, check=True, timeout=60)
        run([str(prepared / "bin/qemu-img"), "resize", "-q", str(overlay), "%dG" % disk_gib], env=_ENV, check=True, timeout=60)
        command = dev_lab_guest.boot_command(prepared, overlay, RUN / "seed.iso", RUN / "payload.iso",
                                             memory_mib=memory_mib, vcpus=vcpus)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        _result(commit, scenario, "failed", None, "guest setup failed: %s" % type(error).__name__)
        return 1
    serial = state / "serial.log"
    with (state / "qemu.log").open("wb") as log:
        code = boot(command, _ENV, serial, log, marker, time.monotonic() + int(seconds))
    try:
        text = serial.read_bytes()[-OUTPUT_LIMIT:].decode("utf-8", "replace")
    except OSError:
        text = ""
    state_word = {0: "passed", 124: "timeout", 125: "output_limit"}.get(code, "failed")
    _result(commit, scenario, state_word, code, text)
    return 0 if code == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main(*sys.argv[1:]))
