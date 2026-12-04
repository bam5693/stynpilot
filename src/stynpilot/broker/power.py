"""Dev46: owner-approved planned restart or shutdown of THIS computer, held by a durable admission fence.

Review R2 found two problems with Dev45's ``shutdown +N`` design: nothing stopped new work from starting during the
countdown, and ``shutdown -c`` cancelled *any* schedule on the computer, including ones the owner made elsewhere.

This design never hands the countdown to systemd:

* Approval (passkey, exclusive admission) checks the computer is quiet and, in the same admission, writes one root-held
  fence record ``power-fence.json`` with the exact request ID, mode, due time and boot ID.
* While the record exists, the broker admits only an explicit allowlist of read, cancel and finish calls
  (``FENCED_OPS`` / ``FENCED_CALLS``); everything else, including any new approval, is refused with
  ``power_change_pending``. A record that cannot be read fences too (fail closed) and only ever keeps the computer on.
* At the due time the broker takes exclusive admission, checks quiet again and only then runs the immediate fixed
  command (``systemctl reboot`` / ``systemctl poweroff``). If anything is busy, or the due time was missed by more than
  ``GRACE`` seconds, the change is abandoned and the computer stays on.
* Cancel removes only StyNpilot's own record, optionally only when the request ID matches. It never touches systemd's
  schedule, so a shutdown the owner set up by other means is never affected.
* On broker start, a record from a previous boot is settled into the bounded history (``completed`` if it was
  executing, ``superseded_by_other_restart`` otherwise), and the fence is lifted.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import time
from pathlib import Path

ACTION = "power_change"
MODES = ("reboot", "poweroff")
FENCE = "power-fence.json"
HISTORY = "power-history.json"
HISTORY_KEEP = 20
GRACE = 120            # seconds after the due time in which the change may still start
EXECUTING_TIMEOUT = 300
_ID = re.compile(r"[a-f0-9]{64}\Z")

# Broker operations still admitted while a planned change is pending: reads, cancels and finishes only.
FENCED_OPS = frozenset({"status", "vault_status", "passkey_list", "release_status", "rollbackable"})
FENCED_CALLS = frozenset({
    "status", "selftest", "workspaces", "peer_workspaces", "jobs", "jobs_interrupted", "runner_slots", "job_status", "job_output", "job_cancel",
    "automation_status", "apt_recovery_status", "software_artifact_status", "software_profile_status",
    "software_profile_history", "user_service_list", "user_service_status", "user_service_profile",
    "user_service_targets", "worker_tools_status", "local_ai_runtime_status", "inference_claim_status",
    "inference_fence_identity", "inference_finish", "coding_job_state", "deps_fetch_status", "deps_fetch_cancel",
    "lab_cancel", "archive_capture_cancel", "lab_guest_status", "gitlab_service_status", "local_ai_process_evidence",
    "repository_archive_shares", "workspace_access_revision", "project_access_revision", "system_service_profile", "system_service_targets",
    "desktop_app_profile", "desktop_app_targets", "desktop_app_record", "hardware_profile", "hardware_record",
    "flatpak_profile", "flatpak_record", "adapter_profile", "adapter_record",
    "container_profile", "container_record", "container_digest", "vm_profile", "vm_record",
    "wol_profile", "wol_record", "toolchain_profile", "toolchain_record", "fan_profile", "fan_record",
    "fan_status", "fan_restore", "screen_profile", "screen_record", "foreign_list", "safe_install_profile",
    "power_status", "power_cancel", "publish_destinations",
    "policy_describe", "policy_preview", "policy_history", "policy_ledger",
    "policy_inventory", "pool_status"})      # Dev67 runtime policy reads


class PowerError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def check(payload):
    if (payload.get("mode") not in MODES or type(payload.get("delay_minutes")) is not int
            or not 1 <= payload["delay_minutes"] <= 60):
        raise PowerError("power_change_invalid")
    return payload


def summary(payload):
    what = "Restart" if payload["mode"] == "reboot" else "Shut down"
    lines = ["%s this computer in %d minute(s), as asked by %s." % (what, payload["delay_minutes"], payload["client"]),
             "From approval until then no assistant can start new work or changes; reads and cancels still work.",
             "At that time it happens only if nothing is running; otherwise it is abandoned and the computer stays on."]
    if payload["mode"] == "reboot":
        lines.append("StyNpilot reconnects by itself afterwards and starts the approved local AI service again.")
    else:
        lines.append("It stays off until it is powered on again (Wake-on-LAN is not configured by this request).")
    lines.append("Any assistant can cancel it before it starts. Other shutdowns scheduled outside StyNpilot are "
                 "never changed.")
    return lines


def _vault():
    from .. import vault
    return vault


def read(state):
    """The pending record, None when nothing is pending, or ``{"state": "unreadable"}`` (which still fences)."""
    path = Path(state) / FENCE
    if not os.path.lexists(path):
        return None
    try:
        record = json.loads(_vault()._read_private(path, 4096))
    except (OSError, ValueError, UnicodeError):
        return {"state": "unreadable"}
    if (type(record) is not dict or not _ID.fullmatch(str(record.get("request_id", "")))
            or record.get("mode") not in MODES or record.get("state") not in ("scheduled", "executing")
            or type(record.get("due_at")) is not int or type(record.get("boot_id")) is not str):
        return {"state": "unreadable"}
    return record


def fenced(state):
    return os.path.lexists(Path(state) / FENCE)


def admits(state, message):
    """True when ``message`` may run while a planned change is pending (always True when none is)."""
    if not fenced(state):
        return True
    op = message.get("op") if isinstance(message, dict) else None
    if op in FENCED_OPS:
        return True
    return op == "runner" and message.get("call") in FENCED_CALLS


def _write(state, name, data):
    _vault()._write_atomic(Path(state), name, json.dumps(data, sort_keys=True).encode())


def _remember(state, record, outcome, *, clock=time.time):
    path = Path(state) / HISTORY
    try:
        rows = json.loads(_vault()._read_private(path, 65536)) if os.path.lexists(path) else []
        rows = rows if type(rows) is list else []
    except (OSError, ValueError, UnicodeError):
        rows = []
    entry = {k: record.get(k) for k in ("request_id", "mode", "client", "due_at")}
    rows = (rows + [dict(entry, outcome=outcome, settled_at=int(clock()))])[-HISTORY_KEEP:]
    _write(state, HISTORY, rows)


def _lift(state):
    path = Path(state) / FENCE
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    _vault()._fsync_dir(Path(state))


def history(state):
    path = Path(state) / HISTORY
    try:
        rows = json.loads(_vault()._read_private(path, 65536)) if os.path.lexists(path) else []
    except (OSError, ValueError, UnicodeError):
        return []
    return rows[-5:] if type(rows) is list else []


def arm(state, request_id, payload, boot, *, clock=time.time):
    """Called by the executor inside the approving exclusive admission, after the quiet check."""
    if fenced(state):
        raise PowerError("power_change_pending")
    record = {"request_id": request_id, "mode": payload["mode"], "client": payload["client"],
              "due_at": int(clock()) + 60 * payload["delay_minutes"], "boot_id": boot, "state": "scheduled"}
    _write(state, FENCE, record)
    return {"scheduled": record["mode"], "due_at": record["due_at"], "request_id": request_id}


def cancel(state, request_id=None, *, clock=time.time):
    record = read(state)
    if record is None:
        return {"cancelled": False, "reason": "nothing_pending"}
    if record["state"] == "executing":
        raise PowerError("power_change_already_started")
    if request_id is not None and record.get("request_id") != request_id:
        raise PowerError("power_change_request_mismatch")
    _remember(state, record, "cancelled", clock=clock)
    _lift(state)
    return {"cancelled": True, "request_id": record.get("request_id")}


def status(state, system=None, *, clock=time.time):
    from .. import power_status
    record = read(state)
    pending = None
    if record is not None:
        pending = ({"state": "unknown", "reason": "power_fence_unreadable", "fenced": True}
                   if record["state"] == "unreadable" else
                   {"state": record["state"], "mode": record["mode"], "request_id": record["request_id"],
                    "client": record.get("client"), "due_at": record["due_at"],
                    "seconds_left": max(0, record["due_at"] - int(clock())), "fenced": True})
    return {"stynpilot": pending, "system_schedule": (system or power_status.status)(), "recent": history(state)}


def _command(mode, run):
    result = (run or subprocess.run)(["/usr/bin/systemctl", "reboot" if mode == "reboot" else "poweroff"], cwd="/",
                                     env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"},
                                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                     timeout=30, check=False)
    if result.returncode != 0:
        raise PowerError("power_command_failed")


def tick(state, *, boot, quiet, run=None, clock=time.time):
    """One reconciliation step; the caller holds exclusive admission. Returns the outcome code, or None.

    ``quiet()`` raises when any managed work, change, restore or owner attention is pending.
    """
    record = read(state)
    if record is None or record["state"] == "unreadable":
        return None                                    # unreadable keeps fencing; only cancel lifts it
    now = int(clock())
    if record["boot_id"] != boot:
        outcome = "completed" if record["state"] == "executing" else "superseded_by_other_restart"
    elif record["state"] == "executing":
        if now < record.get("started_at", now) + EXECUTING_TIMEOUT:
            return None
        outcome = "failed_to_start"
    elif now < record["due_at"]:
        return None
    elif now > record["due_at"] + GRACE:
        outcome = "missed_computer_stays_on"
    else:
        try:
            quiet()
        except Exception as error:                     # busy: abandon, never interrupt work
            outcome = "abandoned_busy:" + str(getattr(error, "code", type(error).__name__))[:64]
        else:
            _write(state, FENCE, dict(record, state="executing", started_at=now))
            _remember(state, record, "started", clock=clock)
            try:
                _command(record["mode"], run)
            except (PowerError, OSError, subprocess.SubprocessError):
                outcome = "failed_to_start"
            else:
                return "started"
    _remember(state, record, outcome, clock=clock)
    _lift(state)
    return outcome
