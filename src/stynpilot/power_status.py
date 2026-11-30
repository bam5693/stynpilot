"""Dev45: read-only view of a scheduled shutdown/restart (systemd's own record). Changes are not delegated here.

Fail-closed: a record that exists but cannot be read or parsed is reported as ``unknown``, never as "nothing
scheduled". Planned restart/shutdown requests return in Dev46 with a durable admission fence (review R2).
"""
from __future__ import annotations

import os
import re
from pathlib import Path

SCHEDULED = Path("/run/systemd/shutdown/scheduled")


def status(path=SCHEDULED):
    if not os.path.lexists(path):
        return {"scheduled": None}
    try:
        text = Path(path).read_text("ascii")[:512]
    except (OSError, UnicodeError):
        return {"scheduled": "unknown", "reason": "schedule_record_unreadable"}
    fields = dict(line.split("=", 1) for line in text.splitlines() if "=" in line)
    mode, usec = fields.get("MODE"), fields.get("USEC", "")
    if mode not in ("reboot", "poweroff", "halt", "kexec") or not re.fullmatch(r"[0-9]{1,20}", usec):
        return {"scheduled": "unknown", "reason": "schedule_record_unrecognized"}
    return {"scheduled": mode, "at_epoch": int(usec) // 1_000_000}
