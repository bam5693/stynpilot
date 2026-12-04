"""Dev67: a reviewed catalog of READ-ONLY command adapters for direct, headless diagnostics.

The extension framework already exists (Dev46 ``adapters``): an adapter is one fixed program invocation with typed
slots, approved by the owner with one passkey for any number of definitions, pinned to the definition AND the
program file's SHA-256, run as the owner (never a shell, interpreter or command runner), with bounded, redacted
output. What was missing is a vetted starting set, so assistants stop writing ad-hoc definitions for routine
diagnostics. Every entry here:

* only reads (inventory, sensors, firmware ADVISORY lists, addresses, routes, disk usage, the user journal);
* is owner scope and passes ``adapters.check_definition`` (tested);
* is inert until the owner grants it (``adapter.request-profile`` with these definitions; several in one approval).

Nothing here flashes firmware, changes devices, installs, or touches the network configuration.
"""
from __future__ import annotations

import os

from . import adapters

_C = (
    ("hardware", {"name": "hw-sensors", "scope": "owner", "executable": "/usr/bin/sensors", "args": ["-j"],
                  "description": "Temperatures, fan speeds and voltages (lm-sensors, JSON)."}),
    ("hardware", {"name": "hw-pci", "scope": "owner", "executable": "/usr/bin/lspci", "args": ["-mm", "-nn"],
                  "description": "PCI devices with vendor and device ids."}),
    ("hardware", {"name": "hw-usb", "scope": "owner", "executable": "/usr/bin/lsusb", "args": [],
                  "description": "USB devices."}),
    ("hardware", {"name": "hw-firmware-devices", "scope": "owner", "executable": "/usr/bin/fwupdmgr",
                  "args": ["get-devices", "--json"], "timeout": 120,
                  "description": "Firmware-updatable devices and versions (read only)."}),
    ("hardware", {"name": "hw-firmware-advisory", "scope": "owner", "executable": "/usr/bin/fwupdmgr",
                  "args": ["get-updates", "--json"], "timeout": 120,
                  "description": "Available firmware updates from cached metadata; advisory only, never installs."}),
    ("power", {"name": "power-status", "scope": "owner", "executable": "/usr/bin/upower", "args": ["--dump"],
               "description": "Batteries, UPS and power supplies."}),
    ("storage", {"name": "storage-block-devices", "scope": "owner", "executable": "/usr/bin/lsblk",
                 "args": ["--json", "-o", "NAME,SIZE,TYPE,FSTYPE,MOUNTPOINTS,MODEL,TRAN,RM,RO,STATE"],
                 "description": "Disks, partitions, removable media and mount points (no serial numbers)."}),
    ("storage", {"name": "storage-usage", "scope": "owner", "executable": "/usr/bin/df",
                 "args": ["-B1", "--output=source,fstype,size,used,avail,pcent,target"],
                 "description": "File system usage in bytes."}),
    ("system", {"name": "sys-host", "scope": "owner", "executable": "/usr/bin/hostnamectl", "args": ["--json=short"],
                "description": "Host, OS, kernel, firmware date and hardware model."}),
    ("system", {"name": "sys-time", "scope": "owner", "executable": "/usr/bin/timedatectl", "args": ["show"],
                "description": "Clock, time zone and NTP synchronisation."}),
    ("system", {"name": "sys-boot-time", "scope": "owner", "executable": "/usr/bin/systemd-analyze",
                "args": ["time"], "description": "How long the last boot took."}),
    ("system", {"name": "sys-user-errors", "scope": "owner", "executable": "/usr/bin/journalctl",
                "args": ["--user", "-p", "err", "--no-pager", "-o", "short-iso", "-n", "{lines}"],
                "params": {"lines": {"int": [1, 500]}},
                "description": "Recent errors from the owner's own user services."}),
    ("network", {"name": "net-addresses", "scope": "owner", "executable": "/usr/sbin/ip", "args": ["-j", "address"],
                 "description": "Interfaces and addresses (read only)."}),
    ("network", {"name": "net-routes", "scope": "owner", "executable": "/usr/sbin/ip", "args": ["-j", "route"],
                 "description": "IPv4 routes (read only)."}),
)
CATALOG = tuple((category, adapters.check_definition(definition)) for category, definition in _C)
NAMES = tuple(definition["name"] for _, definition in CATALOG)


def catalog(*, exists=os.path.exists):
    """The reviewed entries: definition, digest, category and whether the program is installed here. A missing
    program is a missing PREREQUISITE (install the package), not a missing capability."""
    entries = []
    for category, definition in CATALOG:
        entries.append({"category": category, "name": definition["name"], "definition": definition,
                        "digest": adapters.digest(definition), "installed": bool(exists(definition["executable"])),
                        "read_only": True})
    return {"entries": entries, "how_to_enable": "adapter.request-profile with mode grant and these definitions: one "
            "phone approval for all of them; each stays pinned to its definition and program file",
            "grants_no_permissions": True}
