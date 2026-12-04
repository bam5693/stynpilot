"""Read-only, bounded network link observations; no packets, credentials or network changes.

This standalone layer is deliberately independent of the runtime policy and
monitoring service. A caller may persist the returned samples under its own
retention policy. Interface counters are not proof of end-to-end packet loss.
"""
from __future__ import annotations

import math
import re
import time
from itertools import islice
from pathlib import Path

_IFACE = re.compile(r"[A-Za-z0-9_.-]{1,15}\Z")
_BOOT = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\Z")
_STATES = frozenset(("unknown", "notpresent", "down", "lowerlayerdown",
                     "testing", "dormant", "up"))
_COUNTERS = ("rx_bytes", "tx_bytes", "rx_errors", "tx_errors",
             "rx_dropped", "tx_dropped")
_MAX_INTERFACES = 32


def _read(path, limit=256):
    try:
        with path.open("r", encoding="ascii", errors="replace") as handle:
            value = handle.read(limit + 1)
        return value.strip() if len(value) <= limit else None
    except OSError:
        return None


def _uint(value):
    if type(value) is not str or not re.fullmatch(r"[0-9]{1,20}", value):
        return None
    number = int(value)
    return number if number < 2**64 else None


def wireless_metrics(text):
    """Parse /proc/net/wireless. No SSID, BSSID or network addresses are returned."""
    out = {}
    if type(text) is not str or len(text) > 16384:
        return out
    for line in text.splitlines()[:64]:
        name, separator, fields = line.partition(":")
        name = name.strip()
        if not separator or not _IFACE.fullmatch(name):
            continue
        values = fields.split()
        if len(values) < 4:
            continue
        try:
            quality, level = map(float, values[1:3])
        except ValueError:
            continue
        if math.isfinite(quality) and 0 <= quality <= 100:
            out[name] = {"link_quality_raw": quality,
                         "signal_dbm": level if math.isfinite(level) and -127 <= level < 0 else None}
    return out


def sample(*, sys_root="/sys", proc_root="/proc",
           monotonic=time.monotonic, clock=time.time):
    """Return bounded interface facts; unreadable facts remain unknown, never zero."""
    base = Path(sys_root) / "class/net"
    proc = Path(proc_root)
    boot = _read(proc / "sys/kernel/random/boot_id")
    wifi = wireless_metrics(_read(proc / "net/wireless", 16384))
    result = {"schema": 1, "at": clock(), "monotonic": monotonic(),
              "boot_id": boot if boot and _BOOT.fullmatch(boot) else None,
              "interfaces": {}, "complete": True}
    try:
        entries = list(islice(base.iterdir(), _MAX_INTERFACES + 1))
    except OSError:
        result["complete"] = False
        return result
    result["complete"] = len(entries) <= _MAX_INTERFACES
    for entry in sorted(entries[:_MAX_INTERFACES]):
        name = entry.name
        if not _IFACE.fullmatch(name) or name == "lo":
            continue
        # Limit collection to physical adapters and the existing Tailscale interface.
        physical = (entry / "device").exists()
        if not physical and name != "tailscale0":
            continue
        index = _uint(_read(entry / "ifindex"))
        raw = _read(entry / "carrier")
        state = _read(entry / "operstate")
        speed = _uint(_read(entry / "speed"))
        row = {"ifindex": index, "kind": "tunnel" if not physical else
               ("wifi" if (entry / "wireless").exists() or name in wifi else "physical"),
               "carrier": {"0": False, "1": True}.get(raw),
               "operstate": state if state in _STATES else None,
               "link_speed_mbps": speed if speed is not None and speed <= 10**6 else None,
               "counters": {key: _uint(_read(entry / "statistics" / key)) for key in _COUNTERS}}
        if row["kind"] == "wifi":
            row.update(wifi.get(name, {"link_quality_raw": None, "signal_dbm": None}))
        result["interfaces"][name] = row
    return result


def compare(previous, current):
    """Separate link transitions, unavailable evidence and idle traffic.

    Never infer an outage from zero RX/TX, a missing counter, or a reset.
    Only same-boot, same-interface-index monotonic samples are comparable.
    """
    result = {}
    before = previous.get("interfaces", {})
    after = current.get("interfaces", {})
    elapsed = current.get("monotonic", 0) - previous.get("monotonic", 0)
    same_boot = bool(previous.get("boot_id")) and previous["boot_id"] == current.get("boot_id")
    for name, new in after.items():
        old = before.get(name)
        row = {"link": "unknown", "rx_bytes_per_s": None, "tx_bytes_per_s": None,
               "counter_deltas": None}
        carrier = new.get("carrier")
        if carrier is False:
            row["link"] = "down"
        elif carrier is True:
            row["link"] = "up"
        comparable = (same_boot and math.isfinite(elapsed) and elapsed > 0 and old is not None
                      and new.get("ifindex") is not None and new["ifindex"] == old.get("ifindex"))
        if comparable:
            prior = old.get("carrier")
            if prior is True and carrier is False:
                row["link"] = "disconnected"
            elif prior is False and carrier is True:
                row["link"] = "reconnected"
            deltas = {}
            for key in _COUNTERS:
                a, b = old.get("counters", {}).get(key), new.get("counters", {}).get(key)
                deltas[key] = b - a if type(a) is int and type(b) is int and 0 <= a <= b else None
            row["counter_deltas"] = deltas
            for direction in ("rx", "tx"):
                delta = deltas[direction + "_bytes"]
                if delta is not None:
                    rate = delta / elapsed
                    if math.isfinite(rate):
                        row[direction + "_bytes_per_s"] = rate
        result[name] = row
    return result
