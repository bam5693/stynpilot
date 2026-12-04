"""Read-only layered network diagnostics. Fixed commands, bounded time/output.

No active probing, arbitrary destinations, raw command output, or changes to
network configuration. Cached NetworkManager connectivity is not a live probe.
"""
from __future__ import annotations

import json
import os
import re
import select
import subprocess
import time
from pathlib import Path

from . import network_observation as observation

_SERVICES = ("NetworkManager.service", "wpa_supplicant.service",
             "systemd-resolved.service", "tailscaled.service",
             "cloudflared.service", "stynpilot-installer.service")
_STATES = ("active", "inactive", "failed", "activating", "deactivating", "reloading")
_CONNECTIVITY = ("none", "portal", "limited", "full", "unknown")
_MAX_OUTPUT = 65536


def run_fixed(argv, timeout):
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C",
           "SYSTEMD_PAGER": "", "SYSTEMD_COLORS": "0"}
    # Bound memory while reading, not after capture_output has allocated it.
    deadline = time.monotonic() + timeout
    process = None
    try:
        process = subprocess.Popen(argv, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                   env=env)
        data = bytearray()
        fd = process.stdout.fileno()
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([fd], [], [], remaining)[0]:
                return None
            chunk = os.read(fd, min(8192, _MAX_OUTPUT + 1 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
            if len(data) > _MAX_OUTPUT:
                return None
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None
        code = process.wait(timeout=remaining)
        return code, data.decode("utf-8", "replace")
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    finally:
        if process is not None:
            if process.poll() is None:
                try:
                    process.kill()
                    process.wait(timeout=0.5)
                except (OSError, subprocess.SubprocessError):
                    pass
            process.stdout.close()


def wifi_link(text):
    """Return only association state and numeric link metrics, not AP identity."""
    result = {"associated": None, "signal_dbm": None, "frequency_mhz": None,
              "tx_bitrate_mbps": None, "rx_bitrate_mbps": None}
    if type(text) is not str or len(text) > _MAX_OUTPUT:
        return result
    for line in text.splitlines()[:128]:
        line = line.strip()
        if line == "Not connected.":
            result["associated"] = False
        elif re.fullmatch(r"Connected to [0-9a-fA-F:]{17} \(on [A-Za-z0-9_.-]{1,15}\)", line):
            result["associated"] = True
        elif m := re.fullmatch(r"signal:\s*(-?\d{1,3}) dBm", line):
            value = int(m[1])
            result["signal_dbm"] = value if -127 <= value < 0 else None
        elif m := re.fullmatch(r"freq:\s*(\d{3,6})", line):
            value = int(m[1])
            result["frequency_mhz"] = value if 2000 <= value <= 100000 else None
        elif m := re.fullmatch(r"(tx|rx) bitrate:\s*(\d{1,6}(?:\.\d{1,3})?) MBit/s(?:\s+.*)?", line):
            value = float(m[2])
            result[m[1] + "_bitrate_mbps"] = value if 0 <= value <= 1000000 else None
    if result["associated"] is not True:
        return {**dict.fromkeys(result), "associated": result["associated"]}
    return result


def wifi_power_save(text):
    return {"Power save: on": True, "Power save: off": False}.get(text.strip()) if isinstance(text, str) else None


def default_route_interfaces(text):
    """Only report interface names; never return gateway addresses or routing JSON."""
    try:
        raw = json.loads(text)
        if type(raw) is not list or len(raw) > 256:
            return None
        result = set()
        for row in raw:
            if type(row) is not dict or row.get("dst") != "default":
                continue
            if row.get("type", "unicast") != "unicast":
                continue
            hops = row.get("nexthops", [row])
            if type(hops) is not list or len(hops) > 64:
                return None
            for hop in hops:
                name = hop.get("dev") if type(hop) is dict else None
                if type(name) is str and observation._IFACE.fullmatch(name):
                    result.add(name)
        return sorted(result)
    except (ValueError, TypeError, RecursionError):
        return None


def classify(report):
    """Describe evidence, not inferred root cause or authorization to repair."""
    physical = [r for r in report["interfaces"].values() if r["kind"] != "tunnel"]
    connected = [r for r in physical if r["carrier"] is True or r.get("associated") is True]
    if physical and not connected and all(r["carrier"] is False and r.get("associated") is not True for r in physical):
        link = "all_observed_physical_links_down"
    elif connected:
        link = "physical_link_present"
    else:
        link = "unknown"
    routes = report["default_routes"]
    route = "present" if any(v for v in routes.values()) else (
        "absent" if all(v == [] for v in routes.values()) else "unknown")
    nm = report["cached_connectivity"]
    return {"physical_link": link, "default_route": route,
            "cached_connectivity": nm, "end_to_end": "not_probed",
            "root_cause": "not_established"}


def collect(*, run=run_fixed, sampler=observation.sample,
            monotonic=time.monotonic, budget_seconds=12):
    """The total command timeout is bounded; exhausted/unavailable results stay unknown."""
    if type(budget_seconds) not in (int, float) or not 1 <= budget_seconds <= 30:
        raise ValueError("invalid_network_diagnostic_budget")
    deadline = monotonic() + budget_seconds
    exhausted = False

    def command(argv, accepted=(0,)):
        nonlocal exhausted
        remaining = deadline - monotonic()
        if remaining <= 0:
            exhausted = True
            return None
        reply = run(argv, min(2.0, remaining))
        if not isinstance(reply, tuple) or len(reply) != 2:
            return None
        code, out = reply
        return out if code in accepted and type(out) is str and len(out) <= _MAX_OUTPUT else None

    snap = sampler()
    rows = {}
    for name, item in snap["interfaces"].items():
        if not observation._IFACE.fullmatch(name) or name.startswith("-"):
            continue
        row = {k: item.get(k) for k in ("kind", "carrier", "operstate")}
        if row["kind"] == "wifi":
            row.update(wifi_link(command(["/usr/sbin/iw", "dev", name, "link"])))
            row["power_save"] = wifi_power_save(command(["/usr/sbin/iw", "dev", name, "get", "power_save"]))
        rows[name] = row
    routes = {}
    for version in ("4", "6"):
        raw = command(["/usr/sbin/ip", "-j", "-" + version, "route", "show", "default"])
        routes["ipv" + version] = default_route_interfaces(raw) if raw is not None else None
    raw = command(["/usr/bin/nmcli", "-t", "networking", "connectivity"])
    nm = raw.strip() if raw is not None else None
    services = {}
    for unit in _SERVICES:
        raw = command(["/usr/bin/systemctl", "is-active", unit], accepted=(0, 3, 4))
        state = raw.strip() if raw is not None else None
        services[unit] = state if state in _STATES else None
    result = {"schema": 1, "interfaces": rows, "default_routes": routes,
              "cached_connectivity": nm if nm in _CONNECTIVITY else None,
              "services": services, "budget_exhausted": exhausted,
              "inventory_complete": snap.get("complete") is True}
    result["assessment"] = classify(result)
    return result
