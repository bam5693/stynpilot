"""Dev46: Wake-on-LAN — wake other computers, and let this computer be woken — within a passkey grant.

Targets are either a MAC address (``AA:BB:CC:DD:EE:FF``: operation ``wake`` sends the standard magic packet from the
owner service to the local broadcast address, UDP 9 and 7) or a local network card (``nic:<name>``: operations
``enable``/``disable`` set that card's wake-on-magic-packet flag with ``ethtool``, from the installer; ``status``
reads it). Nothing else about the network is changed. Waking this computer from elsewhere needs another device on
the same network (for example the owner's Pi or phone) to send the packet; StyNpilot does not change that device.
"""
from __future__ import annotations

import hashlib
import re
import socket
import subprocess

MAC = re.compile(r"[0-9A-F]{2}(?::[0-9A-F]{2}){5}\Z")
NIC = re.compile(r"nic:[A-Za-z0-9][A-Za-z0-9_.-]{0,14}\Z")
TARGET = re.compile(r"(?:[0-9A-F]{2}(?::[0-9A-F]{2}){5}|nic:[A-Za-z0-9][A-Za-z0-9_.-]{0,14})\Z")
OPERATIONS = ("wake", "enable", "disable", "status")
ETHTOOL = "/usr/sbin/ethtool"


class WakeError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def digest(target):
    return hashlib.sha256(("stynpilot-wol-v1:" + target).encode()).hexdigest()


def magic_packet(mac):
    if not MAC.fullmatch(mac or ""):
        raise WakeError("wol_target_invalid")
    return b"\xff" * 6 + bytes.fromhex(mac.replace(":", "")) * 16


def wake(mac, *, sock_factory=socket.socket, addresses=(("255.255.255.255", 9), ("255.255.255.255", 7))):
    packet = magic_packet(mac)
    sent = 0
    with sock_factory(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        for address in addresses:
            try:
                sock.sendto(packet, address)
                sent += 1
            except OSError:
                pass
    if not sent:
        raise WakeError("wol_send_failed")
    return {"ok": True, "sent": sent, "mac": mac}


def _ethtool(argv, run):
    try:
        result = (run or subprocess.run)([ETHTOOL, *argv], cwd="/", env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"},
                                         stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                         timeout=20, check=False)
    except (OSError, subprocess.SubprocessError):
        raise WakeError("ethtool_unavailable") from None
    return result.returncode, (result.stdout or b"")[:65536].decode("utf-8", "replace")


def nic_status(target, *, run=None):
    if not NIC.fullmatch(target or ""):
        raise WakeError("wol_target_invalid")
    code, text = _ethtool([target[4:]], run)
    if code != 0:
        raise WakeError("wol_nic_unavailable")
    supported = re.search(r"Supports Wake-on:\s*(\S+)", text)
    current = re.search(r"^\s*Wake-on:\s*(\S+)", text, re.M)
    return {"nic": target[4:], "supports_magic_packet": bool(supported and "g" in supported.group(1)),
            "magic_packet_enabled": bool(current and "g" in current.group(1))}


def nic_set(target, enable, *, run=None):
    state = nic_status(target, run=run)
    if not state["supports_magic_packet"]:
        raise WakeError("wol_not_supported_by_nic")
    code, _ = _ethtool(["-s", target[4:], "wol", "g" if enable else "d"], run)
    if code != 0:
        raise WakeError("wol_change_failed")
    after = nic_status(target, run=run)
    if after["magic_packet_enabled"] != enable:
        raise WakeError("wol_change_unverified")
    return {"ok": True, **after, "note": "Persisting across reboots may also need the firmware (BIOS/UEFI) setting."}
