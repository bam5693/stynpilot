"""Dev61: Steam, Proton and gaming status (``games.status``, GREEN read) and starting an installed game
(``games.launch``, GREEN within the owner's desktop-application grant for Steam).

Reads only Steam's own text manifests in the owner's home (libraryfolders.vdf, appmanifest_*.acf) and the folders of
installed Proton builds. Never reads Steam's login, config or userdata files. Launching hands Steam a
``steam://rungameid/<appid>`` link inside the unlocked desktop session; Steam itself does the rest (updates, Proton,
cloud saves). Installing Steam, GameMode or MangoHud goes through the normal software install flow.
"""
from __future__ import annotations

import os
import re
from pathlib import Path

STEAM_ROOTS = (".local/share/Steam", ".steam/steam", ".var/app/com.valvesoftware.Steam/.local/share/Steam",
               "snap/steam/common/.local/share/Steam")
BINARIES = {"steam": ("/usr/games/steam", "/usr/bin/steam"), "flatpak_steam": ("/var/lib/flatpak/app/com.valvesoftware.Steam",),
            "gamemode": ("/usr/bin/gamemoderun",), "mangohud": ("/usr/bin/mangohud",), "gamescope": ("/usr/bin/gamescope",)}
APPID = re.compile(r"[0-9]{1,10}\Z")
_PAIR = re.compile(r'^\s*"([^"]{1,64})"\s+"([^"]{0,512})"\s*$')
MAX_GAMES = 500
STATE_FLAGS = {4: "installed", 2: "update required", 1024: "updating", 512: "update paused"}


class GameError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _read(path, limit=262144):
    try:
        with open(path, "rb") as handle:
            return handle.read(limit).decode("utf-8", "replace")
    except OSError:
        return None


def _pairs(text):
    for line in (text or "").splitlines():
        match = _PAIR.match(line)
        if match:
            yield match.group(1), match.group(2)


def steam_root(home):
    for rel in STEAM_ROOTS:
        root = Path(home) / rel
        if (root / "steamapps").is_dir():
            return root.resolve()
    return None


def libraries(root):
    found = [root / "steamapps"]
    for key, value in _pairs(_read(root / "steamapps" / "libraryfolders.vdf")):
        if key == "path" and value.startswith("/"):
            path = Path(value.replace("\\\\", "\\")) / "steamapps"
            if path.is_dir() and path not in found:
                found.append(path)
    return found


def _state(flags):
    try:
        flags = int(flags)
    except (TypeError, ValueError):
        return "unknown"
    if flags & 4 and not flags & (2 | 1024 | 512):
        return "installed"
    for bit in (1024, 512, 2):
        if flags & bit:
            return STATE_FLAGS[bit]
    return "not installed"


def games(root):
    out = []
    for library in libraries(root):
        for manifest in sorted(library.glob("appmanifest_*.acf"))[:MAX_GAMES]:
            fields = dict(_pairs(_read(manifest, 65536)))
            appid = fields.get("appid", "")
            if not APPID.fullmatch(appid):
                continue
            name = fields.get("name", "")[:120]
            tool = name.lower().startswith(("proton", "steam linux runtime", "steamworks common"))
            size = fields.get("SizeOnDisk", "")
            out.append({"appid": appid, "name": name, "state": _state(fields.get("StateFlags")),
                        "size_gb": round(int(size) / 1e9, 1) if size.isdigit() else None,
                        "library": str(library.parent), "tool": tool})
    return out


def proton_versions(root, home):
    found = []
    for library in libraries(root):
        for entry in sorted((library / "common").glob("Proton*"))[:40]:
            if entry.is_dir():
                found.append({"name": entry.name[:80], "source": "Steam"})
    for folder in (root / "compatibilitytools.d", Path(home) / ".steam/root/compatibilitytools.d"):
        for entry in sorted(folder.glob("*"))[:40] if folder.is_dir() else []:
            if entry.is_dir() and not any(p["name"] == entry.name[:80] for p in found):
                found.append({"name": entry.name[:80], "source": "custom (e.g. GE-Proton)"})
    return found


def _running(proc="/proc"):
    try:
        for pid in os.listdir(proc):
            if pid.isdigit() and (_read(Path(proc, pid, "comm"), 64) or "").strip() in ("steam", "steamwebhelper"):
                return True
    except OSError:
        pass
    return False


def status(home, *, proc="/proc"):
    tools = {name: any(os.path.exists(path) for path in paths) for name, paths in BINARIES.items()}
    root = steam_root(home)
    if root is None:
        return {"steam_installed": tools["steam"] or tools["flatpak_steam"], "library_found": False, "tools": tools,
                "games": [], "proton": [],
                "next": ("Start Steam once and sign in on the computer (desktop.launch), then call games.status again."
                         if tools["steam"] or tools["flatpak_steam"] else
                         "Install Steam: commander_software_search query=steam, then request the install.")}
    listed = games(root)
    return {"steam_installed": True, "library_found": True, "running": _running(proc), "tools": tools,
            "games": [g for g in listed if not g["tool"]], "runtimes": [g for g in listed if g["tool"]],
            "proton": proton_versions(root, home),
            "note": ("games.launch appid=... starts an installed game through Steam in the unlocked desktop (needs Steam "
                     "in the desktop-application grant). Per-game Proton choice is set in Steam's game properties.")}


def launch_argument(home, appid):
    """The exact link handed to Steam, after checking the game is installed here."""
    if type(appid) is not str or not APPID.fullmatch(appid):
        raise GameError("game_appid_invalid")
    root = steam_root(home)
    if root is None:
        raise GameError("steam_library_not_found")
    match = [g for g in games(root) if g["appid"] == appid]
    if not match or match[0]["tool"]:
        raise GameError("game_not_installed")
    if match[0]["state"] != "installed":
        raise GameError("game_not_ready_" + match[0]["state"].replace(" ", "_"))
    return "steam://rungameid/" + appid, match[0]["name"]
