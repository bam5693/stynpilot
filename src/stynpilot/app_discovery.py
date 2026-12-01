"""Dev45: read-only discovery of installed desktop applications from every common source, with no commands run.

Sources are the fixed XDG application directories used by Ubuntu packages, Flatpak (system and user), Snap and
per-user installs. Each entry reports its id, display name, source, the program's basename (never arguments or
paths, which can carry tokens), whether it is hidden, and its categories. Launching is separate (Dev46
``desktop_session``: owner passkey grant, unlocked active session).
"""
from __future__ import annotations

import os
import re
import stat
from pathlib import Path

MAX_FILE = 65536
MAX_APPS = 400
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}\.desktop\Z")
_PROGRAM = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,63}\Z")
_TEXT = re.compile(r"[^\x00-\x1f\x7f]{1,96}")


def link_targets(home):
    """Where an exported .desktop symlink may point (Flatpak installs export links into its own app tree)."""
    home = Path(home)
    return (Path("/var/lib/flatpak/app"), home / ".local/share/flatpak/app",
            Path("/var/lib/flatpak/exports/share/applications"), home / ".local/share/flatpak/exports/share/applications")


def roots(home):
    home = Path(home)
    return (
        ("user", home / ".local/share/applications"),
        ("flatpak-user", home / ".local/share/flatpak/exports/share/applications"),
        ("flatpak", Path("/var/lib/flatpak/exports/share/applications")),
        ("snap", Path("/var/lib/snapd/desktop/applications")),
        ("system-local", Path("/usr/local/share/applications")),
        ("system", Path("/usr/share/applications")),
    )


def _resolve(path, allowed):
    """A symlinked entry is read only when it resolves inside an allowed export tree; otherwise None."""
    if not os.path.islink(path):
        return path
    real = os.path.realpath(path)
    for tree in allowed:
        tree = os.path.realpath(tree)
        if real.startswith(tree.rstrip("/") + "/") and real.endswith(".desktop"):
            return real
    return None


def _read(path):
    """A regular file, not a link, bounded. Returns None for anything else."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_FILE:
            return None
        data = os.read(fd, MAX_FILE + 1)
    except OSError:
        return None
    finally:
        os.close(fd)
    return data.decode("utf-8", "replace") if len(data) <= MAX_FILE else None


def _text(value):
    match = _TEXT.match(value.strip()) if type(value) is str else None
    return match.group(0) if match else None


def program_of(exec_line):
    """Basename of the first Exec word, only when it is a plain program name. Field codes and args are dropped."""
    if type(exec_line) is not str:
        return None
    line = exec_line.strip()
    if line[:1] in ('"', "'"):                         # a quoted program path may contain spaces
        end = line.find(line[0], 1)
        if end < 0:
            return None
        words = [line[1:end]] + line[end + 1:].split()
    else:
        words = line.split()
    if not words:
        return None
    first = words[0]
    if first == "env":                                 # "env VAR=x program ..." is common; skip assignments
        rest = [w for w in words[1:] if "=" not in w and not w.startswith("-")]
        first = rest[0] if rest else ""
    name = first.rsplit("/", 1)[-1]
    return name if _PROGRAM.fullmatch(name) else None


def parse(text):
    """Main [Desktop Entry] group only. Returns a dict of the keys we use, or None if it is not an application."""
    group, fields = None, {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            if group == "Desktop Entry":
                break
            group = line[1:-1]
            continue
        if group != "Desktop Entry" or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if key in ("Type", "Name", "Exec", "NoDisplay", "Hidden", "Categories", "Terminal", "OnlyShowIn") \
                and key not in fields:
            fields[key] = value.strip()
    if fields.get("Type") != "Application" or not _text(fields.get("Name")):
        return None
    categories = [c for c in fields.get("Categories", "").split(";") if re.fullmatch(r"[A-Za-z0-9-]{1,40}", c)][:8]
    return {"name": _text(fields["Name"]), "program": program_of(fields.get("Exec")),
            "hidden": fields.get("NoDisplay", "").lower() == "true" or fields.get("Hidden", "").lower() == "true",
            "terminal": fields.get("Terminal", "").lower() == "true", "categories": categories}


def discover(home, *, sources=None, include_hidden=False, limit=MAX_APPS, links=None):
    """Visible applications by id. A per-user entry overrides a system one with the same id (XDG order)."""
    seen, apps, counts, truncated, omitted = set(), [], {}, False, {}
    allowed = link_targets(home) if links is None else links
    for source, folder in (sources or roots(home)):
        try:
            names = sorted(os.listdir(folder))
        except OSError:
            counts[source] = None
            continue
        counts[source] = 0
        for name in names:
            if not _ID.fullmatch(name) or name in seen:
                continue
            target = _resolve(os.path.join(folder, name), allowed)
            text = _read(target) if target is not None else None
            entry = parse(text) if text is not None else None
            if entry is None:
                reason = "link_outside_export_tree" if target is None else "unreadable_or_not_an_application"
                omitted.setdefault(source, {}).setdefault(reason, 0)
                omitted[source][reason] += 1
                continue
            seen.add(name)                             # hidden user entries still shadow the system one
            if entry["hidden"] and not include_hidden:
                continue
            counts[source] += 1
            if len(apps) >= limit:
                truncated = True
                continue
            apps.append({"id": name[:-len(".desktop")], "source": source, **entry})
    return {"applications": apps, "sources": counts, "truncated": truncated, "omitted": omitted,
            "note": "Read-only. Launch/close needs a desktop.request-profile grant (owner passkey)."}
