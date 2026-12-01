"""Dev46 M15: install (almost) anything, with the risk explained and the owner deciding.

The owner's rule: "if it's safe, do it (GREEN); if it has risk, explain what's risky, suggest an alternative, and let me
decide (YELLOW)". So instead of a fixed allow-list, every source is ASSESSED first and the owner sees, on the passkey page,
what it is, what it can do, what StyNpilot can and cannot undo, and safer alternatives that exist. Then he decides.

Sources: an https download (.deb package, AppImage, Linux program, .tar/.zip archive, install script), a Snap, a Launchpad
PPA plus packages from it, or a Python (pipx), Node (npm -g into ~/.local) or Rust (cargo) tool.

Tiers:
* ``green``  -- strictly confined Snaps (snapd itself refuses classic/devmode ones without the matching flag, so installing
  without a flag can only ever install a sandboxed app). After the owner's one-time "safe installs" approval assistants
  may install these without asking again.
* ``yellow`` -- everything else: one passkey approval per install, with the risk report and alternatives.
* ``blocked`` -- the ONE hard no: replacing or interfering with StyNpilot's own control system (its package, files,
  services or policy), because that would let anything switch off the approvals the owner relies on.

This module is pure logic plus fixed commands; it never decides on its own to run anything. The owner-side tools call
``assess``; the installer (root) calls ``perform`` / ``undo`` only for an exact passkey-approved payload.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import tarfile
import time
import zipfile
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit

KINDS = ("url", "snap", "ppa", "pipx", "npm", "cargo")
FILE_TYPES = {"deb": ".deb package", "appimage": "AppImage app", "elf": "Linux program", "script": "install script",
              "tar": "tar archive", "zip": "zip archive"}
MAX_DOWNLOAD = 2 << 30                     # 2 GiB
MAX_SCRIPT = 1 << 20
URL = re.compile(r"https://[A-Za-z0-9.-]{1,253}(?::[0-9]{1,5})?/[A-Za-z0-9._~!$&'()*+,;=:@%/?-]{0,2000}\Z")
SNAP = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?\Z")
CHANNEL = re.compile(r"(?:[a-z0-9.-]{1,40}/)?(?:stable|candidate|beta|edge)(?:/[a-z0-9.-]{1,40})?\Z")
PPA = re.compile(r"[a-z0-9][a-z0-9.+-]{0,63}/[a-z0-9][a-z0-9.+-]{0,63}\Z")
DEB_NAME = re.compile(r"[a-z0-9][a-z0-9.+-]{0,62}\Z")
PIP_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9])?\Z")
NPM_NAME = re.compile(r"(?:@[a-z0-9][a-z0-9._-]{0,60}/)?[a-z0-9][a-z0-9._-]{0,100}\Z")
CARGO_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z")
VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+~_-]{0,63}\Z")
LABEL = re.compile(r"[a-z0-9][a-z0-9._-]{0,47}\Z")
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
FILENAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}\Z")
# StyNpilot's own control system: any package or file that touches these is the one thing that is never installed.
PROTECTED = re.compile(r"(?:^|[/.\s,|(-])(?:stynpilot|org\.stynpilot)(?:$|[/.\s,|)_-])", re.IGNORECASE)
PROTECTED_DIRS = ("/usr/lib/stynpilot", "/usr/libexec/stynpilot", "/usr/share/stynpilot", "/etc/stynpilot",
                  "/var/lib/stynpilot", "/usr/bin/stynpilot")


class ForeignError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _need(ok, code):
    if not ok:
        raise ForeignError(code)


def _match(value, regex):
    return type(value) is str and regex.fullmatch(value) is not None


# -- sources ---------------------------------------------------------------------------------------------------
def check_source(source):
    """The canonical form of one source (raises ``ForeignError("software_source_invalid")``)."""
    _need(type(source) is dict and source.get("kind") in KINDS, "software_source_invalid")
    kind = source["kind"]
    allowed = {"url": {"kind", "url", "name"}, "snap": {"kind", "name", "classic", "channel"},
               "ppa": {"kind", "ppa", "packages"}, "pipx": {"kind", "name", "version"},
               "npm": {"kind", "name", "version"}, "cargo": {"kind", "name", "version"}}[kind]
    _need(set(source) <= allowed, "software_source_invalid")
    if kind == "url":
        url = source.get("url")
        _need(_match(url, URL) and ".." not in urlsplit(url).path and "#" not in url, "software_source_invalid")
        name = source.get("name") or _label_from_url(url)
        _need(_match(name, LABEL), "software_source_invalid")
        return {"kind": "url", "url": url, "name": name}
    if kind == "snap":
        channel = source.get("channel", "")
        _need(_match(source.get("name"), SNAP) and type(source.get("classic", False)) is bool
              and (channel == "" or _match(channel, CHANNEL)), "software_source_invalid")
        out = {"kind": "snap", "name": source["name"], "classic": source.get("classic", False)}
        if channel:
            out["channel"] = channel
        return out
    if kind == "ppa":
        packages = source.get("packages")
        _need(_match(source.get("ppa"), PPA) and type(packages) is list and 1 <= len(packages) <= 8
              and all(_match(p, DEB_NAME) for p in packages) and len(set(packages)) == len(packages),
              "software_source_invalid")
        return {"kind": "ppa", "ppa": source["ppa"], "packages": sorted(packages)}
    regex = {"pipx": PIP_NAME, "npm": NPM_NAME, "cargo": CARGO_NAME}[kind]
    version = source.get("version", "")
    _need(_match(source.get("name"), regex) and (version == "" or _match(version, VERSION)), "software_source_invalid")
    out = {"kind": kind, "name": source["name"]}
    if version:
        out["version"] = version
    return out


def _label_from_url(url):
    base = urlsplit(url).path.rstrip("/").rsplit("/", 1)[-1].lower()
    base = re.sub(r"\.(deb|appimage|tar\.gz|tgz|tar\.xz|txz|tar\.bz2|tar|zip|sh|run|bin)$", "", base)
    base = re.sub(r"[^a-z0-9._-]+", "-", base).strip("-._")[:48]
    return base or "download"


def file_name(url):
    base = urlsplit(url).path.rstrip("/").rsplit("/", 1)[-1]
    base = re.sub(r"[^A-Za-z0-9._+-]+", "-", base).strip("-.")[:128]
    return base if _match(base, FILENAME) else "download.bin"


def label(source):
    return {"ppa": lambda s: "ppa:" + s["ppa"]}.get(source["kind"], lambda s: s["name"])(source)


def protected_name(name):
    return type(name) is str and PROTECTED.search(" " + name + " ") is not None


def downloads_dir(home):
    """Where the owner-side assessment keeps downloaded files (one folder per SHA-256)."""
    return Path(home) / ".local" / "state" / "stynpilot" / "downloads"


# -- downloading (owner side) ------------------------------------------------------------------------------------
def open_https(url):
    """Only to public addresses, pinned to the address that was checked, no proxies, at most 5 checked redirects."""
    from .lab_guest_fetch import pinned_opener, public_ipv4
    for _ in range(6):
        parts = urlsplit(url)
        _need(parts.scheme == "https" and parts.hostname, "software_download_not_https")
        try:
            infos = socket.getaddrinfo(parts.hostname, parts.port or 443, socket.AF_INET, socket.SOCK_STREAM)
            addresses = tuple(public_ipv4(a) for a in sorted({i[4][0] for i in infos}))
        except (OSError, ValueError):
            raise ForeignError("software_download_source_not_public") from None
        _need(addresses, "software_download_source_not_public")
        try:
            return pinned_opener(addresses, parts.hostname).open(url, timeout=60)
        except HTTPError as error:
            location = error.headers.get("Location", "") if error.headers else ""
            error.close()
            if error.code not in (301, 302, 303, 307, 308) or not location:
                raise ForeignError("software_download_failed") from None
            url = location if location.startswith("https://") else None
            _need(url is not None and _match(url, URL), "software_download_not_https")
        except (URLError, OSError):
            raise ForeignError("software_download_failed") from None
    raise ForeignError("software_download_too_many_redirects")


def download(url, folder, *, opener=open_https, limit=MAX_DOWNLOAD, deadline_s=1800):
    """Download into ``folder/<sha256>/<name>``; returns (sha256, path, size). The same file twice is stored once."""
    opener = opener or open_https
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    temp = folder / (".part-" + os.urandom(6).hex())
    digest, size, deadline = hashlib.sha256(), 0, time.monotonic() + deadline_s
    try:
        with opener(url) as response, open(os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600),
                                           "wb") as out:
            _need(getattr(response, "status", 200) == 200, "software_download_failed")
            while True:
                _need(time.monotonic() < deadline, "software_download_timed_out")
                block = response.read(1 << 20)
                if not block:
                    break
                size += len(block)
                _need(size <= limit, "software_download_too_large")
                digest.update(block)
                out.write(block)
        _need(size > 0, "software_download_empty")
        sha = digest.hexdigest()
        target = folder / sha
        target.mkdir(exist_ok=True, mode=0o700)
        path = target / file_name(url)
        os.replace(temp, path)
        return sha, path, size
    finally:
        temp.unlink(missing_ok=True)


def sha256_file(path, limit=MAX_DOWNLOAD):
    digest, size = hashlib.sha256(), 0
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as f:
        import stat
        _need(stat.S_ISREG(os.fstat(f.fileno()).st_mode), "software_staged_file_invalid")
        for block in iter(lambda: f.read(1 << 20), b""):
            size += len(block)
            _need(size <= limit, "software_download_too_large")
            digest.update(block)
    return digest.hexdigest(), size


# -- identifying and inspecting files ----------------------------------------------------------------------------
def detect(path):
    with open(path, "rb") as f:
        head = f.read(512)
    if head.startswith(b"!<arch>\ndebian-binary"):
        return "deb"
    if head[:4] == b"\x7fELF":
        return "appimage" if head[8:11] == b"AI\x02" or head[8:11] == b"AI\x01" else "elf"
    if head.startswith(b"#!"):
        return "script"
    if head.startswith(b"PK\x03\x04"):
        return "zip"
    if head[:2] == b"\x1f\x8b" or head[:6] == b"\xfd7zXZ\x00" or head[:3] == b"BZh" or head[257:262] == b"ustar":
        return "tar"
    if head[:4] == b"\x28\xb5\x2f\xfd":
        return "tar"                         # zstd; tarfile cannot read it, reported as unreadable below
    if head[:4] == b"\xed\xab\xee\xdb":
        raise ForeignError("software_format_rpm")
    text = head.decode("utf-8", "replace")
    if path.name.endswith((".sh", ".run")) or re.search(r"^\s*(set -e|apt(-get)? |curl |wget |sudo )", text, re.M):
        return "script"
    raise ForeignError("software_format_unknown")


def _elf_arch(path):
    with open(path, "rb") as f:
        head = f.read(20)
    return {62: "x86_64 (amd64)", 183: "arm64", 40: "arm", 3: "x86 (32-bit)"}.get(int.from_bytes(head[18:20], "little"),
                                                                                  "unknown")


def _dpkg(args, run):
    result = run(["/usr/bin/dpkg-deb", *args], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                 stderr=subprocess.DEVNULL, timeout=120, check=False)
    _need(result.returncode == 0, "software_deb_unreadable")
    return result.stdout.decode("utf-8", "replace")


def inspect_deb(path, run=subprocess.run):
    fields = {}
    for key in ("Package", "Version", "Architecture", "Depends", "Pre-Depends", "Conflicts", "Replaces", "Breaks",
                "Provides", "Maintainer", "Description"):
        try:
            fields[key] = _dpkg(["-f", str(path), key], run).strip()
        except ForeignError:
            fields[key] = ""
    _need(_match(fields["Package"], DEB_NAME), "software_deb_unreadable")
    info = _dpkg(["-I", str(path)], run)
    scripts = sorted(s for s in ("preinst", "postinst", "prerm", "postrm", "config", "triggers")
                     if re.search(r"^\s+\d+ bytes,\s+\d+ lines\s+\*?\s*%s\b" % s, info, re.M))
    listing = _dpkg(["-c", str(path)], run).splitlines()
    files, setuid, apt_sources, units, cron, protected, outside = [], [], [], [], [], [], []
    for line in listing[:20000]:
        parts = line.split(None, 5)
        if len(parts) < 6:
            continue
        mode, name = parts[0], parts[5].split(" -> ")[0]
        name = "/" + name.lstrip("./") if name.startswith(".") else name
        files.append(name)
        if mode[3] in "sS" or mode[6] in "sS":
            setuid.append(name)
        if name.startswith(("/etc/apt/sources.list", "/etc/apt/trusted.gpg", "/usr/share/keyrings/", "/etc/apt/keyrings/")):
            apt_sources.append(name)
        if re.match(r"/(?:usr/)?lib/systemd/(?:system|user)/[^/]+\.(service|timer|socket|path)$", name) or \
                name.startswith("/etc/systemd/system/"):
            units.append(name)
        if name.startswith(("/etc/cron", "/var/spool/cron")):
            cron.append(name)
        if any(name == d or name.startswith(d + "/") for d in PROTECTED_DIRS) or PROTECTED.search(name):
            protected.append(name)
        if name.startswith("/opt/"):
            outside.append(name)
    relations = " ".join(fields[k] for k in ("Conflicts", "Replaces", "Breaks", "Provides"))
    return {"package": fields["Package"], "version": fields["Version"], "architecture": fields["Architecture"],
            "depends": fields["Depends"][:400], "maintainer": fields["Maintainer"][:120],
            "description": fields["Description"].split("\n")[0][:160], "maintainer_scripts": scripts,
            "file_count": len(files), "setuid_files": setuid[:20], "adds_package_sources": apt_sources[:10],
            "system_services": units[:20], "scheduled_jobs": cron[:10], "installs_in_opt": bool(outside),
            "touches_stynpilot": protected[:10] + (["package " + fields["Package"]] if protected_name(fields["Package"])
                                                   else []) + (["replaces/conflicts with StyNpilot"]
                                                               if protected_name(relations) else [])}


SCRIPT_SIGNS = (
    ("uses_sudo", r"\bsudo\b", "asks for administrator rights (sudo)"),
    ("pipes_download_to_shell", r"(curl|wget)[^\n|;]*\|\s*(sudo\s+)?(ba|z|da)?sh\b",
     "downloads more code and runs it straight away, so what finally runs is not what was checked"),
    ("downloads_more", r"\b(curl|wget)\b", "downloads further files while it runs"),
    ("deletes_recursively", r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f|\brm\s+-[a-zA-Z]*f[a-zA-Z]*r", "deletes folders (rm -rf)"),
    ("changes_etc", r"(>|tee|cp|mv|install|sed -i)[^\n]*\s/etc/", "changes system settings under /etc"),
    ("adds_package_source", r"/etc/apt/sources\.list|add-apt-repository|apt-key|/etc/apt/keyrings|signed-by=",
     "adds a new software source, so its owner can push updates to this computer later"),
    ("installs_services", r"systemctl\s+(enable|daemon-reload)|/etc/systemd/system|\.service\b",
     "sets up background services that keep running"),
    ("changes_kernel", r"\b(modprobe|insmod|dkms|update-initramfs|grub-mkconfig|update-grub)\b",
     "changes kernel modules or start-up (boot) settings"),
    ("changes_users", r"\b(useradd|usermod|passwd|visudo|/etc/sudoers)\b", "changes user accounts or administrator rules"),
    ("changes_firewall", r"\b(iptables|nft|ufw)\b", "changes the firewall"),
    ("touches_stynpilot", r"stynpilot", "mentions StyNpilot itself"),
    ("obfuscated", r"base64\s+(-d|--decode)|\beval\b|\\x[0-9a-f]{2}\\x[0-9a-f]{2}",
     "contains hidden or encoded commands that cannot be read before running"),
    ("embedded_payload", r"^__ARCHIVE__|^PAYLOAD:|tail\s+-n\s*\+\d+\s+\"?\$0", "carries a packed program inside the script"),
)


def inspect_script(path):
    raw = Path(path).read_bytes()
    text = raw[:MAX_SCRIPT].decode("utf-8", "replace")
    found = [(key, text_) for key, pattern, text_ in SCRIPT_SIGNS if re.search(pattern, text, re.I | re.M)]
    first = text.splitlines()[0] if text else ""
    return {"interpreter": first[2:80].strip() if first.startswith("#!") else "sh", "lines": text.count("\n") + 1,
            "bytes": len(raw), "binary_payload": b"\x00" in raw[:MAX_SCRIPT * 4],
            "signs": [k for k, _ in found], "sign_texts": [t for _, t in found]}


def inspect_archive(path, kind):
    entries, unsafe, setuid, executables, links_out = 0, [], [], [], []
    roots = set()
    try:
        if kind == "zip":
            with zipfile.ZipFile(path) as z:
                for info in z.infolist()[:50000]:
                    entries += 1
                    name = info.filename
                    roots.add(name.split("/", 1)[0])
                    if name.startswith("/") or ".." in name.split("/"):
                        unsafe.append(name)
                    if (info.external_attr >> 16) & 0o111:
                        executables.append(name)
        else:
            with tarfile.open(path, mode="r:*") as t:
                for info in t:
                    entries += 1
                    if entries > 50000:
                        break
                    name = info.name
                    roots.add(name.lstrip("./").split("/", 1)[0])
                    if name.startswith("/") or ".." in name.split("/") or info.isdev() or info.isfifo():
                        unsafe.append(name)
                    if info.mode & 0o6000:
                        setuid.append(name)
                    if info.isfile() and info.mode & 0o111:
                        executables.append(name)
                    if (info.issym() or info.islnk()) and (info.linkname.startswith("/") or ".." in info.linkname.split("/")):
                        links_out.append(name)
    except (tarfile.TarError, zipfile.BadZipFile, EOFError, OSError, ValueError):
        raise ForeignError("software_archive_unreadable") from None
    return {"entries": entries, "top_level": sorted(r for r in roots if r)[:10], "unsafe_paths": unsafe[:10],
            "setuid_files": setuid[:10], "executables": executables[:15], "links_outside": links_out[:10]}


def virus_scan(path, run=subprocess.run):
    """ClamAV when it is installed (free, local). None = no scanner on this computer."""
    scanner = shutil.which("clamscan")
    if not scanner:
        return None
    try:
        result = run([scanner, "--no-summary", "--infected", str(path)], stdin=subprocess.DEVNULL,
                     stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=600, check=False)
    except (OSError, subprocess.SubprocessError):
        return {"scanned": False}
    return {"scanned": result.returncode in (0, 1), "infected": result.returncode == 1,
            "finding": (result.stdout or b"").decode("utf-8", "replace").strip()[:200]}


# -- alternatives (owner side, best effort) ----------------------------------------------------------------------
def _search(argv, run, parse, limit=4):
    if not shutil.which(argv[0]):
        return []
    try:
        result = run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=25,
                     check=False)
    except (OSError, subprocess.SubprocessError):
        return []
    if result.returncode != 0:
        return []
    return [x for x in (parse(line) for line in (result.stdout or b"").decode("utf-8", "replace").splitlines()) if x][:limit]


def alternatives(term, run=subprocess.run):
    """Safer places the same thing may come from: Ubuntu's own packages, Flathub (sandboxed), strict Snaps."""
    term = re.sub(r"[^a-z0-9]+", " ", term.lower()).strip().split(" ")[0][:40]
    if len(term) < 2:
        return []
    out = []
    out += ["Ubuntu package %s (official, updated with the system)" % n for n in _search(
        ["apt-cache", "search", "--names-only", term], run,
        lambda line: line.split(" - ", 1)[0] if _match(line.split(" - ", 1)[0], DEB_NAME) else None, 3)]
    out += ["Flathub app %s (runs in a sandbox)" % n for n in _search(
        ["flatpak", "search", "--columns=application", term], run,
        lambda line: line.strip() if re.fullmatch(r"[A-Za-z0-9_.-]{3,255}", line.strip()) else None, 3)]
    out += ["Snap %s (check it is not 'classic')" % n for n in _search(
        ["snap", "find", term], run,
        lambda line: line.split()[0] if line and not line.startswith("Name") and _match(line.split()[0], SNAP) else None,
        3)]
    return out


# -- the risk report ---------------------------------------------------------------------------------------------
def _r(level, text):
    return {"level": level, "text": text}


def report(source, facts, scope):
    """(tier, scope, risks, undo) in plain English. ``facts`` is what assess found (may be {} for snap/ppa/...)."""
    kind, risks = source["kind"], []
    if kind == "snap":
        if source.get("classic"):
            risks.append(_r("high", "This is a 'classic' Snap: it is NOT sandboxed and can read and change everything "
                                    "your user can. It is installed by the Snap Store with administrator rights."))
            return "yellow", "system", risks, "Removable with 'snap remove %s'." % source["name"]
        risks.append(_r("info", "A Snap requested without classic confinement. The exact store revision and "
                                "effective permissions still need verification; updates may change them."))
        risks.append(_r("caution", "Publisher, permissions and exact store revision have not yet been pinned. "
                                "Confinement alone does not establish trust."))
        return "yellow", "system", risks, "Review removal in the native package manager."
    if kind == "ppa":
        return "yellow", "system", [
            _r("high", "Adds the Launchpad PPA %s as a software source. Whoever controls it can send updates to this "
                       "computer from now on, and those run with administrator rights." % source["ppa"]),
            _r("caution", "PPA packages can replace Ubuntu's own versions and sometimes break system upgrades.")
        ], "StyNpilot can remove the packages and the PPA again."
    if kind in ("pipx", "npm", "cargo"):
        tool = {"pipx": "Python (pipx)", "npm": "Node (npm)", "cargo": "Rust (cargo)"}[kind]
        risks = [_r("caution", "Installs %s from the public %s registry for your user only (no administrator rights)."
                    % (source["name"], tool)),
                 _r("caution", "Installing runs the package's own setup/build code as your user, and it can pull in "
                               "other packages. Anyone who took over that package could put harmful code in it.")]
        if not source.get("version"):
            risks.append(_r("info", "No version given, so the newest one is installed."))
        return "yellow", "user", risks, "StyNpilot can uninstall it again."
    # downloaded files
    ftype = facts["type"]
    risks.append(_r("caution", "Downloaded from %s. Its only check is that it is the exact file you see here (SHA-256 %s...); "
                               "nobody has reviewed it." % (urlsplit(source["url"]).hostname, facts["sha256"][:16])))
    scan = facts.get("virus_scan")
    if scan is None:
        risks.append(_r("info", "No virus scanner (ClamAV) is installed, so it was not virus-scanned."))
    elif scan.get("infected"):
        risks.append(_r("high", "ClamAV flagged it as malicious: %s" % scan.get("finding", "")))
    undo = "StyNpilot removes what it installed."
    if ftype == "deb":
        d = facts["deb"]
        if d["touches_stynpilot"]:
            return "blocked", "system", [_r("high", "This package would replace or change StyNpilot's own control "
                                                    "system (%s), which could switch off your approvals."
                                                    % ", ".join(d["touches_stynpilot"][:3]))], ""
        risks.append(_r("high", "A conventional system-wide .deb installation uses ADMINISTRATOR rights as package '%s' %s (%s files)."
                                % (d["package"], d["version"], d["file_count"])))
        if d["maintainer_scripts"]:
            risks.append(_r("high", "A conventional system-wide install can run its setup scripts as administrator (%s), which could change anything."
                                    % ", ".join(d["maintainer_scripts"])))
        if d["setuid_files"]:
            risks.append(_r("high", "The archive contains programs with setuid permission bits: %s"
                                    % ", ".join(d["setuid_files"][:4])))
        if d["adds_package_sources"]:
            risks.append(_r("high", "It adds its own software source, so its publisher can send updates later."))
        if d["system_services"]:
            risks.append(_r("caution", "It installs background services: %s" % ", ".join(d["system_services"][:4])))
        if d["scheduled_jobs"]:
            risks.append(_r("caution", "It adds scheduled jobs (cron)."))
        if d["architecture"] not in ("amd64", "all"):
            risks.append(_r("caution", "It is built for '%s', which may not run on this computer." % d["architecture"]))
        undo = ("StyNpilot can uninstall package '%s'. Anything its setup scripts changed may stay."
                % d["package"])
        return "yellow", "system", risks, undo
    if ftype in ("appimage", "elf"):
        risks.append(_r("caution", "%s for %s. It is NOT sandboxed: when you run it, it can read and change "
                                   "everything your user can (your files, browser data, keys)."
                                   % (FILE_TYPES[ftype], facts.get("architecture", "?"))))
        risks.append(_r("info", "It is installed for your user only; installing does not run it and needs no "
                                "administrator rights. It does not update itself through Ubuntu."))
        return "yellow", "user", risks, undo
    if ftype in ("tar", "zip"):
        a = facts["archive"]
        risks.append(_r("caution", "An archive with %d entries, unpacked into your own folder ~/.local/opt/%s. "
                                   "Programs in it are not sandboxed when you run them." % (a["entries"], source["name"])))
        if a["unsafe_paths"] or a["links_outside"]:
            risks.append(_r("high", "Unsafe archive paths or links were found. Automated extraction will refuse them."))
        if a["setuid_files"]:
            risks.append(_r("caution", "It contains setuid files; they are unpacked without that special right."))
        return "yellow", "user", risks, undo
    # script
    s = facts["script"]
    if scope == "system":
        risks.append(_r("high", "This install script would run as ADMINISTRATOR (root). It can change anything on the "
                                "computer, and StyNpilot CANNOT undo what it does. StyNpilot keeps its own files "
                                "read-only while it runs, but cannot fully stop a root script."))
        undo = "Not undoable by StyNpilot: a script's changes are not tracked."
    else:
        risks.append(_r("caution", "This install script runs as YOUR USER (no administrator rights): it can change "
                                   "your files and settings but not the system. If it needs administrator rights it "
                                   "will fail; you can then decide to run it as administrator."))
        undo = "Not undoable by StyNpilot: a script's changes are not tracked."
    for text in s["sign_texts"]:
        risks.append(_r("high" if any(w in text for w in ("hidden", "straight away", "StyNpilot", "administrator rules"))
                        else "caution", "The script " + text + "."))
    if s["binary_payload"]:
        risks.append(_r("caution", "It contains packed binary data that cannot be read before running."))
    return "yellow", scope, risks, undo


def suggestion(source, facts):
    """One plain sentence on the safer route, if there is one."""
    kind = source["kind"]
    if kind == "url" and facts.get("type") == "script":
        return ("Safer: look for the same program as an Ubuntu package, a Flathub app or a .deb/AppImage download, "
                "or run the script as your user first.")
    if kind == "url" and facts.get("type") == "deb":
        return "Safer: check for the distribution-signed Ubuntu package or a Flathub app and review its permissions."
    if kind == "url":
        return "Safer: a Flathub app runs in a sandbox; an AppImage/program does not."
    if kind == "snap" and source.get("classic"):
        return "Safer: a Flathub app or Ubuntu package, which do not need full access."
    if kind == "ppa":
        return "Safer: the Ubuntu package or a Flathub app, if one is new enough for you."
    return "Safer: an Ubuntu package (python3-*/node-*/cargo crates packaged by Ubuntu) if one exists."


def native_review_required(source, file_type, scope="system"):
    """Explicit user-scope .deb imports extract data only, never perform a host package transaction."""
    return source["kind"] != "url" or not (file_type in ("appimage", "elf", "tar", "zip")
                                            or (file_type == "deb" and scope == "user"))


def assess(source, downloads, *, scope="auto", run=subprocess.run, opener=None, search=True, staged_sha=None):
    """GREEN, owner side: fetch (if a download) and inspect, then the plain-English report. Nothing is installed."""
    source = check_source(source)
    facts = {}
    if source["kind"] == "url":
        folder = Path(downloads)
        path = None
        if staged_sha is not None:
            _need(_match(staged_sha, SHA256), "software_source_invalid")
            candidate = folder / staged_sha / file_name(source["url"])
            if candidate.is_file() and not candidate.is_symlink() and sha256_file(candidate)[0] == staged_sha:
                path, sha, size = candidate, staged_sha, candidate.stat().st_size
        if path is None:
            sha, path, size = download(source["url"], folder, opener=opener)
            _need(staged_sha is None or sha == staged_sha, "software_download_changed")
        ftype = detect(path)
        facts = {"type": ftype, "type_text": FILE_TYPES[ftype], "sha256": sha, "size": size, "file": path.name}
        if ftype == "deb":
            facts["deb"] = inspect_deb(path, run)
        elif ftype in ("appimage", "elf"):
            facts["architecture"] = _elf_arch(path)
        elif ftype == "script":
            facts["script"] = inspect_script(path)
        else:
            facts["archive"] = inspect_archive(path, ftype)
        facts["virus_scan"] = virus_scan(path, run)
    requested_scope = scope
    if scope == "auto":
        scope = "user"
    _need(scope in ("user", "system"), "software_scope_invalid")
    if source["kind"] == "url" and facts["type"] != "script":
        scope = "auto"                               # decided by the type, see report()
    if protected_name(label(source)) or (source["kind"] == "ppa" and any(protected_name(p) for p in source["packages"])):
        tier, scope, risks, undo_text = "blocked", "system", [_r("high", "That name belongs to StyNpilot's own control "
                                                                         "system, which is never replaced this way.")], ""
    else:
        tier, scope, risks, undo_text = report(source, facts, scope if scope != "auto" else "user")
    if tier != "blocked" and facts.get("type") == "deb" and requested_scope == "user":
        scope = "user"
        risks = [_r("caution", "Portable import of %s %s into a fresh private application folder. "
                               "No system package is installed, no maintainer script or service runs, "
                               "and no setuid permission is preserved."
                               % (facts["deb"]["package"], facts["deb"]["version"])),
                 _r("caution", "Dependencies are not installed; software needing system integration or links may not work. "
                               "Running an imported executable is a separate decision."), *risks]
    term = (facts.get("deb") or {}).get("package") or source.get("name") or (source.get("packages") or [""])[0]
    native = tier != "blocked" and native_review_required(source, facts.get("type", ""), scope)
    if native:
        risks.append(_r("high", "Automated installation is not yet available for this source. Review it with the native "
                                "installer as the computer owner, or use a supported isolated or signed package route."))
        undo_text = "Native owner review: removal and side effects depend on the installation method."
    elif tier != "blocked":
        undo_text = ("Removes the imported file only if its contents remain unchanged."
                     if facts.get("type") in ("appimage", "elf") else
                     "Extracts into a new folder. Removal is manual to preserve any data added later.")
    alts = alternatives(term, run) if search and tier != "green" else []
    return {"source": source, "tier": tier, "scope": scope, "facts": facts, "risks": risks, "undo": undo_text,
            "execution": "native_owner_review" if native else "blocked" if tier == "blocked" else "exact_file_import",
            "alternatives": alts, "suggestion": suggestion(source, facts) if tier != "green" else "",
            "decision": {"green": "Safe: may be installed without asking once you allowed safe installs.",
                         "yellow": ("You decide whether to use the native owner installer; automated execution is not "
                                    "yet supported." if native else "Has risk: needs your passkey approval; you decide."),
                         "blocked": "Never installed: it would change StyNpilot's own safety controls."}[tier]}


# -- installing and undoing (installer side, root) ---------------------------------------------------------------
INSTALL_TIMEOUT = 1800
SYSTEM_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"


class Runner:
    """Runs the fixed commands. ``as_owner`` uses systemd-run so the owner's processes never inherit root."""

    def __init__(self, uid, gid, home, run=subprocess.run):
        self.uid, self.gid, self.home, self.run = uid, gid, str(home), run

    def root(self, argv, *, stdin=None, timeout=INSTALL_TIMEOUT):
        env = {"PATH": SYSTEM_PATH, "LC_ALL": "C.UTF-8", "DEBIAN_FRONTEND": "noninteractive"}
        return self._go(argv, env, stdin, timeout)

    def owner(self, argv, *, stdin=None, timeout=INSTALL_TIMEOUT):
        unit = "stynpilot-install-%s" % os.urandom(4).hex()
        full = ["/usr/bin/systemd-run", "--uid=%d" % self.uid, "--gid=%d" % self.gid, "--wait", "--pipe", "--collect",
                "--quiet", "--unit=" + unit, "--property=RuntimeMaxSec=%d" % timeout,
                "--property=NoNewPrivileges=yes", "--working-directory=" + self.home,
                "--setenv=HOME=" + self.home, "--setenv=PATH=%s/.local/bin:%s/.cargo/bin:/usr/bin:/bin"
                % (self.home, self.home), "--setenv=LC_ALL=C.UTF-8", "--", *argv]
        return self._go(full, {"PATH": SYSTEM_PATH, "LC_ALL": "C.UTF-8"}, stdin, timeout + 30)

    def _go(self, argv, env, stdin, timeout):
        feed = {"input": stdin} if isinstance(stdin, bytes) else {"stdin": stdin if stdin is not None else subprocess.DEVNULL}
        try:
            result = self.run(argv, cwd="/", env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              timeout=timeout, check=False, **feed)
        except subprocess.TimeoutExpired:
            return 124, "timed out"
        except (OSError, subprocess.SubprocessError):
            return 127, "could not start"
        return result.returncode, (result.stdout or b"").decode("utf-8", "replace")[-4000:]


# Fixed owner-side helper scripts (the content they handle arrives on stdin; names are validated arguments).
_PUT_FILE = ('set -eu; d="$1"; n="$2"; mkdir -p "$d"; t="$d/.$n.part"; cat > "$t"; chmod 0755 "$t"; '
             'mv -f "$t" "$d/$n"')
_DESKTOP = ('set -eu; mkdir -p "$HOME/.local/share/applications"; f="$HOME/.local/share/applications/stynpilot-$1.desktop"; '
            'printf "[Desktop Entry]\\nType=Application\\nName=%s\\nExec=\\"%s\\" %%U\\nTerminal=false\\n'
            'Comment=Installed by StyNpilot\\n" "$1" "$2" > "$f"')
_UNPACK = ('set -eu; d="$1"; k="$2"; mkdir -p "$d"; t=$(mktemp "$d/.unpack.XXXXXX"); trap \'rm -f "$t"\' EXIT; '
           'cat > "$t"; if [ "$k" = zip ]; then unzip -q -o "$t" -d "$d" -x "../*" "/*"; '
           'else tar -xf "$t" -C "$d" --no-same-owner --no-same-permissions --no-overwrite-dir; fi')
_RUN_SCRIPT = 'set -u; t=$(mktemp); trap \'rm -f "$t"\' EXIT; cat > "$t"; chmod 0700 "$t"; "$t"'


def protect_properties():
    """Extra limits for a ROOT install script: StyNpilot's own files read-only, no remounting them writable."""
    return ["--property=ReadOnlyPaths=" + " ".join("-" + d for d in PROTECTED_DIRS),
            "--property=CapabilityBoundingSet=~CAP_SYS_ADMIN CAP_SYS_PTRACE", "--property=PrivateTmp=yes"]


def import_destination(payload, home):
    """Describe the exact path that can be affected; used for pre-dispatch recovery records."""
    ftype, label_ = payload["file_type"], payload["source"]["name"]
    digest = payload.get("sha256", "")
    _need(_match(label_, LABEL) and _match(digest, SHA256), "software_staged_file_invalid")
    if ftype == "appimage":
        return home + "/Applications", label_ + ".AppImage"
    if ftype == "elf":
        return home + "/.local/bin", label_
    _need(ftype in ("tar", "zip", "deb"), "native_owner_review_required")
    return home + "/.local/opt", label_ + "-" + digest[:12]


def perform(payload, data, runner, *, state_root=None):
    """Install exactly what the approved payload says. ``data`` is the verified file bytes (None for non-file kinds).
    Returns {"ok", "installed", "undo", "output"}; ``undo`` is the fixed list of commands that reverses it (or None)."""
    source, scope = payload["source"], payload["scope"]
    kind, name = source["kind"], source.get("name", "")
    home = runner.home

    def fail(code, out):
        return {"ok": False, "stopped": code, "output": out[-1500:]}

    # The exact downloaded artifact can be imported without executing it. Registry installs and
    # arbitrary host code need a separate pinned dependency or isolated execution contract.
    if native_review_required(source, payload["file_type"], scope):
        return fail("native_owner_review_required", "No automated host installation was performed.")
    from .owner_import import CODE
    ftype = payload["file_type"]
    digest = payload.get("sha256", "")
    folder, target = import_destination(payload, home)
    if ftype in ("appimage", "elf"):
        code, out = runner.owner(["/usr/bin/python3", "-I", "-c", CODE, "file", folder, target, digest],
                                 stdin=data, timeout=300)
        if code:
            return fail("file_import_stopped_no_overwrite", out)
        undo = [["owner", "/usr/bin/python3", "-I", "-c", CODE, "remove", folder, target, digest]]
        return {"ok": True, "installed": folder + "/" + target, "undo": undo, "output": out[-1500:]}
    code, out = runner.owner(["/usr/bin/python3", "-I", "-c", CODE, ftype, folder, target, digest],
                             stdin=data, timeout=900)
    if code:
        return fail("archive_import_stopped_check_new_folder", out)
    return {"ok": True, "installed": folder + "/" + target, "undo": None, "output": out[-1500:]}


def undo(record, runner):
    steps = record.get("undo")
    _need(isinstance(steps, list) and steps, "software_not_undoable")
    outputs, ok = [], True
    for step in steps:
        from .owner_import import CODE
        _need(type(step) is list and len(step) == 9
              and step[:6] == ["owner", "/usr/bin/python3", "-I", "-c", CODE, "remove"]
              and step[6] in (runner.home + "/Applications", runner.home + "/.local/bin")
              and _match(step[8], SHA256), "software_not_undoable")
        code, out = runner.owner(step[1:], timeout=900)
        outputs.append(out[-600:])
        ok = ok and code == 0
    return {"ok": ok, "output": "\n".join(outputs)[-1500:]}


# -- the ledger of what StyNpilot installed this way (installer side) --------------------------------------------
LEDGER = "foreign-installs.json"
MAX_LEDGER = 500


def ledger_load(state):
    """Missing is empty; corrupt or unsafe is never silently replaced."""
    import stat
    path = Path(state) / LEDGER
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return []
    except OSError:
        raise ForeignError("foreign_ledger_unreadable") from None
    try:
        with os.fdopen(fd, "r", encoding="utf-8") as stream:
            info = os.fstat(stream.fileno())
            _need(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                  and not info.st_mode & 0o077 and info.st_nlink == 1
                  and info.st_size <= 32 << 20, "foreign_ledger_unreadable")
            data = json.load(stream)
        _need(type(data) is list and len(data) <= MAX_LEDGER, "foreign_ledger_corrupt")
        ids = set()
        for row in data:
            _need(type(row) is dict and _match(row.get("id"), re.compile(r"[a-f0-9]{16}"))
                  and row["id"] not in ids and type(row.get("client")) is str
                  and type(row.get("removed")) is bool
                  and row.get("phase", "installed") in ("installing", "installed", "uncertain", "removing", "removed",
                                                        "acknowledged"),
                  "foreign_ledger_corrupt")
            ids.add(row["id"])
        return data
    except (OSError, ValueError, UnicodeError):
        raise ForeignError("foreign_ledger_corrupt") from None


def ledger_save(state, rows):
    """Durable atomic replacement; retain every record until an explicit retention policy exists."""
    import tempfile
    _need(type(rows) is list and len(rows) <= MAX_LEDGER, "foreign_ledger_full")
    path = Path(state) / LEDGER
    fd, name = tempfile.mkstemp(prefix=".foreign-ledger-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(rows, f, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        os.replace(name, path)
        parent = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY | os.O_CLOEXEC)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
    finally:
        Path(name).unlink(missing_ok=True)


def boot_id():
    """A reboot is a conservative quiescence fence for an interrupted transient import."""
    import uuid
    try:
        value = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        return str(uuid.UUID(value))
    except (OSError, ValueError):
        raise ForeignError("foreign_boot_identity_unavailable") from None


def recovery_context(state, install_id, client, runner):
    """Inspect only this client's recorded destination as the owner UID; no file or ledger mutation."""
    _need(_match(install_id, re.compile(r"[a-f0-9]{16}")), "foreign_install_not_found")
    rows = ledger_load(state)
    row = next((r for r in rows if r["id"] == install_id and r["client"] == client), None)
    _need(row is not None, "foreign_install_not_found")
    _need(row.get("phase") in ("installing", "removing", "uncertain"), "foreign_recovery_not_needed")
    folder, target = import_destination(row, runner.home)
    _need(row.get("destination") == folder + "/" + target, "foreign_recovery_record_invalid")
    current_boot = boot_id()
    previous_boot = row.get("dispatch_boot")
    # No same-boot assertion that a killed or timed-out systemd-run client settled.
    quiescent = bool(previous_boot and previous_boot != current_boot)
    observation = "dispatch_may_be_active"
    if quiescent:
        from .owner_import import CODE
        code, output = runner.owner(["/usr/bin/python3", "-I", "-c", CODE, "probe",
                                     folder, target, row["sha256"]], timeout=120)
        value = output.strip()
        observation = value if code == 0 and value in ("absent", "directory_present", "other_present",
                                                        "exact_file_present", "different_file_present") else "unverified"
    record_hash = hashlib.sha256(json.dumps(row, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return rows, row, {"install_id": install_id, "client": client, "record_sha256": record_hash,
                       "phase": row["phase"], "destination": row["destination"], "observation": observation,
                       "quiescent": quiescent, "boot": current_boot}


def acknowledge_recovery(state, context, runner, approval_id):
    """Release only the journal hold after owner review. Never adopt, delete, rerun or mark installed."""
    rows, row, current = recovery_context(state, context["install_id"], context["client"], runner)
    _need(current == context, "foreign_recovery_evidence_changed")
    _need(current["quiescent"] and current["observation"] != "unverified", "foreign_recovery_unverified")
    row.update(phase="acknowledged", undo=None, recovery={"approval": approval_id,
               "observation": current["observation"], "at": int(time.time()), "previous_phase": current["phase"]})
    ledger_save(state, rows)
    return {"ok": True, "action": "foreign_recovery", "install_id": row["id"], "phase": "acknowledged",
            "observation": current["observation"], "files_changed": False, "changed_anything": True}


def ledger_begin(state, row):
    rows = ledger_load(state)
    _need(len(rows) < MAX_LEDGER, "foreign_ledger_full")
    _need(not any(r["id"] == row["id"] for r in rows), "foreign_install_already_recorded")
    _need(not any(r.get("phase") in ("installing", "removing", "uncertain") for r in rows),
          "foreign_recovery_required")
    row = dict(row, phase="installing", undo=None, installed=None, removed=False,
               dispatch_boot=boot_id())
    rows.append(row)
    ledger_save(state, rows)
    return rows, row
