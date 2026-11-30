"""Owner-enrolled software publishers and immutable portable software installations."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import socket
import stat
import time
from urllib.parse import urlsplit
from urllib.error import HTTPError

from ..lab_guest_fetch import pinned_opener, public_ipv4
from . import software_bundles
from .automation_policy import require_enabled
from .software_profiles import CLIENT, SHA256, ProfileError

ACTION = "software_publisher"
NAME = re.compile(r"[a-z][a-z0-9-]{0,47}\Z")
VERSION = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._+-]{0,63}\Z")
HOST = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}\Z")
PATH = re.compile(r"/(?:[a-zA-Z0-9._+-]+/)*[a-zA-Z0-9._+-]*\Z")
FORMATS = {"appimage": "AppImage", "linux-binary": "Linux executable", "gguf": "GGUF model",
           "linux-tar": "Portable Linux archive"}
MAX_BYTES = 4 << 30
LIBRARY_BYTES = 16 << 30


def _matches(value, regex):
    return type(value) is str and regex.fullmatch(value) is not None


def _path(value):
    return _matches(value, PATH) and not any(part in (".", "..") for part in value.split("/"))


def check_publisher(payload, owner, device):
    fields = {"kind", "action", "name", "owner", "device", "client", "mode", "expires_at", "revision"}
    if payload.get("mode") == "grant":
        fields |= {"host", "prefix", "key", "formats", "days", "authority"}
    if (set(payload) != fields or payload.get("kind") != "runner" or payload.get("action") != ACTION
            or (payload["owner"], payload["device"]) != (owner, device)
            or not _matches(payload["name"], NAME) or not _matches(payload["client"], CLIENT)
            or type(payload["revision"]) is not int or payload["revision"] < 0
            or payload["mode"] not in ("grant", "revoke")):
        raise ProfileError("software_publisher_invalid")
    if payload["mode"] == "grant":
        formats = payload["formats"]
        if (not _matches(payload["host"], HOST) or not _path(payload["prefix"]) or not payload["prefix"].endswith("/")
                or not _matches(payload["key"], SHA256) or not _matches(payload["authority"], SHA256)
                or type(payload["days"]) is not int or not 1 <= payload["days"] <= 30
                or type(formats) is not list or not formats or any(type(value) is not str or value not in FORMATS for value in formats)
                or formats != sorted(set(formats))):
            raise ProfileError("software_publisher_invalid")
        if payload["host"] == "github.com" and not re.fullmatch(
                r"/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/releases/download/", payload["prefix"]):
            raise ProfileError("software_publisher_requires_exact_github_repository")


def summary(payload):
    if payload["mode"] == "revoke":
        return ["Revoke the portable software publisher %s for %s." % (payload["name"], payload["client"])]
    return ["Authorize %s to install publisher-signed software for %s for %d days."
            % (payload["name"], payload["client"], payload["days"]),
            "Publisher origin is https://%s%s." % (payload["host"], payload["prefix"]),
            "Publisher Ed25519 public key is %s." % payload["key"],
            "Allowed formats are %s." % ", ".join(FORMATS[value] for value in payload["formats"]),
            "StyNpilot verifies signed version manifests and installs files in its portable software library. "
            "Launching an installed program is a separate user action."]


def _manifest(manifest, signature, publisher):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    fields = {"publisher", "name", "version", "sequence", "format", "arch", "url", "sha256", "size"}
    if type(manifest) is dict and manifest.get("format") == "linux-tar":
        fields.add("entrypoint")
    if (type(manifest) is not dict or set(manifest) != fields
            or manifest["publisher"] != publisher["name"] or not _matches(manifest["name"], NAME)
            or not _matches(manifest["version"], VERSION) or not _matches(manifest["sha256"], SHA256)
            or type(manifest["sequence"]) is not int or not 1 <= manifest["sequence"] < 2**53
            or type(manifest["size"]) is not int or not 1 <= manifest["size"] <= MAX_BYTES
            or not _matches(signature, re.compile(r"[a-f0-9]{128}\Z"))
            or type(manifest["url"]) is not str or len(manifest["url"]) > 2048
            or type(manifest["format"]) is not str or manifest["format"] not in publisher["formats"]):
        raise ProfileError("software_artifact_manifest_invalid")
    if "entrypoint" in fields and not software_bundles.relative(manifest["entrypoint"]):
        raise ProfileError("software_bundle_entrypoint_invalid")
    url = urlsplit(manifest["url"])
    if (url.scheme != "https" or url.netloc != publisher["host"] or not _path(url.path)
            or not url.path.startswith(publisher["prefix"]) or url.query or url.fragment
            or manifest["url"] != "https://" + publisher["host"] + url.path):
        raise ProfileError("software_artifact_source_outside_grant")
    arch = "any" if manifest["format"] == "gguf" else platform.machine()
    if manifest["arch"] != arch or platform.system() != "Linux":
        raise ProfileError("software_artifact_incompatible")
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(publisher["key"])).verify(
            bytes.fromhex(signature), json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("ascii"))
    except (ValueError, InvalidSignature):
        raise ProfileError("software_artifact_signature_invalid") from None


def _open_https(url):
    host = urlsplit(url).hostname
    addresses = sorted({info[4][0] for info in socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)})
    try:
        if not addresses:
            raise ValueError
        addresses = tuple(public_ipv4(address) for address in addresses)
    except ValueError:
        raise ProfileError("software_artifact_source_not_public") from None
    return pinned_opener(addresses, host).open(url, timeout=30)


def _artifact_response(url):
    try:
        return _open_https(url)
    except HTTPError as error:
        location = error.headers.get("Location", "")
        error.close()
        target = urlsplit(location)
        if (urlsplit(url).netloc != "github.com" or error.code not in (302, 303, 307)
                or target.scheme != "https" or target.netloc != "release-assets.githubusercontent.com"
                or not target.path or target.fragment):
            raise ProfileError("software_artifact_download_failed") from None
        return _open_https(location)


def _fetch(manifest, target):
    deadline = time.monotonic() + 1800
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as out, _artifact_response(manifest["url"]) as response:
        if response.status != 200:
            raise ProfileError("software_artifact_download_failed")
        remaining = manifest["size"]
        while remaining:
            if time.monotonic() >= deadline:
                raise ProfileError("software_artifact_download_timed_out")
            block = response.read(min(1 << 20, remaining))
            if not block:
                break
            out.write(block)
            remaining -= len(block)
        if remaining or response.read(1):
            raise ProfileError("software_artifact_size_mismatch")
        out.flush()
        os.fsync(out.fileno())


def _verify(path, manifest):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise ProfileError("software_artifact_library_unsafe")
        header = stream.read(20)
        stream.seek(0)
        if (os.fstat(stream.fileno()).st_size != manifest["size"]
                or hashlib.file_digest(stream, "sha256").hexdigest() != manifest["sha256"]):
            raise ProfileError("software_artifact_digest_mismatch")
    kind = manifest["format"]
    if kind == "gguf":
        valid = header[:4] == b"GGUF"
    elif kind == "linux-tar":
        valid = header[:2] == b"\x1f\x8b" or header[:4] == b"\x28\xb5\x2f\xfd"
    else:
        valid = _linux_elf(header, manifest["arch"]) and (kind != "appimage" or header[8:11] == b"AI\x02")
    if not valid:
        raise ProfileError("software_artifact_format_mismatch")


def _linux_elf(header, architecture):
    arch = {"x86_64": 62, "aarch64": 183}.get(architecture)
    return len(header) == 20 and header[:6] == b"\x7fELF\x02\x01" and int.from_bytes(header[18:20], "little") == arch


class Library:
    def __init__(self, runs, root):
        self.runs, self.root = runs, Path(root)
        with runs._tx() as db:
            db.execute("CREATE TABLE IF NOT EXISTS software_publishers (name TEXT PRIMARY KEY, grant TEXT NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS software_publisher_revisions (name TEXT PRIMARY KEY, revision INTEGER NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS software_artifacts (publisher TEXT NOT NULL, name TEXT NOT NULL, "
                       "current TEXT, previous TEXT, watermark INTEGER NOT NULL, PRIMARY KEY(publisher,name))")
            db.execute("CREATE TABLE IF NOT EXISTS software_artifact_history (id INTEGER PRIMARY KEY, "
                       "publisher TEXT NOT NULL, name TEXT NOT NULL, mode TEXT NOT NULL, approval TEXT NOT NULL, "
                       "created REAL NOT NULL, current TEXT)")

    def grant(self, payload, approval):
        with self.runs._tx() as db:
            revision = self._revision(db, payload["name"])
            if revision != payload["revision"]:
                raise ProfileError("software_publisher_changed")
            if payload["mode"] == "revoke":
                db.execute("DELETE FROM software_publishers WHERE name=?", (payload["name"],))
            else:
                record = {key: payload[key] for key in ("name", "client", "authority", "host", "prefix", "key", "formats")}
                record.update(expires=self.runs.clock() + payload["days"] * 86400, approval=approval)
                db.execute("INSERT OR REPLACE INTO software_publishers VALUES (?,?)",
                           (payload["name"], json.dumps(record, sort_keys=True)))
            db.execute("INSERT OR REPLACE INTO software_publisher_revisions VALUES (?,?)", (payload["name"], revision + 1))
        return {"ok": True, "publisher": payload["name"], "mode": payload["mode"]}

    @staticmethod
    def _revision(db, publisher):
        row = db.execute("SELECT revision FROM software_publisher_revisions WHERE name=?", (publisher,)).fetchone()
        return row[0] if row else 0

    def revision(self, publisher):
        if not _matches(publisher, NAME):
            raise ProfileError("software_publisher_invalid")
        with self.runs._tx() as db:
            return self._revision(db, publisher)

    def _publisher(self, db, publisher, client):
        require_enabled(db)
        row = db.execute("SELECT grant FROM software_publishers WHERE name=?", (publisher,)).fetchone()
        grant = json.loads(row[0]) if row else {}
        if grant.get("client") != client or grant.get("expires", 0) <= self.runs.clock():
            raise ProfileError("software_publisher_grant_inactive")
        state = db.execute("SELECT suspended FROM software_policy WHERE id=1").fetchone()
        if state is None or state[0]:
            raise ProfileError("software_profile_inactive_or_changed")
        return grant

    @staticmethod
    def _row(db, publisher, name):
        return db.execute("SELECT current, previous, watermark FROM software_artifacts WHERE publisher=? AND name=?",
                          (publisher, name)).fetchone()

    def _path(self, manifest):
        suffix = {"gguf": ".gguf", "appimage": ".AppImage", "linux-binary": "", "linux-tar": ".archive"}[manifest["format"]]
        return self.root / (manifest["sha256"] + suffix)

    def _tree(self, manifest):
        return self.root / (manifest["sha256"] + ".tree")

    def _verify_installation(self, record):
        path = self._path(record)
        _verify(path, record)
        if record["format"] == "linux-tar":
            tree = self._tree(record)
            if software_bundles.fingerprint(tree) != record["tree_sha256"]:
                raise ProfileError("software_bundle_digest_mismatch")
            return tree / record["entrypoint"]
        return path

    def _headroom(self):
        usage = sum(p.lstat().st_size for p in self.root.rglob("*") if stat.S_ISREG(p.lstat().st_mode))
        disk = os.statvfs(self.root)
        return min(LIBRARY_BYTES - usage, disk.f_bavail * disk.f_frsize - (2 << 30))

    def status(self, publisher, name):
        if not _matches(publisher, NAME) or not _matches(name, NAME):
            raise ProfileError("software_artifact_request_invalid")
        with self.runs._tx() as db:
            row = self._row(db, publisher, name)
            audit = [dict(record) for record in db.execute(
                "SELECT mode, approval, created FROM software_artifact_history WHERE publisher=? AND name=? "
                "ORDER BY id DESC LIMIT 20", (publisher, name))]
        record = json.loads(row["current"]) if row and row["current"] else None
        if record is None:
            return {"installed": False, "can_rollback": bool(row and row["previous"]), "history": audit}
        path = self._verify_installation(record)
        return {"installed": True, "path": str(path), "manifest": record, "can_rollback": bool(row["previous"]), "history": audit}

    def change(self, mode, client, publisher, name, confirm, *, manifest=None, signature=None, fetch=_fetch):
        if not _matches(publisher, NAME) or not _matches(name, NAME) or mode not in ("install", "remove", "rollback"):
            raise ProfileError("software_artifact_request_invalid")
        with self.runs._tx() as db:
            grant = self._publisher(db, publisher, client)
        temporary = stage = tree_digest = None
        try:
            if mode == "install":
                _manifest(manifest, signature, grant)
                if manifest["name"] != name:
                    raise ProfileError("software_artifact_manifest_invalid")
                self.root.mkdir(mode=0o755, parents=True, exist_ok=True)
                info = self.root.lstat()
                if self.root.is_symlink() or info.st_uid != os.geteuid() or info.st_mode & 0o022:
                    raise ProfileError("software_artifact_library_unsafe")
                target = self._path(manifest)
                if target.exists():
                    _verify(target, manifest)
                else:
                    if self._headroom() < manifest["size"]:
                        raise ProfileError("software_artifact_capacity")
                    temporary = self.root / (".staging-" + secrets.token_hex(16))
                    fetch(manifest, temporary)
                    _verify(temporary, manifest)
                if manifest["format"] == "linux-tar":
                    stage = self.root / (".bundle-" + secrets.token_hex(16))
                    tree_digest = software_bundles.unpack(temporary or target, stage, manifest["entrypoint"],
                                                         usable_bytes=min(self._headroom(), software_bundles.MAX_EXPANDED))
                    with (stage / manifest["entrypoint"]).open("rb") as program:
                        if not _linux_elf(program.read(20), manifest["arch"]):
                            raise ProfileError("software_bundle_entrypoint_incompatible")
            elif manifest is not None or signature is not None:
                raise ProfileError("software_artifact_request_invalid")
            authority = confirm()
            with self.runs._tx() as db:
                current_grant = self._publisher(db, publisher, client)
                if current_grant != grant or authority != grant["authority"]:
                    raise ProfileError("software_profile_authority_changed")
                row = self._row(db, publisher, name)
                current, previous, watermark = tuple(row) if row else (None, None, 0)
                if mode == "install":
                    encoded = json.dumps({**manifest, "enrolled_key": grant["key"],
                                          **({"tree_sha256": tree_digest} if stage is not None else {})}, sort_keys=True)
                    if encoded != current and manifest["sequence"] <= watermark:
                        raise ProfileError("software_artifact_version_not_newer")
                    if temporary is not None:
                        temporary.chmod(0o444 if manifest["format"] in ("gguf", "linux-tar") else 0o555)
                        os.replace(temporary, self._path(manifest))
                    if stage is not None:
                        destination = self._tree(manifest)
                        if os.path.lexists(destination):
                            if software_bundles.fingerprint(destination) != tree_digest:
                                raise ProfileError("software_bundle_digest_mismatch")
                        else:
                            stage.chmod(0o755)
                            os.replace(stage, destination)
                    if temporary is not None or stage is not None:
                        fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
                        try:
                            os.fsync(fd)
                        finally:
                            os.close(fd)
                    if encoded != current:
                        current, previous, watermark = encoded, current, manifest["sequence"]
                elif mode == "remove":
                    if current:
                        current, previous = None, current
                else:
                    if not previous:
                        raise ProfileError("software_artifact_rollback_unavailable")
                    saved = json.loads(previous)
                    if saved["enrolled_key"] != grant["key"]:
                        raise ProfileError("software_artifact_rollback_signer_changed")
                    self._verify_installation(saved)
                    current, previous = previous, current
                db.execute("INSERT OR REPLACE INTO software_artifacts VALUES (?,?,?,?,?)",
                           (publisher, name, current, previous, watermark))
                db.execute("INSERT INTO software_artifact_history (publisher,name,mode,approval,created,current) "
                           "VALUES (?,?,?,?,?,?)", (publisher, name, mode, grant["approval"], self.runs.clock(), current))
            return self.status(publisher, name)
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
            if stage is not None:
                shutil.rmtree(stage, ignore_errors=True)
