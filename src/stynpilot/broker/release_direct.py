"""Dev68 SMOKE: direct local signed StyNpilot install. No GitHub, GitLab or Forgejo is a prerequisite.

The release authority (release_authority.Authority) still builds the exact commit twice, runs the tests, keeps the
verified package and signs the manifest with the installer's own key, exactly as before. Only WHERE the signed release
is kept changes: instead of a Git host's release page it is the installer's own root-only folder
``<installer state>/release/direct/<tag>/``. The owner's phone approval, the challenge, the durable release transaction
(authorized -> reserved -> signed -> drafted -> uploaded -> published -> started), the signature check against keys this
machine already trusts, the size/SHA-256 check of the package against the SIGNED manifest, the package inspection, the
backup and the automatic rollback are all the unchanged code paths; this module only implements the publisher steps.

* The signed manifest carries ``origin`` = ``direct-local:this-computer``; the installer fetches such a release ONLY
  from this folder (never from the network), and only once this transaction marked it published.
* A folder made by another transaction or for another commit is never adopted or changed (same rules as GitHub).
* Nothing is pushed anywhere. Mirroring to GitHub/GitLab/Forgejo stays a separate, optional, independently approved
  operation; its failure can never block a local install.
"""
from __future__ import annotations

import hashlib
import json
import os
import stat
from pathlib import Path

from .. import release, vault
from .release_authority import MAX_ASSET, AuthorityError

HOST = "direct-local"
RECORD = "record.json"
_RECORD_MAX = 4096


def _files(manifest, signature, data):
    return {manifest["asset"]: data, "release-manifest.json": release.canonical(manifest),
            "release-manifest.json.sig": signature.encode("ascii")}


class DirectPublisher:
    """The publication half of a release, kept on this computer. Building, keys, intents and inspection stay with
    ``authority``. ``state`` is the installer's state folder."""

    def __init__(self, authority, state):
        self.authority = authority
        self.root = Path(state) / "release" / "direct"

    # -- where ---------------------------------------------------------------------------------------------------------
    def _dir(self, tag):
        if type(tag) is not str or release._TAG.fullmatch(tag) is None:
            raise AuthorityError("release_tag_invalid")
        return self.root / tag

    @staticmethod
    def _read(folder, name, limit):
        """A regular file directly in ``folder``, never through a link, at most ``limit`` bytes."""
        try:
            fd = os.open(folder / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except FileNotFoundError:
            return None
        except OSError:
            raise AuthorityError("direct_release_file_unreadable") from None
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
                raise AuthorityError("direct_release_file_unexpected")
            chunks, total = [], 0
            while True:
                block = os.read(fd, 1 << 20)
                if not block:
                    break
                total += len(block)
                if total > limit:
                    raise AuthorityError("direct_release_file_unexpected")
                chunks.append(block)
        finally:
            os.close(fd)
        return b"".join(chunks)

    def _record(self, tag):
        raw = self._read(self._dir(tag), RECORD, _RECORD_MAX)
        if raw is None:
            return None
        try:
            rec = json.loads(raw.decode())
        except (ValueError, UnicodeDecodeError):
            raise AuthorityError("direct_release_record_unreadable") from None
        if type(rec) is not dict or rec.get("tag") != tag:
            raise AuthorityError("direct_release_record_unreadable")
        return rec

    def _save(self, tag, rec):
        vault._write_atomic(self._dir(tag), RECORD, json.dumps(rec, sort_keys=True).encode())

    def _owned(self, manifest, commit, rid):
        rec = self._record(manifest["tag"])
        if rec is None or rec.get("commit") != commit or rec.get("rid") != rid:
            raise AuthorityError("existing_release_not_owned_by_this_transaction")
        return rec

    # -- the publisher interface used by the executor's release transaction ----------------------------------------------
    def check_token(self):
        return {"ok": True, "why": "no_remote_needed"}

    def tag_commit(self, tag):
        rec = self._record(tag)
        return None if rec is None else rec.get("commit")

    def manifest_for(self, intent, notes):
        manifest = dict(self.authority.manifest_for(intent, notes), origin=release.DIRECT_ORIGIN)
        release.validate_manifest(manifest)
        return manifest

    def preflight(self, intent):
        """Before the approval is spent, with no external effect: the verified package is intact and acceptable to the
        upgrade path, no other commit holds the tag here, and the manifest shape is valid."""
        authority = self.authority
        authority.intent(intent["commit"], intent["version"], intent.get("review_note", ""), intent["from_min"])
        existing = self.tag_commit(release.tag_for_version(intent["version"]))
        if existing is not None and existing != intent["commit"]:
            raise AuthorityError("tag_exists_for_a_different_commit")
        authority._inspect(authority._dir(intent["commit"]) / ("stynpilot_%s_all.deb" % intent["version"]),
                           intent["version"])
        try:
            self.manifest_for(intent, ["preflight"])
        except release.ReleaseError as error:
            raise AuthorityError("manifest_would_be_refused_%s" % str(error)[:40]) from None

    def draft(self, manifest, commit, rid):
        tag = manifest["tag"]
        rec = self._record(tag)
        if rec is not None:
            if rec.get("commit") != commit:
                raise AuthorityError("tag_exists_for_a_different_commit")
            if rec.get("rid") != rid:
                raise AuthorityError("existing_release_not_owned_by_this_transaction")
            if rec.get("published"):
                raise AuthorityError("release_is_already_public")
            return 1
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.root, 0o700)
        folder = self._dir(tag)
        try:
            folder.mkdir(mode=0o700)
        except FileExistsError:
            raise AuthorityError("tag_exists_but_no_release_to_resume") from None
        self._save(tag, {"tag": tag, "commit": commit, "rid": rid, "published": False})
        return 1

    def verify_assets(self, release_id, manifest, signature, data):
        """Exactly the three approved files (plus the record), each byte for byte."""
        folder, want = self._dir(manifest["tag"]), _files(manifest, signature, data)
        try:
            names = set(os.listdir(folder)) - {RECORD}
        except OSError:
            raise AuthorityError("direct_release_file_unreadable") from None
        if names != set(want):
            raise AuthorityError("release_assets_are_not_exactly_the_approved_three")
        for name, content in want.items():
            have = self._read(folder, name, MAX_ASSET + 1)
            if have is None or hashlib.sha256(have).digest() != hashlib.sha256(content).digest():
                raise AuthorityError("asset_content_differs_%s" % name[:30])
        return {"draft": not self._record(manifest["tag"]).get("published"), "tag_name": manifest["tag"]}

    def upload_and_verify(self, release_id, manifest, signature, data, commit, rid):
        if len(data) != manifest["size"] or hashlib.sha256(data).hexdigest() != manifest["sha256"]:
            raise AuthorityError("package_bytes_differ_from_the_approved_package")
        rec = self._owned(manifest, commit, rid)
        if rec.get("published"):
            raise AuthorityError("release_is_already_public")
        folder = self._dir(manifest["tag"])
        for name, content in _files(manifest, signature, data).items():
            have = self._read(folder, name, MAX_ASSET + 1)
            if have is not None and hashlib.sha256(have).digest() == hashlib.sha256(content).digest():
                continue
            (folder / name).unlink(missing_ok=True)
            vault._write_atomic(folder, name, content)
        self.verify_assets(release_id, manifest, signature, data)

    def make_public(self, release_id, manifest, signature, data, commit, rid):
        """'Public' here means: installable by THIS computer's installer. Repeating it is harmless."""
        rec = self._owned(manifest, commit, rid)
        self.verify_assets(release_id, manifest, signature, data)
        if not rec.get("published"):
            self._save(manifest["tag"], dict(rec, published=True))
        return {"tag": manifest["tag"], "release_id": release_id, "where": "this_computer"}

    def still_private(self, manifest, release_id=None):
        rec = self._record(manifest["tag"])
        return not (rec and rec.get("published"))


def download(state, manifest):
    """The package of a published direct release, read from this computer only. The caller still checks size and
    SHA-256 against the SIGNED manifest."""
    release.validate_manifest(manifest)
    if not release.is_direct(manifest):
        raise AuthorityError("manifest_origin_not_direct")
    publisher = DirectPublisher(None, state)
    rec = publisher._record(manifest["tag"])
    if rec is None or rec.get("published") is not True or rec.get("commit") != manifest["git_commit"]:
        raise AuthorityError("direct_release_not_published")
    data = publisher._read(publisher._dir(manifest["tag"]), manifest["asset"], manifest["size"] + 1)
    if data is None:
        raise AuthorityError("direct_release_package_missing")
    return data
