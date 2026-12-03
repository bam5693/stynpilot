"""Installer side of DeckPlay mirroring: GitHub (canonical) -> GitLab mirror -> Raspberry Pi mirror/backup (Dev40).

- ``plan`` (GREEN, read-only): fetch GitHub and list, per destination, which refs can be created or fast-forwarded,
  which are already in sync, and which diverged (never forced; the owner decides about those).
- ``repository_mirror_sync`` (YELLOW, phone passkey): exactly the approved refs, commits and destination old values.
- ``mirror_destination`` (YELLOW, phone-typed token): register the Pi's Forgejo repository URL and a token for it.
Credentials never reach an AI: GitHub uses the separate DeckPlay token, GitLab the live-validated publisher slot,
the Pi its own phone-entered token.
"""
from __future__ import annotations

import json
import re
import secrets
from datetime import datetime, timezone

from .. import repo_mirror, vault
from . import repository_auth

SYNC = "repository_mirror_sync"
DESTINATION = "mirror_destination"
SYNC_KEYS = frozenset({"client", "repository", "refs", "expected", "generation", "pi_url", "pi_generation"})
DESTINATION_KEYS = frozenset({"client", "url"})
PI_REGISTRY = "mirror-pi.json"      # ONE root-private record: url + token + generation, replaced atomically (B2)
LEGACY_PI_TOKEN = "mirror-pi-token"
MAX_SYNC_REFS = 64                   # every update is listed on the approval page (S3)
PI_TOKEN_PATTERN = r"^[0-9a-f]{40}$"         # a Forgejo access token; also the approval page's browser-side check


def pi_digest(token):
    """Shape check + binding digest for the phone-typed Pi token (same contract as the GitHub/GitLab digests)."""
    import hashlib
    from ..repo_git import WorkspaceError
    if type(token) is not str or not re.fullmatch(PI_TOKEN_PATTERN, token):
        raise WorkspaceError("repository_credential_invalid")
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def credential_validator(action):
    from . import gitlab_service
    from .repo_push import credential_digest
    from .publishing import token_digest
    return {gitlab_service.INSTALL: gitlab_service.digest, DESTINATION: pi_digest,
            "publish_destination": token_digest, "forgejo_mirror_add": token_digest}.get(action, credential_digest)


class MirrorRefused(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def pi_record(state):
    """The registered Pi destination as ONE consistent record, or None. URL and token can never come from two
    different registrations: they are one file, written by one atomic rename."""
    try:
        data = json.loads(vault._read_private(state / PI_REGISTRY, 4096))
        url, token, generation = data["url"], data["token"], data["generation"]
        repo_mirror.remotes(url)
        if (set(data) != {"url", "token", "generation"} or type(token) is not str
                or not re.fullmatch(PI_TOKEN_PATTERN, token) or type(generation) is not str
                or not re.fullmatch(r"[0-9a-f]{64}", generation)):
            return None
        return {"url": url, "token": token, "generation": generation}
    except (OSError, vault.VaultError, ValueError, KeyError, TypeError, repo_mirror.MirrorError):
        return None


def save_pi(state, url, token):
    """Replace the Pi destination in one atomic step; a failure leaves the previous pair exactly as it was. A new
    generation every time, so even a same-URL token replacement invalidates every pending sync approval."""
    repo_mirror.remotes(url)
    if type(token) is not str or not re.fullmatch(PI_TOKEN_PATTERN, token):
        raise MirrorRefused("repository_credential_invalid")
    record = {"url": url, "token": token, "generation": secrets.token_hex(32)}
    vault._write_atomic(state, PI_REGISTRY, json.dumps(record, sort_keys=True).encode(), mode=0o600)
    try:
        (state / LEGACY_PI_TOKEN).unlink()          # a token file from an earlier layout is never used again
    except FileNotFoundError:
        pass
    return record["generation"]


def check_destination(payload):
    if set(payload) - {"kind", "action", "name", "owner", "device", "expires_at"} != DESTINATION_KEYS:
        raise MirrorRefused("mirror_destination_invalid")
    if payload["name"] != "pi":
        raise MirrorRefused("mirror_destination_invalid")
    try:
        repo_mirror.remotes(payload["url"])
    except repo_mirror.MirrorError as error:
        raise MirrorRefused(error.code) from None


def check_sync(payload, state, repositories):
    if set(payload) - {"kind", "action", "name", "owner", "device", "expires_at"} != SYNC_KEYS:
        raise MirrorRefused("mirror_request_invalid")
    refs, expected = payload["refs"], payload["expected"]
    if payload["name"] != "deckplay-hq" or payload["repository"] != "deckplay-hq" or not repo_mirror.valid_refs(refs):
        raise MirrorRefused("mirror_request_invalid")
    if (type(expected) is not dict or not expected or not set(expected) <= set(repo_mirror.DESTINATIONS)
            or any(type(olds) is not dict or not olds or not set(olds) <= set(refs)
                   or any(type(o) is not str or not repo_mirror.OID.fullmatch(o) for o in olds.values())
                   for olds in expected.values())):
        raise MirrorRefused("mirror_request_invalid")
    if set(refs) != set().union(*expected.values()):
        raise MirrorRefused("mirror_request_invalid")            # nothing listed that no destination receives
    if "gitlab" in expected:
        if repositories is None or type(payload["generation"]) is not str:
            raise MirrorRefused("repository_service_credential_changed")
        try:
            slot = repositories.service_status("publisher")
        except repository_auth.AuthorizationError as error:
            raise MirrorRefused(error.code) from None
        if not slot["configured"] or slot["generation"] != payload["generation"]:
            raise MirrorRefused("repository_service_credential_changed")
    elif payload["generation"] is not None:
        raise MirrorRefused("mirror_request_invalid")
    if sum(len(olds) for olds in expected.values()) > MAX_SYNC_REFS:
        raise MirrorRefused("mirror_sync_too_large")
    registered = pi_record(state)
    if "pi" in expected:
        if (registered is None or payload["pi_url"] != registered["url"]
                or payload["pi_generation"] != registered["generation"]):
            raise MirrorRefused("mirror_destination_changed")
    elif payload["pi_url"] is not None or payload["pi_generation"] is not None:
        raise MirrorRefused("mirror_request_invalid")


class _Credentials:
    """Root-private files for one sandbox run; the GitLab token exists on disk only for that run."""
    def __init__(self, state, repositories, generation, destinations, pi=None):
        from .repo_push import Transport
        transport = Transport(state)
        if not transport.ready("deckplay-hq"):
            raise MirrorRefused("deckplay_github_credential_required")
        self.state, self.files, self.temporary = state, {"github": transport.deckplay_credential}, []
        if "gitlab" in destinations:
            if repositories is None:
                raise MirrorRefused("repository_service_credential_changed")
            try:
                token = repositories.publisher_credential(generation)
            except repository_auth.AuthorizationError as error:
                raise MirrorRefused(error.code) from None
            name = "mirror-gitlab-" + secrets.token_hex(12)
            vault._write_atomic(state, name, token.encode("ascii") + b"\n", mode=0o600)
            self.temporary.append(state / name)
            self.files["gitlab"] = state / name
        self.pi_url = None
        if "pi" in destinations:
            record = pi_record(state)                   # read ONCE: this run's URL and token are one registration
            if record is None or (pi is not None and (record["url"], record["generation"]) != pi):
                self.close()
                raise MirrorRefused("mirror_destination_changed")
            name = "mirror-pi-" + secrets.token_hex(12)
            vault._write_atomic(state, name, record["token"].encode("ascii") + b"\n", mode=0o600)
            self.temporary.append(state / name)
            self.files["pi"], self.pi_url, self.pi_generation = state / name, record["url"], record["generation"]

    def __enter__(self):
        return self.files

    def __exit__(self, *exc):
        self.close()

    def close(self):
        for path in self.temporary:
            try:
                path.unlink()
            except FileNotFoundError:
                pass


def plan(state, repositories, transport):
    """GREEN: what a mirror sync could do now. GitLab is included when the publisher slot is configured, the Pi
    when it is registered."""
    generation = None
    destinations = []
    if repositories is not None:
        try:
            slot = repositories.service_status("publisher")
            if slot["configured"]:
                generation, destinations = slot["generation"], ["gitlab"]
        except repository_auth.AuthorizationError:
            pass
    if pi_record(state) is not None:
        destinations.append("pi")
    if not destinations:
        raise MirrorRefused("mirror_destination_not_configured")
    credentials = _Credentials(state, repositories, generation, destinations)
    with credentials as files:
        out = transport.mirror({"mode": "plan", "pi_url": credentials.pi_url}, files)
    if not out.get("ok"):
        raise MirrorRefused(str(out.get("error") or "mirror_plan_failed"))
    return {"source": out["source"], "destinations": out["destinations"], "generation": generation,
            "pi_url": credentials.pi_url, "pi_generation": getattr(credentials, "pi_generation", None)}


def run(payload, state, repositories, transport):
    pi = (payload["pi_url"], payload["pi_generation"]) if "pi" in payload["expected"] else None
    with _Credentials(state, repositories, payload["generation"], payload["expected"], pi) as files:
        out = transport.mirror({"mode": "sync", "pi_url": payload["pi_url"], "refs": payload["refs"],
                                "expected": payload["expected"]}, files)
    return outcome(out, payload["expected"])


def outcome(out, expected):
    """Classify a sync answer ONLY from the dispatch record it carries (review B1), never from the error name.
    ``changed_anything`` is False only when the sandbox proved no push was dispatched; True when every dispatched push
    was read back exactly; otherwise None (unknown: a batch marks it unverified and never replays it)."""
    started = out.get("pushes_started") if type(out) is dict else None
    proven = out.get("destinations") if type(out) is dict else None
    well_formed = (type(started) is list and all(n in expected for n in started) and len(set(started)) == len(started)
                   and type(proven) is dict and all(k in expected and v in ("pushed", "already") for k, v in proven.items())
                   and all(v != "pushed" or k in started for k, v in proven.items())
                   and type(out.get("ok")) is bool and not out.get("unverified"))
    shown = ",".join("%s:%s" % (k, proven[k]) for k in sorted(proven)) if well_formed else ""
    if well_formed and out["ok"] is True and set(proven) == set(expected):
        return {"ok": True, "action": SYNC, "repository": "deckplay-hq", "destinations": shown, "state": "mirrored"}
    error = str(out.get("error")) if type(out) is dict else ""
    stopped = error if re.fullmatch(r"[a-z0-9_]{1,80}", error) and error != "None" else "mirror_outcome_unverified"
    if not well_formed or out["ok"] is True:
        changed = None
    elif not started:
        changed = False
    elif all(proven.get(name) == "pushed" for name in started):
        changed = True
    else:
        changed = None
    return {"ok": False, "action": SYNC, "stopped": stopped, "destinations": shown, "changed_anything": changed}


def expires_ok(payload):
    try:
        expires = datetime.strptime(payload["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return False
    return 0 < (expires - datetime.now(timezone.utc)).total_seconds() <= 3600
