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
SYNC_KEYS = frozenset({"client", "repository", "refs", "expected", "generation", "pi_url"})
DESTINATION_KEYS = frozenset({"client", "url"})
PI_REGISTRY = "mirror-pi.json"
PI_TOKEN = "mirror-pi-token"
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
    return {gitlab_service.INSTALL: gitlab_service.digest, DESTINATION: pi_digest}.get(action, credential_digest)


class MirrorRefused(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def pi_url(state):
    try:
        data = json.loads(vault._read_private(state / PI_REGISTRY, 4096))
        url = data["url"]
        repo_mirror.remotes(url)
        vault._read_private(state / PI_TOKEN, 256)
        return url
    except (OSError, vault.VaultError, ValueError, KeyError, TypeError, repo_mirror.MirrorError):
        return None


def save_pi(state, url, token):
    repo_mirror.remotes(url)
    if type(token) is not str or not re.fullmatch(PI_TOKEN_PATTERN, token):
        raise MirrorRefused("repository_credential_invalid")
    vault._write_atomic(state, PI_TOKEN, token.encode("ascii") + b"\n", mode=0o600)
    vault._write_atomic(state, PI_REGISTRY, json.dumps({"url": url}).encode(), mode=0o600)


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
    registered = pi_url(state)
    if ("pi" in expected) != (payload["pi_url"] is not None) or ("pi" in expected and payload["pi_url"] != registered):
        raise MirrorRefused("mirror_destination_changed")


class _Credentials:
    """Root-private files for one sandbox run; the GitLab token exists on disk only for that run."""
    def __init__(self, state, repositories, generation, destinations):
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
        if "pi" in destinations:
            self.files["pi"] = state / PI_TOKEN

    def __enter__(self):
        return self.files

    def __exit__(self, *exc):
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
    url = pi_url(state)
    if url is not None:
        destinations.append("pi")
    if not destinations:
        raise MirrorRefused("mirror_destination_not_configured")
    with _Credentials(state, repositories, generation, destinations) as files:
        out = transport.mirror({"mode": "plan", "pi_url": url}, files)
    if not out.get("ok"):
        raise MirrorRefused(str(out.get("error") or "mirror_plan_failed"))
    return {"source": out["source"], "destinations": out["destinations"], "generation": generation, "pi_url": url}


def run(payload, state, repositories, transport):
    with _Credentials(state, repositories, payload["generation"], payload["expected"]) as files:
        out = transport.mirror({"mode": "sync", "pi_url": payload["pi_url"], "refs": payload["refs"],
                                "expected": payload["expected"]}, files)
    done = {k: v for k, v in (out.get("destinations") or {}).items()
            if k in repo_mirror.DESTINATIONS and v in ("pushed", "already")}
    if out.get("ok") is True:
        return {"ok": True, "action": SYNC, "repository": "deckplay-hq", "destinations": ",".join(
            "%s:%s" % (k, done[k]) for k in sorted(done)), "state": "mirrored"}
    error = str(out.get("error"))
    # Refusals checked before any push to a destination: proven nothing changed there. Anything else is unknown.
    pre_push = error in ("mirror_source_changed", "mirror_destination_changed", "mirror_request_invalid",
                         "mirror_remote_listing_invalid", "mirror_too_many_refs", "mirror_destination_invalid")
    pushed = any(v == "pushed" for v in done.values())
    return {"ok": False, "action": SYNC, "stopped": error if re.fullmatch(r"[a-z0-9_]{1,80}", error) else
            "mirror_outcome_unverified", "destinations": ",".join("%s:%s" % (k, done[k]) for k in sorted(done)),
            "changed_anything": (True if pushed else False) if pre_push and not out.get("unverified") else None}


def expires_ok(payload):
    try:
        expires = datetime.strptime(payload["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return False
    return 0 < (expires - datetime.now(timezone.utc)).total_seconds() <= 3600
