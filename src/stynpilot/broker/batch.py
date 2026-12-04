"""One owner approval for several exact, independently validated runner operations (Dev39).

A batch is an ordinary owner request (kind ``runner``, action ``batch``) whose payload lists each operation's exact
payload, without its own expiry. The request ID is the payload hash, so the manifest the owner approves is immutable:
same steps, same commits, same destinations, same permission boundaries, nothing added later.

- Every step is validated by the installer exactly as if it had been filed alone, both before the owner approves and
  again immediately before it runs. A batch never widens what any step may do, and nested or open-ended steps are
  impossible: steps are concrete payloads from a fixed allowlist.
- Only the phone passkey can approve a batch (no Auth0-only approval).
- Steps run in order. The first failure stops the batch. Progress is recorded per (manifest, step) before and after
  each step, so re-approving the same manifest resumes without repeating finished steps. A step whose outcome is
  unknown (the installer stopped mid-step) is never retried automatically: the batch stops for the owner.
"""
import hashlib
import json

from .. import catalog
from . import repository_auth

ACTION = "batch"
MIN_STEPS, MAX_STEPS = 2, 8
MAX_MANIFEST = 64 << 10
# Steps whose single-request semantics carry over unchanged. Deliberately absent: credential entry or revocation (a
# secret typed on the phone), DeckPlay checkout (owner intervention on uncertain outcome), inference settlement (a
# service fence), installs/upgrades/releases (their own approval flows), passkey changes, and batches themselves.
STEP_ACTIONS = frozenset({"repo_push", "repository_authorize", "repository_revoke", "repository_suspend",
                          "repository_resume", repository_auth.SHARE, "lab_enroll", "workspace_access", "enroll",
                          "unenroll", "setup", "deckplay_publish", "repository_mirror_sync", "software_publisher",
                          # Dev61: the remaining owner grants, so a whole "turn things on" round is one fingerprint:
                          # Ubuntu package profile and project group access. (Board enrollment stays single: the
                          # server applies it from the request store's completed board_enroll requests.)
                          "software_profile", "project_access", "power_button",
                          # Dev67: runtime-policy envelope changes (owner-approved limit ranges).
                          "policy_envelope",
                          # Dev62: several exact publications under one fingerprint (no token is entered here).
                          "project_publish", "publish_destination_remove",
                          # Dev46: scoped capability grants, so one phone approval can grant several at once.
                          *(GRANT_ACTIONS := ("service_profile", "system_service_profile", "desktop_app_profile",
                                              "hardware_profile", "flatpak_profile", "container_profile",
                                              "vm_profile", "adapter_profile", "wol_profile", "fan_profile",
                                              "screen_profile", "toolchain_profile", "safe_install_profile"))})
# Dev57: scoped grants an assistant may give ITSELF without a phone approval (executor _self_grant), within the bounded
# ranges of hardware_controls. Desktop apps are NOT here: a launchable entry can run any program, so the owner approves
# the app list once (up to 30 days) and every launch/close inside it is GREEN.
SELF_GRANT_ACTIONS = frozenset({"hardware_profile"})
KEYS = frozenset({"kind", "action", "name", "owner", "device", "expires_at", "operations", "supersedes"})
# Dev40: catalog software installs may also be grouped, but never mixed with runner steps (an install holds the
# installer's operation lock for its whole change, with its own backup and rollback). AI-named ("generic") packages
# stay single requests: their approval page shows a download inspection that a batch page does not repeat.
INSTALL = "install"
INSTALL_KEYS = frozenset({"schema", "owner", "device", "steps", "backup", "rollback", "software"})
_REPOSITORY_STEPS = repository_auth.ACTIONS | {repository_auth.SHARE}


class BatchError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def manifest_digest(operations):
    return hashlib.sha256(json.dumps(operations, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def check_shape(payload, owner, device):
    """Structure only; each step's own rules are applied by the installer's normal validation."""
    if type(payload) is not dict or set(payload) != KEYS or payload["kind"] != "runner" or payload["action"] != ACTION:
        raise BatchError("batch_invalid")
    if payload["owner"] != owner or payload["device"] != device or payload["name"] != "batch":
        raise BatchError("batch_invalid")
    steps, supersedes = payload["operations"], payload["supersedes"]
    if type(steps) is not list or not MIN_STEPS <= len(steps) <= MAX_STEPS:
        raise BatchError("batch_size_invalid")
    if type(supersedes) is not list or len(supersedes) > MAX_STEPS or len(set(supersedes)) != len(supersedes) or any(
            type(rid) is not str or len(rid) != 64 or rid.strip("0123456789abcdef") for rid in supersedes):
        raise BatchError("batch_invalid")
    if len(json.dumps(steps, sort_keys=True)) > MAX_MANIFEST:
        raise BatchError("batch_too_large")
    seen = set()
    families = set()
    for step in steps:
        if type(step) is not dict or "expires_at" in step or step.get("owner") != owner or step.get("device") != device:
            raise BatchError("batch_step_not_allowed")
        if is_install(step):
            families.add(INSTALL)
        elif step.get("kind") == "runner" and step.get("action") in STEP_ACTIONS:
            families.add("runner")
        else:
            raise BatchError("batch_step_not_allowed")
        digest = manifest_digest(step)
        if digest in seen:
            raise BatchError("batch_duplicate_step")
        seen.add(digest)
    if len(families) != 1:
        raise BatchError("batch_mixed_kinds")
    return steps


def is_install(step):
    """A catalog install plan (the exact single-request payload, minus its expiry)."""
    return (type(step) is dict and set(step) == INSTALL_KEYS and type(step.get("software")) is str
            and not catalog.is_generic(step["software"]))


def installs(steps):
    return any(is_install(step) for step in steps)


def step_action(step):
    return INSTALL if is_install(step) else step["action"]


def step_payload(step, expires_at):
    """The exact single-request payload a step stands for, under the batch's one expiry."""
    return {**step, "expires_at": expires_at}


def touches_repositories(steps):
    return any(step.get("action") in _REPOSITORY_STEPS for step in steps)


_STEP_RESULT = ("ok", "stopped", "changed_anything", "action", "repository", "branch", "commit", "workspace",
                "recipient", "expires", "state", "service_account", "entries", "runner_user", "enabled", "software",
                "rollback_id", "backup_verified", "restored_from_backup")


def classify(result):
    """done | failed (proven: nothing changed) | unverified (anything else, including malformed results).

    No action type or exception type is ever taken as proof that nothing changed (Dev39 review B2a): only a refusal
    before the step is marked started (re-validation, busy computer) or an explicit well-formed
    ``ok: false, changed_anything: false`` result from the step itself lets the same manifest run that step again."""
    if type(result) is not dict or type(result.get("ok")) is not bool:
        return "unverified"
    if result["ok"] is True:
        return "done"
    if result["ok"] is False and result.get("changed_anything") is False:
        return "failed"
    return "unverified"


def public_result(result):
    """What a step may report back through the owner's request store (no free-form installer output)."""
    if type(result) is not dict:
        return {"ok": False, "stopped": "batch_step_result_invalid"}
    return {key: result[key] for key in _STEP_RESULT if key in result and type(result[key]) in (str, int, bool, type(None))}


def summary(payload, render):
    """The one consolidated approval page: every step's own owner-readable summary, numbered, in order."""
    steps = payload["operations"]
    lines = ["One fingerprint approval for exactly these %d steps, in this order. Nothing else is approved." % len(steps),
             "Each step is checked again just before it runs, with the same limits as if you approved it alone. The batch "
             "stops at the first failure; approving the same batch again finishes it without repeating completed steps."]
    for number, step in enumerate(steps, 1):
        for index, line in enumerate(render(step_payload(step, payload["expires_at"]))):
            lines.append(("%d. %s" % (number, line)) if index == 0 else ("   " + line))
    if payload["supersedes"]:
        lines.append("Replaces %d separate pending request(s); those can no longer be approved on their own."
                     % len(payload["supersedes"]))
    return lines
