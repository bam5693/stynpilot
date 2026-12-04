"""The owner's decision proof: an Auth0-signed ID token bound to ONE root-issued challenge.

What this proves, precisely (and what it does not):
- The root installer issues a random, single-use **challenge** for one request and one
  decision ("approve" or "deny"), and renders the plain-English summary of the exact plan
  itself (``render_summary``). The approval page (G5) must show that root-rendered text.
- The owner then signs in to his Auth0 tenant with
  ``nonce = decision_nonce(decision, request_id, plan_sha256, challenge)``. Auth0 signs an
  ID token carrying that nonce.
- The installer accepts the token only if it's signed by the trusted Auth0 keys, for the
  approval app, for the owner's account, with a sign-in under 5 minutes old, and its
  nonce matches a challenge the installer issued, unexpired and unused, for this exact
  request, plan and decision.

So a token proves that the owner freshly authenticated *for this specific decision on
this specific plan*, through a flow the installer started. It does NOT by itself prove
what the owner's screen showed. That depends on the G5 page displaying the
root-rendered summary from a component the AI-facing service can't alter. G5 must meet
that requirement (see MASTER_PLAN G5). A generic Auth0 sign-in, a sign-in without a
root-issued challenge, or a replayed one is never accepted.

Needs PyJWT with cryptography (Ubuntu: python3-jwt, python3-cryptography).
"""
from __future__ import annotations

import hashlib
import hmac
import re
import threading
import time

import jwt

from ..identity import account_id
from . import gitlab_service

_HEX64 = re.compile(r"[a-f0-9]{64}\Z")
DECISIONS = ("approve", "deny")
MAX_AUTH_AGE = 300            # seconds between the owner's sign-in and the decision
MAX_TOKEN_BYTES = 8192


class ProofDenied(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def decision_nonce(decision, request_id, plan_sha256, challenge):
    if decision not in DECISIONS:
        raise ProofDenied("invalid_decision")
    for value in (request_id, plan_sha256, challenge):
        if type(value) is not str or not _HEX64.fullmatch(value):
            raise ProofDenied("invalid_request")
    text = "stynpilot-decision-v2|%s|%s|%s|%s" % (decision, request_id, plan_sha256, challenge)
    return hashlib.sha256(text.encode()).hexdigest()


def summary_hash(lines):
    """Fingerprint of the root-rendered summary, so a relay that alters the text is detected."""
    return hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()


def proof_fingerprint(id_token):
    return hashlib.sha256(id_token.encode("ascii", "replace")).hexdigest()


def repository_credential_nonce(nonce, digest):
    if type(digest) is not str or not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ProofDenied("repository_credential_invalid")
    return hashlib.sha256(b"stynpilot-repository-credential-v1\0" + bytes.fromhex(nonce)
                          + bytes.fromhex(digest)).hexdigest()


GRANT_WORDING = {
    "safe_install_profile": ("safe installs",
                             "Only strictly confined Snaps from the Snap Store qualify: they run in a sandbox and Snap "
                             "itself refuses to install a 'classic' (unsandboxed) one this way. Every other install "
                             "still asks you each time, with its risks explained. Each install is logged and can be "
                             "removed again."),
    "screen_profile": ("screen permissions (view = screenshots, input = keyboard and mouse)",
                       "Each use also needs a visible, time-limited control session (at most 30 minutes, announced "
                       "on your screen) and works only while your screen is unlocked. VT switching, SysRq and "
                       "Ctrl+Alt+Delete are never sent. Any assistant or you can end the session at once."),
    "fan_profile": ("fan and pump channels",
                    "Each change is temporary (at most 1 hour) and supervised every 2 seconds: never below 35% (70% "
                    "for pumps), and control goes straight back to the firmware on any hot sensor (80 °C or near its "
                    "limit), a stopped fan, a read error, an installer restart or when time is up."),
    "vm_profile": ("virtual machines of your user account (libvirt session)",
                   "They run as your user. Starting is refused for machines that pass host hardware through, use disks "
                   "outside your home or the libvirt images folder, or show their screen beyond this computer. "
                   "'create' makes only a small disposable test machine named sp-... from StyNpilot's fixed template "
                   "(256 MB memory, 64 MB disk in your home, no network, no screen); 'delete' removes only machines "
                   "StyNpilot created that way."),
    "wol_profile": ("Wake-on-LAN targets",
                    "Waking sends a standard magic packet on the local network; enabling Wake-on-LAN on this "
                    "computer's network card changes only that card's wake setting."),
    "toolchain_profile": ("programming-language dependency projects",
                          "Dependencies are fetched only from each language's official registry, pinned by the "
                          "project's lock file, into the project folder, as your user, with a time limit."),
}


def foreign_summary(payload):
    """Dev46 M15: the owner decides with the risks, the undo and the safer alternatives in front of him."""
    from .. import foreign_software as fs
    source = payload.get("source") or {}
    what = {"url": lambda: "%s downloaded from %s (SHA-256 %s...)" % (
                fs.FILE_TYPES.get(payload.get("file_type"), "file"), source.get("url"), str(payload.get("sha256"))[:16]),
            "snap": lambda: "the Snap '%s'%s" % (source.get("name"), " (classic)" if source.get("classic") else ""),
            "ppa": lambda: "%s from the PPA %s" % (", ".join(source.get("packages") or []), source.get("ppa")),
            }.get(source.get("kind"), lambda: "the %s package '%s'%s" % (
                source.get("kind"), source.get("name"), " " + source["version"] if source.get("version") else ""))()
    who = "as ADMINISTRATOR" if payload.get("scope") == "system" else "for your user only"
    lines = ["%s asks to install %s, %s." % (payload.get("client"), what, who)]
    if payload.get("package"):
        lines.append("Package name: %s." % payload["package"])
    lines.append("RISKS:" if payload.get("risks") else "No special risks were found.")
    lines += ["  - " + text for text in payload.get("risks") or []]
    if payload.get("undo_text"):
        lines.append("UNDO: " + payload["undo_text"])
    if payload.get("alternatives"):
        lines.append("SAFER ALTERNATIVES FOUND:")
        lines += ["  - " + text for text in payload["alternatives"]]
    lines.append("The installer imports the exact SHA-256 file as your user without running it. Existing files "
                 "are not overwritten. Running an imported program later is a separate decision.")
    lines.append("You decide: approve the file import, or deny and ask for an alternative.")
    return lines


def render_summary(payload):
    """Plain-English text of an install or rollback payload, produced by the root installer itself."""
    if payload.get("kind") == "runner" and payload.get("action") == "foreign_recovery":
        return ["Acknowledge interrupted software operation %s (%s)." % (payload["install_id"], payload["phase"]),
                "Recorded destination: %s." % payload["destination"],
                "After reboot, the read-only inspection reported: %s." % payload["observation"].replace("_", " "),
                "This does not prove the original installation succeeded or failed. Review the destination before approving.",
                "Approval records your acknowledgement and releases the foreign-install hold. It does not run, delete, "
                "overwrite, adopt or retry any software or file. Automatic uninstall of this record remains disabled."]
    if payload.get("kind") == "runner" and payload.get("action") == "batch":
        from .batch import summary as batch_summary
        return batch_summary(payload, render_summary)
    if payload.get("kind") == "runner" and payload.get("action") == "software_profile":
        from .software_profiles import summary
        return summary(payload)
    if payload.get("kind") == "runner" and payload.get("action") in GRANT_WORDING:
        what, note = GRANT_WORDING[payload["action"]]
        if payload.get("mode") != "grant":
            return ["%s %s permissions on device ending %s."
                    % (str(payload.get("mode")).capitalize(), what, str(payload.get("device"))[-4:])]
        return ["Allow %s to %s these %s for %d days:" % (payload["client"], ", ".join(payload["operations"]), what,
                                                          payload["days"]),
                *sorted(payload["targets"]), note, "The grant can be revoked or suspended."]
    if payload.get("kind") == "runner" and payload.get("action") == "container_profile":
        if payload.get("mode") != "grant":
            return ["%s container project permissions on device ending %s."
                    % (str(payload.get("mode")).capitalize(), str(payload.get("device"))[-4:])]
        return ["Allow %s to %s these Docker Compose projects for %d days:"
                % (payload["client"], ", ".join(payload["operations"]), payload["days"]),
                *["%s (files %s)" % (t, d[:12]) for t, d in sorted(payload["targets"].items())],
                "Containers may not be privileged, add capabilities or devices, share the host's network or "
                "processes, or mount anything outside their project folder (including the Docker socket).",
                "A changed compose or .env file stops the grant for that project. It can be revoked or suspended."]
    if payload.get("kind") == "runner" and payload.get("action") == "adapter_profile":
        if payload.get("mode") != "grant":
            return ["%s command adapter permissions on device ending %s."
                    % (str(payload.get("mode")).capitalize(), str(payload.get("device"))[-4:])]
        from .. import adapters
        lines = ["Allow %s to run these exact commands for %d days, only with values matching each rule:"
                 % (payload["client"], payload["days"])]
        for name in sorted(payload["definitions"]):
            lines.extend(adapters.summary_lines(payload["definitions"][name]))
        lines.append("No shell is used. A changed command or an updated program stops it until you approve again.")
        return lines
    if payload.get("kind") == "runner" and payload.get("action") == "flatpak_profile":
        if payload.get("mode") != "grant":
            return ["%s Flatpak permissions on device ending %s."
                    % (str(payload.get("mode")).capitalize(), str(payload.get("device"))[-4:])]
        return ["Allow %s to %s these Flatpak apps from Flathub for your user account for %d days:"
                % (payload["client"], ", ".join(payload["operations"]), payload["days"]),
                *sorted(payload["targets"]),
                "Apps install only for your user (no administrator rights) and run in Flatpak's sandbox with the "
                "permissions each app declares; installed permissions are reported back. Uninstall keeps app data.",
                "The grant can be revoked or suspended."]
    if payload.get("kind") == "runner" and payload.get("action") == "hardware_profile":
        if payload.get("mode") != "grant":
            return ["%s hardware control permissions on device ending %s."
                    % (str(payload.get("mode")).capitalize(), str(payload.get("device"))[-4:])]
        ranges = {"audio.volume": "speaker volume 0-100% and mute", "bluetooth.power": "Bluetooth on/off",
                  "bluetooth.connect": "connect/disconnect already-paired Bluetooth devices",
                  "rgb.color": "RGB lighting colour (OpenRGB)", "display.brightness": "built-in screen brightness 10-100%"}
        return ["Allow %s to change these settings on this computer for %d days:" % (payload["client"], payload["days"]),
                *[ranges.get(control, control) for control in sorted(payload["targets"])],
                "Fan and pump speeds, new Bluetooth pairings and anything outside these ranges are never included.",
                "The grant can be revoked or suspended."]
    if payload.get("kind") == "runner" and payload.get("action") == "desktop_app_profile":
        if payload.get("mode") != "grant":
            return ["%s desktop application permissions on device ending %s."
                    % (str(payload.get("mode")).capitalize(), str(payload.get("device"))[-4:])]
        return ["Allow %s to %s these desktop applications in your signed-in, unlocked session for %d days:"
                % (payload["client"], " and ".join(payload["operations"]), payload["days"]),
                *["%s (entry %s)" % (app, digest[:12]) for app, digest in sorted(payload["targets"].items())],
                "Nothing opens while the screen is locked or another session is in front. Close ends only what "
                "StyNpilot opened. No screenshots or keyboard/mouse input are included.",
                "The grant can be revoked or suspended. A changed application entry stops it for that application."]
    if payload.get("kind") == "runner" and payload.get("action") == "system_service_profile":
        from .system_service_profiles import summary as system_summary
        return system_summary(payload)
    if payload.get("kind") == "runner" and payload.get("action") == "service_profile":
        from .service_profiles import summary
        return summary(payload)
    if payload.get("kind") == "runner" and payload.get("action") == "automation_pause":
        from .automation_policy import summary
        return summary(payload)
    if payload.get("kind") == "runner" and payload.get("action") == "apt_recovery":
        return ["Recover the interrupted Ubuntu software transaction %s." % payload["failed_request"][:12],
                "Restore the saved package versions and marks for %s." % ", ".join(payload["packages"]),
                "Recovery snapshot %s. A changed package outside this transaction stops recovery."
                % payload["snapshot"][:12]]
    if payload.get("kind") == "runner" and payload.get("action") == "software_publisher":
        from .software_artifacts import summary
        return summary(payload)
    if payload.get("kind") == "release":
        i = payload.get("intent") or {}
        lines = ["Publish and install a new StyNpilot release, version %s, in ONE approval." % str(i.get("version")),
                 "Built from source commit %s. StyNpilot built it twice on this computer and got the identical package (SHA-256 %s, %s bytes)."
                 % (str(i.get("commit"))[:12], str(i.get("sha256")), str(i.get("size"))),
                 "Test suite on that commit: %s passed, %s failed, %s skipped."
                 % (i.get("tests_passed"), i.get("tests_failed"), i.get("tests_skipped")),
                 "If you approve: this computer signs the release with its own release key (%s), publishes it to the StyNpilot project's "
                 "GitHub releases, then upgrades itself, restarts, checks it works, and automatically puts the current version back if it does not."
                 % str(i.get("key_id")),
                 "Nothing is signed or published before you approve. The signing key and the GitHub access never leave this computer.",
                 "This replaces only StyNpilot's own program files. Your settings, approvals and sign-in setup are not touched."]
        local = i.get("host") == "forgejo-local"
        if local:
            lines[3] = lines[3].replace("the StyNpilot project's GitHub releases",
                                        "THIS computer's own Forgejo (the StyNpilot repository you registered), not GitHub")
            lines[4] = lines[4].replace("the GitHub access", "the Forgejo access")
            bound = i.get("local") if isinstance(i.get("local"), dict) else {}
            lines.insert(4, "Exact repository: %s (Forgejo repository id %s). If it is replaced or re-registered as a "
                            "different repository before or during the release, nothing more is done."
                            % (str(bound.get("url")), str(bound.get("repository_id"))))
        if i.get("host") == "direct-local":
            # Dev68 SMOKE: no Git host. The signed release stays in the installer's own folder on this computer.
            lines[0] = "Install a new StyNpilot release, version %s, directly on this computer, in ONE approval." % str(
                i.get("version"))
            lines[3] = lines[3].replace(
                "publishes it to the StyNpilot project's GitHub releases",
                "keeps the signed release in the installer's own protected folder on THIS computer (nothing is uploaded "
                "to GitHub, GitLab or Forgejo)")
            lines[4] = lines[4].replace(" and the GitHub access never leave", " never leaves")
        push = i.get("push")
        if isinstance(push, dict):
            lines.insert(1, "Built from this computer's own StyNpilot checkout (branch %s). Approving also pushes that exact "
                            "commit to %s first: a normal, non-forced push that only succeeds if the branch is still at %s "
                            "(%s). No other branch, tag or history is changed." % (
                                str(push.get("branch")), "this computer's Forgejo" if local else "GitHub", str(push.get("expected_remote"))[:12],
                                "new branch" if push.get("expected_remote") == "0" * 40 else "its current commit"))
        if i.get("review_note"):
            lines.append("Reviewer note (written by an assistant, not verified by StyNpilot): %s" % str(i["review_note"]))
        lines.append("Expires %s UTC." % str(payload.get("expires_at")).replace("T", " ").rstrip("Z"))
        return lines
    if payload.get("kind") == "passkey":
        expires = "Expires %s UTC." % str(payload.get("expires_at")).replace("T", " ").rstrip("Z")
        if payload.get("action") == "enroll":
            return ["Add a passkey named \"%s\" for approving StyNpilot changes." % str(payload.get("label")),
                    "After you approve this, your phone is asked to create the passkey. It must be created within 3 minutes, on this "
                    "page's address only, and it can do nothing until you approve a second, final step that names that exact key.",
                    "If your phone syncs passkeys through your Google account, this one can also be used from any device signed in "
                    "to that account. Adding a passkey always asks for your Auth0 sign-in, never an existing passkey. A passkey that stays on one device is safer; StyNpilot shows which kind each one is.",
                    expires]
        if payload.get("action") == "activate":
            return ["Activate the new passkey \"%s\" (short ID %s, key fingerprint %s)." % (
                        str(payload.get("label")), str(payload.get("kid")), str(payload.get("pub"))[:16]),
                    "Until you approve this, that passkey can approve nothing. Your sign-in here commits to this exact key: no "
                    "other key can be activated by it. After this, the passkey can approve StyNpilot changes whenever your phone "
                    "confirms it is you (fingerprint, face or screen lock; the phone decides which).",
                    "Approve only if you just created this passkey yourself. If you did not, deny it.", expires]
        return ["Remove the passkey with short ID %s." % str(payload.get("kid")),
                "It can no longer approve anything. Other passkeys and your Auth0 sign-in keep working.", expires]
    if payload.get("kind") == "backup" and payload.get("action") == "restore_root":
        return ["Restore installer records from the complete verified archive %s (version %s, Unix time %s)."
                % (payload["archive"], payload["version"], payload["created"]),
                "Archive SHA-256 " + payload["sha256"],
                "Recover install ledger entries, snapshots and attention records. Preserve settings. Changed settings files: "
                + (", ".join(payload["settings_differences"]) or "none") + ".",
                "A verified safety backup precedes replacement. Jobs stay blocked until service and confinement checks pass.",
                "Recovery generation %d. Expires %s." % (payload["generation"], payload["expires_at"])]
    if payload.get("kind") == "backup" and payload.get("action") == "rotate_key":
        expires = "Expires %s UTC." % str(payload.get("expires_at")).replace("T", " ").rstrip("Z")
        where = "the root installer side" if payload.get("side") == "root" else "your own side"
        if payload.get("mode") == "lost_key":
            return ["Start a NEW encryption key for StyNpilot's backups on %s, because the old key is missing." % where,
                    "Backups that needed the missing key can no longer be opened by StyNpilot. They are moved to a separate "
                    "'unreadable' folder and kept; nothing is deleted. Backups made with an older key that is still present stay "
                    "where they are and stay usable.",
                    "Approve only if you know the key is really gone (for example after a disk problem).", expires]
        if payload.get("mode") == "fresh_key":
            return ["Start a NEW encryption key for NEW backups on %s, because the record of the old key's one-time values is "
                    "missing or unreliable." % where,
                    "Existing backups are not changed: they stay readable with the old key, which is kept and never used to "
                    "encrypt anything again. Nothing is restored or deleted.", expires]
        return ["Replace the encryption key of StyNpilot's backups on %s with a new key." % where,
                "Every backup is re-encrypted with the new key and checked before it replaces the old copy. If anything is "
                "interrupted (even a power cut), it carries on safely from where it stopped. The old key is KEPT (not destroyed); "
                "nothing is restored or deleted.", expires]
    if payload.get("kind") == "backup":
        expires = "Expires %s UTC." % str(payload.get("expires_at")).replace("T", " ").rstrip("Z")
        return ["Change how many encrypted backups StyNpilot keeps: %s daily and %s weekly (for the root installer side and "
                "your own side)." % (payload.get("daily"), payload.get("weekly")),
                "On the root installer side, older backups beyond that are deleted when new ones are made. On your own side, "
                "automatic deletion is temporarily turned off, so all of your side's backups are kept for now. Whatever this says, "
                "the newest complete, verified backup is always kept, and backups that failed a check are kept for inspection.",
                "Nothing is backed up, restored or deleted right now by this approval.", expires]
    if payload.get("kind") == "runner":
        expires = "Expires %s UTC." % str(payload.get("expires_at")).replace("T", " ").rstrip("Z")
        name = str(payload.get("name"))
        if payload.get("action") in gitlab_service.ACTIONS:
            purpose = payload["purpose"]
            name, principal, scope, _ = gitlab_service.ACCOUNTS[purpose]
            target = f"{name} (GitLab user {principal}) for DeckPlay project {gitlab_service.PROJECT}."
            if payload["action"] == gitlab_service.REVOKE:
                return ["Remove the " + purpose + " credential for " + target,
                        "StyNpilot blocks local use before attempting to revoke that token at GitLab.",
                        "Review any unverified provider revocation in GitLab. The other credential is unchanged.", expires]
            return ["Set up or rotate the " + purpose + " credential for " + target,
                    "Use an expiring token issued to this account with only " + scope + ".",
                    "StyNpilot verifies the GitLab identity, scope, expiration and project memberships before storing it.",
                    "This approves credential setup only. Publishing requires a separate approval.",
                    "This replaces the current credential and attempts to revoke it once the replacement is verified.",
                    "Private access persists a systemd startup guard that requires StyNpilot Dev34 or newer.", expires]
        if payload.get("action") == "repository_authorize":
            handoff = ("Uses the separately enrolled, read-only GitLab service account."
                       if payload["repository"] == gitlab_service.REPOSITORY else
                       "Continue in the provider browser with the dedicated project-only account.")
            return ["Authorize %s for %s." % (payload["client"], payload["origin"]),
                    "Approved operations %s for %d days." % (", ".join(payload["operations"]), payload["days"]),
                    handoff + " This approval never authorizes a push.",
                    "Private access persists a systemd startup guard that requires StyNpilot Dev34 or newer.", expires]
        if payload.get("action") == "repository_mirror_sync":
            expected, refs = payload.get("expected") or {}, payload.get("refs") or {}
            names = {"gitlab": "GitLab mirror (deckplayhq-group/deckplay-hq)",
                     "pi": "Raspberry Pi mirror and backup (%s)" % payload.get("pi_url")}
            lines = ["Mirror DeckPlay from its canonical GitHub repository (bam5693/Deckplay-hq), as asked by %s. Each "
                     "mirror is updated directly from GitHub, never from another mirror." % payload.get("client")]
            for name in ("gitlab", "pi"):
                olds = expected.get(name)
                if not olds:
                    continue
                lines.append("%s, %d update(s), all-or-nothing:" % (names[name], len(olds)))
                for ref in sorted(olds):                    # every ref, never a sample (review S3; at most 64)
                    old, new = olds[ref], refs.get(ref, "?")
                    kind = "new" if old == "0" * 40 else "fast-forward"
                    lines.append("  %s %s: %s -> %s" % (kind, ref, "(none)" if kind == "new" else old[:12], new[:12]))
            lines += ["Only new refs and fast-forwards, exactly to these GitHub commits, re-checked at run time. Never a "
                      "deletion, never a forced update; refs that differ from GitHub are left alone for you to decide.",
                      "Refused if GitHub or a mirror changed since this was prepared. CI is skipped on GitLab.", expires]
            return lines
        if payload.get("action") == "tool_install" and payload.get("name") == "browser":
            from .tools import CHROMIUM_SHA512, CHROMIUM_VERSION, PLAYWRIGHT_SHA512, PLAYWRIGHT_VERSION
            return ["Install the browser testing tool on this computer, as asked by %s: Playwright core %s and "
                    "Chromium %s." % (payload.get("client"), PLAYWRIGHT_VERSION, CHROMIUM_VERSION),
                    "From the official npm packages only, checked against pinned fingerprints (sha512 %s... and "
                    "%s...); no install scripts run. Stored by StyNpilot where no AI can change it; it runs only "
                    "inside the network-less test sandbox and opens only the project's own local pages."
                    % (PLAYWRIGHT_SHA512[:16], CHROMIUM_SHA512[:16]),
                    "Nothing else is installed or changed.", expires]
        if payload.get("action") == "tool_install":
            from .tools import OPENCODE_SHA512, OPENCODE_VERSION
            return ["Install OpenCode %s for local AI coding on this computer, as asked by %s." % (
                        OPENCODE_VERSION, payload.get("client")),
                    "From the official npm package only, checked against its pinned fingerprint (sha512 %s...). "
                    "Stored by StyNpilot where no AI can change it; it runs only inside the network-less coding "
                    "sandbox and reaches only your local model." % OPENCODE_SHA512[:16],
                    "Nothing else is installed or changed.", expires]
        if payload.get("action") == "board_enroll" and "worker" in payload:
            return ["Give the LOCAL coding worker (%s, OpenCode on your local model) an identity on the shared task "
                    "board, as asked by %s." % (payload.get("worker"), payload.get("client")),
                    "Projects: %s. It can never assign tasks. Assistants you allowed to assign may give it work; "
                    "each job runs in the network-less coding sandbox and can change only the files its task "
                    "claims." % ", ".join(payload.get("projects") or []),
                    "The board grants no permission. You can revoke this identity at any time.", expires]
        if payload.get("action") == "board_enroll":
            return ["Give AI client %s (%s, \"%s\") its own identity on the shared task board." % (
                        payload.get("client"), payload.get("client_kind"), payload.get("client_name")),
                    "Projects: %s. %s" % (", ".join(payload.get("projects") or []),
                                          "It may assign tasks to other assistants." if payload.get("can_assign")
                                          else "It may assign tasks only to itself."),
                    "The board only coordinates work: it grants no permission and runs nothing. Every action still "
                    "needs its own GREEN scope or your approval. You can revoke this identity at any time.", expires]
        if payload.get("action") == "forgejo_merge":
            from . import forgejo_manage
            return forgejo_manage.merge_summary(payload)
        if payload.get("action") in ("forgejo_mirror_add", "forgejo_mirror_remove"):
            from . import forgejo_mirrors
            return forgejo_mirrors.summary(payload)
        if payload.get("action") == "mirror_destination":
            return ["Register the Raspberry Pi as DeckPlay's local mirror and backup destination: %s" % payload.get("url"),
                    "Enter a Forgejo access token for that repository only (repository read and write). The phone binds it "
                    "to your passkey approval; only the installer stores it and no AI can read it.",
                    "This approval does not push anything; each mirror sync is approved separately.", expires]
        if payload.get("action") == "power_change":
            from . import power
            return power.summary(payload) + [expires]
        if payload.get("action") == "power_button":
            from . import power_button
            return power_button.summary(payload) + [expires]
        if payload.get("action") in ("publish_destination", "publish_destination_remove"):
            from . import publishing
            return publishing.destination_summary(payload) + [expires]
        if payload.get("action") == "owner_stop":
            if payload.get("target_kind") == "release":
                return ["STOP the stalled StyNpilot release %s (asked from %s)." % (payload.get("target", "")[:12],
                                                                                   payload.get("client")),
                        "Nothing is installed or undone. If GitHub shows the release may already be public, or cannot "
                        "be checked, nothing is stopped and you are told why. A new release needs a new approval.",
                        expires]
            return ["STOP the release build of commit %s (asked from %s)." % (payload.get("target", "")[:12],
                                                                             payload.get("client")),
                    "The step running now is stopped and the build ends as cancelled. Nothing is signed, published "
                    "or installed.", expires]
        if payload.get("action") == "project_publish":
            from . import publishing
            return publishing.publish_summary(payload) + [expires]
        if payload.get("action") == "foreign_install":
            return foreign_summary(payload) + [expires]
        if payload.get("action") == "local_ai_runtime" and payload.get("mode") == "grant":
            return ["Allow the AI assistants to start your local AI service (Ollama) when it is stopped, as asked by %s."
                    % payload.get("client"),
                    "Only this exact copy, kept by StyNpilot where no AI or other account can change it: %s files, "
                    "%s bytes, tree SHA-256 %s, program SHA-256 %s. If it ever differs, starting is refused."
                    % (payload.get("files"), payload.get("bytes"), payload.get("tree_sha256"),
                       payload.get("executable_sha256")),
                    "Always with the fixed limits (memory 7 GiB soft / 9 GiB hard, no swap, 4 CPU cores, 128 tasks), "
                    "loopback-only address 127.0.0.1:11435, no cloud models, one model at a time. Never while a local AI "
                    "or lab job holds the computer, and never while automation is paused.",
                    "Approving also starts it now, and StyNpilot starts it again by itself after a reboot, crash or "
                    "settlement. A different Ollama that is already running is left alone and reported. "
                    "You can withdraw this with one more approval.", expires]
        if payload.get("action") == "local_ai_runtime":
            return ["Withdraw the AI assistants' permission to start your local AI service (Ollama), as asked by %s."
                    % payload.get("client"),
                    "Only future starts are refused; a running service keeps running until it is stopped.", expires]
        if payload.get("action") == "local_ai_contain":
            return ["Limit the local AI service (Ollama, stynpilot-local-ollama) on this computer, as asked by %s."
                    % payload.get("client"),
                    "Exactly: memory soft limit 7 GiB, hard limit 9 GiB, no swap, at most 4 CPU cores, at most 128 tasks. "
                    "Applied live by your own user service manager; Ollama keeps running and nothing is restarted.",
                    "StyNpilot records the current values first, then checks the real limits. If they are not all in force "
                    "it puts the old values back by itself. You can undo it later with one more approval.",
                    "Nothing else changes: no files, models, network or other services.", expires]
        if payload.get("action") == "local_ai_contain_rollback":
            return ["Undo the local AI service limits approved in request %s, as asked by %s."
                    % (str(payload.get("contain_request"))[:12], payload.get("client")),
                    "Puts back exactly the memory, swap, CPU and task values StyNpilot recorded before that change. "
                    "Ollama keeps running; nothing else changes.", expires]
        if payload.get("action") == "deckplay_publish":
            plan = payload.get("plan") or {}
            exists = payload.get("expected_remote") != "0" * 40
            return ["Publish one reviewed DeckPlay change to the canonical GitHub repository bam5693/Deckplay-hq, as AI client %s."
                    % payload.get("client"),
                    "Destination branch: %s (%s). Never main, tags, release or deploy branches; no deletes, no force push."
                    % (payload.get("branch"), "fast-forward from %s" % str(payload.get("expected_remote"))[:12] if exists
                       else "new branch"),
                    "Content: exactly the reviewed workspace tree %s (from work commit %s), rebuilt on the original "
                    "commit %s of %s, so its history is the real DeckPlay history." % (
                        str(payload.get("work_tree"))[:12], str(payload.get("work_commit"))[:12],
                        str(plan.get("source_commit"))[:12], plan.get("ref")),
                    "Refused if anything changed: the remote tip, the tree, the parent, branch %s no longer containing that "
                    "parent, or any change to CI, workflow or submodule files." % payload.get("anchor_ref"),
                    "Pushed with the separate DeckPlay GitHub token (this repository only), never visible to an AI. "
                    "GitLab and the Pi get it only as mirrors of GitHub. Merging into main stays your decision on GitHub.",
                    expires]
        if payload.get("action") == "repository_archive_share":
            return ["Let AI client %s read %s's private archive %s of %s." % (payload["recipient"], payload["client"],
                                                                             payload["archive_id"], payload["origin"]),
                    "Read-only for up to %d days, and never longer than %s's own read grant. It can list, read and compare "
                    "this archive; it cannot check it out, export it, fetch or push." % (payload["days"], payload["client"]),
                    "Either AI client can end the share at any time; revoking or suspending repository access ends it too.",
                    "Private access persists a systemd startup guard that requires StyNpilot Dev34 or newer.", expires]
        if payload.get("action") == "repository_revoke":
            return ["Revoke %s's private repository grant for %s." % (payload["client"], payload["origin"]),
                    "This clears the local grant and credential. Existing archives and repository files stay in place.", expires]
        if payload.get("action") == "repository_suspend":
            return ["Suspend all new private repository operations through StyNpilot.",
                    "Existing archives stay in place. Resuming requires another owner approval.", expires]
        if payload.get("action") == "repository_resume":
            return ["Resume private repository operations under existing unexpired grants.", expires]
        if payload.get("action") == "policy_envelope":
            bounds = payload.get("envelopes") if isinstance(payload.get("envelopes"), dict) else {}
            lines = ["Change StyNpilot's approved limits (runtime policy), requested by %s:" % payload.get("client")]
            lines += ["%s: allow %s to %s" % (key, value[0], value[1]) for key, value in sorted(bounds.items())
                      if isinstance(value, list) and len(value) == 2]
            lines += ["Assistants may then set values inside these ranges without asking again; safety invariants "
                      "cannot be exceeded. Running work keeps its current limits. Reason: " + str(payload.get("reason")),
                      expires]
            return lines
        if payload.get("action") == "lab_enroll":
            return ["Authorize AI client %s to run the fixed offline development test profile %s for repository %s."
                    % (payload["client"], payload["profile"], payload["repository"]),
                    "Routine tests use an exact commit and source fingerprint verified by the installer. Only this client can read its evidence.",
                    "One job at a time, up to 2 GiB RAM, two CPUs, 64 tasks and eleven minutes. Source is read-only, with no external network.",
                    "Revoking this AI client in StyNpilot removes its MCP access. This approval only enrolls the profile.", expires]
        if payload.get("action") == "settle_inference":
            return ["Stop the fixed local Ollama pilot service and settle inference reservation %s." % name,
                    "This can interrupt local AI and OpenCode. The service will remain stopped. No models, project files or backups are deleted.",
                    "Only this exact reservation can be cleared, and only after StyNpilot verifies the service is inactive, its cgroup is empty and the inference port is no longer listening.", expires]
        if payload.get("action") == "repo_credential":
            return ["Configure or replace the GitHub development credential for " + payload["repository"] + ".",
                    "Enter a fine-grained GitHub personal access token for only this repository with Contents read and write.",
                    "The phone binds the entered token to your passkey approval. Only the installer stores it.",
                    "This approval does not push code or change the release signing credential.", expires]
        if payload.get("action") == "deckplay_checkout":
            plan = payload["plan"]
            if payload["name"] != "deckplay-hq":
                return ["Create one private DeckPlay HQ working copy for AI client " + payload["client"] + ".",
                        "Destination: " + payload["name"] + ". Existing shared and peer workspaces are unchanged.",
                        "Archive " + plan["archive_id"] + "; branch " + plan["ref"] + "; original commit " + plan["source_commit"] + ".",
                        "Exact tree " + plan["source_tree"] + "; plan SHA-256 " + payload["plan_sha256"] + ".",
                        "The requesting assistant may edit, build, test and commit. Other currently authorized project developers may review, not edit.",
                        "History remains in the protected archive. Scanning is heuristic; verify suitability for AI access.",
                        "No overwrite, publication, deployment or access-list changes. Requires Dev56 or newer after creation.", expires]
            return ["Create an offline DeckPlay HQ working checkout for AI client " + payload["client"] + ".",
                    "Workspace access will be limited to " + ", ".join(payload["workspace_clients"]) + ".",
                    "Existing archive " + plan["archive_id"] + "; branch " + plan["ref"] + ".",
                    "Original commit " + plan["source_commit"] + "; exact tree " + plan["source_tree"] + ".",
                    "Review plan SHA-256 " + payload["plan_sha256"] + "; " + str(plan["entry_count"]) + " files.",
                    "The current tree becomes a new root commit. Original history remains in the private archive. "
                    "The scanner is heuristic; verify the source is suitable for AI access. No download, push or deployment. "
                    "An occupied workspace is refused.",
                    "Private access persists a systemd startup guard that requires StyNpilot Dev34 or newer.", expires]
        if payload.get("action") == "project_access":
            return ["Authorize independent workspaces for project " + payload["name"] + ".",
                    "Authorized assistants: " + (", ".join(payload["workspace_clients"]) or "None (revoke access)") + ".",
                    "Each authorized assistant may edit, build and test in its own folder and review other authorized copies.",
                    "New folders start empty. Existing files are never copied, overwritten or deleted.",
                    "Access changes are bound to the current grant revision. Private workspaces require Dev56 or newer.",
                    "No external repository, credentials, publishing or deployment are authorized by this request.", expires]
        if payload.get("action") == "workspace_access":
            return ["Replace the DeckPlay HQ workspace client grants.",
                    "New access list: " + (", ".join(payload["workspace_clients"]) or "No AI clients") + ".",
                    "An intervening change invalidates this request. Granting access persists a systemd startup guard "
                    "that requires StyNpilot Dev34 or newer.",
                    "Listed clients may read, edit and start approved sandbox recipes in this workspace. Other AI clients are denied.", expires]
        if payload.get("action") == "repo_push":
            base = payload["expected_remote"]
            return ["Publish " + payload["repository"] + " branch " + payload["branch"] + ".",
                    "Exact commit " + payload["commit"] + ".",
                    "Expected remote commit " + base + "." if base != "0" * 40 else "Only create a new branch.",
                    "This is a native, non-forced Git push. No tags, releases or other branches are changed.", expires]
        if payload.get("action") == "setup":
            return ["Set up the sandboxed command runner (one time).",
                    "This creates a locked-down system account named stynpilot-run (no login, no sudo, no network, no groups) "
                    "and a folder called StyNpilot-Projects in your home folder. It authorizes no project and runs nothing by itself.",
                    "StyNpilot then runs a built-in self-test that tries to break out of the sandbox. Assistants cannot run any "
                    "command until that test passes.", expires]
        if payload.get("action") == "enroll":
            from .. import repo_git
            if repo_git.reserved_checkout(name):
                return ["Authorize the dedicated StyNpilot development folder StyNpilot-Projects/%s." % name,
                        "Only the enrolled assistant whose client identity matches this folder's binding may access it.",
                        "The folder is created if missing. No source is copied, no remote access or publishing is granted.",
                        "You can remove this authorization at any time.", expires]
            return ["Authorize the project folder StyNpilot-Projects/%s for assistant work." % name,
                    "Assistants may read and edit files in that folder, and run a short fixed list of approved commands there "
                    "(tests, builds, git status/diff/log) inside the sandbox as the locked-down account: no network, no view of "
                    "your other files, passwords or StyNpilot's own data. The folder is created if it does not exist.",
                    "You can remove this authorization at any time.", expires]
        return ["Remove the authorization for StyNpilot-Projects/%s." % name,
                "Assistants will no longer be able to edit or run commands there. Your files are not deleted.", expires]
    if payload.get("kind") == "rollback":
        return ["Roll back %s (install %s)." % (payload.get("software"), str(payload.get("rollback_id"))[:12]),
                "Packages that install added are removed (their settings files are kept); packages it "
                "upgraded go back to their saved earlier versions. Application data and other changes are not restored.",
                "Expires %s UTC." % str(payload.get("expires_at")).replace("T", " ").rstrip("Z")]
    from .. import catalog
    software = payload.get("software")
    generic = str(payload.get("software", "")).startswith("apt-")
    asked = {n for step in payload.get("steps", []) for n in step.get("requested", [])}
    lines = ["Install %s on device ending ...%s." % (catalog.describe(software, sorted(asked)), str(payload.get("device"))[-4:])]
    if not generic:
        lines.append(catalog.entry(software)["note"])
    if payload.get("purpose"):
        lines.append("Reason provided by the requesting assistant. " + payload["purpose"])
    for step in payload.get("steps", []):
        for package in step.get("packages", []):
            role = ""
            if generic:
                role = "asked for by the assistant" if package["name"] in asked else "needed by it"
            lines.append("Package %s, exact version %s, from the Ubuntu archive%s." % (
                package["name"], package["version"], " (%s)" % role if role else ""))
    if generic:
        lines.append("The assistant chose these package names; StyNpilot checked them against the signed Ubuntu archive "
                     "and refuses kernels, boot, login, firewall and other core packages. Package install scripts run as "
                     "root: a signed source shows where a package came from, not that it is harmless.")
    lines.append("Backup limits: this saves the packages it changes and their tracked settings files so they can be "
                 "rolled back. It is not a full system snapshot: application data and other changes are not restored.")
    lines.append("Expires %s UTC." % str(payload.get("expires_at")).replace("T", " ").rstrip("Z"))
    return lines


class ProofVerifier:
    def __init__(self, *, issuer, approval_client_id, jwks, clock=time.time, jwks_loader=None, refresh_cooldown=30.0,
                 monotonic=time.monotonic):
        """``jwks_loader``: optional callable returning the issuer's CURRENT JWKS (fetched from the pinned issuer
        origin). It is consulted only when a token names a key ID we don't have (a provider key rotation), at
        most once per ``refresh_cooldown`` seconds, and the new set goes through the same strict key checks.
        A failed refresh keeps the old keys. Issuer, audience, RS256 only and owner checks never change."""
        from ..server.tokens import _load_keys        # same strict JWKS rules as the endpoint
        if not isinstance(issuer, str) or not issuer.startswith("https://"):
            raise ValueError("HTTPS issuer required")
        if type(approval_client_id) is not str or not approval_client_id:
            raise ValueError("Approval app client ID required")
        self.issuer, self.client_id, self.clock = issuer, approval_client_id, clock
        self._load_keys, self._loader, self._monotonic = _load_keys, jwks_loader, monotonic
        self._cooldown, self._last_refresh, self._lock = float(refresh_cooldown), None, threading.Lock()
        self.keys = _load_keys(jwks)

    def _key_for(self, kid):
        key = self.keys.get(kid)
        if key is not None or self._loader is None or type(kid) is not str:
            return key
        with self._lock:
            now = self._monotonic()
            if self._last_refresh is None or now - self._last_refresh >= self._cooldown:
                self._last_refresh = now
                try:
                    self.keys = self._load_keys(self._loader())      # replaced whole, or not at all
                except Exception:
                    pass
            return self.keys.get(kid)

    def verify(self, id_token, *, expected_nonce, owner):
        """Return the proof fingerprint if this token carries exactly ``expected_nonce`` for the owner."""
        if type(id_token) is not str or not 20 <= len(id_token) <= MAX_TOKEN_BYTES:
            raise ProofDenied("proof_missing")
        try:
            header = jwt.get_unverified_header(id_token)
            if header.get("alg") != "RS256" or "jku" in header or "x5u" in header:
                raise ProofDenied("proof_invalid")
            key = self._key_for(header.get("kid"))
            if key is None:
                raise ProofDenied("proof_invalid")
            claims = jwt.decode(id_token, key=key, algorithms=["RS256"], issuer=self.issuer,
                                audience=self.client_id, leeway=5,
                                options={"require": ["iss", "aud", "exp", "iat", "sub", "nonce", "auth_time"]})
        except ProofDenied:
            raise
        except (jwt.PyJWTError, TypeError, ValueError):
            raise ProofDenied("proof_invalid") from None
        if not hmac.compare_digest(str(claims.get("nonce")), expected_nonce):
            raise ProofDenied("proof_is_for_a_different_decision")
        auth_time = claims.get("auth_time")
        if type(auth_time) is not int or not 0 <= self.clock() - auth_time <= MAX_AUTH_AGE:
            raise ProofDenied("owner_sign_in_not_recent")
        try:
            who = account_id(verified_issuer=self.issuer, verified_subject=claims["sub"])
        except ValueError:
            raise ProofDenied("proof_invalid") from None
        if not hmac.compare_digest(who, owner):
            raise ProofDenied("proof_is_not_from_the_owner")
        return proof_fingerprint(id_token)
