"""Dev45: one read-only capability and readiness inventory for MCP clients.

Each row keeps five facts separate, so a client can tell "this build cannot do it" from "the owner has not
granted it yet" from "granted but not ready right now":

- ``supported``  this build has a delegated path for the capability
- ``installed``  its prerequisites are present on this computer (None: not determinable from here)
- ``authorized`` the calling client holds the grant, enrollment or workspace it needs (None: no grant needed)
- ``ready``      it can be used right now
- ``blocked``    a stable machine code, with ``next`` a safe next step (an operation name or the owner's path)

Probes are fixed installer/owner-service reads. A probe failure is reported as that row's ``probe_error`` code
and never fails the inventory. Nothing here changes state, and nothing returned contains raw command output,
paths outside fixed names, or credentials.
"""
from __future__ import annotations

import re
import time

_CODE = re.compile(r"[a-z][a-z0-9_]{0,63}\Z")

# Capabilities the handoff names that this build deliberately does NOT delegate. Reported honestly instead of
# being silently absent. ``next`` is the owner-controlled path that exists today.
NOT_IN_BUILD = (
    ("system_service_changes", "Start/stop/startup changes to system (root) services",
     "Not delegated: read-only services.discover-system and services.system-status are available"),
    ("desktop_applications", "Desktop application launch/close in the owner session",
     "Not delegated: needs owner-session consent and lock-state checks first; discovery is available"),
    ("gui_interaction", "Screen capture and input in the owner session",
     "Not delegated: no hidden capture or input is permitted"),
    ("flatpak", "Flatpak applications", "Use signed Ubuntu packages (software.*) or publisher artifacts"),
    ("containers", "Rootless containers and Compose", "Not delegated: no container socket is exposed"),
    ("virtual_machines", "General virtual machines", "Only the fixed disposable KVM lab (dev-lab.*) is available"),
    ("hardware_controls", "RGB/radiator lighting, fan curves, Bluetooth pairing, audio/display changes",
     "Not delegated: read-only hardware.inventory reports sensors, fans, USB, radios, audio, displays and tools"),
    ("power_changes", "Planned restart/shutdown, Wake-on-LAN, firmware power-loss",
     "Not delegated in this build (Dev46: durable admission fence); power.status reads a scheduled change"),
)


def _code(value, default):
    return value if type(value) is str and _CODE.fullmatch(value) else default


def _row(capability, title, *, supported=True, installed=None, authorized=None, ready=False, blocked=None,
         next_step=None, operations=(), **facts):
    row = {"capability": capability, "title": title, "supported": supported, "installed": installed,
           "authorized": authorized, "ready": bool(ready and supported), "blocked": None if ready else blocked,
           "next": None if ready else next_step, "operations": list(operations)}
    row.update({k: v for k, v in facts.items() if v is not None})
    return row


def _probe(fn):
    try:
        value = fn()
    except Exception as error:                        # noqa: BLE001 - one probe must not hide the others
        return None, _code(getattr(error, "code", None), "probe_unavailable")
    return (value if type(value) is dict else None), (None if type(value) is dict else "probe_invalid")


def build(probes, *, clock=time.time):
    """``probes``: name -> zero-argument callable. Missing names are reported as unavailable."""
    def get(name):
        fn = probes.get(name)
        return _probe(fn) if fn is not None else (None, "probe_unavailable")

    rows = []
    runner, runner_err = get("runner")
    if runner is None:
        rows.append(_row("runner", "Confined project jobs", blocked=runner_err, next_step="runner.status",
                         probe_error=runner_err, operations=("job.run", "job.status", "job.output", "job.cancel")))
        enabled = gate = False
        workspaces = []
    else:
        enabled, gate = runner.get("enabled") is True, runner.get("gate_open") is True
        workspaces = [w for w in runner.get("workspaces") or [] if type(w) is str]
        if not enabled:
            blocked, step = "runner_not_set_up", "commander_request_runner_setup (owner passkey)"
        elif not workspaces:
            blocked, step = "no_workspace_authorized", "commander_request_workspace_authorization (owner passkey)"
        elif not gate:
            blocked, step = "runner_selftest_required", "runner_selftest"
        else:
            blocked, step = None, None
        rows.append(_row("runner", "Confined project jobs", installed=enabled, authorized=bool(workspaces),
                         ready=enabled and gate and bool(workspaces), blocked=blocked, next_step=step,
                         workspaces=len(workspaces),
                         operations=("job.run", "job.status", "job.output", "job.cancel", "job.list")))

    automation, automation_err = get("automation")
    paused = automation.get("paused") is True if automation else None
    rows.append(_row("automation", "Delegated automation switch", installed=True, authorized=None,
                     ready=paused is False, blocked="delegated_automation_paused" if paused else automation_err,
                     next_step="automation.request-pause mode=resume (owner passkey)" if paused else "automation.status",
                     paused=paused, operations=("automation.status", "automation.request-pause")))

    pilot = "local-ai-pilot" in workspaces
    ai, ai_err = get("local_ai")
    claim, claim_err = get("local_ai_claim")
    reserved = claim.get("reserved") if claim else None
    if ai is None:
        rows.append(_row("local_ai_inference", "Local text inference (Ollama)", installed=None, authorized=pilot,
                         blocked=ai_err, next_step="local-ai.readiness", probe_error=ai_err,
                         operations=("local-ai.submit", "local-ai.status", "local-ai.cancel")))
    else:
        contained = ai.get("resource_checks_passed") is True
        pinned = ai.get("model_pin_verified") is True
        runtime, _ = get("local_ai_runtime")
        unit = (runtime or {}).get("unit") or {}
        stopped = runtime is not None and unit.get("active") not in ("active", "activating", "reloading")
        if not pilot:
            blocked, step = "pilot_workspace_not_authorized", "commander_request_workspace_authorization local-ai-pilot"
        elif not gate:
            blocked, step = "runner_gate_closed", "runner_selftest"
        elif stopped and runtime.get("approved") is not True:
            blocked, step = "local_ai_service_stopped", "local-ai.request-runtime mode=grant (owner passkey, once)"
        elif runtime is not None and runtime.get("approved") and runtime.get("runtime_intact") is False:
            blocked, step = "local_ai_runtime_bytes_changed", "local-ai.request-runtime mode=grant (owner passkey)"
        elif stopped:
            blocked, step = "local_ai_service_stopped", "local-ai.runtime-start"
        elif runtime is not None and runtime.get("running_is_approved_runtime") is False:
            blocked, step = "local_ai_unmanaged_instance_running", "local-ai.runtime-status (stop the other Ollama first)"
        elif not contained:
            blocked, step = "local_ai_containment_required", "local-ai.request-containment (owner passkey)"
        elif not pinned:
            blocked, step = "local_ai_model_pin_mismatch", "local-ai.readiness"
        elif reserved is True:
            blocked, step = "local_ai_reservation_retained", "local-ai.settlement-status then local-ai.settlement-verify"
        elif reserved is None:
            blocked, step = claim_err or "local_ai_reservation_unknown", "local-ai.settlement-status"
        else:
            blocked, step = None, None
        rows.append(_row("local_ai_inference", "Local text inference (Ollama)", installed=pinned, authorized=pilot,
                         ready=blocked is None and paused is False, blocked=blocked or (
                             "delegated_automation_paused" if paused else None),
                         next_step=step or "automation.request-pause mode=resume (owner passkey)",
                         reserved=reserved, resource_checks_passed=contained, model_pin_verified=pinned,
                         runtime_approved=runtime.get("approved") if runtime else None,
                         operations=("local-ai.submit", "local-ai.status", "local-ai.cancel",
                                     "local-ai.settlement-status", "local-ai.settlement-verify",
                                     "local-ai.runtime-status", "local-ai.runtime-start", "local-ai.request-runtime")))

    lab, lab_err = get("dev_lab_guest")
    lab_ready = lab.get("launch_ready") is True if lab else False
    checks = lab.get("checks") if lab and type(lab.get("checks")) is dict else {}
    missing = sorted(k for k, v in checks.items() if v is not True and type(k) is str and _CODE.fullmatch(k))
    if lab_ready and reserved is True:
        lab_blocked, lab_step = "managed_activity_busy", "local-ai.settlement-verify"
    elif lab_ready:
        lab_blocked, lab_step = None, None
    else:
        lab_blocked = lab_err or (("lab_check_failed_" + missing[0])[:64] if missing else "lab_not_ready")
        lab_step = "dev-lab.status, then dev-lab.guest-prepare"
    rows.append(_row("kvm_lab", "Disposable offline KVM guest lab",
                     installed=(checks.get("tools_installed") is True) if "tools_installed" in checks else None,
                     authorized=None, authorization_note="lab enrollment is checked per client by dev-lab.start",
                     ready=lab_blocked is None, blocked=lab_blocked, next_step=lab_step, missing_checks=missing or None,
                     operations=("dev-lab.status", "dev-lab.guest-prepare", "dev-lab.start")))

    soft, soft_err = get("software_profile")
    active = soft.get("active") is True if soft else None
    rows.append(_row("ubuntu_packages", "Signed Ubuntu package installs", installed=True, authorized=active,
                     ready=active is True and paused is False,
                     blocked=soft_err or ("software_profile_suspended" if soft and soft.get("suspended") else
                                          "software_profile_not_granted" if not active else "delegated_automation_paused"),
                     next_step="software.request-profile mode=grant (owner passkey)",
                     operations=("software.install-routine", "software.profile-status", "software.request-profile")))

    services, services_err = get("service_profile")
    grant = services.get("grant") if services else None
    granted = bool(type(grant) is dict and type(grant.get("expires")) in (int, float) and grant["expires"] > clock()
                   and not services.get("suspended"))
    rows.append(_row("user_services", "User systemd services (start/stop/startup/limits)", installed=True,
                     authorized=granted if services else None, ready=granted and paused is False,
                     blocked=services_err or ("service_profile_suspended" if services and services.get("suspended") else
                                              "service_profile_not_granted" if not granted else "delegated_automation_paused"),
                     next_step="services.discover, then services.request-profile (owner passkey)",
                     units=len(grant["targets"]) if granted and type(grant.get("targets")) is list else None,
                     operations=("services.discover", "services.status", "services.change",
                                 "services.request-profile", "services.profile-status")))

    services_probe, services_probe_err = get("system_services")
    rows.append(_row("system_service_inventory", "System services (read-only inventory and status)",
                     installed=True, authorized=None, ready=services_probe is not None,
                     blocked=services_probe_err, next_step="services.discover-system (check the owner-service sandbox)",
                     services=(services_probe or {}).get("summary", {}).get("loaded"),
                     operations=("services.discover-system", "services.system-status")))
    apps, apps_err = get("applications")
    rows.append(_row("application_discovery", "Installed desktop applications (read-only)",
                     installed=True, authorized=None, ready=apps is not None, blocked=apps_err,
                     next_step="software.discover-applications",
                     applications=len((apps or {}).get("applications", [])) if apps else None,
                     omitted_entries=(apps or {}).get("omitted") or None,
                     operations=("software.discover-applications",)))

    tools, tools_err = get("worker_tools")
    browser = (tools or {}).get("browser") or {}
    rows.append(_row("browser_testing", "Playwright/Chromium browser tests in a workspace",
                     installed=browser.get("installed"), authorized=bool(workspaces), ready=browser.get("verified") is True
                     and bool(workspaces) and paused is False,
                     blocked=tools_err or (browser.get("error") or ("no_workspace_authorized" if not workspaces
                                                                    else "delegated_automation_paused")),
                     next_step="browser.request-install (owner passkey)" if not browser.get("verified") else
                     "commander_request_workspace_authorization (owner passkey)",
                     operations=("browser.request-install", "browser.test", "browser.screenshot")))
    opencode = (tools or {}).get("opencode") or {}
    inference_ready = any(r["capability"] == "local_ai_inference" and r["ready"] for r in rows)
    if tools is None:
        worker_blocked, worker_step = tools_err, "capabilities.readiness"
    elif not opencode.get("verified"):
        worker_blocked, worker_step = opencode.get("error") or "opencode_not_installed", \
            "local-ai.request-opencode-install (owner passkey)"
    elif not tools.get("guest_confinement_proven"):
        worker_blocked, worker_step = "local_coding_requires_guest_confinement", \
            "dev-lab.start scenario=guest_claimed_paths for the installed build"
    elif not inference_ready:
        worker_blocked, worker_step = "local_ai_inference_not_ready", "see the local_ai_inference row"
    else:
        worker_blocked, worker_step = None, None
    rows.append(_row("coding_worker", "Local OpenCode coding worker on the local model", installed=opencode.get("installed"),
                     authorized=pilot, ready=worker_blocked is None, blocked=worker_blocked, next_step=worker_step,
                     guest_confinement_proven=(tools or {}).get("guest_confinement_proven"),
                     operations=("local-ai.code", "board.request-local-worker", "job.status", "job.output")))
    npm, npm_err = get("npm")
    rows.append(_row("npm_offline_install", "Offline npm ci from a verified dependency plan",
                     installed=(npm or {}).get("installed"), authorized=bool(workspaces),
                     ready=(npm or {}).get("installed") is True and bool(workspaces),
                     blocked=npm_err or ("npm_not_installed" if not (npm or {}).get("installed") else "no_workspace_authorized"),
                     next_step="commander_request_software_install packages=[\"npm\"] (owner passkey)"
                     if not (npm or {}).get("installed") else "commander_request_workspace_authorization",
                     operations=("deps.fetch-npm", "job.run")))
    rows.append(_row("hardware_inventory", "Sensors, fans, USB, Bluetooth, audio, displays (read-only)",
                     installed=True, authorized=None, ready=True, operations=("hardware.inventory",)))
    rows.append(_row("files_and_git", "Authorized workspace files and Git", installed=enabled,
                     authorized=bool(workspaces), ready=bool(workspaces),
                     blocked="no_workspace_authorized", next_step="commander_request_workspace_authorization (owner passkey)",
                     operations=("workspace_read", "workspace_write", "workspace_edit", "job.run")))

    for capability, title, path in NOT_IN_BUILD:
        rows.append(_row(capability, title, supported=False, installed=None, authorized=None,
                         blocked="not_delegated_in_this_build", next_step=path))

    summary = {"ready": sorted(r["capability"] for r in rows if r["ready"]),
               "blocked": sorted(r["capability"] for r in rows if r["supported"] and not r["ready"]),
               "unsupported": sorted(r["capability"] for r in rows if not r["supported"])}
    return {"version": 1, "summary": summary, "capabilities": rows,
            "note": "Read-only. 'authorized' is for the calling client; YELLOW steps need the owner's passkey."}
