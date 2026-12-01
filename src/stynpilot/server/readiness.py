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

import os
import re
import time

_CODE = re.compile(r"[a-z][a-z0-9_]{0,63}\Z")

# Capabilities the handoff names that this build deliberately does NOT delegate. Reported honestly instead of
# being silently absent. ``next`` is the owner-controlled path that exists today.
NOT_IN_BUILD = (
    ("firmware_power_settings", "BIOS/UEFI settings such as power-loss restore and firmware wake",
     "Not delegated: change them in the firmware setup; wol.operate covers the network card's wake flag"),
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
    for key, capability, title, ops in (
            ("wol_profile", "wake_on_lan", "Wake other computers; enable this computer's network-card wake flag",
             ("wol.request-profile", "wol.profile", "wol.operate")),
            ("fan_profile", "fan_and_pump_control", "Temporary, supervised fan/pump speeds (auto-restore)",
             ("fan.status", "fan.request-profile", "fan.profile", "fan.set", "fan.restore")),
            ("toolchain_profile", "language_dependencies", "Lock-file-pinned dependency fetch (npm, Python, Rust, Go)",
             ("toolchain.detect", "toolchain.request-profile", "toolchain.profile", "toolchain.fetch")),
            ("screen_profile", "gui_interaction", "See the screen and use keyboard/mouse in a visible session",
             ("screen.request-profile", "screen.profile", "screen.start-session", "screen.view", "screen.input",
              "screen.stop-session", "stynpilot_screen_view"))):
        book, book_error = get(key)
        grant = (book or {}).get("grant") or {}
        rows.append(_row(capability, title, installed=book is not None, authorized=bool(grant.get("active")),
                         ready=bool(grant.get("active")), blocked=book_error or "no_" + key.replace("_profile", "") +
                         "_grant", next_step=[o for o in ops if o.endswith("request-profile")][0] + " (owner passkey)",
                         operations=ops))
    safe, safe_error = get("safe_install_profile")
    safe_grant = (safe or {}).get("grant") or {}
    rows.append(_row("install_anything", "Assess foreign software and import exact files; other sources need native owner review",
                     installed=True, authorized=None, ready=False, blocked=safe_error or "foreign_dispatch_qualification_pending",
                     next_step="software.assess (exact-file imports supported; other sources require separate review)",
                     operations=("software.assess", "software.request-install-any", "software.installed-any",
                                 "software.uninstall-any")))
    rows.append(_row("safe_installs", "Automatic Snap installs: publisher, permissions and exact revision verification pending",
                     installed=os.access("/usr/bin/snap", os.X_OK), authorized=bool(safe_grant.get("active")),
                     ready=False, blocked="snap_revision_review_required",
                     next_step="software.assess (review before installation)",
                     operations=("software.request-safe-installs", "software.safe-installs", "software.install-safe")))
    vm, vm_error = get("vm_profile")
    vm_grant = (vm or {}).get("grant") or {}
    rows.append(_row("virtual_machines", "Your own libvirt session VMs (start/stop/snapshot, no host passthrough)",
                     installed=os.access("/usr/bin/virsh", os.X_OK), authorized=bool(vm_grant.get("active")),
                     ready=os.access("/usr/bin/virsh", os.X_OK) and bool(vm_grant.get("active")),
                     blocked=vm_error or ("vm_manager_not_installed" if not os.access("/usr/bin/virsh", os.X_OK)
                                          else "no_vm_grant"),
                     next_step="vm.request-profile (owner passkey); libvirt-clients via a software profile",
                     operations=("vm.list", "vm.request-profile", "vm.profile", "vm.operate")))
    container, container_error = get("container_profile")
    container_grant = (container or {}).get("grant") or {}
    rows.append(_row("containers", "Docker/Compose projects in authorized workspaces (validated, no host escape)",
                     installed=os.access("/usr/bin/docker", os.X_OK), authorized=bool(container_grant.get("active")),
                     ready=bool(container_grant.get("active")), blocked=container_error or "no_container_grant",
                     next_step="containers.request-profile (owner passkey)",
                     operations=("containers.engine-status", "containers.request-profile", "containers.profile",
                                 "containers.operate")))
    adapter, adapter_error = get("adapter_profile")
    adapter_grant = (adapter or {}).get("grant") or {}
    rows.append(_row("command_adapters", "Owner-approved command adapters for unfamiliar programs and devices",
                     installed=adapter is not None, authorized=bool(adapter_grant.get("active")),
                     ready=bool(adapter_grant.get("active")), blocked=adapter_error or "no_adapter_grant",
                     next_step="adapter.request-profile (owner passkey)",
                     operations=("adapter.request-profile", "adapter.list", "adapter.run")))
    flatpak, flatpak_error = get("flatpak_profile")
    flatpak_grant = (flatpak or {}).get("grant") or {}
    flatpak_tool = os.access("/usr/bin/flatpak", os.X_OK)
    rows.append(_row("flatpak", "Per-user Flathub applications (install/update/uninstall)",
                     installed=flatpak_tool, authorized=bool(flatpak_grant.get("active")),
                     ready=flatpak_tool and bool(flatpak_grant.get("active")),
                     blocked=flatpak_error or ("flatpak_not_installed" if not flatpak_tool else "no_flatpak_grant"),
                     next_step=("software.install-routine packages=[\"flatpak\"] (within a software profile)" if not flatpak_tool
                                else "flatpak.request-profile (owner passkey)"),
                     operations=("flatpak.request-profile", "flatpak.profile", "flatpak.list", "flatpak.change")))
    hardware, hardware_error = get("hardware_profile")
    hardware_grant = (hardware or {}).get("grant") or {}
    rows.append(_row("hardware_controls", "Volume/mute, Bluetooth power and paired connections, RGB colour, "
                     "built-in brightness (bounded)", installed=hardware is not None,
                     authorized=bool(hardware_grant.get("active")), ready=bool(hardware_grant.get("active")),
                     blocked=hardware_error or "no_hardware_grant",
                     next_step="hardware.request-profile (owner passkey)",
                     operations=("hardware.request-profile", "hardware.profile", "hardware.set",
                                 "hardware.inventory")))
    desktop, desktop_error = get("desktop_profile")
    desktop_grant = (desktop or {}).get("grant") or {}
    rows.append(_row("desktop_applications", "Launch/close granted desktop applications in the unlocked session",
                     installed=desktop is not None, authorized=bool(desktop_grant.get("active")),
                     ready=bool(desktop_grant.get("active")),
                     blocked=desktop_error or "no_desktop_app_grant",
                     next_step="desktop.request-profile (owner passkey)",
                     operations=("desktop.request-profile", "desktop.profile", "desktop.session-status",
                                 "desktop.launch", "desktop.close", "software.discover-applications")))
    system_profile, system_error = get("system_service_profile")
    grant = (system_profile or {}).get("grant") or {}
    rows.append(_row("system_service_changes", "Start/stop/restart/reload/enable/disable granted system services",
                     installed=system_profile is not None, authorized=bool(grant.get("active")),
                     ready=bool(grant.get("active")),
                     blocked=system_error or ("system_service_profile_suspended" if (system_profile or {}).get(
                         "suspended") else "no_system_service_grant"),
                     next_step="services.request-system-profile (owner passkey)",
                     operations=("services.request-system-profile", "services.system-profile",
                                 "services.system-change", "services.discover-system", "services.system-status")))
    power, power_error = get("power")
    pending = (power or {}).get("stynpilot")
    rows.append(_row("power_changes", "Planned restart or shutdown of this computer (owner passkey, fenced)",
                     installed=power is not None, authorized=None, ready=power is not None and pending is None,
                     blocked=power_error or ("power_change_pending" if pending else None),
                     next_step="power.status" if pending else "installer service (sudo systemctl status stynpilot-installer)",
                     operations=("power.request-change", "power.status", "power.cancel")))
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
