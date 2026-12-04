"""Dev67: hardware-aware resource plan shared by every managed workload family.

``facts()`` measures the machine now (logical CPUs usable by StyNpilot, total and available RAM, root disk headroom,
load and pressure). The tunables below derive their ``auto`` values from those facts, so a RAM or CPU upgrade changes
what StyNpilot may use without a new package or a setting change, always inside the owner-approved envelope of
``runtime_policy``.

``Ledger`` is ONE reservation book for all families (runner jobs, lab guests, local AI, containers, owner VMs). Each
admission reserves CPU and memory against the same budget (measured available memory minus the desktop reserve, and
CPUs minus the CPU reserve), so two families admitting independently can never overcommit the machine together.
Reservations are released explicitly when the workload is proven stopped; unknown facts fail closed (no admission).
"""
from __future__ import annotations

import os
import threading

from .runtime_policy import AUTO, Tunable, register

MIB = 1 << 20
FAMILIES = ("runner", "lab", "local_ai", "container", "vm")


def _meminfo():
    values = {}
    with open("/proc/meminfo", encoding="ascii") as handle:
        for line in handle:
            name, _, rest = line.partition(":")
            parts = rest.split()
            if parts and parts[0].isdigit():
                values[name] = int(parts[0]) * 1024
    return values


def facts():
    """Current measurements; a missing measurement is simply absent (callers fail closed on what they need)."""
    out = {}
    try:
        out["cpus"] = len(os.sched_getaffinity(0))
    except OSError:
        pass
    try:
        info = _meminfo()
        if "MemTotal" in info:
            out["memory_total_mb"] = info["MemTotal"] // MIB
        if "MemAvailable" in info:
            out["memory_available_mb"] = info["MemAvailable"] // MIB
    except (OSError, ValueError):
        pass
    try:
        disk = os.statvfs("/")
        out["root_free_mb"] = disk.f_bavail * disk.f_frsize // MIB
    except OSError:
        pass
    try:
        out["load1"] = os.getloadavg()[0]
    except OSError:
        pass
    try:
        from . import resource_gate
        snap = resource_gate.snapshot()
        for key in ("memory_pressure_avg10", "io_pressure_avg10"):
            if key in snap:
                out[key] = snap[key]
    except Exception:                                       # noqa: BLE001 - pressure is optional
        pass
    return out


_VENDORS = {"0x1002": "amd", "0x10de": "nvidia", "0x8086": "intel", "0x1af4": "virtio", "0x15ad": "vmware",
            "0x1234": "qemu", "0x1a03": "aspeed"}
_REAL_FS = frozenset(("ext4", "ext3", "ext2", "xfs", "btrfs", "f2fs", "vfat", "exfat", "ntfs3", "ntfs", "zfs",
                      "bcachefs", "jfs"))
_TOOLS = ("git", "python3", "node", "npm", "cargo", "go", "make", "gcc", "docker", "podman", "qemu-system-x86_64",
          "flatpak", "snap", "nvidia-smi", "rocm-smi", "vulkaninfo", "clinfo", "sensors", "smartctl", "fwupdmgr",
          "ollama", "ffmpeg", "psql", "sqlite3", "chromium", "firefox")


def _small(path, limit=256):
    try:
        with open(path, "rb") as handle:
            return handle.read(limit).decode("ascii", "replace").strip()
    except OSError:
        return None


def gpus(drm="/sys/class/drm"):
    """Vendor-neutral GPU discovery from sysfs (no CUDA, no vendor tool needed). VRAM numbers appear where the driver
    exposes them (amdgpu; others report None). Read-only and bounded."""
    found = []
    try:
        names = sorted(n for n in os.listdir(drm) if n.startswith("card") and n[4:].isdigit())[:16]
    except OSError:
        return found
    for name in names:
        dev = os.path.join(drm, name, "device")
        vendor = _small(os.path.join(dev, "vendor"))
        try:
            driver = os.path.basename(os.readlink(os.path.join(dev, "driver")))
        except OSError:
            driver = None
        entry = {"card": name, "vendor": _VENDORS.get(vendor, vendor), "driver": driver,
                 "device_id": _small(os.path.join(dev, "device"))}
        for key, file in (("vram_total_mb", "mem_info_vram_total"), ("vram_used_mb", "mem_info_vram_used")):
            raw = _small(os.path.join(dev, file))
            entry[key] = int(raw) // MIB if raw and raw.isdigit() else None
        busy = _small(os.path.join(dev, "gpu_busy_percent"))
        entry["busy_percent"] = int(busy) if busy and busy.isdigit() else None
        found.append(entry)
    return found


def filesystems(mounts="/proc/mounts"):
    """Every real filesystem (one row per device), with size and free space. Read-only and bounded."""
    rows, seen = [], set()
    try:
        with open(mounts, encoding="utf-8", errors="replace") as handle:
            lines = handle.read(1 << 20).splitlines()
    except OSError:
        return rows
    for line in lines:
        parts = line.split()
        if len(parts) < 4 or parts[2] not in _REAL_FS or parts[0] in seen or len(rows) >= 64:
            continue
        seen.add(parts[0])
        mount = parts[1].replace("\\040", " ")
        try:
            disk = os.statvfs(mount)
        except OSError:
            continue
        rows.append({"device": parts[0], "mount": mount, "type": parts[2],
                     "read_only": "ro" in parts[3].split(","),
                     "total_mb": disk.f_blocks * disk.f_frsize // MIB, "free_mb": disk.f_bavail * disk.f_frsize // MIB})
    return rows


def tools(paths=("/usr/bin", "/usr/local/bin", "/bin", "/usr/sbin")):
    """Which well-known programs are installed (presence only; nothing is run)."""
    return {name: any(os.path.isfile(os.path.join(p, name)) and os.access(os.path.join(p, name), os.X_OK)
                      for p in paths) for name in _TOOLS}


def inventory():
    """Dev67 shared capability registry: the same current picture for every assistant (no secrets, no paths beyond
    mount points)."""
    return {"facts": facts(), "gpus": gpus(), "filesystems": filesystems(), "tools": tools()}


def _need(f, *keys):
    if not isinstance(f, dict) or any(type(f.get(k)) not in (int, float) or f[k] < 0 for k in keys):
        return None
    return [f[k] for k in keys]


def _round_down(value, step):
    return int(value) // step * step


# -- auto rules: measured facts -> proposed value (clamped into the envelope by runtime_policy) ------------------------
def _runner_slots(f):
    got = _need(f, "cpus", "memory_total_mb")
    if got is None:
        return None
    cpus, total = got
    return max(1, min((cpus - 2) // 2, (total - 4096) // 2048))


def _desktop_reserve(f):
    got = _need(f, "memory_total_mb")
    if got is None:
        return None
    # Owner decision (Dec 3): a dedicated development machine, used to the full; the pressure gate (not a fixed cap)
    # backs work off when the machine gets slow. 1/16 of RAM, at least 2 GiB, keeps the system and StyNpilot alive.
    return max(2048, _round_down(got[0] // 16, 256))


def _cpu_reserve(f):
    got = _need(f, "cpus")
    return None if got is None else max(2, got[0] // 16)    # 2 of 24 threads on the Ryzen


def _guest_memory(f):
    got = _need(f, "memory_total_mb")
    return None if got is None else max(3072, _round_down(got[0] // 3, 256))


def _guest_vcpus(f):
    got = _need(f, "cpus")
    return None if got is None else max(2, min(16, got[0] // 3))


def _ai_memory(f):
    got = _need(f, "memory_total_mb")
    if got is None:
        return None
    # 9/32 of the installed RAM (MemTotal rounded up to whole 8 GiB, since firmware and graphics keep some): exactly
    # the reviewed 9 GiB on the owner's 32 GB Ryzen, scaling with upgrades. Readiness still caps it at RAM - 2 GiB.
    installed = -(-got[0] // 8192) * 8192
    return max(2048, _round_down(installed * 9 // 32, 256))


def _ai_cores(f):
    got = _need(f, "cpus")
    return None if got is None else max(2, min(16, got[0] // 6))


LOCAL_AI_TASKS = 128


def local_ai_limits(policy, f=None):
    """Dev67: the local model service's limits from policy + measured facts (replaces the fixed 7G/9G/400%)."""
    f = facts() if f is None else f
    memory = int(policy.effective("local_ai.memory_mb", f))
    cores = int(policy.effective("local_ai.cpu_cores", f))
    return {"memory_max_mb": memory, "memory_high_mb": max(1024, _round_down(memory * 7 // 9, 256)),
            "cpu_cores": cores, "tasks_max": LOCAL_AI_TASKS}


def _size(mib):
    return "%dG" % (mib // 1024) if mib % 1024 == 0 else "%dM" % mib


def local_ai_properties(limits):
    """Whole GiB are written as G, so the Ryzen's auto values (7G/9G/400%) equal the reviewed fixed LIMITS exactly."""
    return ("MemoryHigh=" + _size(limits["memory_high_mb"]), "MemoryMax=" + _size(limits["memory_max_mb"]),
            "MemorySwapMax=0", "CPUQuota=%d%%" % (limits["cpu_cores"] * 100), "TasksMax=%d" % limits["tasks_max"])


def local_ai_ceilings(f=None):
    """Readiness/launch ceilings in bytes and cores: never more than the machine minus 2 GiB (memory) or its CPUs.
    Unknown facts fall back to the reviewed fixed ceilings (9G/4 cores), never to something larger."""
    f = facts() if f is None else f
    got = _need(f, "memory_total_mb", "cpus")
    if got is None or got[0] <= 4096 or got[1] < 1:
        return {"memory": 9216 * MIB, "high": 7168 * MIB, "cpu": 4, "tasks": LOCAL_AI_TASKS}
    total, cpus = got
    memory = min(65536, total - 2048)
    # At most half the CPUs (at least the reviewed 4) so the model can never take the whole machine.
    return {"memory": memory * MIB, "high": memory * MIB, "cpu": min(32, max(4, cpus // 2)), "tasks": LOCAL_AI_TASKS}


for _tunable in (
    Tunable("resources.desktop_reserve_mb", "int", AUTO, "MiB", (2048, 1 << 20), (2048, 65536),
            category="resources", auto=_desktop_reserve, fallback=4096,
            doc="Memory always left for the owner's desktop; no family may reserve into it."),
    Tunable("resources.cpu_reserve_cores", "int", AUTO, "cores", (1, 256), (2, 16), category="resources",
            auto=_cpu_reserve, fallback=2, doc="Logical CPUs never reserved by managed workloads."),
    Tunable("resources.cpu_weight", "int", 25, "weight", (1, 100), (5, 40), category="resources",
            doc="CPU share of assistant jobs and lab runs against everything else (systemd normal is 100)."),
    Tunable("resources.io_weight", "int", 25, "weight", (1, 100), (5, 40), category="resources",
            doc="Disk share of assistant jobs and lab runs against everything else (systemd normal is 100)."),
    Tunable("resources.min_disk_free_mb", "int", 6144, "MiB", (2048, 1 << 24), (4096, 1 << 20),
            category="resources", doc="Root disk headroom below which no new workload is admitted."),
    Tunable("runner.max_slots", "int", AUTO, "jobs", (1, 32), (1, 12), category="runner", auto=_runner_slots,
            fallback=2, doc="Concurrent confined jobs (also bounded by the provisioned run accounts)."),
    Tunable("runner.provisioned_slots", "int", 6, "accounts", (2, 16), (2, 12), category="runner",
            applies="next_start", doc="Locked-down job accounts the runner keeps (raise to allow more parallel jobs)."),
    Tunable("runner.max_job_cores", "int", 4, "cores", (1, 32), (1, 12), category="runner",
            doc="Most CPU one heavy job may get (still only from spare capacity; light jobs get at most 2)."),
    Tunable("runner.cores_per_job", "int", 2, "cores", (1, 16), (1, 4), category="runner",
            doc="CPU budget counted per job for admission."),
    Tunable("runner.time_scale_percent", "int", 100, "%", (25, 1000), (50, 400), category="runner",
            applies="next_admission", doc="Scales every ordinary recipe's time limit (100 = the reviewed per-recipe limits)."),
    Tunable("runner.memory_scale_percent", "int", 100, "%", (50, 800), (100, 400), category="runner",
            applies="next_admission", doc="Scales every ordinary recipe's memory limit; bookings in the ledger follow."),
    Tunable("lab.guest_memory_mb", "int", AUTO, "MiB", (2048, 1 << 20), (3072, 16384), category="lab",
            auto=_guest_memory, fallback=3072, applies="next_start",
            doc="Disposable guest RAM for scenarios that need more than the base 3 GiB."),
    Tunable("lab.guest_vcpus", "int", AUTO, "vCPUs", (1, 64), (2, 8), category="lab", auto=_guest_vcpus,
            fallback=2, applies="next_start", doc="Disposable guest vCPUs for sized scenarios."),
    Tunable("lab.guest_disk_gb", "int", 16, "GiB", (8, 1024), (16, 256), category="lab", applies="next_start",
            doc="Dev68: disk size of a sized disposable guest's throwaway overlay (also its host disk booking)."),
    Tunable("lab.guest_seconds", "int", 1800, "s", (600, 14400), (900, 7200), category="lab", applies="next_start",
            doc="Time limit of a disposable guest run (the short baseline lab check keeps its fixed 11 minutes)."),
    Tunable("local_ai.memory_mb", "int", AUTO, "MiB", (1024, 1 << 20), (2048, 16384), category="local_ai",
            auto=_ai_memory, fallback=9216, applies="next_start",
            doc="MemoryMax of the local model service (MemoryHigh is 7/9 of it); also its ledger reservation."),
    Tunable("local_ai.cpu_cores", "int", AUTO, "cores", (1, 64), (1, 8), category="local_ai", auto=_ai_cores,
            fallback=4, applies="next_start", doc="CPU quota of the local model service, in whole cores."),
    Tunable("pressure.memory_pause_avg10", "float", 20.0, "% stall", (1.0, 90.0), (5.0, 50.0), category="pressure",
            doc="Refuse new work above this memory pressure (resume below the resume threshold)."),
    Tunable("pressure.memory_resume_avg10", "float", 10.0, "% stall", (0.0, 90.0), (1.0, 40.0), category="pressure"),
    Tunable("pressure.io_pause_avg10", "float", 25.0, "% stall", (1.0, 90.0), (5.0, 60.0), category="pressure"),
    Tunable("pressure.io_resume_avg10", "float", 10.0, "% stall", (0.0, 90.0), (1.0, 50.0), category="pressure"),
    Tunable("pressure.temperature_pause_c", "float", 90.0, "C", (60.0, 105.0), (75.0, 95.0), category="pressure",
            doc="Hold NEW assistant work while the hottest CPU/GPU sensor is above this (resume below the resume point)."),
    Tunable("pressure.temperature_resume_c", "float", 80.0, "C", (40.0, 100.0), (60.0, 90.0), category="pressure"),
    Tunable("telemetry.interval_seconds", "float", 5.0, "s", (1.0, 300.0), (2.0, 60.0), category="telemetry"),
    Tunable("telemetry.startup_interval_seconds", "float", 0.5, "s", (0.1, 10.0), (0.2, 5.0), category="telemetry"),
    Tunable("accounting.journal_wait_seconds", "float", 0.6, "s", (0.1, 10.0), (0.2, 3.0), category="telemetry"),
    # The owner's rule: retries stop within five minutes in total. That ceiling is a hard invariant.
    Tunable("connection.retry_total_seconds", "int", 300, "s", (10, 300), (30, 300), category="connection"),
    Tunable("workspace.lease_seconds", "int", 1800, "s", (300, 86400), (600, 14400), category="workspace",
            doc="How long a workspace claim lasts without renewal before another project member may take it over."),
    Tunable("workspace.idle_seconds", "int", 300, "s", (60, 86400), (120, 3600), category="workspace",
            doc="Dev68: a holder idle this long (no use, no job running) may be taken over by another project member."),
    Tunable("board.lease_seconds", "int", 600, "s", (120, 7200), (300, 3600), category="assistants",
            doc="Task lease length; a lapsed lease only pauses a cloud assistant's task."),
    # Dev68 SMOKE: an assistant runs ONE task at a time; this bounds its queued backlog (never execution).
    Tunable("board.max_open_per_assistant", "int", 50, "tasks", (1, 1000), (5, 200), category="assistants",
            doc="Most open (queued + running) board tasks per assistant; the owner-enrolled cap is a floor."),
    Tunable("queue.max_pending", "int", 32, "jobs", (1, 4096), (16, 512), category="queue",
            doc="Most jobs waiting in the job queue for free resources (all assistants together)."),
    Tunable("queue.max_per_client", "int", 8, "jobs", (1, 1024), (4, 128), category="queue",
            doc="Most queued jobs per assistant."),
):
    register(_tunable)


class LedgerError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


class Ledger:
    """One in-memory reservation book for all families, held by the owner-side service."""

    def __init__(self, policy, *, measure=facts):
        self.policy, self.measure, self._lock = policy, measure, threading.Lock()
        self._held = {}
        self._probe, self._probed, self._probe_lock = None, False, threading.Lock()

    def set_probe(self, probe):
        """Review 18c5208: a startup reconciliation (the installer registers one that books a surviving local AI
        service). It must succeed once before ANY admission; until it does, every admission is refused."""
        with self._probe_lock:
            self._probe, self._probed = probe, False

    def _reconciled(self):
        if self._probe is None or self._probed:
            return
        with self._probe_lock:
            if self._probed or self._probe is None:
                return
            try:
                ok = self._probe()
            except Exception:                               # noqa: BLE001 - doubt refuses admission
                ok = False
            if ok is not True:
                raise LedgerError("local_ai_state_unverified")
            self._probed = True

    def budget(self, f=None):
        f = self.measure() if f is None else f
        got = _need(f, "cpus", "memory_total_mb")
        if got is None:
            raise LedgerError("host_resources_unreadable")
        cpus, total = got
        reserve = self.policy.effective("resources.desktop_reserve_mb", f)
        cpu_reserve = self.policy.effective("resources.cpu_reserve_cores", f)
        # Capacity accounting against TOTAL memory (reservations are limits, not current use), so live usage is never
        # counted twice; each family still checks currently available memory before it starts anything.
        return {"memory_mb": max(0, total - reserve), "cpus": max(0, cpus - cpu_reserve), "facts": f}

    def reserve(self, family, owner_id, *, cpus, memory_mb, disk_mb=0, f=None):
        if family not in FAMILIES or type(owner_id) is not str or not owner_id:
            raise LedgerError("bad_reservation")
        if (type(cpus) is not int or type(memory_mb) is not int or type(disk_mb) is not int or cpus < 1
                or memory_mb < 1 or disk_mb < 0):
            raise LedgerError("bad_reservation")
        self._reconciled()                                   # survivors are counted before anything new is admitted
        with self._lock:
            if (family, owner_id) in self._held:
                raise LedgerError("already_reserved")
            budget = self.budget(f)
            f = budget["facts"]
            floor = self.policy.effective("resources.min_disk_free_mb", f)
            if _need(f, "root_free_mb") and f["root_free_mb"] < floor:
                raise LedgerError("host_disk_low")
            held_cpu = sum(r["cpus"] for r in self._held.values())
            held_mem = sum(r["memory_mb"] for r in self._held.values())
            held_disk = sum(r.get("disk_mb", 0) for r in self._held.values())
            if held_cpu + cpus > budget["cpus"]:
                raise LedgerError("host_cpu_budget_full")
            if held_mem + memory_mb > budget["memory_mb"]:
                raise LedgerError("host_memory_budget_full")
            # Dev67: disk is a third dimension. Bookings are the most a workload may still write; together they must
            # leave the policy's minimum free space on the root filesystem (counted conservatively against free now).
            if disk_mb and (not _need(f, "root_free_mb") or held_disk + disk_mb > f["root_free_mb"] - floor):
                raise LedgerError("host_disk_budget_full")
            self._held[(family, owner_id)] = {"family": family, "id": owner_id, "cpus": cpus, "memory_mb": memory_mb,
                                              "disk_mb": disk_mb}
            return dict(self._held[(family, owner_id)])

    def adopt(self, family, owner_id, *, cpus, memory_mb, disk_mb=0):
        """Count a workload that is ALREADY running (found after a restart) without a budget check: it uses the machine
        whether or not it fits, so new admissions must see it. Idempotent; released like any reservation."""
        if family not in FAMILIES or type(owner_id) is not str or not owner_id:
            raise LedgerError("bad_reservation")
        if (type(cpus) is not int or type(memory_mb) is not int or type(disk_mb) is not int or cpus < 1
                or memory_mb < 1 or disk_mb < 0):
            raise LedgerError("bad_reservation")
        with self._lock:
            self._held.setdefault((family, owner_id), {"family": family, "id": owner_id, "cpus": cpus,
                                                       "memory_mb": memory_mb, "disk_mb": disk_mb, "adopted": True})
            return dict(self._held[(family, owner_id)])

    def holds(self, family, owner_id):
        with self._lock:
            return (family, owner_id) in self._held

    def release(self, family, owner_id):
        """Call only once the workload is proven stopped."""
        with self._lock:
            return self._held.pop((family, owner_id), None) is not None

    def view(self):
        with self._lock:
            held = [dict(r) for r in self._held.values()]
        try:
            budget = self.budget()
            budget.pop("facts", None)
        except LedgerError as error:
            budget = {"error": error.code}
        return {"budget": budget, "reservations": held,
                "by_family": {fam: sum(1 for r in held if r["family"] == fam) for fam in FAMILIES}}


_LEDGERS = {}
_LEDGERS_LOCK = threading.Lock()


def ledger_for(policy_path):
    """The ONE ledger of this process for a policy file: the installer's runner and lab share it, so their admissions
    are counted together."""
    from .runtime_policy import PolicyStore
    key = str(policy_path)
    with _LEDGERS_LOCK:
        if key not in _LEDGERS:
            _LEDGERS[key] = Ledger(PolicyStore(policy_path))
        return _LEDGERS[key]


class GuestTooSmall(LedgerError):
    """Dev68: the host cannot currently give a guest even its scenario minimum (a precise, retryable refusal)."""


def lab_guest_profile(policy, f=None, minimum=None):
    """Sizing for a resource-sized disposable guest scenario, from policy and current facts. The host must have the
    guest's memory plus the desktop reserve available; the enclosing unit caps memory at guest + 1 GiB of QEMU overhead
    and CPU at the guest's vCPUs.

    Dev68: ``minimum`` = (vcpus, memory_mb) the scenario's workload needs. The wanted (policy) size shrinks to what the
    machine can give right now (available memory minus the desktop reserve and QEMU overhead; CPUs minus the CPU
    reserve) but never below that minimum: below it the start is refused with a precise code instead of booting a
    guest that is bound to fail its own admission checks. Without ``minimum`` the Dev67 behaviour is unchanged."""
    f = facts() if f is None else f
    memory = policy.effective("lab.guest_memory_mb", f)
    vcpus = policy.effective("lab.guest_vcpus", f)
    reserve = policy.effective("resources.desktop_reserve_mb", f)
    cpus = f.get("cpus")
    if type(cpus) is int:
        vcpus = max(1, min(vcpus, cpus - policy.effective("resources.cpu_reserve_cores", f)))
    disk_gb = 16
    if minimum is not None:
        min_vcpus, min_memory = minimum
        available = f.get("memory_available_mb")
        # Unknown availability: no shrinking here; the caller's own available-memory check (host_min_available_mb)
        # still refuses a start that does not fit.
        if type(available) is int:
            memory = min(memory, _round_down(available - reserve - 1024, 256))
        if vcpus < min_vcpus:
            raise GuestTooSmall("lab_guest_host_cpus_below_scenario_minimum")
        if memory < min_memory:
            raise GuestTooSmall("lab_guest_host_memory_below_scenario_minimum")
        try:
            disk_gb = int(policy.effective("lab.guest_disk_gb", f))
        except Exception:                                   # noqa: BLE001 - the reviewed 16 GiB
            disk_gb = 16
    out = {"memory_mb": memory, "vcpus": vcpus, "unit_memory_max_mb": memory + 1024,
           "cpu_quota_percent": 100 * vcpus,
           "host_min_available_mb": memory + 1024 + reserve}
    if disk_gb != 16:
        out["disk_gb"] = disk_gb
    return out
