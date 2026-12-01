"""Dev46: reusable command adapters for applications and devices StyNpilot has no built-in support for.

An adapter is a small, declarative definition of ONE fixed program invocation with typed parameter slots:

    {"name": "openrgb-profile", "scope": "owner", "executable": "/usr/bin/openrgb",
     "args": ["--noautoconnect", "--profile", "{profile}"],
     "params": {"profile": {"pattern": "[A-Za-z0-9_-]{1,40}"}}, "timeout": 60}

* ``executable`` is an absolute path in a system program directory, never a shell, interpreter, package manager,
  ``env``, ``sudo`` or similar command runner (``RUNNERS``), so arguments can never become code.
* ``args`` are literal strings or whole-argument slots ``{name}``, or ``prefix{name}`` (e.g. ``--level={level}``).
  No shell is involved: every slot is exactly one argv element.
* ``params`` declare each slot: ``pattern`` (full match, ≤256 characters, never starting with ``-`` unless the pattern
  itself allows it), ``int`` range ``[min, max]``, or ``enum`` list.
* ``scope`` is ``owner`` (runs as the owner in a transient user unit) or ``root`` (runs from the installer; only
  root-owned, non-writable programs in /usr/bin, /usr/sbin, /bin, /sbin).

The owner approves definitions with a passkey (``adapter.request-profile``). The grant pins the SHA-256 of the
canonical definition TOGETHER with the program file's SHA-256, so a changed definition or an updated/replaced program
stops the adapter until it is approved again. Output is bounded, secret-redacted text plus the exit code.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import subprocess

NAME = re.compile(r"[a-z][a-z0-9-]{1,47}\Z")
SLOT = re.compile(r"\{([a-z][a-z0-9_]{0,31})\}")
OWNER_DIRS = ("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/local/bin/", "/opt/")
ROOT_DIRS = ("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/")
RUNNERS = re.compile(r"(?:ba|da|fi|z|tc|c|k|ksh|mksh|yash|ash)?sh|env|nohup|setsid|xargs|find|awk|gawk|mawk|sed|perl.*|"
                     r"python[0-9.]*|ruby.*|php.*|lua.*|node(js)?|deno|bun|tclsh.*|wish.*|expect|osascript|busybox|"
                     r"sudo|su|pkexec|doas|runuser|chroot|nsenter|unshare|systemd-run|systemctl|machinectl|flatpak|"
                     r"snap|docker|podman|apt.*|dpkg.*|pip.*|npm|npx|yarn|pnpm|cargo|go|make|gmake|cmake|ninja|git|"
                     r"ssh|scp|sftp|rsync|curl|wget|nc|ncat|socat|telnet|ftp|dd|tee|cp|mv|rm|ln|chmod|chown|install|"
                     r"mount|umount|crontab|at|batch|watch|timeout|strace|gdb|ld\.so|ld-linux.*|vim?|nano|emacs|less|more",
                     re.I)
MAX_ARGS = 32
MAX_OUTPUT = 65536
MAX_TIMEOUT = 600


class AdapterError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _require(ok, code="adapter_definition_invalid"):
    if not ok:
        raise AdapterError(code)


def check_definition(definition):
    """Return the canonical definition or raise. Pure: reads no files."""
    _require(type(definition) is dict and set(definition) <= {"name", "scope", "executable", "args", "params",
                                                              "timeout", "description"}
             and {"name", "scope", "executable", "args"} <= set(definition))
    name, scope, exe = definition["name"], definition["scope"], definition["executable"]
    _require(type(name) is str and bool(NAME.fullmatch(name)) and scope in ("owner", "root"))
    # Privileged adapters are admitted only by a fixed semantic contract below.
    _require(type(exe) is str and exe.startswith("/") and ".." not in exe.split("/") and len(exe) <= 200
             and exe.startswith(ROOT_DIRS if scope == "root" else OWNER_DIRS), "adapter_executable_not_allowed")
    _require(not RUNNERS.fullmatch(os.path.basename(exe)), "adapter_executable_is_a_command_runner")
    params = definition.get("params", {})
    _require(type(params) is dict and len(params) <= 12)
    clean = {}
    for key, spec in params.items():
        _require(type(key) is str and re.fullmatch(r"[a-z][a-z0-9_]{0,31}", key) is not None and type(spec) is dict
                 and len(spec) == 1)
        kind, value = next(iter(spec.items()))
        if kind == "pattern":
            _require(type(value) is str and 0 < len(value) <= 200)
            try:
                re.compile(value)
            except re.error:
                raise AdapterError("adapter_definition_invalid") from None
        elif kind == "int":
            _require(type(value) is list and len(value) == 2 and all(type(v) is int for v in value)
                     and value[0] <= value[1])
        elif kind == "enum":
            _require(type(value) is list and 1 <= len(value) <= 32
                     and all(type(v) is str and 0 < len(v) <= 64 and not v.startswith("-") for v in value))
        else:
            raise AdapterError("adapter_definition_invalid")
        clean[key] = {kind: value}
    args = definition["args"]
    _require(type(args) is list and len(args) <= MAX_ARGS and all(type(a) is str and len(a) <= 256 for a in args))
    used = set()
    for arg in args:
        slots = SLOT.findall(arg)
        _require(len(slots) <= 1 and "\x00" not in arg)
        if slots:
            _require(arg.endswith("{%s}" % slots[0]) and slots[0] in clean, "adapter_slot_undeclared")
            used.add(slots[0])
    _require(used == set(clean), "adapter_param_unused")
    timeout = definition.get("timeout", 60)
    _require(type(timeout) is int and 1 <= timeout <= MAX_TIMEOUT)
    description = definition.get("description", "")
    _require(type(description) is str and len(description) <= 200 and "\n" not in description)
    canonical = {"name": name, "scope": scope, "executable": exe, "args": list(args), "params": clean, "timeout": timeout,
                 "description": description}
    if scope == "root":
        _require(_typed_root(canonical), "adapter_root_requires_typed_operation")
    return canonical

def _typed_root(definition):
    """Small semantic allowlist: exact program, fixed flags, bounded validated inputs.
    A grant cannot turn a diagnostic into a write operation, arbitrary path read or interpreter."""
    exe, args, params = definition["executable"], definition["args"], definition["params"]
    if definition["timeout"] > 60:
        return False
    if exe == "/usr/sbin/smartctl" and args == ["--health", "--json", "{device}"]:
        choices = params.get("device", {}).get("enum", [])
        return set(params) == {"device"} and bool(choices) and all(
            re.fullmatch(r"/dev/(?:sd[a-z]|nvme[0-9]{1,2})", name) for name in choices)
    if exe == "/usr/sbin/ethtool" and args == ["{interface}"]:
        choices = params.get("interface", {}).get("enum", [])
        return set(params) == {"interface"} and bool(choices) and all(
            re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,14}", name) for name in choices)
    if exe == "/usr/sbin/rfkill" and args == ["--json", "list"] and not params:
        return True
    return False


def program_digest(path, *, scope):
    """SHA-256 of the program file (followed symlinks resolved first; must stay in an allowed directory)."""
    real = os.path.realpath(path)
    _require(real.startswith(ROOT_DIRS if scope == "root" else OWNER_DIRS + (os.path.realpath("/usr") + "/",)),
             "adapter_executable_not_allowed")
    _require(not RUNNERS.fullmatch(os.path.basename(real)), "adapter_executable_is_a_command_runner")
    try:
        fd = os.open(real, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    except OSError:
        raise AdapterError("adapter_executable_missing") from None
    try:
        info = os.fstat(fd)
        _require(stat.S_ISREG(info.st_mode) and info.st_mode & 0o111 and info.st_size <= 1 << 30,
                 "adapter_executable_missing")
        if scope == "root":
            _require(info.st_uid == 0 and not info.st_mode & 0o022, "adapter_executable_not_root_owned")
        digest = hashlib.sha256()
        while True:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                break
            digest.update(chunk)
        return digest.hexdigest()
    finally:
        os.close(fd)


def digest(definition):
    """The grant pin: canonical definition plus the program's current content."""
    canonical = check_definition(definition)
    body = json.dumps(canonical, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(("stynpilot-adapter-v1:" + body + ":" +
                           program_digest(canonical["executable"], scope=canonical["scope"])).encode()).hexdigest()


def argv(definition, values):
    """The exact argv for validated ``values`` (one argv element per slot, no shell)."""
    canonical = check_definition(definition)
    _require(type(values) is dict and set(values) == set(canonical["params"]), "adapter_params_invalid")
    rendered = {}
    for key, spec in canonical["params"].items():
        kind, rule = next(iter(spec.items()))
        value = values[key]
        if kind == "int":
            _require(type(value) is int and rule[0] <= value <= rule[1], "adapter_param_out_of_range")
            rendered[key] = str(value)
        elif kind == "enum":
            _require(type(value) is str and value in rule, "adapter_param_not_allowed")
            rendered[key] = value
        else:
            _require(type(value) is str and 0 < len(value) <= 256 and "\x00" not in value
                     and re.fullmatch(rule, value) is not None, "adapter_param_not_allowed")
            rendered[key] = value
    out = [canonical["executable"]]
    for arg in canonical["args"]:
        slots = SLOT.findall(arg)
        out.append(arg[:-len("{%s}" % slots[0])] + rendered[slots[0]] if slots else arg)
    return out


def _result(code, raw):
    from . import redact
    text = raw[:MAX_OUTPUT].decode("utf-8", "replace")
    clean, found = redact.redact(text)
    return {"exit_code": code, "output": clean, "truncated": len(raw) > MAX_OUTPUT, "redacted": dict(found)}


def run_owner(definition, values, uid, *, run=None):
    canonical = check_definition(definition)
    command = argv(canonical, values)
    runtime = "/run/user/%d" % uid
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8", "XDG_RUNTIME_DIR": runtime,
           "DBUS_SESSION_BUS_ADDRESS": "unix:path=%s/bus" % runtime}
    unit = "stynpilot-adapter-%s-%s" % (canonical["name"], os.urandom(4).hex())
    full = ["/usr/bin/systemd-run", "--user", "--wait", "--pipe", "--collect", "--quiet", "--unit=" + unit,
            "--property=RuntimeMaxSec=%d" % canonical["timeout"], "--property=NoNewPrivileges=yes", "--", *command]
    try:
        result = (run or subprocess.run)(full, cwd="/", env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                         stderr=subprocess.STDOUT, timeout=canonical["timeout"] + 30, check=False)
    except (OSError, subprocess.SubprocessError):
        raise AdapterError("adapter_run_failed") from None
    return _result(result.returncode, result.stdout or b"")


def run_root(definition, values, *, run=None):
    canonical = check_definition(definition)
    _require(canonical["scope"] == "root", "adapter_scope_mismatch")
    command = argv(canonical, values)
    # Verify the target is a real local kernel device and never a symlink or an arbitrary file.
    if canonical["executable"] == "/usr/sbin/smartctl":
        try:
            info = os.lstat(values["device"])
            # NVMe controller nodes are character devices; SATA disks are block devices.
            _require(stat.S_ISCHR(info.st_mode) if "/nvme" in values["device"] else stat.S_ISBLK(info.st_mode),
                     "adapter_device_not_present")
        except OSError:
            raise AdapterError("adapter_device_not_present") from None
    elif canonical["executable"] == "/usr/sbin/ethtool":
        _require(os.path.isdir("/sys/class/net/" + values["interface"]), "adapter_device_not_present")
    program_digest(canonical["executable"], scope="root")
    try:
        result = (run or subprocess.run)(command, cwd="/", env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
                                                                  "LC_ALL": "C.UTF-8"},
                                         stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                         timeout=canonical["timeout"], check=False)
    except (OSError, subprocess.SubprocessError):
        raise AdapterError("adapter_run_failed") from None
    return _result(result.returncode, result.stdout or b"")


def summary_lines(definition):
    canonical = check_definition(definition)
    shown = " ".join([canonical["executable"], *canonical["args"]])
    who = "as ADMINISTRATOR (root)" if canonical["scope"] == "root" else "as your user"
    lines = ["%s: runs %s, %s, at most %d s." % (canonical["name"], shown[:300], who, canonical["timeout"])]
    for key, spec in canonical["params"].items():
        kind, rule = next(iter(spec.items()))
        lines.append("  {%s}: %s" % (key, {"int": "a number from %s to %s" % tuple(rule) if kind == "int" else "",
                                           "enum": "one of " + ", ".join(rule) if kind == "enum" else "",
                                           "pattern": "text matching " + str(rule)}[kind]))
    return lines
