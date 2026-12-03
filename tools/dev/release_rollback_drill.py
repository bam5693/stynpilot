#!/usr/bin/env python3
"""Dev64 L2 drill: install, upgrade, health-check and roll back the REAL StyNpilot package inside a disposable guest.

Runs only as root inside the installer's offline KVM guest (dev-lab scenario guest_release_rollback); it refuses to
run anywhere that is not that disposable machine. Nothing here ships in the package.

What is real: dpkg, systemd, the packaged installer service and its socket, the installer's setup writer
(setup_wizard.root_setup), a throwaway Forgejo running this computer's own Forgejo binary, signed LOCAL releases
(release_local.LocalPublisher), the installer's Upgrader (check/prepare/start/reconcile: download from the local
Forgejo by the signed origin + repository id, package inspection, rollback copy, job.json) and the upgrade worker
(upgrade_worker.Worker: install, restart, health, automatic roll_back) launched as its own systemd unit.

What is synthetic (and why): the identity provider and the owner's phone approval. The installer refuses to start
without its identity provider's signing keys (strict OIDC discovery + JWKS over VERIFIED HTTPS, unchanged). The guest
has no network, so the drill runs a guest-only provider at https://idp.lab.invalid/ (127.0.0.1 via /etc/hosts) with
a certificate from a throwaway CA created in this guest and trusted only in this guest's system store. Nothing in the
package is bypassed or switched to a test mode; the CA and keys never leave the disposable machine. The owner's phone
approval is also synthetic: The drill calls the Upgrader directly with a
guest-only signing key and a synthetic owner/device; it does NOT prove live passkey/Auth0 acceptance. The three
versions are the same verified build re-versioned (~lab1, ~lab2, ~lab3); lab3 is deliberately unhealthy (its
installer unit sleeps instead of serving). So this proves the upgrade and rollback MACHINERY on real packages, not an
old-to-new code migration.

Sequence: lab1 installed + installer started -> lab2 published and upgraded (must succeed and stay healthy) ->
lab3 published and upgraded (must fail its health check and be rolled back to lab2 automatically, healthy).
Prints one JSON report and STYNPILOT_RELEASE_ROLLBACK_OK only if every check passed.
"""
import argparse
import hashlib
import json
import os
import pwd
import secrets
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))   # the candidate's own code (run with -I)

MARKER = "STYNPILOT_RELEASE_ROLLBACK_OK"
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "DEBIAN_FRONTEND": "noninteractive"}
IDP_HOST = "idp.lab.invalid"
ISSUER = "https://%s/" % IDP_HOST
UNIT = "stynpilot-installer.service"
SOCKET = "/run/stynpilot/installer.sock"
PORT = 3000


class DrillFailed(Exception):
    pass


def sh(argv, timeout=300, check=False, user=None, env=None):
    if user:
        argv = ["runuser", "-u", user, "--", *argv]
    done = subprocess.run(argv, env=env or ENV, capture_output=True, text=True, timeout=timeout)
    if check and done.returncode != 0:
        raise DrillFailed("%s failed: %s" % (argv[0] if not user else argv[4], (done.stderr or done.stdout)[-400:]))
    return done.returncode, done.stdout


def require_disposable():
    try:
        product = Path("/sys/class/dmi/id/product_name").read_text().strip()
    except OSError:
        product = ""
    if os.geteuid() != 0 or product != "STYNPILOT-DISPOSABLE" or sorted(os.listdir("/sys/class/net")) != ["lo"]:
        raise SystemExit("refusing: this drill runs only as root in the disposable offline StyNpilot guest")


# -- the three package versions ---------------------------------------------------------------------------------------
def repack(deb, version, out, *, unhealthy=False):
    """The same verified package under another version; ``unhealthy`` makes the installer unit run but never serve."""
    tree = out.with_suffix(".tree")
    shutil.rmtree(tree, ignore_errors=True)
    sh(["dpkg-deb", "-R", str(deb), str(tree)], check=True)
    control = tree / "DEBIAN" / "control"
    lines = [("Version: " + version) if l.startswith("Version:") else l for l in control.read_text().splitlines()]
    control.write_text("\n".join(lines) + "\n")
    if unhealthy:
        rel = "usr/lib/systemd/system/" + UNIT
        unit = tree / rel
        text = unit.read_text().splitlines()
        unit.write_text("\n".join(("ExecStart=/usr/bin/sleep infinity" if l.startswith("ExecStart=") else l)
                                  for l in text) + "\n")
        sums = tree / "DEBIAN" / "md5sums"
        digest = hashlib.md5(unit.read_bytes()).hexdigest()
        sums.write_text("".join(("%s  %s\n" % (digest, rel)) if l.endswith("  " + rel) else l + "\n"
                                for l in sums.read_text().splitlines()))
    from stynpilot import debfile               # the same in-process writer the real build uses (xz, root-owned, fixed)
    debfile.write_tree(tree, out, 1763769600,
                       mode_of=lambda path: 0o755 if path.is_dir() or path.stat().st_mode & 0o111 else 0o644)
    shutil.rmtree(tree)
    return out


def installed_version():
    code, out = sh(["dpkg-query", "-W", "-f", "${Version}", "stynpilot"], 30)
    return out.strip() if code == 0 else None


def installer_healthy(uid, gid, seconds=90):
    from stynpilot.upgrade_worker import socket_answers
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if sh(["systemctl", "is-active", UNIT], 30)[1].strip() == "active" and socket_answers(SOCKET, uid, gid):
            return True
        time.sleep(2)
    return False


def config_digest():
    out = {}
    for p in sorted(Path("/etc/stynpilot").glob("*")):
        if p.is_file():
            out[str(p)] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


# -- a guest-only identity provider over real, verified TLS -------------------------------------------------------------
def _b64(number):
    import base64
    raw = number.to_bytes((number.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def lab_tls():
    """A throwaway CA and a server certificate for IDP_HOST: (ca_pem, chain_pem, key_pem). Valid one day."""
    import datetime as dt
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    now = dt.datetime.now(dt.timezone.utc)
    ca_key, leaf_key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "StyNpilot disposable lab CA")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=5))
          .not_valid_after(now + dt.timedelta(days=1))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
          .sign(ca_key, hashes.SHA256()))
    leaf = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, IDP_HOST)]))
            .issuer_name(ca_name).public_key(leaf_key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(IDP_HOST)]), critical=False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256()))
    ca_pem = ca.public_bytes(serialization.Encoding.PEM)
    return (ca_pem, leaf.public_bytes(serialization.Encoding.PEM) + ca_pem,
            leaf_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                   serialization.NoEncryption()))


def lab_documents():
    """Discovery + JWKS exactly as the installer's strict discovery code requires them."""
    from cryptography.hazmat.primitives.asymmetric import rsa
    signing = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key().public_numbers()
    jwks = {"keys": [{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "lab-1", "n": _b64(signing.n),
                      "e": _b64(signing.e)}]}
    discovery = {"issuer": ISSUER, "authorization_endpoint": ISSUER + "authorize",
                 "token_endpoint": ISSUER + "oauth/token", "jwks_uri": ISSUER + ".well-known/jwks.json",
                 "revocation_endpoint": ISSUER + "oauth/revoke", "response_types_supported": ["code"],
                 "code_challenge_methods_supported": ["S256"],
                 "grant_types_supported": ["authorization_code", "refresh_token"],
                 "scopes_supported": ["openid", "offline_access"]}
    return {"/.well-known/openid-configuration": discovery, "/.well-known/jwks.json": jwks}


def serve_documents(documents, chain_file, key_file, port):
    import ssl
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    served = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):                               # noqa: N802 - http.server API
            document = documents.get(self.path)
            served.append(self.path)
            body = json.dumps(document if document is not None else {}).encode()
            self.send_response(200 if document is not None else 404)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(chain_file, key_file)
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, name="lab-idp", daemon=True).start()
    return server, served


def identity_provider(work):
    """Serve discovery + JWKS for ISSUER on 127.0.0.1:443 with a certificate the guest (only) trusts. Returns facts."""
    ca_pem, chain_pem, key_pem = lab_tls()
    folder = work / "idp"
    folder.mkdir(mode=0o700)
    (folder / "chain.pem").write_bytes(chain_pem)
    (folder / "key.pem").write_bytes(key_pem)
    # Trust: this guest's system store only (the same store the installer's default TLS context reads).
    Path("/usr/local/share/ca-certificates/stynpilot-disposable-lab.crt").write_bytes(ca_pem)
    sh(["update-ca-certificates"], 120, check=True)
    with open("/etc/hosts", "a") as hosts:
        hosts.write("127.0.0.1 %s\n" % IDP_HOST)
    documents = lab_documents()
    server, served = serve_documents(documents, folder / "chain.pem", folder / "key.pem", 443)
    jwks = documents["/.well-known/jwks.json"]
    # The installer's own discovery code, with its own default (system-store) TLS context, must accept it.
    from stynpilot.service import fetch_jwks
    if fetch_jwks(ISSUER) != jwks:
        raise DrillFailed("lab_identity_provider_not_accepted")
    return {"issuer": ISSUER, "served": served, "server": server}


# -- a throwaway Forgejo (as an unprivileged user) ----------------------------------------------------------------------
class Forgejo:
    def __init__(self, binary, user, root):
        self.binary, self.user, self.root = binary, user, Path(root)
        info = pwd.getpwnam(user)
        self.root.mkdir(parents=True)
        os.chown(self.root, info.pw_uid, info.pw_gid)
        ini = self.root / "app.ini"
        ini.write_text(
            "RUN_USER = %s\n[server]\nHTTP_ADDR = 127.0.0.1\nHTTP_PORT = %d\nROOT_URL = http://127.0.0.1:%d/\n"
            "OFFLINE_MODE = true\n[database]\nDB_TYPE = sqlite3\nPATH = %s/forgejo.db\n[security]\nINSTALL_LOCK = true\n"
            "[repository]\nROOT = %s/repos\n[log]\nLEVEL = Warn\n" % (user, PORT, PORT, self.root, self.root))
        os.chown(ini, info.pw_uid, info.pw_gid)
        self.env = dict(ENV, HOME=info.pw_dir, USER=user, FORGEJO_WORK_DIR=str(self.root),
                        FORGEJO_CUSTOM=str(self.root / "custom"))
        self.cli("migrate")
        self.cli("admin", "user", "create", "--admin", "--username", "labowner", "--password",
                 "lab-" + secrets.token_hex(8), "--email", "lab@example.invalid", "--must-change-password=false")
        self.token = self.cli("admin", "user", "generate-access-token", "--username", "labowner", "--token-name",
                              "drill", "--scopes", "all", "--raw").strip().splitlines()[-1]
        self.server = subprocess.Popen(["runuser", "-u", user, "--", binary, "web", "--config", str(ini)],
                                       env=self.env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(60):
            with socket.socket() as s:
                if s.connect_ex(("127.0.0.1", PORT)) == 0:
                    break
            time.sleep(1)
        else:
            raise DrillFailed("forgejo_did_not_start")
        self.api("POST", "/api/v1/user/repos", {"name": "stynpilot", "private": True, "auto_init": True,
                                                "default_branch": "main"})

    def cli(self, *args):
        return sh([self.binary, *args, "--config", str(self.root / "app.ini")], 120, check=True, user=self.user,
                  env=self.env)[1]

    def api(self, method, path, body=None):
        req = urllib.request.Request("http://127.0.0.1:%d%s" % (PORT, path), method=method,
                                     data=json.dumps(body).encode() if body is not None else None,
                                     headers={"Authorization": "token " + self.token, "Content-Type": "application/json"})
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=30) as r:
            data = r.read()
            return json.loads(data) if data else None

    def stop(self):
        self.server.terminate()
        self.server.wait(30)


# -- the installer's own Upgrader, driven like the executor drives it -----------------------------------------------------
class Installer:
    """The parts of the executor the Upgrader uses. Decisions are recorded, never invented."""

    def __init__(self, state, owner, device, owner_uid):
        self.dir, self.owner, self.device, self.owner_uid = Path(state), owner, device, owner_uid
        self.finished, self.attention = {}, []
        self.runs = self

    def run(self, argv, timeout=120):
        return sh(argv, timeout)

    def finish(self, rid, state, result):
        self.finished[rid] = (state, result)

    def _attention(self, *args):
        self.attention.append(args)


def publish(forgejo, publisher, authority, deb, version):
    from stynpilot.broker import release_local  # noqa: F401  (imported for clarity: the real local publisher)
    data = Path(deb).read_bytes()
    commit = forgejo.api("GET", "/api/v1/repos/labowner/stynpilot/branches/main")["commit"]["id"]
    manifest = publisher.manifest_for({"version": version, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data),
                                       "commit": commit, "from_min": ""}, ["Dev64 L2 lab release"])
    signature = authority.sign(manifest)
    rid = secrets.token_hex(32)
    release_id = publisher.draft(manifest, commit, rid)
    publisher.upload_and_verify(release_id, manifest, signature, data, commit, rid)
    publisher.make_public(release_id, manifest, signature, data, commit, rid)
    return manifest, signature


def upgrade(upgrader, installer, manifest, signature, deadline=900):
    expires = (datetime.now(timezone.utc) + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    payload = {"kind": "upgrade", "software": "stynpilot-self", "owner": installer.owner, "device": installer.device,
               "manifest": manifest, "signature": signature, "expires_at": expires}
    content, _key, installed = upgrader.check(payload)
    rid = secrets.token_hex(32)
    job = upgrader.prepare(rid, content, installed)
    facts = json.loads((Path(job) / "job.json").read_text())
    if facts.get("restart_installer") is not True:
        # The worker would not restart (and so not health-check) the installer: the drill would prove nothing.
        raise DrillFailed("job_would_not_restart_and_check_the_installer")
    upgrader.start(rid, job)
    stop = time.monotonic() + deadline
    while time.monotonic() < stop:
        if upgrader.reconcile(rid):
            return installer.finished[rid]
        time.sleep(3)
    raise DrillFailed("upgrade_did_not_finish")


PERF_TESTS, UNIT_TESTS = 8, 6   # tests/test_dev66_performance_real.py: RealUnits (6) + ProductionRunner (2)
INSTALLED_LIB = "/usr/lib/stynpilot/lib"


def job_performance(tests, owner):
    """Dev66: run the candidate's real-workload tests against the INSTALLED package's library (never the source tree),
    as root, with the owner account the installer was set up for. Every test must run; a skip is a failure. Returns
    the bounded evidence lines (STYNPILOT_PERF ...) and the verdict."""
    # The package may not add dependencies in an upgrade (the upgrader refuses that), and this guest only gets the
    # package's own dependency closure, which has no setfacl. The production-runner layer needs it, so without it only
    # the unit layer runs here and the report names the production layer as OUTSTANDING (never as passed).
    production = shutil.which("setfacl", path=ENV["PATH"]) is not None
    selection = [] if production else ["RealUnits"]
    expected = PERF_TESTS if production else UNIT_TESTS
    code = ("import sys; sys.path[:0] = [%r, %r]; import unittest; "
            "unittest.main(module='test_dev66_performance_real', argv=['drill', '-v'] + %r)"
            % (INSTALLED_LIB, str(tests), selection))
    env = dict(ENV, STYNPILOT_PERF_OWNER=owner) if production else dict(ENV)
    try:
        done = subprocess.run(["python3", "-I", "-c", code], env=env,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=600)
        out, code_ = done.stdout, done.returncode
    except subprocess.TimeoutExpired:
        out, code_ = "", "timeout"
    lines = out.splitlines()
    ran = any(line.startswith("Ran %d tests " % expected) for line in lines)
    passed = code_ == 0 and ran and "OK" in lines and "skipped" not in out
    return {"passed": passed, "exit": code_, "ran_all": ran, "tests_expected": expected,
            "production_runner": "ran" if production else "outstanding_no_setfacl_in_guest",
            "evidence": [line for line in lines if line.startswith("STYNPILOT_PERF ")][:60],
            "tail": "" if passed else out[-3000:]}


def main(argv=None):
    parser = argparse.ArgumentParser()
    for flag in ("--deb", "--forgejo", "--forgejo-user", "--owner", "--work"):
        parser.add_argument(flag, required=True)
    args = parser.parse_args(argv)
    require_disposable()
    from stynpilot import setup_wizard
    from stynpilot.broker import publishing, release_local
    from stynpilot.broker.release_authority import Authority
    from stynpilot.broker.upgrade import Upgrader

    work = Path(args.work)
    work.mkdir(mode=0o700, parents=True)
    report, checks = {"limitations": [
        "synthetic owner approval (no live passkey/Auth0)",
        "same verified build re-versioned ~lab1/~lab2/~lab3: proves upgrade/rollback machinery, not code migration",
        "owner service not configured in the guest: health covers the installer, its socket, settings and doctor",
        "identity provider is a guest-only fixture over verified TLS (throwaway CA trusted only in this guest)"]}, {}
    owner = pwd.getpwnam(args.owner)
    base = sh(["dpkg-deb", "-f", args.deb, "Version"], check=True)[1].strip()
    v1, v2, v3 = base + "~lab1", base + "~lab2", base + "~lab3"
    lab1 = repack(Path(args.deb), v1, work / "lab1.deb")
    lab2 = repack(Path(args.deb), v2, work / "lab2.deb")
    lab3 = repack(Path(args.deb), v3, work / "lab3.deb", unhealthy=True)

    # 1. real install + real setup writer + real service start
    sh(["dpkg", "-i", str(lab1)], 600, check=True)
    checks["lab1_installed"] = installed_version() == v1
    proposed = Path(owner.pw_dir) / "installer-proposal.json"
    idp = identity_provider(work)
    proposed.write_text(json.dumps({"issuer": ISSUER, "approval_client_id": "lab-approval",
                                    "owner": "lab-owner", "device": "lab-device", "owner_uid": owner.pw_uid,
                                    "state_dir": "/var/lib/stynpilot-installer",
                                    "socket_path": SOCKET}))
    os.chown(proposed, owner.pw_uid, owner.pw_gid)
    os.chmod(proposed, 0o600)
    setup_wizard.root_setup(str(proposed), invoking_uid=owner.pw_uid)
    sh(["systemctl", "enable", "--now", UNIT], 120, check=True)
    checks["lab1_installer_healthy"] = installer_healthy(owner.pw_uid, owner.pw_gid)
    checks["installer_fetched_keys_from_lab_idp"] = "/.well-known/jwks.json" in idp["served"][2:]
    if not checks["lab1_installer_healthy"]:
        # Without a healthy baseline the upgrade checks below would prove nothing: stop here (Dev65).
        report["journal"] = sh(["journalctl", "-u", UNIT, "-n", "60", "--no-pager"], 30)[1][-4000:]
        report["checks"] = checks
        print(json.dumps(report, indent=1, sort_keys=True, default=str))
        raise DrillFailed("installer_not_healthy_before_upgrade")
    settings = config_digest()

    # 2. a throwaway local Forgejo and two signed LOCAL releases
    forgejo = Forgejo(args.forgejo, args.forgejo_user, work.parent / "forgejo")     # outside the root-only work dir
    try:
        state = work / "installer-state"
        state.mkdir(mode=0o700)
        publishing.save(state, {"client": "lab", "project": "stynpilot", "destination": "local",
                                "provider": "forgejo-local", "url": "http://127.0.0.1:%d/labowner/stynpilot.git" % PORT,
                                "routine": False, "days": 1}, forgejo.token)
        auth_dir = work / "auth"
        auth_dir.mkdir(mode=0o700)
        authority = Authority(auth_dir)
        authority.init_key()
        keys = {authority.key_entry()["key_id"]: authority._private().public_key()}
        publisher = release_local.LocalPublisher(authority, state, binding=release_local.current_binding(state))
        installer = Installer(state, "lab-owner", "lab-device", owner.pw_uid)
        upgrader = Upgrader(installer, keys=keys, options={"owner_user": args.owner, "health_wait": 90,
                                                            "settle_seconds": 3})

        # 3. lab1 -> lab2: must succeed and stay healthy
        manifest, signature = publish(forgejo, publisher, authority, lab2, v2)
        state2, result2 = upgrade(upgrader, installer, manifest, signature)
        report["lab2"] = {"state": state2, "result": result2}
        checks["lab2_upgrade_done"] = state2 == "done" and result2.get("ok") is True
        checks["lab2_installed"] = installed_version() == v2
        checks["lab2_installer_healthy"] = installer_healthy(owner.pw_uid, owner.pw_gid)
        checks["lab2_settings_unchanged"] = config_digest() == settings
        checks["lab2_kept_for_rollback"] = any(p.name.startswith("stynpilot_" + v2.replace(":", "_"))
                                               for p in (state / "kept").iterdir())

        # 4. lab2 -> lab3 (deliberately unhealthy): the worker must roll back to lab2 by itself
        manifest, signature = publish(forgejo, publisher, authority, lab3, v3)
        state3, result3 = upgrade(upgrader, installer, manifest, signature)
        report["lab3"] = {"state": state3, "result": result3}
        checks["lab3_refused_by_health"] = result3.get("stopped") == "health_check_failed"
        checks["lab3_rolled_back"] = result3.get("rolled_back") is True and state3 == "failed"
        checks["lab2_restored"] = installed_version() == v2
        checks["restored_installer_healthy"] = installer_healthy(owner.pw_uid, owner.pw_gid)
        checks["restored_settings_unchanged"] = config_digest() == settings
        checks["no_owner_intervention_needed"] = not installer.attention
    finally:
        forgejo.stop()
    # 5. Dev66: real-workload performance qualification of the INSTALLED package (the verified build's own code)
    # through the installer's JobRunner configuration, after the upgrade and rollback above left lab2 healthy.
    report["job_performance"] = job_performance(Path(__file__).resolve().parents[2] / "tests", args.owner)
    checks["job_performance_real"] = report["job_performance"]["passed"]
    checks["installer_healthy_after_job_performance"] = installer_healthy(owner.pw_uid, owner.pw_gid)
    report["checks"] = checks
    print(json.dumps(report, indent=1, sort_keys=True, default=str))
    if checks and all(v is True for v in checks.values()):
        print(MARKER)
        return 0
    return 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except DrillFailed as failure:
        print("STYNPILOT_RELEASE_ROLLBACK_FAILED %s" % failure)
        raise SystemExit(1)
