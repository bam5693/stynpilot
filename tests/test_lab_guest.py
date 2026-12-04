"""Dev43 re-review 3: the installer-managed KVM guest lab (no owner terminal, no owner-home cache, no root shell)."""
import hashlib
import io
import json
import os
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from stynpilot import dev_lab_guest_run, dev_lab_policy, dev_lab_source, lab_guest_fetch, managed_activity, root_restore, vault
from stynpilot.broker import fetch_lifecycle, lab, lab_guest
from stynpilot.broker.executor import Executor
from stynpilot.broker.release_authority import Authority
from stynpilot.broker.service import BrokerService

COMMIT = "b" * 40
DEVICE = "dtdev_SYNTHETIC900"


def stream(files):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w|") as archive:
        for name, data, kind in files:
            info = tarfile.TarInfo(name)
            if kind == "sym":
                info.type, info.linkname = tarfile.SYMTYPE, "/etc/shadow"
                archive.addfile(info)
            else:
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
    raw.seek(0)
    return raw


SOURCE = stream([(dev_lab_source.CLAIMED_PATHS_CHECK, b"synthetic confinement check", "file")]).read()
DIGEST = hashlib.sha256(SOURCE).hexdigest()


GOOD = [("SHA256SUMS", b"sums", "f"), ("SHA256SUMS.gpg", b"sig", "f"), (lab_guest.IMAGE, b"qcow2 image", "f")]


class ReceiveAndFetchUnitTests(unittest.TestCase):
    def setUp(self):
        self.folder = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(self.folder, True))

    def test_guest_executor_does_not_require_offline_python_test_tools(self):
        (self.folder / "cgroup.controllers").touch()
        backend = lab.SystemdLab(cgroups=self.folder)
        with patch.object(lab.os, "access", side_effect=lambda path, mode: path.startswith("/usr/bin/system")):
            self.assertTrue(backend.guest_ready())
            self.assertFalse(backend.ready())

    def test_old_launcher_lease_and_manager_proof_gate_recovery(self):
        old = "stynpilot-lab-guest-fetch-" + "a" * 16
        new = "stynpilot-lab-guest-fetch-" + "b" * 16
        no_manager = Mock(return_value=SimpleNamespace(returncode=1, stdout=""))
        previous = fetch_lifecycle.reserve(self.folder, old, no_manager)
        with subprocess.Popen(["/usr/bin/sleep", "5"], pass_fds=(previous.fd,)) as launcher:
            previous.abandon()
            with self.assertRaises(FileExistsError):
                fetch_lifecycle.reserve(self.folder, new, no_manager)
            no_manager.assert_not_called()
            launcher.terminate()
            launcher.wait(timeout=2)
        with self.assertRaises(FileExistsError):
            fetch_lifecycle.reserve(self.folder, new, no_manager)
        self.assertIn(old, (self.folder / fetch_lifecycle.RESERVATION).read_text())
        stopped = SimpleNamespace(returncode=0, stdout=f"Id={old}.service\nLoadState=not-found\n"
                                                        "ActiveState=inactive\nJob=\nControlGroup=\n")
        current = fetch_lifecycle.reserve(self.folder, new, Mock(return_value=stopped))
        try:
            self.assertIn(new, (self.folder / fetch_lifecycle.RESERVATION).read_text())
        finally:
            fetch_lifecycle.release(current)

    def test_exactly_the_three_fixed_files(self):
        lab_guest.receive(stream(GOOD), self.folder)
        self.assertEqual(sorted(p.name for p in self.folder.iterdir()), sorted(n for n, _, _ in GOOD))
        for bad in (GOOD + [("extra", b"x", "f")], GOOD[:2], [("../SHA256SUMS", b"x", "f")] + GOOD[1:],
                    [GOOD[0], GOOD[1], (lab_guest.IMAGE, b"", "sym")], GOOD + [GOOD[0]]):
            folder = Path(tempfile.mkdtemp(dir=self.folder))
            with self.assertRaises(lab_guest.GuestError):
                lab_guest.receive(stream(bad), folder)

    def test_fetch_unit_is_confined_to_the_image_host(self):
        props = [a.split("=", 1)[1] for a in lab_guest.fetch_command("u", ["203.0.113.7/32"], 30000)
                 if a.startswith("--property=")]
        self.assertIn("RestrictAddressFamilies=AF_INET", props)
        self.assertIn("IPAddressDeny=any", props)
        self.assertIn("IPAddressAllow=203.0.113.7/32", props)
        self.assertFalse(any("resolv.conf" in prop for prop in props))
        self.assertIn("DynamicUser=yes", props)
        self.assertIn("ProtectHome=yes", props)
        self.assertIn("LimitFSIZE=0", props)                     # it writes nothing: everything streams to root
        self.assertTrue(any(p.startswith("InaccessiblePaths=") and str(lab_guest.CACHE) in p for p in props))

    def test_host_addresses_must_be_public(self):
        public = lambda *a, **k: [(2, 1, 6, "", ("203.0.113.7", 443))]
        with self.assertRaises(lab_guest.GuestError):
            lab_guest.addresses(public)                          # documentation range is not global
        private = lambda *a, **k: [(2, 1, 6, "", ("10.0.0.1", 443))]
        with self.assertRaises(lab_guest.GuestError):
            lab_guest.addresses(private)
        multicast = lambda *a, **k: [(2, 1, 6, "", ("224.0.0.1", 443))]
        with self.assertRaises(lab_guest.GuestError):
            lab_guest.addresses(multicast)
        ok = lambda *a, **k: [(2, 1, 6, "", ("185.125.190.40", 443))]
        self.assertEqual(lab_guest.addresses(ok), ["185.125.190.40/32"])

    def test_network_gate_requires_kernel_attachments_and_exact_policy(self):
        unit = "stynpilot-lab-guest-fetch-" + "a" * 16
        group = "/system.slice/" + unit + ".service"
        address = "185.125.190.40/32"
        props = (f"Id={unit}.service\nActiveState=active\nControlGroup={group}\n"
                 f"IPAddressAllow={address}\nIPAddressDeny=::/0 0.0.0.0/0\n")
        for output, attached, authorized in ((props, False, False), (props, True, True),
                                             (props + "IPAddressAllow=127.0.0.0/8\n", True, False),
                                             (props.replace(address, "127.0.0.1/32"), True, False)):
            proc = SimpleNamespace(poll=lambda: None, stdin=io.BytesIO())
            kernel = Mock(return_value=attached)
            manager = Mock(return_value=SimpleNamespace(stdout=output, returncode=0))
            assert fetch_lifecycle.authorize_network(proc, unit, [address], manager, filters=kernel,
                                                     wait=0.01) is authorized
            assert proc.stdin.getvalue() == (lab_guest_fetch.NETWORK_READY if authorized else b"")
            if output == props:
                kernel.assert_called_once_with(Path("/sys/fs/cgroup" + group))
            else:
                kernel.assert_not_called()

    def test_network_gate_refuses_missing_optional_bpf_library(self):
        unit = "stynpilot-lab-guest-fetch-" + "a" * 16
        group = "/system.slice/" + unit + ".service"
        address = "185.125.190.40/32"
        props = (f"Id={unit}.service\nActiveState=active\nControlGroup={group}\n"
                 f"IPAddressAllow={address}\nIPAddressDeny=::/0 0.0.0.0/0\n")
        manager = Mock(return_value=SimpleNamespace(stdout=props, returncode=0))
        for failure in (OSError("library unavailable"), AttributeError("symbol unavailable")):
            proc = SimpleNamespace(poll=lambda: None, stdin=io.BytesIO())
            with patch.object(fetch_lifecycle.ctypes, "CDLL", side_effect=failure) as load:
                self.assertFalse(fetch_lifecycle.authorize_network(proc, unit, [address], manager))
                load.assert_called_once_with("libbpf.so.1")
            self.assertEqual(proc.stdin.getvalue(), b"")

    def test_worker_needs_proven_confinement_fixed_urls_and_full_bodies(self):
        self.assertEqual(lab_guest_fetch.main(out=io.BytesIO(), probe=lambda: False), 4)
        asked = []

        class Response(io.BytesIO):
            status = 200

            def __init__(self, data, length):
                super().__init__(data)
                self.headers = {"Content-Length": str(length)}

        def opener(bodies):
            def open_(url, timeout):
                asked.append(url)
                data = bodies[url.rsplit("/", 1)[1]]
                return Response(data[0], data[1])
            return SimpleNamespace(open=open_)
        bodies = {n: (d, len(d)) for n, d, _ in GOOD}
        out = io.BytesIO()
        self.assertEqual(lab_guest_fetch.main(out=out, probe=lambda: True, opener=opener(bodies)), 0)
        self.assertEqual(asked, [lab_guest_fetch.BASE + n for n, _ in lab_guest_fetch.FILES])
        self.assertTrue(all(u.startswith("https://cloud-images.ubuntu.com/") for u in asked))
        out.seek(0)
        lab_guest.receive(out, self.folder)
        short = dict(bodies, **{lab_guest.IMAGE: (b"short", 99)})            # body shorter than announced
        self.assertEqual(lab_guest_fetch.main(out=io.BytesIO(), probe=lambda: True, opener=opener(short)), 5)
        huge = dict(bodies, **{lab_guest.IMAGE: (b"x", 3 << 30)})
        self.assertEqual(lab_guest_fetch.main(out=io.BytesIO(), probe=lambda: True, opener=opener(huge)), 5)


class GuestCacheTests(unittest.TestCase):
    def setUp(self):
        # These fixtures use a synthetic worker and manager; the release builder
        # deliberately prohibits AF_INET sockets. Real canary/filter checks belong
        # in the separately qualified live disposable fetch lane.
        canary = Mock()
        canary.getsockname.return_value = ("127.0.0.1", 32123)
        self.canary_patch = patch.object(fetch_lifecycle, "loopback_canary", return_value=canary)
        self.canary_patch.start()
        self.addCleanup(self.canary_patch.stop)
        self.base = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(self.base, True))
        self.cache = self.base / "cache"
        tools = {k: str(self.base / k) for k in lab_guest.TOOLS}
        for path in tools.values():
            Path(path).write_text("x")
        self.verified = []

        def verify(image):
            self.verified.append(image)
            if (image.parent / "SHA256SUMS").read_bytes() != b"sums":
                raise ValueError("bad signature")
        self.runs = []
        self.cache_obj = lab_guest.GuestCache(
            self.cache, popen=self.popen, run=self.fake_run, resolve=lambda *a, **k: [(2, 1, 6, "", ("185.125.190.40", 443))],
            authorize=lambda *args: True,
            verify=verify, statvfs=lambda p: SimpleNamespace(f_bavail=1 << 30, f_frsize=4096), tools=tools)
        self.files = GOOD

    def popen(self, command, **kwargs):
        self.command = command
        return SimpleNamespace(stdin=io.BytesIO(), stdout=stream(self.files), wait=lambda timeout=None: 0,
                               poll=lambda: 0, kill=lambda: None)

    def fake_run(self, argv, **kwargs):
        self.runs.append(argv)
        unit = argv[-1]
        return SimpleNamespace(stdout=f"Id={unit}\nLoadState=not-found\nActiveState=inactive\nJob=\nControlGroup=\n",
                               returncode=0)

    def fetch(self):
        job = self.cache_obj.start()
        for _ in range(200):
            if self.cache_obj.job["state"] != "running":
                break
            __import__("time").sleep(0.01)
        return dict(self.cache_obj.job), job

    def owned_by_root(self):
        real = os.lstat

        def fake(path, *a, **k):
            st = real(path, *a, **k)
            return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, 0, 0, st.st_size, st.st_atime,
                                   st.st_mtime, st.st_ctime))
        return patch.object(lab_guest.os, "lstat", fake)

    def test_fetch_verify_publish_and_rehash(self):
        done, _ = self.fetch()
        self.assertEqual(done["state"], "done", done)
        record = self.cache_obj.record()
        self.assertEqual(record["sha256"], hashlib.sha256(b"qcow2 image").hexdigest())
        self.assertEqual(len(self.verified), 1)
        os.chmod(self.cache, 0o755)
        with self.owned_by_root():
            self.assertEqual(self.cache_obj.image().name, lab_guest.IMAGE)
            (self.cache / "current" / lab_guest.IMAGE).write_bytes(b"swapped")
            with self.assertRaisesRegex(lab_guest.GuestError, "lab_guest_image_changed"):
                self.cache_obj.image()
        if os.getuid() != 0:
            with self.assertRaisesRegex(lab_guest.GuestError, "lab_guest_cache_unsafe"):
                self.cache_obj.image()

    def test_a_bad_signature_publishes_nothing(self):
        self.files = [("SHA256SUMS", b"forged", "f")] + GOOD[1:]
        done, _ = self.fetch()
        self.assertEqual((done["state"], done["error"]), ("failed", "lab_guest_image_signature_or_digest_invalid"))
        self.assertIsNone(self.cache_obj.record())
        self.assertEqual([p.name for p in self.cache.iterdir()], [".fetch-lease"])

    def test_unproven_stop_holds_further_fetches(self):
        self.cache_obj.run = lambda argv, **k: SimpleNamespace(stdout="active\n", returncode=0)
        done, _ = self.fetch()
        self.assertEqual(done["state"], "failed")
        with self.assertRaisesRegex(lab_guest.GuestError, "held"):
            self.cache_obj.start()

    def test_status_says_what_is_missing(self):
        status = self.cache_obj.status()
        self.assertFalse(status["launch_ready"])
        self.assertIn("guest-prepare", status["next"])
        os.unlink(self.cache_obj.tools["emulator"])
        self.assertIn("kvm-lab", self.cache_obj.status()["next"])


class MediaAndUnitTests(unittest.TestCase):
    def test_lab_start_timeout_covers_preparation_without_expanding_read_timeouts(self):
        from stynpilot.broker.service import BrokerClient
        client = BrokerClient("/unused")
        with patch.object(client, "_ask", return_value={"result": {}}) as ask:
            client.runner("lab_start", {})
            self.assertEqual(ask.call_args.args[1], 300)
            client.runner("lab_jobs", {})
            self.assertEqual(ask.call_args.args[1], 45)

    def test_signed_archive_cache_revalidated_before_reuse(self):
        from stynpilot.broker import apt
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            cache = folder / "cache"
            work = folder / "downloads"
            work.mkdir()
            archive = b"synthetic verified acl"
            digest = hashlib.sha256(archive).hexdigest()
            def download(*args, **kwargs):
                (work / "acl_test_amd64.deb").write_bytes(archive)
            fetch = Mock(side_effect=download)
            with patch.object(apt, "package_info", return_value={"acl": {"version": "1.0"}}), \
                    patch.object(apt, "untrusted_sources", return_value=False), \
                    patch.object(apt, "insecure_config", return_value=False), \
                    patch.object(apt, "origin_is_ubuntu", return_value=True), \
                    patch.object(apt, "sha256_of_version", return_value={digest}) as index:
                self.assertEqual(apt.fetch_verified_archive("acl", work, max_bytes=1024,
                                 cache_dir=cache, fetch=fetch), archive)
                self.assertEqual(apt.fetch_verified_archive("acl", work, max_bytes=1024,
                                 cache_dir=cache, fetch=fetch), archive)
                fetch.assert_called_once()
                self.assertEqual(index.call_count, 2)
                # A changed archive/index cannot be accepted from either source.
                index.return_value = {hashlib.sha256(b"updated archive").hexdigest()}
                with self.assertRaisesRegex(RuntimeError, "signed_index"):
                    apt.fetch_verified_archive("acl", work, max_bytes=1024,
                                               cache_dir=cache, fetch=fetch)
                self.assertEqual(fetch.call_count, 2)

    def test_media_reports_dependency_timeout(self):
        with tempfile.TemporaryDirectory() as tmp:
            fetch = Mock(side_effect=subprocess.TimeoutExpired("apt", 45))
            with self.assertRaisesRegex(lab_guest.GuestError, "lab_guest_acl_download_timeout"):
                lab_guest.media(SOURCE, COMMIT, DIGEST, Path(tmp), fetch_archive=fetch)

    def test_media_from_the_verified_archive_and_fixed_text(self):
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(folder, True))
        made = []

        def run(argv, **kwargs):
            made.append(argv)
            Path(argv[argv.index("-output") + 1]).write_bytes(b"iso")
            staged = Path(argv[-1])
            made.append(sorted(p.name for p in staged.iterdir()))
            if staged.name == "seed":
                made.append((staged / "user-data").read_text())
        seed, payload = lab_guest.media(SOURCE, COMMIT, DIGEST, folder, run=run,
                                        fetch_archive=lambda name, folder, max_bytes: b"fake acl archive")
        self.assertEqual((seed.name, payload.name), ("seed.iso", "payload.iso"))
        user_data = made[2]
        self.assertIn("test \"$(cat commit)\" = %s" % COMMIT, user_data)
        self.assertIn("'%s  source.tar'" % DIGEST, user_data)
        self.assertIn("STYNPILOT-DISPOSABLE", user_data)
        self.assertIn("test \"$(ls /sys/class/net)\" = lo", user_data)
        self.assertIn("tools/dev/claimed_paths_check.py", user_data)
        self.assertIn("/usr/bin/dpkg --install ./acl.deb", user_data)
        self.assertEqual(made[4], ["acl.deb", "commit", "sha256sums", "source.tar"])
        self.assertFalse((folder / "media").exists())
        with self.assertRaisesRegex(lab_guest.GuestError, "digest_mismatch"):
            lab_guest.media(b"other", COMMIT, DIGEST, folder, run=run)

    def test_guest_unit_has_only_kvm_and_no_network_or_homes(self):
        props = lab_guest.guest_properties("stynpilot-lab-%s.service" % ("c" * 32), Path("/var/lib/x/job"),
                                           Path("/var/lib/stynpilot-lab-guest/current/img"), 1800)
        self.assertEqual(props["DevicePolicy"], "closed")
        self.assertEqual(props["DeviceAllow"], "/dev/kvm rw")
        self.assertEqual(props["PrivateNetwork"], "yes")
        self.assertEqual(props["ProtectHome"], "yes")
        self.assertEqual(props["DynamicUser"], "yes")
        self.assertEqual(props["SupplementaryGroups"], "kvm")
        self.assertEqual(props["NoNewPrivileges"], "yes")
        self.assertNotIn("/home", props["BindReadOnlyPaths"])
        cmd = lab_guest.guest_command({"commit": COMMIT, "scenario": "guest_claimed_paths"}, Path("/var/lib/x/job"),
                                      Path("/img"), 1800, "stynpilot-lab-u.service")
        self.assertEqual(cmd[-3:], [COMMIT, "guest_claimed_paths", "1740"])

    def test_guest_worker_reports_only_a_marker_pass(self):
        state = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(state, True))
        dispatch = state / "dispatch"
        dispatch.write_text("")
        printed = []

        def boot(command, env, serial, log, marker, deadline, **kw):
            serial.write_bytes(b"STYNPILOT_GUEST_CANDIDATE x\n" + marker.encode() + b"\n")
            return self.code
        with patch.object(dev_lab_guest_run, "DISPATCH", dispatch), \
                patch.dict(os.environ, {"STATE_DIRECTORY": str(state)}), \
                patch.object(dev_lab_guest_run.dev_lab_guest, "boot_command", return_value=["qemu"]), \
                patch("builtins.print", side_effect=lambda line, **k: printed.append(json.loads(line))):
            for self.code, word in ((0, "passed"), (1, "failed"), (124, "timeout"), (125, "output_limit")):
                dev_lab_guest_run.main(COMMIT, "guest_claimed_paths", "60", boot=boot, run=lambda *a, **k: None)
                self.assertEqual(printed[-1]["state"], word)
                self.assertEqual(printed[-1]["commit"], COMMIT)
            dispatch.unlink()
            self.code = 0
            dev_lab_guest_run.main(COMMIT, "guest_claimed_paths", "60", boot=boot, run=lambda *a, **k: None)
            self.assertEqual((printed[-1]["state"], printed[-1]["output"]), ("failed", "dispatch revoked"))
            dev_lab_guest_run.main(COMMIT, "offline_normal", "60", boot=boot, run=lambda *a, **k: None)
            self.assertEqual(printed[-1]["state"], "failed")


class LabStartGuestTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.authority = Authority(self.root)
        folder = self.authority._dir(COMMIT)
        folder.mkdir()
        vault._write_atomic(folder, "lab-source.tar", SOURCE)
        self.authority._save(COMMIT, {"state": "ready", "commit": COMMIT, "tests_failed": 0,
                                      "reproducible": True, "lab_source_sha256": DIGEST})
        self.backend = Mock(ready=Mock(return_value=True), idle=Mock(return_value=False))
        real = os.statvfs
        capacity = SimpleNamespace(f_bavail=1 << 30, f_frsize=4096, f_favail=65536)
        p = patch.object(lab.os, "statvfs", side_effect=lambda path: capacity if path == self.root / "dev-lab" else real(path))
        p.start()
        self.addCleanup(p.stop)
        self.guest = Mock()
        self.guest.status.return_value = {"checks": {"tools_installed": True}, "launch_ready": True}
        self.guest.image.return_value = Path("/var/lib/stynpilot-lab-guest/current/img")
        self.jobs = lab.LabJobs(self.root, self.authority, owner="owner", device=DEVICE, backend=self.backend,
                                memory=lambda: 10 << 30, guest=self.guest)
        # Dev68: the claimed-paths guest is sized from host facts; pin a Ryzen-like host so the test never depends on
        # the machine (or job sandbox) it runs in.
        self.jobs.facts = lambda: {"cpus": 24, "memory_total_mb": 30950, "memory_available_mb": 9000,
                                   "root_free_mb": 500000}
        self.executor = Executor(state_dir=self.root, owner="owner", device=DEVICE, verifier=Mock(),
                                 require_root=False, lab_jobs=self.jobs, passkeys=Mock())
        self.executor._install_private_floor = Mock()
        self.executor._private_floor_ready = lambda: True
        self.addCleanup(lambda: os.close(self.executor._alive))
        self.service = BrokerService(socket_path=self.root / "socket", executor=self.executor, allowed_uid=1)

    def call(self, call, client="assistant", **arguments):
        return self.service.handle({"op": "runner", "call": call, "args": {"client": client, **arguments}})

    def start(self, **changes):
        args = {"commit": COMMIT, "artifact_sha256": DIGEST, "repository": lab.REPOSITORY,
                "scenario": "guest_claimed_paths"}
        args.update(changes)
        return self.call("lab_start", **args)

    def test_guest_scenario_through_the_restricted_lab_interface(self):
        self.assertEqual(self.start()["error"], "lab_enrollment_required")
        self.assertEqual(self.call("lab_guest_prepare")["error"], "lab_enrollment_required")
        self.jobs.enroll("assistant")
        self.guest.start.return_value = {"id": "f" * 16, "state": "running"}
        self.assertEqual(self.call("lab_guest_prepare")["result"]["state"], "running")
        self.assertTrue(self.call("lab_guest_status", "anyone")["result"]["launch_ready"])
        with patch.object(lab_guest, "media", return_value=(Path("s"), Path("p"))) as media:
            started = self.start()
        self.assertTrue(started["ok"], started)
        media.assert_called_once()
        self.assertEqual(media.call_args.args[:3], (SOURCE, COMMIT, DIGEST))
        self.backend.start_guest.assert_called_once()
        self.backend.start.assert_not_called()
        row = started["result"]
        self.assertEqual(row["scenario"], "guest_claimed_paths")
        self.assertEqual(row["deadline"] - row["started"], lab.GUEST_SECONDS)
        self.assertTrue(managed_activity.held(self.root))
        # Completion: evidence kept, guest disk removed only after proven quiescence.
        folder = self.jobs._folder(row["id"])
        vault._write_atomic(folder, "result", json.dumps(
            {"state": "passed", "exit_code": 0, "output": "STYNPILOT_CLAIMED_PATHS_OK", "commit": COMMIT,
             "scenario": "guest_claimed_paths"}).encode())
        with root_restore.admission(self.root, exclusive=True):
            self.jobs.reconcile()
        self.backend.cleanup.assert_not_called()
        self.backend.idle.return_value = True
        with root_restore.admission(self.root, exclusive=True):
            self.jobs.reconcile()
        self.backend.cleanup.assert_called_once_with(row["id"])
        self.assertEqual(self.call("lab_job_status", job=row["id"])["result"]["state"], "passed")
        self.assertIn("STYNPILOT_CLAIMED_PATHS_OK", self.call("lab_job_output", job=row["id"], offset=0,
                                                              limit=512)["result"]["text"])

    def test_failed_media_records_typed_reason_and_releases_only_after_quiescence(self):
        self.jobs.enroll("assistant")
        self.backend.idle.return_value = True
        def fail(source, commit, digest, folder, **kwargs):
            self.assertEqual(kwargs["cache_dir"], self.root / "dev-lab" / "verified-prereqs")
            (folder / "media").mkdir()
            raise lab_guest.GuestError("lab_guest_acl_download_timeout")
        with patch.object(lab_guest, "media", side_effect=fail):
            result = self.start()
        self.assertEqual(result["error"], "lab_guest_acl_download_timeout")
        row, = self.jobs.jobs("assistant")["jobs"]
        self.assertEqual(row["state"], "start_failed")
        self.assertEqual(row["start_error"], "lab_guest_acl_download_timeout")
        self.assertFalse(managed_activity.held(self.root))
        self.assertFalse((self.jobs._folder(row["id"]) / "media").exists())
        self.backend.start_guest.assert_not_called()

    def test_refused_without_tools_verified_image_or_headroom(self):
        self.jobs.enroll("assistant")
        self.guest.status.return_value = {"checks": {"tools_installed": False}}
        self.assertEqual(self.start()["error"], "lab_guest_tools_missing_install_kvm_lab")
        self.guest.status.return_value = {"checks": {"tools_installed": True}}
        self.guest.image.side_effect = lab_guest.GuestError("lab_guest_image_changed")
        self.assertEqual(self.start()["error"], "lab_guest_image_changed")
        self.guest.image.side_effect = None
        self.jobs.memory = lambda: 4 << 30
        self.assertEqual(self.start()["error"], "lab_insufficient_headroom")
        self.assertEqual(self.start(scenario="guest_restore")["error"], "lab_scenario_not_implemented")
        self.backend.start_guest.assert_not_called()
        self.assertFalse(managed_activity.held(self.root))

    def test_scenario_is_in_the_fixed_vocabulary(self):
        self.assertEqual(dev_lab_policy.SCENARIOS["guest_claimed_paths"][2], "STYNPILOT_CLAIMED_PATHS_OK")
        self.assertEqual(dev_lab_policy.scenario_request(COMMIT, "guest_claimed_paths")["scenario"], "guest_claimed_paths")


if __name__ == "__main__":
    unittest.main()
