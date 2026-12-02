"""Dev46 through the real interface: official MCP client → Streamable HTTP → owner tools → BrokerClient → a real
BrokerService and Executor on a real Unix socket (non-root fixture state). Checks that the new operations are
discoverable with the right permission class and that power status/fence/cancel, readiness and grant refusals
behave end to end.
"""
import asyncio
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import Mock

sys.path.insert(0, os.path.dirname(__file__))
import loopback  # noqa: E402

try:
    import uvicorn
    from mcp import ClientSession
    from mcp.client.streamable_http import streamablehttp_client
    import test_runner_tools as fixtures
    from test_dev45_mcp_http import _client_factory
    from stynpilot.server.app import create_server
except ImportError:  # pragma: no cover
    create_server = None


class GenerationGrants(fixtures.Grants if create_server else object):
    def generation(self):                          # the owner's device-grant generation (stable in this test)
        return 7


@unittest.skipIf(create_server is None, "MCP SDK not installed")
class Dev46OverHTTP(unittest.TestCase):
    def setUp(self):
        loopback.install(self)
        from datetime import datetime, timezone
        from stynpilot.broker.executor import Executor
        from stynpilot.broker.service import BrokerClient, BrokerService
        from stynpilot.requests import RequestStore
        from stynpilot.server.clients import EnrolledClients, RevocationFile
        from stynpilot.server.diag_tools import RateLimit
        from stynpilot.server.router import LocalOwnership, ReadRouter
        tmp = tempfile.TemporaryDirectory(dir=os.path.expanduser("~"))
        self.addCleanup(tmp.cleanup)
        root = Path(os.path.realpath(tmp.name))
        self.state = root / "installer"
        self.state.mkdir(mode=0o700)
        self.executor = Executor(state_dir=self.state, owner=fixtures.OWNER, device=fixtures.DEVICE, verifier=Mock(),
                                 require_root=False, passkeys=Mock(), owner_uid=os.getuid())
        self.addCleanup(lambda: os.close(self.executor._alive))
        self.service = BrokerService(socket_path=root / "s" / "installer.sock", executor=self.executor,
                                     allowed_uid=os.getuid())
        sock = self.service.bind()
        threading.Thread(target=self.service.serve_forever, daemon=True).start()
        self.addCleanup(sock.close)
        router = ReadRouter(tokens=fixtures.Tokens(),
                            ownership=LocalOwnership(grants=GenerationGrants(), owner_id=fixtures.OWNER,
                                                     device_id=fixtures.DEVICE),
                            read_health=lambda: {"cpu_usage_percent": 1.0})
        revocations = RevocationFile(root / "state" / "revoked-clients.json")
        revocations.provision()
        clients = EnrolledClients([{"client_id": "chatgpt-connector", "name": "chatgpt", "kind": "chatgpt"}],
                                  revocations=revocations)
        now = datetime.now(timezone.utc)                     # the real installer checks real expiry times
        self.store_clock = now
        (root / "StyNpilot-Projects").mkdir()
        self.port = loopback.free_port()
        server = create_server(
            router=router, resource_url=fixtures.AUDIENCE, allowed_hosts=["127.0.0.1:%d" % self.port],
            propose=dict(clients=clients, store=(store := RequestStore(root / "state" / "requests.sqlite3")),
                         approval_url="https://ryzen.example.test/app", clock=lambda: datetime.now(timezone.utc)),
            runner=dict(broker=BrokerClient(self.service.path), projects_dir=str(root / "StyNpilot-Projects"),
                        clock=lambda: datetime.now(timezone.utc), limiter=RateLimit(per_minute=1000),
                        lab_probe=Mock(return_value={"launch_enabled": False}),
                        inference_readiness_probe=Mock(return_value={"resource_checks_passed": True,
                                                                     "model_pin_verified": True}),
                        inference_worker_lease=nullcontext))
        self.store = store
        self.http = uvicorn.Server(uvicorn.Config(server.streamable_http_app(), host="127.0.0.1", port=self.port,
                                                  log_level="warning", lifespan="on"))
        thread = threading.Thread(target=self.http.run, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 10)
        self.addCleanup(setattr, self.http, "should_exit", True)
        deadline = time.monotonic() + 10
        while not self.http.started and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertTrue(self.http.started)

    def call(self, tool, arguments):
        url = "http://127.0.0.1:%d/mcp" % self.port

        async def run():
            async with streamablehttp_client(url, headers={"Authorization": "Bearer chatgpt"},
                                             httpx_client_factory=_client_factory(self.port)) as (read, write, _):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    result = await session.call_tool(tool, arguments)
                    if result.structuredContent and "ok" in result.structuredContent:
                        return result.structuredContent
                    return json.loads(result.content[0].text)
        return asyncio.run(run())

    def invoke(self, operation, arguments=None):
        return self.call("stynpilot_invoke", {"device_id": fixtures.DEVICE, "operation": operation, "version": 1,
                                              "arguments": arguments or {}})

    def test_dev46_operations_end_to_end(self):
        ops = {op["name"]: op["permission"] for op in self.call("stynpilot_capabilities",
                                                                {"device_id": fixtures.DEVICE})["result"]["operations"]}
        expected = {"power.request-change": "YELLOW", "power.status": "GREEN", "power.cancel": "GREEN",
                    "services.request-system-profile": "YELLOW", "services.system-change": "GREEN",
                    "services.system-profile": "GREEN", "desktop.request-profile": "YELLOW", "desktop.launch": "GREEN",
                    "desktop.close": "GREEN", "desktop.session-status": "GREEN", "hardware.request-profile": "YELLOW",
                    "hardware.set": "GREEN", "hardware.profile": "GREEN", "adapter.request-profile": "YELLOW",
                    "adapter.run": "GREEN", "containers.request-profile": "YELLOW", "containers.operate": "GREEN",
                    "vm.request-profile": "YELLOW", "vm.operate": "GREEN", "wol.operate": "GREEN",
                    "fan.set": "GREEN", "fan.restore": "GREEN", "screen.request-profile": "YELLOW",
                    "screen.start-session": "GREEN", "screen.input": "GREEN", "toolchain.fetch": "GREEN",
                    "toolchain.request-profile": "YELLOW", "system.doctor": "GREEN", "system.recover": "GREEN",
                    "approvals.request-batch": "YELLOW"}
        self.assertEqual({k: ops.get(k) for k in expected}, expected)

        status = self.invoke("power.status")
        self.assertTrue(status["ok"], status)
        self.assertIsNone(status["result"]["stynpilot"])

        ready = self.invoke("capabilities.readiness")
        rows = {row["capability"]: row for row in ready["result"]["capabilities"]}
        self.assertTrue(rows["power_changes"]["ready"], rows["power_changes"])
        for name, code in (("system_service_changes", "no_system_service_grant"),
                           ("desktop_applications", "no_desktop_app_grant"), ("hardware_controls", "no_hardware_grant")):
            self.assertEqual((rows[name]["supported"], rows[name]["ready"], rows[name]["blocked"]), (True, False, code))

        # A pending planned restart fences the real broker; MCP reads still work and cancel lifts it.
        from stynpilot.broker import power
        rid = "ab" * 32
        power.arm(self.state, rid, {"mode": "reboot", "client": "chatgpt", "delay_minutes": 30}, "boot")
        self.assertEqual(self.invoke("power.status")["result"]["stynpilot"]["request_id"], rid)
        refused = self.invoke("services.system-change", {"unit": "cups.service", "mode": "start"})
        self.assertFalse(refused["ok"], refused)
        ready = self.invoke("capabilities.readiness")
        rows = {row["capability"]: row for row in ready["result"]["capabilities"]}
        self.assertEqual(rows["power_changes"]["blocked"], "power_change_pending")
        self.assertFalse(self.invoke("power.cancel", {"request_id": "cd" * 32})["ok"])
        self.assertEqual(self.invoke("power.cancel", {"request_id": rid})["result"],
                         {"cancelled": True, "request_id": rid})
        self.assertIsNone(self.invoke("power.status")["result"]["stynpilot"])

        # Without a grant every bounded control is refused before anything runs.
        self.assertFalse(self.invoke("hardware.set", {"control": "audio.volume", "settings": {"percent": 20}})["ok"])
        self.assertFalse(self.invoke("hardware.set", {"control": "audio.volume", "settings": {"percent": 200}})["ok"])
        self.assertTrue(self.invoke("hardware.profile")["ok"])

        # One diagnostic report and the safe recovery, end to end through the real installer socket.
        report = self.invoke("system.doctor")
        self.assertTrue(report["ok"], report)
        self.assertIn("disks", report["result"])
        self.assertIsNone(report["result"]["power"]["stynpilot"])
        recovered = self.invoke("system.recover")
        self.assertTrue(recovered["ok"], recovered)
        self.assertEqual(recovered["result"]["fans_returned_to_firmware"], [])
        # A screen session cannot start without a grant.
        self.assertFalse(self.invoke("screen.start-session", {"minutes": 5})["ok"])


    def approve_on_phone(self, request_id):
        """What the owner's phone approval does: the installer's own challenge + passkey decision on the exact payload
        from the request store (only the WebAuthn ceremony itself is simulated)."""
        from unittest.mock import patch
        payload = self.store.payload(request_id)
        answer = self.service.handle({"op": "challenge", "payload": payload, "decision": "approve"})
        self.assertTrue(answer["ok"], answer)
        with patch.object(self.executor, "_prove", return_value=("p-" + os.urandom(6).hex(), {"kid": "phone"})), \
                patch.object(self.executor, "_used_passkey"):
            done = self.service.handle({"op": "runner_admin", "payload": payload,
                                        "challenge": answer["challenge"]["challenge"], "proof": "t"})
        self.assertTrue(done["ok"] and done["result"]["ok"], done)
        return answer["challenge"]["summary"], done["result"]

    def test_assistant_requests_grants_owner_approves_once_assistant_uses_them(self):
        from unittest.mock import patch
        from stynpilot import flatpak_apps, hardware_controls
        from stynpilot import adapters
        invalid = {"name": "say", "scope": "root", "executable": "/usr/bin/echo", "args": ["hello"]}
        refused = self.invoke("adapter.request-profile", {"mode": "grant", "days": 3, "definitions": [invalid]})
        self.assertEqual(refused.get("error"), "adapter_root_requires_typed_operation", refused)
        echo = {"name": "say", "scope": "root", "executable": "/usr/sbin/rfkill",
                "args": ["--json", "list"], "params": {}, "timeout": 5}
        digest_patch = patch.object(adapters, "program_digest", return_value="f" * 64)
        run_patch = patch.object(adapters, "run_root", return_value={"exit_code": 0, "output": "{}\n",
                                                                     "truncated": False, "redacted": {}})
        digest_patch.start()
        run_patch.start()
        self.addCleanup(digest_patch.stop)
        self.addCleanup(run_patch.stop)
        # Dev57: the assistant's own bounded hardware controls are GREEN: applied at once, no phone approval.
        green = self.invoke("hardware.request-profile", {"mode": "grant", "days": 3, "controls": ["audio.volume"]})
        self.assertTrue(green["ok"], green)
        self.assertEqual((green["result"]["state"], green["result"]["owner_approval_needed"]), ("done", False))
        ids = []
        for operation, arguments in (
                ("flatpak.request-profile", {"mode": "grant", "days": 3, "app_ids": ["org.gimp.GIMP"],
                                             "operations": ["install"]}),
                ("adapter.request-profile", {"mode": "grant", "days": 3, "definitions": [echo]})):
            filed = self.invoke(operation, arguments)
            self.assertTrue(filed["ok"], (operation, filed))
            ids.append(filed["result"]["request_id"])
        # Nothing else is usable before the owner approves.
        self.assertFalse(self.invoke("adapter.run", {"name": "say", "values": {}})["ok"])
        batch = self.invoke("approvals.request-batch", {"request_ids": ids})
        self.assertTrue(batch["ok"], batch)
        summary, result = self.approve_on_phone(batch["result"]["request_id"])
        self.assertEqual(result["completed"], 2)
        text = " ".join(summary)
        self.assertIn("/usr/sbin/rfkill --json list", text)
        # GREEN use, end to end: owner tools -> installer admission with the assistant's live authority -> action.
        said = self.invoke("adapter.run", {"name": "say", "values": {}})
        self.assertTrue(said["ok"], said)
        self.assertEqual(said["result"]["output"], "{}\n")
        self.assertFalse(self.invoke("adapter.run", {"name": "say", "values": {"word": "Hello; rm"}})["ok"])
        with patch.object(hardware_controls, "apply_owner", return_value={"percent": 30, "mute": False}) as audio:
            volume = self.invoke("hardware.set", {"control": "audio.volume", "settings": {"percent": 30}})
        self.assertTrue(volume["ok"], volume)
        audio.assert_called_once()
        with patch.object(flatpak_apps, "change", return_value={"app_id": "org.gimp.GIMP", "installed": True}), \
                patch("os.access", return_value=True):
            installed = self.invoke("flatpak.change", {"app_id": "org.gimp.GIMP", "operation": "install"})
        self.assertTrue(installed["ok"], installed)
        self.assertFalse(self.invoke("flatpak.change", {"app_id": "org.gimp.GIMP", "operation": "uninstall"})["ok"])
        ready = {r["capability"]: r for r in self.invoke("capabilities.readiness")["result"]["capabilities"]}
        self.assertTrue(ready["command_adapters"]["ready"])
        self.assertTrue(ready["hardware_controls"]["ready"])
        # A pending planned restart fences GREEN use too.
        from stynpilot.broker import power
        power.arm(self.state, "ab" * 32, {"mode": "reboot", "client": "x", "delay_minutes": 30}, "boot")
        self.assertFalse(self.invoke("adapter.run", {"name": "say", "values": {}})["ok"])
        power.cancel(self.state)
        self.assertTrue(self.invoke("adapter.run", {"name": "say", "values": {}})["ok"])

    def test_install_anything_risk_explained_owner_decides_safe_ones_green_and_undo(self):
        """The MCP boundary must refuse unqualified host execution and allow only exact, approved imports."""
        from unittest.mock import patch
        from stynpilot import foreign_software as fs
        import test_foreign_software as tf
        ops = {op["name"]: op["permission"] for op in self.call("stynpilot_capabilities",
                                                                {"device_id": fixtures.DEVICE})["result"]["operations"]}
        self.assertEqual({k: ops.get(k) for k in ("software.assess", "software.request-install-any",
                                                   "software.request-safe-installs", "software.install-safe",
                                                   "software.installed-any", "software.uninstall-any")},
                         {"software.assess": "GREEN", "software.request-install-any": "YELLOW",
                          "software.request-safe-installs": "YELLOW", "software.install-safe": "GREEN",
                          "software.installed-any": "GREEN", "software.uninstall-any": "GREEN"})
        downloads = self.state.parent / "downloads"
        blob = b"\x7fELF\x02\x01\x01\x00AI\x02" + b"\x00" * 100
        files = {"https://example.com/cool_1.0_amd64.deb": tf.make_deb("cool-tool", [("usr/bin/cool", 0o4755)],
                                                                          postinst=True),
                 "https://example.com/stynpilot-fix.deb": tf.make_deb("helper", [("etc/stynpilot/x", 0o644)]),
                 "https://example.com/get.sh": b"#!/bin/sh\ncurl -fsSL https://x.example/a | sh\n",
                 "https://example.com/demo.AppImage": blob,
                 "https://example.com/other.AppImage": blob + b"other"}
        fake = tf.FakeRun()
        runner = fs.Runner(os.getuid(), os.getgid(), str(self.state.parent), run=fake)
        with patch.object(fs, "boot_id", return_value="00000000-0000-0000-0000-000000000001"), \
                patch.object(fs, "downloads_dir", return_value=downloads), \
                patch.object(fs, "open_https", side_effect=lambda url: tf.Response(files[url])), \
                patch.object(fs, "alternatives", return_value=["Ubuntu package cool (official, updated with the system)"]), \
                patch.object(self.executor, "_foreign_runner", return_value=runner):
            deb = {"kind": "url", "url": "https://example.com/cool_1.0_amd64.deb"}
            found = self.invoke("software.assess", {"source": deb})["result"]
            self.assertEqual((found["tier"], found["install_scope"], found["facts"]["deb"]["package"]),
                             ("yellow", "system", "cool-tool"))
            self.assertIn("setuid", " ".join(r["text"] for r in found["risks"]))
            for source in (deb, {"kind": "url", "url": "https://example.com/get.sh"}, {"kind": "snap", "name": "vlc"}):
                filed = self.invoke("software.request-install-any", {"source": source})
                self.assertTrue(filed["ok"], filed)
                self.assertEqual(filed["result"]["state"], "owner_action_required")
                self.assertNotIn("request_id", filed["result"])
            self.assertEqual(fake.calls, [])
            self.assertEqual(self.invoke("software.installed-any")["result"]["installs"], [])
            blocked = {"kind": "url", "url": "https://example.com/stynpilot-fix.deb"}
            self.assertEqual(self.invoke("software.assess", {"source": blocked})["result"]["tier"], "blocked")
            refused = self.invoke("software.request-install-any", {"source": blocked})
            self.assertEqual(refused.get("error"), "software_protects_stynpilot", refused)

            portable = {"kind": "url", "url": "https://example.com/demo.AppImage"}
            report = self.invoke("software.assess", {"source": portable})["result"]
            digest = report["facts"]["sha256"]
            filed = self.invoke("software.request-install-any", {"source": portable, "scope": "user", "sha256": digest})
            self.assertTrue(filed["ok"], filed)
            self.assertEqual(fake.calls, [])
            summary, result = self.approve_on_phone(filed["result"]["request_id"])
            self.assertTrue(result["undoable"], result)
            self.assertTrue(result["installed"].endswith("/Applications/demo.AppImage"), result)
            argv, stdin = fake.calls[-1]
            self.assertIn("--uid=%d" % os.getuid(), argv)
            self.assertEqual(stdin, blob)
            self.assertEqual(argv[-4], "file")
            self.assertEqual(argv[-1], digest)
            listed = self.invoke("software.installed-any")["result"]["installs"]
            self.assertEqual(len(listed), 1)
            self.assertTrue(listed[0]["undoable"])
            removed = self.invoke("software.uninstall-any", {"install_id": listed[0]["id"]})
            self.assertTrue(removed["ok"] and removed["result"]["removed"], removed)
            self.assertEqual(fake.calls[-1][0][-4], "remove")
            self.assertFalse(self.invoke("software.uninstall-any", {"install_id": listed[0]["id"]})["ok"])

            other = {"kind": "url", "url": "https://example.com/other.AppImage"}
            filed = self.invoke("software.request-install-any", {"source": other, "scope": "user"})
            self.assertTrue(filed["ok"], filed)
            staged = next(downloads.glob("*/other.AppImage"))
            staged.write_bytes(blob + b"changed")
            payload = self.store.payload(filed["result"]["request_id"])
            answer = self.service.handle({"op": "challenge", "payload": payload, "decision": "approve"})
            self.assertTrue(answer["ok"], answer)
            calls = len(fake.calls)
            with patch.object(self.executor, "_prove", return_value=("p-x", {"kid": "phone"})), \
                    patch.object(self.executor, "_used_passkey"):
                done = self.service.handle({"op": "runner_admin", "payload": payload,
                                            "challenge": answer["challenge"]["challenge"], "proof": "t"})
            self.assertEqual(done["result"]["stopped"], "foreign_install_file_changed", done)
            self.assertEqual(len(fake.calls), calls)

            vlc = {"kind": "snap", "name": "vlc"}
            self.assertEqual(self.invoke("software.assess", {"source": vlc})["result"]["tier"], "yellow")
            self.assertEqual(self.invoke("software.install-safe", {"source": vlc}).get("error"),
                             "safe_install_revision_review_required")
            classic = self.invoke("software.install-safe", {"source": {"kind": "snap", "name": "code", "classic": True}})
            self.assertEqual(classic.get("error"), "safe_install_needs_approval", classic)
            self.assertEqual(len(fake.calls), calls)


if __name__ == "__main__":
    unittest.main()
