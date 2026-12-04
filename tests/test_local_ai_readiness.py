import json
import unittest
from pathlib import Path
from stynpilot import local_ai, local_ai_readiness as ready

class ContainmentTests(unittest.TestCase):
    def setUp(self):
        self.inventory = {"models": [{"model": local_ai.MODEL, "digest": local_ai.MODEL_MANIFEST_SHA256}]}
        self.uid = 1000
        self.cg = "/user.slice/user-1000.slice/user@1000.service/app.slice/" + ready.UNIT
        self.info = f"ActiveState=active\nMainPID=123\nControlGroup={self.cg}\nKillMode=control-group\n"
        self.listener = 'LISTEN 0 4096 127.0.0.1:11435 0.0.0.0:* users:(("ollama",pid=123,fd=3))'
        self.data = {
            "/proc/123/comm": b"ollama\n", "/proc/123/status": b"Uid:\t1000\t1000\t1000\t1000\n",
            "/proc/123/cgroup": ("0::"+self.cg+"\n").encode(),
            "/proc/123/environ": b"\0".join(k+b"="+v for k,v in ready.ENV_REQUIRED.items()) + b"\0PRIVATE=synthetic-secret\0",
        }
        for key,value in {"memory.high":str(7*ready.GIB),"memory.max":str(9*ready.GIB),
                          "memory.swap.max":"0","pids.max":"128","cpu.max":"400000 100000",
                          "memory.current":"123456"}.items():
            self.data["/sys/fs/cgroup"+self.cg+"/"+key]=value.encode()
    def run_cmd(self, argv):
        if argv == ready.SHOW: return self.info
        if argv == ready.LISTEN: return self.listener
        self.fail("unexpected command")
    def read(self,path,limit=65536):
        value=self.data[str(path)]
        if len(value)>limit: raise ValueError("oversize")
        return value
    def report(self):
        return ready.inspect(run=self.run_cmd, read=self.read, uid=self.uid,
                             inventory=lambda: json.dumps(self.inventory).encode())
    def test_ready_and_private_environment(self):
        r=self.report()
        self.assertTrue(r["resource_checks_passed"],r)
        self.assertNotIn("synthetic-secret",repr(r))
    def test_model_manifest_pin_ignores_namesakes_and_refuses_ambiguity(self):
        model = self.inventory["models"][0]
        self.assertTrue(self.report()["model_pin_verified"])
        self.inventory["models"].append(model.copy())
        self.assertFalse(self.report()["model_pin_verified"])
        self.inventory["models"].pop()
        model["digest"] = "0" * 64
        self.assertTrue(self.report()["resource_checks_passed"])
        self.assertEqual(self.report()["error"], "local_ai_model_pin_mismatch")

    def test_missing_or_unbounded_limits(self):
        # Dev67: readiness ceilings scale with the machine; pin the reviewed fixed ceilings for this check.
        from unittest.mock import patch as _patch
        from stynpilot import local_ai_readiness as _readiness
        pinned = _patch.object(_readiness, "ceilings", lambda: None)
        pinned.start()
        self.addCleanup(pinned.stop)
        for key,value in (("memory.max",b"max"),("memory.high",b"max"),
                          ("cpu.max",b"max 100000"),("pids.max",b"max"),
                          ("memory.swap.max",b"1"),("memory.max",b"99999999999"),
                          ("cpu.max",b"600000 100000")):
            path="/sys/fs/cgroup"+self.cg+"/"+key
            original=self.data[path]
            self.data[path]=value
            self.assertFalse(self.report()["resource_checks_passed"],key)
            self.data[path]=original
    def test_unbounded_controls_report_failed_checks_and_keep_other_evidence(self):
        changes = {"memory.high": b"max", "memory.swap.max": b"max", "pids.max": b"max",
                   "cpu.max": b"max 100000"}
        for key, raw in changes.items():
            self.data["/sys/fs/cgroup" + self.cg + "/" + key] = raw
        result = self.report()
        self.assertEqual(result["error"], "local_ai_containment_required")
        for check in ("memory_high", "swap_disabled", "tasks_max", "cpu_quota"):
            self.assertIs(result["checks"][check], False)
        self.assertIsNone(result["limits"]["memory_high_bytes"])
        self.assertTrue(result["checks"]["loopback_listener"])
        self.assertTrue(result["checks"]["stable_unit"])
        self.assertFalse(result["resource_checks_passed"])

    def test_wrong_identity_or_cgroup(self):
        self.data["/proc/123/cgroup"]=b"0::/unrelated"
        self.assertFalse(self.report()["resource_checks_passed"])
        self.data["/proc/123/cgroup"]=("0::"+self.cg).encode()
        self.data["/proc/123/status"]=b"Uid: 0 0 0 0"
        self.assertFalse(self.report()["resource_checks_passed"])
    def test_listener_scope_and_identity(self):
        old=self.listener
        for s in (old.replace("127.0.0.1:","0.0.0.0:"),old.replace("pid=123","pid=456"),old+"\n"+old,""):
            self.listener=s
            self.assertFalse(self.report()["resource_checks_passed"])
    def test_environment_required_and_duplicate_refused(self):
        old=self.data["/proc/123/environ"]
        for s in (old.replace(b"OLLAMA_NO_CLOUD=1",b"OLLAMA_NO_CLOUD=0"),
                  old+b"OLLAMA_HOST=127.0.0.1:11435\0",b""):
            self.data["/proc/123/environ"]=s
            self.assertFalse(self.report()["resource_checks_passed"])
    def test_missing_evidence_or_restart(self):
        old=self.info
        self.info=old.replace("ActiveState=active","ActiveState=inactive")
        self.assertFalse(self.report()["resource_checks_passed"])
        self.info=old
        calls=[]
        def run(argv):
            if argv == ready.SHOW:
                calls.append(1)
                return old if len(calls)==1 else old.replace("123","124")
            return self.listener
        self.assertFalse(ready.inspect(run=run,read=self.read,uid=self.uid,inventory=lambda: b"{}")["resource_checks_passed"])
        del self.data["/proc/123/comm"]
        self.assertFalse(self.report()["resource_checks_passed"])


class SandboxedOwnerServiceTests(ContainmentTests):
    """Dev41: the live owner service may not read another process's environ or socket owners."""
    def setUp(self):
        super().setUp()
        self.unit_env = "Environment=" + " ".join((k + b"=" + v).decode() for k, v in ready.ENV_REQUIRED.items())
        del self.data["/proc/123/environ"]
        self.listener = "LISTEN 0 4096 127.0.0.1:11435 0.0.0.0:*"

    def run_cmd(self, argv):
        if argv == ready.ENV_SHOW:
            return self.unit_env + "\n"
        return super().run_cmd(argv)

    def read(self, path, limit=65536):
        if str(path) == "/proc/123/environ":
            raise PermissionError("environ not readable from the owner service sandbox")
        return super().read(path, limit)

    def test_ready_and_private_environment(self):
        report = self.report()
        self.assertFalse(report["resource_checks_passed"], report)              # weaker evidence never passes
        self.assertEqual((report["environment_source"], report["listener_source"]), ("unit", "address_only"))
        self.assertEqual(report["error"], "local_ai_process_evidence_unavailable")
        self.assertTrue(all(v for k, v in report["checks"].items() if k != "process_evidence"))
        self.assertFalse(report["model_pin_verified"] and report["resource_checks_passed"])

    def test_configured_values_changed_without_restart_or_another_process_on_the_port_never_pass(self):
        self.listener = 'LISTEN 0 4096 127.0.0.1:11435 0.0.0.0:* users:(("python3",pid=456,fd=3))'
        self.assertFalse(self.report()["resource_checks_passed"])
        self.listener = "LISTEN 0 4096 127.0.0.1:11435 0.0.0.0:*"
        self.assertFalse(self.report()["resource_checks_passed"])

    def test_environment_required_and_duplicate_refused(self):
        old = self.unit_env
        for s in (old.replace("OLLAMA_NO_CLOUD=1", "OLLAMA_NO_CLOUD=0"), old + " OLLAMA_HOST=127.0.0.1:11435",
                  "Environment=", old.replace("OLLAMA_HOST=", 'OLLAMA_HOST="') + '"', ""):
            with self.subTest(s=s):
                self.unit_env = s
                self.assertFalse(self.report()["resource_checks_passed"])

    def test_listener_scope_and_identity(self):
        old = self.listener
        for s in (old.replace("127.0.0.1:", "0.0.0.0:"), old + "\n" + old, "",
                  old + ' users:(("python3",pid=456,fd=3))'):
            self.listener = s
            self.assertFalse(self.report()["resource_checks_passed"])

    test_model_manifest_pin_ignores_namesakes_and_refuses_ambiguity = None
