import unittest

from stynpilot.server import readiness


class Refused(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def rows(result):
    return {row["capability"]: row for row in result["capabilities"]}


def probes(**overrides):
    base = {
        "runner": lambda: {"enabled": True, "gate_open": True, "workspaces": ["local-ai-pilot", "app"]},
        "automation": lambda: {"paused": False, "revision": 3, "history": []},
        "local_ai": lambda: {"resource_checks_passed": True, "model_pin_verified": True},
        "local_ai_claim": lambda: {"reserved": False, "claim_job_id": None},
        "dev_lab_guest": lambda: {"launch_ready": True, "checks": {"tools": True, "image": True}},
        "software_profile": lambda: {"active": True, "suspended": False, "grant": {}},
        "service_profile": lambda: {"suspended": False, "grant": {"expires": 2e9, "targets": ["a.service"]}},
        "worker_tools": lambda: {"opencode": {"installed": True, "verified": True},
                                 "browser": {"installed": True, "verified": True}, "guest_confinement_proven": True},
        "system_services": lambda: {"summary": {"loaded": 90}},
        "applications": lambda: {"applications": [{"id": "x"}], "omitted": {}},
        "npm": lambda: {"installed": True},
    }
    base.update(overrides)
    return base


class ReadinessTests(unittest.TestCase):
    def test_everything_ready_separates_supported_from_not_in_build(self):
        result = readiness.build(probes(), clock=lambda: 1e9)
        got = rows(result)
        for name in ("runner", "local_ai_inference", "kvm_lab", "ubuntu_packages", "user_services", "files_and_git",
                     "coding_worker", "browser_testing", "npm_offline_install", "system_service_inventory",
                     "application_discovery"):
            self.assertTrue(got[name]["ready"], name)
            self.assertIsNone(got[name]["blocked"], name)
            self.assertIsNone(got[name]["next"], name)
        for name in ("system_service_changes", "desktop_applications", "gui_interaction", "containers", "power_changes"):
            self.assertFalse(got[name]["supported"])
            self.assertFalse(got[name]["ready"])
            self.assertEqual(got[name]["blocked"], "not_delegated_in_this_build")
        self.assertIn("containers", result["summary"]["unsupported"])
        self.assertEqual(got["user_services"]["units"], 1)

    def test_retained_reservation_blocks_inference_and_lab_with_the_green_next_step(self):
        got = rows(readiness.build(probes(local_ai_claim=lambda: {"reserved": True, "claim_job_id": "a" * 32})))
        self.assertEqual(got["local_ai_inference"]["blocked"], "local_ai_reservation_retained")
        self.assertIn("local-ai.settlement-verify", got["local_ai_inference"]["next"])
        self.assertEqual(got["kvm_lab"]["blocked"], "managed_activity_busy")

    def test_unsupported_versus_not_authorized_versus_not_ready(self):
        got = rows(readiness.build(probes(
            software_profile=lambda: {"active": False, "suspended": False, "grant": None},
            service_profile=lambda: {"suspended": False, "grant": {"expires": 10, "targets": []}},
            dev_lab_guest=lambda: {"launch_ready": False, "checks": {"tools": False, "image": True}}), clock=lambda: 100))
        self.assertTrue(got["ubuntu_packages"]["supported"])
        self.assertFalse(got["ubuntu_packages"]["authorized"])
        self.assertEqual(got["ubuntu_packages"]["blocked"], "software_profile_not_granted")
        self.assertEqual(got["user_services"]["blocked"], "service_profile_not_granted")      # expired grant
        self.assertEqual(got["kvm_lab"]["blocked"], "lab_check_failed_tools")
        self.assertFalse(got["kvm_lab"]["installed"])

    def test_stopped_service_points_to_runtime_policy_or_green_start(self):
        stopped = {"approved": False, "runtime_intact": None, "unit": {"load": "not-found", "active": "inactive"}}
        got = rows(readiness.build(probes(local_ai_runtime=lambda: stopped)))
        self.assertEqual(got["local_ai_inference"]["blocked"], "local_ai_service_stopped")
        self.assertIn("request-runtime", got["local_ai_inference"]["next"])
        got = rows(readiness.build(probes(local_ai_runtime=lambda: dict(stopped, approved=True, runtime_intact=True))))
        self.assertEqual(got["local_ai_inference"]["next"], "local-ai.runtime-start")
        got = rows(readiness.build(probes(local_ai_runtime=lambda: dict(stopped, approved=True, runtime_intact=False))))
        self.assertEqual(got["local_ai_inference"]["blocked"], "local_ai_runtime_bytes_changed")
        running = dict(stopped, approved=True, runtime_intact=True, unit={"load": "loaded", "active": "active"},
                       running_is_approved_runtime=True)
        self.assertTrue(rows(readiness.build(probes(local_ai_runtime=lambda: running)))["local_ai_inference"]["ready"])
        other = dict(running, running_is_approved_runtime=False)
        self.assertEqual(rows(readiness.build(probes(local_ai_runtime=lambda: other)))["local_ai_inference"]["blocked"],
                         "local_ai_unmanaged_instance_running")

    def test_worker_and_npm_rows_name_the_exact_missing_step(self):
        got = rows(readiness.build(probes(worker_tools=lambda: {
            "opencode": {"installed": False, "verified": False, "error": "opencode_not_installed"},
            "browser": {"installed": False, "verified": False, "error": "browser_not_installed"},
            "guest_confinement_proven": False}, npm=lambda: {"installed": False})))
        self.assertEqual(got["coding_worker"]["blocked"], "opencode_not_installed")
        self.assertIn("request-opencode-install", got["coding_worker"]["next"])
        self.assertEqual(got["browser_testing"]["blocked"], "browser_not_installed")
        self.assertEqual(got["npm_offline_install"]["blocked"], "npm_not_installed")
        got = rows(readiness.build(probes(worker_tools=lambda: {
            "opencode": {"installed": True, "verified": True}, "browser": {"verified": True},
            "guest_confinement_proven": False})))
        self.assertEqual(got["coding_worker"]["blocked"], "local_coding_requires_guest_confinement")

    def test_pause_and_missing_pilot_and_gate(self):
        got = rows(readiness.build(probes(automation=lambda: {"paused": True})))
        self.assertEqual(got["automation"]["blocked"], "delegated_automation_paused")
        self.assertEqual(got["local_ai_inference"]["blocked"], "delegated_automation_paused")
        self.assertEqual(got["ubuntu_packages"]["blocked"], "delegated_automation_paused")
        got = rows(readiness.build(probes(runner=lambda: {"enabled": True, "gate_open": False, "workspaces": ["app"]})))
        self.assertEqual(got["runner"]["blocked"], "runner_selftest_required")
        self.assertEqual(got["local_ai_inference"]["blocked"], "pilot_workspace_not_authorized")
        got = rows(readiness.build(probes(runner=lambda: {"enabled": False, "gate_open": False, "workspaces": []})))
        self.assertEqual(got["runner"]["blocked"], "runner_not_set_up")

    def test_probe_failures_are_contained_and_never_leak_text(self):
        def boom():
            raise RuntimeError("/home/owner/secret token=abc")
        def refused():
            raise Refused("client_not_enrolled_or_revoked")
        result = readiness.build(probes(local_ai=boom, software_profile=refused, runner=lambda: "not a dict"))
        got = rows(result)
        self.assertEqual(got["local_ai_inference"]["probe_error"], "probe_unavailable")
        self.assertEqual(got["ubuntu_packages"]["blocked"], "client_not_enrolled_or_revoked")
        self.assertEqual(got["runner"]["probe_error"], "probe_invalid")
        self.assertNotIn("secret", repr(result))
        self.assertNotIn("token", repr(result))
        partial = readiness.build({})
        self.assertEqual([row["capability"] for row in partial["capabilities"] if row["ready"]], ["hardware_inventory"])


if __name__ == "__main__":
    unittest.main()
