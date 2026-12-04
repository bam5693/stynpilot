'''Dev67: every answer through the versioned door carries one status and a next step.'''
import unittest

from stynpilot import capability_status as cs


class StatusTests(unittest.TestCase):
    def test_existing_codes_map_to_the_six_statuses(self):
        cases = {
            'host_memory_budget_full': 'waiting', 'workspace_busy_with_job': 'waiting',
            'delegated_automation_paused': 'waiting', 'managed_activity_busy': 'waiting',
            'rate_limited_try_again_in_a_minute': 'waiting',
            'needs_owner_approval': 'needs_fingerprint', 'local_ai_runtime_not_approved': 'needs_fingerprint',
            'fresh_authorization_required': 'needs_fingerprint',
            'lab_guest_tools_missing_install_kvm_lab': 'needs_prerequisite', 'lab_enrollment_required': 'needs_prerequisite',
            'host_resources_unreadable': 'needs_prerequisite', 'python_plan_missing_for_exact_lock': 'needs_prerequisite',
            'outside_safety_invariant': 'prohibited', 'workspace_not_allowed': 'prohibited',
            'local_ai_runtime_path_in_ai_writable_folder': 'prohibited', 'client_not_enrolled_or_revoked': 'prohibited',
            'lab_scenario_not_implemented': 'new_feature', 'capability_unknown_or_version_unsupported': 'new_feature',
            'capability_arguments_invalid': 'failed', '': 'failed', None: 'failed',
        }
        for code, status in cases.items():
            self.assertEqual(cs.classify(code), status, code)

    def test_annotate_adds_fields_and_never_changes_outcome(self):
        refused = cs.annotate({'ok': False, 'error': 'host_cpu_budget_full', 'detail': 1})
        self.assertEqual((refused['ok'], refused['error'], refused['detail']), (False, 'host_cpu_budget_full', 1))
        self.assertEqual((refused['status'], refused['color']), ('waiting', 'blue'))
        self.assertIn('job_queue_submit', refused['next_step'])
        nested = cs.annotate({'ok': True, 'result': {'ok': False, 'error': 'outside_safety_invariant'}})
        self.assertEqual((nested['ok'], nested['status'], nested['color']), (True, 'prohibited', 'red'))
        self.assertEqual(cs.annotate({'ok': True, 'result': {}}), {'ok': True, 'result': {}})   # success unchanged
        self.assertEqual(cs.annotate(['x']), ['x'])
        already = {'ok': True, 'status': 'done'}
        self.assertIs(cs.annotate(already), already)                    # an operation's own status field wins

    def test_every_status_has_a_color_and_next_step(self):
        for status in cs.COLORS:
            self.assertIn(status, cs._FIX)


if __name__ == '__main__':
    unittest.main()
