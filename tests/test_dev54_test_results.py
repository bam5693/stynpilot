"""Dev54: structured test results never claim more than the job and its output show."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))

from stynpilot.test_results import summarize

PYTEST_OK = """........................................ [ 40%]
SKIPPED [1] tests/test_selftest_scratch.py:42: needs root (the real self-test runs as root)
1644 passed, 135 skipped, 55 warnings, 943 subtests passed in 143.00s (0:02:22)
"""
PYTEST_FAIL = """..F..E
=========================== short test summary info ============================
FAILED tests/test_a.py::T::test_one - AssertionError: 1 != 2
FAILED tests/test_a.py::T::test_one - AssertionError: 1 != 2
ERROR tests/test_b.py::test_two - RuntimeError
=================== 1 failed, 4 passed, 1 error in 0.52s ===================
"""
UNITTEST_FAIL = """F.s
======================================================================
FAIL: test_x (test_mod.Case.test_x)
----------------------------------------------------------------------
Ran 3 tests in 0.004s

FAILED (failures=1, skipped=1)
"""
UNITTEST_OLD_STYLE_FAIL = "FAIL: test_x (test_mod.Case)\nRan 2 tests in 0.010s\n\nFAILED (failures=1)\n"
UNITTEST_OK = "..\n----------------------------------------------------------------------\nRan 2 tests in 0.001s\n\nOK\n"
CARGO = ("test result: ok. 10 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.20s\n"
         "test result: FAILED. 2 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.05s\n")
TAP = "# tests 12\n# pass 11\n# fail 1\n# skipped 0\n"


def status(recipe="pytest", state="done", exit_code=0, **extra):
    return {"id": "a" * 32, "recipe": recipe, "state": state, "exit_code": exit_code, **extra}


class TestResults(unittest.TestCase):
    def test_pytest_success_counts_and_duration(self):
        result = summarize(status(), PYTEST_OK)
        self.assertEqual((result["ok"], result["result"], result["passed"], result["failed"], result["skipped"],
                          result["subtests_passed"], result["duration_seconds"]),
                         (True, "passed", 1644, 0, 135, 943, 143.0))

    def test_pytest_failures_list_each_test_once(self):
        result = summarize(status(state="failed", exit_code=1), PYTEST_FAIL)
        self.assertFalse(result["ok"])
        self.assertEqual((result["passed"], result["failed"], result["errors"]), (4, 1, 1))
        self.assertEqual(result["failed_tests"], ["tests/test_a.py::T::test_one", "tests/test_b.py::test_two"])

    def test_a_clean_looking_summary_with_a_bad_exit_is_never_ok(self):
        result = summarize(status(exit_code=3), PYTEST_OK)
        self.assertFalse(result["ok"])
        self.assertEqual(result["result"], "inconsistent")

    def test_timeouts_cancellations_and_running_jobs_are_never_ok(self):
        for state in ("timeout", "cancelled", "lost", "running"):
            with self.subTest(state=state):
                result = summarize(status(state=state, exit_code=None), PYTEST_OK)
                self.assertFalse(result["ok"])
                self.assertNotIn("passed", result)

    def test_no_tests_and_unrecognized_output(self):
        self.assertEqual(summarize(status(), "no tests ran in 0.01s\n")["result"], "no_tests_ran")
        self.assertFalse(summarize(status(), "no tests ran in 0.01s\n")["ok"])
        unknown = summarize(status(), "something else entirely\n")
        self.assertEqual((unknown["ok"], unknown["result"]), (False, "unrecognized"))
        other = summarize(status(recipe="git-status"), "## main\n")
        self.assertEqual((other["result"], other["ok"], other["job_succeeded"]), ("not_a_test_recipe", False, True))

    def test_unittest_cargo_and_node(self):
        result = summarize(status(recipe="python-unittest", state="failed", exit_code=1), UNITTEST_FAIL)
        self.assertEqual((result["passed"], result["failed"], result["skipped"], result["ok"]), (1, 1, 1, False))
        self.assertEqual(result["failed_tests"], ["test_mod.Case.test_x"])
        old = summarize(status(recipe="python-unittest", state="failed", exit_code=1), UNITTEST_OLD_STYLE_FAIL)
        self.assertEqual(old["failed_tests"], ["test_mod.Case.test_x"])
        self.assertTrue(summarize(status(recipe="python-unittest"), UNITTEST_OK)["ok"])
        cargo = summarize(status(recipe="cargo-test", state="failed", exit_code=101), CARGO)
        self.assertEqual((cargo["passed"], cargo["failed"], cargo["skipped"], cargo["ok"]), (12, 1, 1, False))
        node = summarize(status(recipe="npm-test", state="failed", exit_code=1), TAP)
        self.assertEqual((node["tool"], node["passed"], node["failed"]), ("node-test", 11, 1))

    def test_failed_test_list_is_bounded(self):
        lines = "".join("FAILED tests/t.py::test_%d - x\n" % i for i in range(80))
        result = summarize(status(state="failed", exit_code=1), lines + "== 80 failed in 1.00s ==\n")
        self.assertEqual((len(result["failed_tests"]), result["failed_tests_omitted"]), (50, 30))

    # -- ChatGPT's Dev54 review: never a pass on incomplete or contradictory evidence ---------------------------
    def test_failed_subtests_are_a_failure(self):
        result = summarize(status(), "1 passed, 1 subtests failed in 1.00s\n")
        self.assertEqual((result["ok"], result["result"], result["subtests_failed"]), (False, "inconsistent", 1))
        failed = summarize(status(state="failed", exit_code=1), "1 passed, 1 subtests failed in 1.00s\n")
        self.assertEqual((failed["ok"], failed["result"]), (False, "failed"))

    def test_partial_output_never_passes(self):
        for kwargs, extra in (({"truncated": True}, {}), ({}, {"truncated": 1})):
            with self.subTest(kwargs=kwargs, extra=extra):
                result = summarize(status(**extra), PYTEST_OK, **kwargs)
                self.assertEqual((result["ok"], result["result"], result["output_truncated"]),
                                 (False, "output_incomplete", True))
        missing = summarize(status(), "......", truncated=True)
        self.assertEqual((missing["ok"], missing["result"]), (False, "output_incomplete"))

    def test_a_failed_state_with_exit_zero_is_inconsistent(self):
        result = summarize(status(state="failed", exit_code=0), PYTEST_OK)
        self.assertEqual((result["ok"], result["result"], result["job_succeeded"]), (False, "inconsistent", False))

    def test_more_than_one_summary_is_ambiguous(self):
        twice = PYTEST_OK + "1 passed in 0.01s\n"
        self.assertEqual(summarize(status(), twice)["result"], "ambiguous_output")
        mixed = UNITTEST_OK + "# pass 3\n# fail 0\n"
        result = summarize(status(recipe="make"), mixed)
        self.assertEqual((result["ok"], result["result"]), (False, "ambiguous_output"))
        tap = "# pass 3\n# fail 0\n# fail 2\n"
        self.assertFalse(summarize(status(recipe="npm-test"), tap)["ok"])
        two_unittest = UNITTEST_OK + UNITTEST_OK
        self.assertEqual(summarize(status(recipe="python-unittest"), two_unittest)["result"], "ambiguous_output")

    def test_malformed_or_contradictory_unittest_counts(self):
        for text in ("Ran 2 tests in 0.1s\n\nFAILED (failures=x)\n", "Ran 2 tests in 0.1s\n\nOK (failures=1)\n",
                     "Ran 2 tests in 0.1s\n\nFAILED\n", "Ran 1 tests in 0.1s\n\nFAILED (failures=3)\n"):
            with self.subTest(text=text):
                result = summarize(status(recipe="python-unittest"), text)
                self.assertEqual((result["ok"], result["result"]), (False, "malformed_output"))

    def test_dev55_duplicate_or_unknown_unittest_counts_and_tap_totals(self):
        for text in ("Ran 3 tests in 0.1s\n\nFAILED (failures=1, failures=0)\n",
                     "Ran 3 tests in 0.1s\n\nOK (successes=3)\n", "Ran 3 tests in 0.1s\n\nOK (skipped)\n"):
            with self.subTest(text=text):
                self.assertEqual(summarize(status(recipe="python-unittest"), text)["result"], "malformed_output")
        self.assertEqual(summarize(status(recipe="npm-test"), "# tests 5\n# pass 3\n# fail 0\n")["result"],
                         "malformed_output")
        self.assertTrue(summarize(status(recipe="npm-test"), "# tests 4\n# pass 3\n# fail 0\n# skipped 1\n")["ok"])
        self.assertTrue(summarize(status(recipe="python-unittest"),
                                  "Ran 3 tests in 0.1s\n\nOK (skipped=1, expected failures=1)\n")["ok"])

    def test_only_a_complete_consistent_run_is_ok(self):
        result = summarize(status(), PYTEST_OK)
        self.assertEqual((result["ok"], result["result"], result["evidence"]), (True, "passed", "log_summary"))


if __name__ == "__main__":
    unittest.main()
