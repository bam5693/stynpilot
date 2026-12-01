"""Regression checks for narrow job-output filename rendering."""
import unittest

from stynpilot import redact


class JobPathRedactionTests(unittest.TestCase):
    def test_readable_diagnostic_paths(self):
        paths = (
            "docs/DEV49_SANDBOX_IMPROVEMENTS.md",
            "/usr/lib/python3/dist-packages/websockets/legacy/__init__.py",
            "tests/test_dev46_1_browser.py",
        )
        for path in paths:
            with self.subTest(path=path):
                self.assertEqual(redact.redact("  " + path + ":17:", job_paths=True),
                                 ("  " + path + ":17:", {}))

    def test_explicit_tokens_and_assignments_still_redacted(self):
        fake = "gh" + "p_" + ("Ab9X" * 9)
        raw = "  docs/" + fake + ".md"
        clean, found = redact.redact(raw, job_paths=True)
        self.assertNotIn(fake, clean)
        self.assertTrue(found)
        sample = "docs/DEV49_SANDBOX_IMPROVEMENTS.md"
        clean, found = redact.redact("password=" + sample, job_paths=True)
        self.assertNotIn(sample, clean)
        self.assertTrue(found)

    def test_opaque_strings_and_mixed_case_path_components_still_redacted(self):
        opaque = "aB2cD3eF4gH5iJ6kL7mN8oP9qR0sT1uV"
        for raw in (opaque, "docs/" + opaque + ".md", "other/" + opaque + ".txt"):
            with self.subTest(raw=raw):
                clean, found = redact.redact(raw, job_paths=True)
                self.assertNotIn(opaque, clean)
                self.assertTrue(found)

    def test_default_redaction_unchanged(self):
        path = "/usr/lib/python3/dist-packages/websockets/legacy/__init__.py"
        self.assertTrue(redact.redact("  " + path + ":17:")[1])
