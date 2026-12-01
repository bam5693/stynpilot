"""Dev46: language toolchain detection and lock-file-pinned dependency fetch."""
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from stynpilot import toolchains as tc


class ToolchainTests(unittest.TestCase):
    def test_detect_and_plans(self):
        with tempfile.TemporaryDirectory() as ws:
            for name in ("package-lock.json", "package.json", "Cargo.lock", "go.mod"):
                Path(ws, name).write_text("{}")
            Path(ws, "requirements.txt").write_text("requests==2.0\n")
            found = tc.detect(ws, run=lambda argv, **kw: SimpleNamespace(
                returncode=0 if argv[0] in ("node", "npm", "python3") else 1, stdout=b"v1.2.3\n"))
            self.assertEqual(set(found["ecosystems"]), {"npm", "python", "rust", "go"})
            self.assertEqual(found["fetchable"], {"npm": True, "python": False, "rust": True, "go": False})
            self.assertIn("cargo", found["missing_packages"])
            self.assertEqual(tc.fetch_plan("python", {"requirements.txt"}, ws), (None, "toolchain_lockfile_missing_or_unhashed"))
            Path(ws, "requirements.txt").write_text("requests==2.0 \\\n    --hash=sha256:" + "a" * 64 + "\n")
            plan, refusal = tc.fetch_plan("python", {"requirements.txt"}, ws)
            self.assertIsNone(refusal)
            self.assertIn("--only-binary=:all:", plan[1])
            calls = []
            result = tc.fetch(ws, "npm", 1000, run=lambda argv, **kw: calls.append(argv) or SimpleNamespace(
                returncode=0, stdout=b"added 3 packages\n"))
            self.assertTrue(result["ok"])
            self.assertIn("--working-directory=" + ws, calls[0])
            self.assertEqual(calls[0][-5:], ["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"])
        for bad in ("ws:ruby", "WS:npm", "ws"):
            with self.assertRaises(tc.ToolchainError):
                tc.split_target(bad)


if __name__ == "__main__":
    unittest.main()
