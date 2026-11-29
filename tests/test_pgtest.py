"""Dev41: the throwaway PostgreSQL wrapper really starts a socket-only cluster, runs the tests and removes it."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from stynpilot import pgtest


def _pytest_available():
    return subprocess.run([sys.executable, "-c", "import pytest"], capture_output=True).returncode == 0


@unittest.skipUnless(pgtest.postgres_bin() and os.getuid() != 0 and _pytest_available(),
                     "needs PostgreSQL server binaries, pytest and a non-root account")
class ThrowawayPostgresTests(unittest.TestCase):
    def test_tests_reach_a_socket_only_database_that_is_gone_afterwards(self):
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder, True)
        psql = os.path.join(pgtest.postgres_bin(), "psql")
        (folder / "test_db.py").write_text(
            "import os, subprocess\n"
            "def test_database():\n"
            "    assert os.environ['PGHOST'].startswith('/tmp/pg-')\n"
            "    assert 'host=' in os.environ['DATABASE_URL']\n"
            "    out = subprocess.run([%r, '-tAc', \"select current_database(), current_setting('listen_addresses')\"],"
            " capture_output=True, text=True, check=True).stdout.strip()\n"
            "    assert out == 'test|', out\n"
            "    open('seen-host.txt', 'w').write(os.environ['PGHOST'])\n" % psql)
        cwd = os.getcwd()
        os.chdir(folder)
        self.addCleanup(os.chdir, cwd)
        with patch.dict(pgtest.COMMANDS, {"pytest": (sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider")}):
            self.assertEqual(pgtest.main(["pytest"]), 0)
        host = (folder / "seen-host.txt").read_text()
        self.assertFalse(os.path.exists(os.path.dirname(host)))           # cluster deleted

    def test_unknown_command_or_missing_server_is_refused(self):
        self.assertEqual(pgtest.main(["bash"]), 2)
        with patch.object(pgtest, "postgres_bin", return_value=None):
            self.assertEqual(pgtest.main(["pytest"]), 2)
