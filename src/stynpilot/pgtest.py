"""Throwaway PostgreSQL for project tests, inside the runner sandbox (Dev41, GREEN).

Runs as the sandbox account with no network: initdb in the job's private /tmp, the server listens on a unix socket in
/tmp only (``listen_addresses=''``, so there is no TCP at all), then ONE fixed test command runs with PGHOST,
PGDATABASE, PGUSER and DATABASE_URL pointing at it. The cluster is stopped and deleted afterwards; nothing persists.
"""
from __future__ import annotations

import glob
import os
import pwd
import re
import shutil
import subprocess
import sys
import tempfile

COMMANDS = {"npm-test": ("/usr/bin/npm", "test"), "pytest": ("/usr/bin/python3", "-m", "pytest", "-p", "no:cacheprovider")}
DATABASE = "test"


def postgres_bin():
    """The newest installed server version's bin folder (Ubuntu: /usr/lib/postgresql/<major>/bin)."""
    found = sorted((int(m.group(1)), path) for path in glob.glob("/usr/lib/postgresql/*/bin")
                   if (m := re.fullmatch(r"/usr/lib/postgresql/([0-9]{1,3})/bin", path))
                   and os.path.isfile(os.path.join(path, "postgres")))
    return found[-1][1] if found else None


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1 or argv[0] not in COMMANDS:
        print("postgres test: unknown command", flush=True)
        return 2
    binary = postgres_bin()
    if binary is None:
        print("postgres test: PostgreSQL is not installed (catalog entry 'postgresql')", flush=True)
        return 2
    user = pwd.getpwuid(os.getuid()).pw_name
    base = tempfile.mkdtemp(prefix="pg-", dir="/tmp")
    data, sock = os.path.join(base, "data"), os.path.join(base, "sock")
    os.mkdir(sock, 0o700)
    quiet = {"stdout": subprocess.DEVNULL, "stderr": subprocess.STDOUT, "stdin": subprocess.DEVNULL}
    server = None
    try:
        subprocess.run([os.path.join(binary, "initdb"), "-D", data, "-U", user, "--auth=trust", "--no-sync",
                        "-E", "UTF8", "--locale=C"], check=True, timeout=120, **quiet)
        server = subprocess.Popen([os.path.join(binary, "postgres"), "-D", data, "-k", sock, "-c", "listen_addresses=",
                                   "-c", "fsync=off", "-c", "max_connections=40", "-c", "shared_buffers=64MB"], **quiet)
        for _ in range(100):
            if subprocess.run([os.path.join(binary, "pg_isready"), "-h", sock, "-q"], timeout=5, **quiet).returncode == 0:
                break
            if server.poll() is not None:
                raise RuntimeError("server exited")
            subprocess.run(["/usr/bin/sleep", "0.1"], check=False)
        else:
            raise RuntimeError("server did not start")
        subprocess.run([os.path.join(binary, "createdb"), "-h", sock, "-U", user, DATABASE], check=True, timeout=30, **quiet)
        env = dict(os.environ, PGHOST=sock, PGUSER=user, PGDATABASE=DATABASE,
                   DATABASE_URL="postgresql://%s@/%s?host=%s" % (user, DATABASE, sock))
        print("postgres test: throwaway PostgreSQL ready (unix socket only)", flush=True)
        return subprocess.run(list(COMMANDS[argv[0]]), env=env, stdin=subprocess.DEVNULL).returncode
    except (OSError, subprocess.SubprocessError, RuntimeError) as error:
        print("postgres test: could not start the throwaway database (%s)" % type(error).__name__, flush=True)
        return 2
    finally:
        if server is not None and server.poll() is None:
            server.terminate()
            try:
                server.wait(timeout=20)
            except subprocess.TimeoutExpired:
                server.kill()
        shutil.rmtree(base, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
