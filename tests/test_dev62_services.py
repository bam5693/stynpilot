"""Dev62: user services installed by system packages can be granted (the 'service registration' failure)."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from stynpilot.broker import service_profiles as sp

PODMAN = {
    "Id": "podman.service", "LoadState": "loaded", "ActiveState": "inactive", "UnitFileState": "disabled",
    "FragmentPath": "/usr/lib/systemd/user/podman.service", "DropInPaths": "", "NeedDaemonReload": "no",
    "Type": "exec", "User": "", "NoNewPrivileges": "no", "ExecCondition": "", "ExecStartPre": "",
    "ExecStart": "{ path=/usr/bin/podman ; argv[]=/usr/bin/podman $LOGGING system service ; ignore_errors=no ; "
                 "start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }",
    "ExecStartPost": "", "ExecStop": "", "ExecStopPost": "", "ExecReload": "", "Environment": "LOGGING=--log-level=info",
    "EnvironmentFiles": "", "WorkingDirectory": "", "RootDirectory": "", "RootImage": "", "Requires": "podman.socket",
    "Requisite": "", "BindsTo": "", "PartOf": "", "Conflicts": "shutdown.target", "Wants": "network-online.target",
    "PropagatesStopTo": "", "OnFailure": "", "OnSuccess": "", "JoinsNamespaceOf": "", "FailureAction": "none",
    "SuccessAction": "none", "Restart": "no", "Names": "podman.service", "KillMode": "process", "ConflictedBy": "",
    "RequiredBy": "", "WantedBy": "", "BoundBy": "", "RequisiteOf": "", "ConsistsOf": "", "StopPropagatedFrom": "",
    "Triggers": "", "TriggeredBy": "podman.socket", "Upholds": "", "UpheldBy": ""}
SOURCE = ("# /usr/lib/systemd/user/podman.service\n[Unit]\nDescription=Podman API Service\nRequires=podman.socket\n"
          "[Service]\nType=exec\nKillMode=process\nEnvironment=LOGGING=\"--log-level=info\"\n"
          "ExecStart=/usr/bin/podman $LOGGING system service\n[Install]\nWantedBy=default.target\n")
SOCKET = {"Id": "podman.socket", "LoadState": "loaded", "FragmentPath": "/usr/lib/systemd/user/podman.socket",
          "DropInPaths": "", "NeedDaemonReload": "no", "Triggers": "podman.service", "RequiredBy": "podman.service",
          "Requires": "", "Wants": "", "BindsTo": "", "TriggeredBy": ""}
SOCKET_TEXT = "# /usr/lib/systemd/user/podman.socket\n[Socket]\nListenStream=%t/podman/podman.sock\n"


class VendorServiceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        runs = Mock(path=str(Path(temp.name) / "runs.sqlite3"))
        import sqlite3
        db = sqlite3.connect(":memory:")
        db.row_factory = sqlite3.Row
        from contextlib import contextmanager

        @contextmanager
        def tx():
            yield db
        runs._tx = tx
        self.fields = dict(PODMAN)
        self.services = sp.Services(runs, os.getuid(), systemctl=self.systemctl)
        self.owned = True
        self.services.vendor_check = staticmethod(
            lambda fragment, drop_ins: sp.vendor_unit(fragment, drop_ins, owned=lambda p: self.owned))
        p = patch.object(sp, "root_owned", side_effect=lambda path: self.owned)
        p.start()
        self.addCleanup(p.stop)

    def systemctl(self, uid, argv, **kw):
        if argv[-1] == "podman.socket":                 # Dev62.1: the dependency it starts is checked too
            if argv[0] == "show":
                wanted = argv[3].split("=", 1)[1].split(",")
                return "\n".join("%s=%s" % (k, SOCKET.get(k, "")) for k in wanted)
            return SOCKET_TEXT
        if argv[0] == "show":
            wanted = argv[3].split("=", 1)[1].split(",")
            return "\n".join("%s=%s" % (k, self.fields[k]) for k in wanted if k in self.fields)
        if argv[0] == "cat":
            return SOURCE
        raise AssertionError(argv)

    def test_a_package_service_is_accepted_with_its_own_settings(self):
        definition = self.services._definition("podman.service")
        self.assertTrue(definition["vendor"])
        self.assertTrue(definition["startup_supported"])
        self.assertEqual(len(self.services.identity("podman.service")), 64)

    def test_the_same_settings_from_a_user_writable_file_still_need_owner_setup(self):
        self.fields["FragmentPath"] = str(Path.home() / ".config/systemd/user/podman.service")
        with self.assertRaisesRegex(sp.ProfileError, "requires_owner_setup"):
            self.services._definition("podman.service")
        self.fields["FragmentPath"] = PODMAN["FragmentPath"]
        self.fields["DropInPaths"] = str(Path.home() / ".config/systemd/user/podman.service.d/x.conf")
        with self.assertRaisesRegex(sp.ProfileError, "requires_owner_setup"):
            self.services._definition("podman.service")

    def test_a_package_folder_anyone_can_write_is_not_trusted(self):
        self.owned = False
        with self.assertRaisesRegex(sp.ProfileError, "requires_owner_setup"):
            self.services._definition("podman.service")

    def test_hard_limits_still_apply_to_package_services(self):
        for key, value, code in (("User", "root", "requires_owner_setup"),
                                 ("FailureAction", "reboot", "requires_owner_setup"),
                                 ("ExecStart", PODMAN["ExecStart"].replace("/usr/bin/podman", "/home/x/podman"),
                                  "executable_requires_owner_setup")):
            with self.subTest(key=key):
                self.fields = dict(PODMAN, **{key: value})
                with self.assertRaisesRegex(sp.ProfileError, code):
                    self.services._definition("podman.service")

    def test_vendor_unit_paths(self):
        yes = lambda p: True
        self.assertTrue(sp.vendor_unit("/usr/lib/systemd/user/a.service", "", owned=yes))
        self.assertTrue(sp.vendor_unit("/etc/systemd/user/a.service", "/usr/lib/systemd/user/a.service.d/x.conf",
                                       owned=yes))
        self.assertFalse(sp.vendor_unit("/usr/lib/systemd/user/../../../home/a.service", "", owned=yes))
        self.assertFalse(sp.vendor_unit("/home/u/.config/systemd/user/a.service", "", owned=yes))
        self.assertFalse(sp.vendor_unit("", "", owned=yes))


if __name__ == "__main__":
    unittest.main()
