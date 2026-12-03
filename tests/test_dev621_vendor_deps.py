"""Dev62.1: what a package service's operations can reach is verified and fingerprinted (review: vendor dependencies)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))
import test_dev62_services as base  # noqa: E402
from stynpilot.broker import service_profiles as sp  # noqa: E402

SOCKET, SOCKET_TEXT = base.SOCKET, base.SOCKET_TEXT


class DependencyTests(base.VendorServiceTests):
    def setUp(self):
        super().setUp()
        self.units = {"podman.socket": dict(SOCKET)}
        self.texts = {"podman.socket": SOCKET_TEXT}

    def systemctl(self, uid, argv, **kw):
        name = argv[-1]
        if name in getattr(self, "units", {}):
            if argv[0] == "show":
                wanted = argv[3].split("=", 1)[1].split(",")
                return "\n".join("%s=%s" % (k, self.units[name].get(k, "")) for k in wanted)
            if argv[0] == "cat":
                return self.texts[name]
        return super().systemctl(uid, argv, **kw)

    def test_the_socket_it_starts_is_verified_and_fingerprinted_and_targets_are_recorded_by_name(self):
        deps = self.services._definition("podman.service")["dependencies"]
        self.assertEqual(deps["network-online.target"], "target")
        self.assertEqual(deps["podman.socket"]["fragment"], "/usr/lib/systemd/user/podman.socket")
        before = self.services.identity("podman.service")
        self.texts["podman.socket"] = SOCKET_TEXT + "SocketMode=0666\n"           # changed after the grant
        self.assertNotEqual(self.services.identity("podman.service"), before)

    def test_a_user_override_of_a_dependency_is_refused(self):
        self.units["podman.socket"]["DropInPaths"] = os.path.expanduser("~/.config/systemd/user/podman.socket.d/x.conf")
        with self.assertRaisesRegex(sp.ProfileError, "dependency_not_package_defined"):
            self.services._definition("podman.service")

    def test_a_protected_unit_reached_through_a_dependency_is_refused(self):
        self.units["podman.socket"]["Requires"] = "pipewire.socket"
        with self.assertRaisesRegex(sp.ProfileError, "depends_on_protected_unit"):
            self.services._definition("podman.service")
        self.units["podman.socket"]["Requires"] = "stynpilot-owner.service"
        with self.assertRaisesRegex(sp.ProfileError, "depends_on_protected_unit"):
            self.services._definition("podman.service")

    def test_a_protected_unit_that_would_stop_with_it_is_refused(self):
        self.fields["RequiredBy"] = "wireplumber.service"
        with self.assertRaisesRegex(sp.ProfileError, "depends_on_protected_unit"):
            self.services._definition("podman.service")

    def test_stale_unknown_or_unbounded_dependencies_are_refused(self):
        self.units["podman.socket"]["NeedDaemonReload"] = "yes"
        with self.assertRaisesRegex(sp.ProfileError, "dependency_unverified"):
            self.services._definition("podman.service")
        self.units["podman.socket"]["NeedDaemonReload"] = "no"
        self.units["podman.socket"]["LoadState"] = "not-found"
        with self.assertRaisesRegex(sp.ProfileError, "dependency_unverified"):
            self.services._definition("podman.service")
        self.units["podman.socket"]["LoadState"] = "loaded"
        chain = ["helper%d.service" % i for i in range(30)]
        self.units["podman.socket"]["Wants"] = " ".join(chain)
        for name in chain:
            self.units[name] = dict(SOCKET, Id=name, FragmentPath="/usr/lib/systemd/user/" + name, Triggers="",
                                    RequiredBy="")
            self.texts[name] = "[Service]\nExecStart=/usr/bin/true\n"
        with self.assertRaisesRegex(sp.ProfileError, "too_many_to_verify"):
            self.services._definition("podman.service")

    def test_a_dependency_cycle_ends(self):
        self.units["podman.socket"]["Wants"] = "podman.service podman.socket"
        self.assertIn("podman.socket", self.services._definition("podman.service")["dependencies"])

    def test_enable_disable_with_also_is_left_to_the_owner(self):
        _, startup = sp.Services._interpret_source(base.SOURCE + "Also=podman.socket\n", vendor=True)
        self.assertFalse(startup)
        _, startup = sp.Services._interpret_source(base.SOURCE + "Alias=podman-api.service\n", vendor=True)
        self.assertTrue(startup)


if __name__ == "__main__":
    unittest.main()
