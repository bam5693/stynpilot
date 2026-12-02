"""Dev46: libvirt session VMs within a passkey grant."""
import unittest
from types import SimpleNamespace

from stynpilot import vms

GOOD = """<domain type='kvm'><name>dev</name><devices>
<disk type='file'><source file='/home/owner/vms/dev.qcow2'/></disk>
<graphics type='spice' autoport='yes'><listen type='address' address='127.0.0.1'/></graphics></devices></domain>"""


class VMTests(unittest.TestCase):
    def test_definition_rules(self):
        self.assertEqual(vms.check_definition(GOOD, "/home/owner"), [])
        bad = GOOD.replace("</devices>", "<hostdev mode='subsystem' type='pci'/></devices>")
        self.assertIn("vm_host_passthrough", vms.check_definition(bad, "/home/owner"))
        self.assertIn("vm_disk_outside_allowed_folders",
                      vms.check_definition(GOOD.replace("/home/owner/vms", "/etc"), "/home/owner"))
        self.assertIn("vm_console_not_loopback",
                      vms.check_definition(GOOD.replace("127.0.0.1", "0.0.0.0"), "/home/owner"))
        raw = ("<domain xmlns:qemu='http://libvirt.org/schemas/domain/qemu/1.0'><name>x</name>"
               "<qemu:commandline><qemu:arg value='-x'/></qemu:commandline></domain>")
        self.assertIn("vm_host_passthrough", vms.check_definition(raw, "/home/owner"))
        self.assertIn("vm_host_block_device",
                      vms.check_definition(GOOD.replace("file='/home/owner/vms/dev.qcow2'", "dev='/dev/sda'"),
                                           "/home/owner"))

    def test_operations_use_the_user_session(self):
        from unittest.mock import patch
        ready = patch.object(vms, "_socket_ready", return_value=True)       # Dev59: session service already up
        ready.start()
        self.addCleanup(ready.stop)
        calls = []

        def run(argv, **kw):
            calls.append(argv)
            if "dumpxml" in argv:
                return SimpleNamespace(returncode=0, stdout=GOOD.encode())
            return SimpleNamespace(returncode=0, stdout=b"running\n")
        result = vms.operate(1000, "dev", "start", home="/home/owner", run=run)
        self.assertEqual((result["ok"], result["state"]), (True, "running"))
        self.assertTrue(all(c[:4] == ["/usr/bin/virsh", "-q", "-c", "qemu:///session"] for c in calls))
        vms.operate(1000, "dev", "snapshot", "before-upgrade", run=run)
        self.assertIn(["/usr/bin/virsh", "-q", "-c", "qemu:///session", "snapshot-create-as", "dev",
                       "before-upgrade", "--atomic"], calls)
        for args in (("dev;x", "start"), ("dev", "migrate"), ("dev", "revert", "../x")):
            with self.assertRaises(vms.VMError):
                vms.operate(1000, *args, run=run)


if __name__ == "__main__":
    unittest.main()
