'''Dev67: vendor-neutral GPU/drive/tool discovery, disk as a ledger dimension, and the shared capability op.'''
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from stynpilot import job_queue, resource_plan
from stynpilot.broker import executor, power

FACTS = {'cpus': 24, 'memory_total_mb': 31800, 'root_free_mb': 40000}


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        os.chmod(self.tmp, 0o700)

    def card(self, name, vendor, driver, vram=None):
        dev = self.tmp / 'drm' / name / 'device'
        dev.mkdir(parents=True)
        (dev / 'vendor').write_text(vendor + '\n')
        (dev / 'device').write_text('0x73bf\n')
        (self.tmp / 'drivers' / driver).mkdir(parents=True, exist_ok=True)
        os.symlink(self.tmp / 'drivers' / driver, dev / 'driver')
        if vram:
            (dev / 'mem_info_vram_total').write_text(str(vram << 20))
            (dev / 'mem_info_vram_used').write_text(str(512 << 20))
            (dev / 'gpu_busy_percent').write_text('7')

    def test_gpus_any_vendor_without_cuda(self):
        self.card('card0', '0x1002', 'amdgpu', vram=16384)
        self.card('card1', '0x10de', 'nouveau')
        (self.tmp / 'drm' / 'card0-DP-1').mkdir()                 # connectors are not GPUs
        found = resource_plan.gpus(str(self.tmp / 'drm'))
        self.assertEqual([(g['card'], g['vendor'], g['driver']) for g in found],
                         [('card0', 'amd', 'amdgpu'), ('card1', 'nvidia', 'nouveau')])
        self.assertEqual((found[0]['vram_total_mb'], found[0]['vram_used_mb'], found[0]['busy_percent']), (16384, 512, 7))
        self.assertIsNone(found[1]['vram_total_mb'])
        self.assertEqual(resource_plan.gpus(str(self.tmp / 'missing')), [])

    def test_filesystems_real_only_one_row_per_device(self):
        mounts = self.tmp / 'mounts'
        mounts.write_text('/dev/nvme0n1p2 / ext4 rw,relatime 0 0\nproc /proc proc rw 0 0\n'
                          'tmpfs /run tmpfs rw 0 0\n/dev/nvme0n1p2 /home ext4 rw 0 0\n'
                          '/dev/sda1 %s btrfs ro 0 0\n' % self.tmp)
        rows = resource_plan.filesystems(str(mounts))
        self.assertEqual([(r['device'], r['type'], r['read_only']) for r in rows],
                         [('/dev/nvme0n1p2', 'ext4', False), ('/dev/sda1', 'btrfs', True)])
        self.assertTrue(all(r['total_mb'] >= r['free_mb'] >= 0 for r in rows))

    def test_tools_presence_only(self):
        tools = resource_plan.tools()
        self.assertTrue(tools['python3'])
        self.assertEqual(set(tools), set(resource_plan._TOOLS))

    def test_disk_is_a_third_budget_dimension(self):
        book = resource_plan.ledger_for(self.tmp / 'runtime-policy.json')
        book.reserve('lab', 'g1', cpus=2, memory_mb=2048, disk_mb=22528, f=FACTS)
        with self.assertRaises(resource_plan.LedgerError) as caught:               # 40000 - 6144 floor - 22528
            book.reserve('lab', 'g2', cpus=2, memory_mb=2048, disk_mb=22528, f=FACTS)
        self.assertEqual(caught.exception.code, 'host_disk_budget_full')
        book.reserve('runner', 'j1', cpus=2, memory_mb=2048, f=FACTS)              # no disk booking: unaffected
        self.assertIn('host_disk_budget_full', job_queue.RETRY)
        with self.assertRaises(resource_plan.LedgerError):
            book.reserve('runner', 'bad', cpus=1, memory_mb=1, disk_mb=-1, f=FACTS)

    def test_capability_op_is_a_fenced_read(self):
        self.assertEqual(executor.POLICY_CALLS['policy_inventory'], ('client',))
        self.assertIn('policy_inventory', power.FENCED_CALLS)
        call = next(c for c in vars(executor).values() if isinstance(c, type) and '_policy_call' in vars(c))._policy_call
        stub = SimpleNamespace(dir=self.tmp, policy_store=lambda: resource_plan.__dict__ and
                               __import__('stynpilot.runtime_policy', fromlist=['x']).PolicyStore(
                                   self.tmp / 'runtime-policy.json'))
        view = call(stub, 'policy_inventory', {'client': 'claude'})
        self.assertEqual(set(view), {'hardware', 'budget', 'local_ai_limits'})
        self.assertEqual(set(view['hardware']), {'facts', 'gpus', 'filesystems', 'tools'})
        self.assertEqual(view['local_ai_limits']['tasks_max'], 128)


if __name__ == '__main__':
    unittest.main()
