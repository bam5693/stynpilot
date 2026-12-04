"""Local owner-to-broker transport for fixed network policy reads."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from stynpilot.broker.executor import Executor, ExecutionDenied
from stynpilot.broker.service import BrokerClient
from stynpilot.network_observer import Observer
from stynpilot.network_policy import FIELDS


def snapshot(version=1, interval=60):
    return {"status": "ok", "version": version, "settings": [
        {"key": key, "effective": interval if key == "network.interval_seconds" else default}
        for key, default, _, _, _ in FIELDS]}


class NetworkPolicyTransportTests(unittest.TestCase):
    def test_only_fixed_local_read(self):
        executor = Mock()
        executor.policy_store.return_value.describe.return_value = snapshot()
        self.assertEqual(Executor.runner_call(executor, "network_policy_snapshot", {}), snapshot())
        executor.policy_store.return_value.describe.assert_called_once_with(category="network")
        for args in ({"client": "fake"}, {"category": "all"}, {"changes": {}}, None):
            with self.assertRaises(ExecutionDenied):
                Executor.runner_call(executor, "network_policy_snapshot", args)
        self.assertEqual(executor.policy_store.call_count, 1)

    def test_missing_central_store_refused(self):
        executor = object()
        with self.assertRaises(ExecutionDenied):
            Executor.runner_call(executor, "network_policy_snapshot", {})

    def test_client_uses_bounded_fixed_request(self):
        client = BrokerClient("/tmp/test-not-a-real-socket")
        with patch.object(client, "_ask", return_value={"result": snapshot()}) as ask:
            self.assertEqual(client.network_policy_snapshot(), snapshot())
        ask.assert_called_once_with({"op": "runner", "call": "network_policy_snapshot",
                                     "args": {}}, timeout=2)

    def test_policy_update_through_owner_broker_contract(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        executor = Mock()
        store = executor.policy_store.return_value
        store.describe.return_value = snapshot()
        client = BrokerClient("/tmp/test-not-a-real-socket")
        def ask(message, timeout):
            self.assertEqual(timeout, 2)
            return {"result": Executor.runner_call(executor, message["call"], message["args"])}
        observer = Observer(Path(temp.name), policy_source=client.network_policy_snapshot)
        with patch.object(client, "_ask", side_effect=ask):
            self.assertTrue(observer.refresh_policy())
            store.describe.return_value = snapshot(2, 120)
            self.assertTrue(observer.refresh_policy())
            self.assertEqual(observer.monitor.interval, 120)
            store.describe.side_effect = OSError("test outage")
            self.assertFalse(observer.refresh_policy())
            self.assertEqual(observer.monitor.interval, 120)
