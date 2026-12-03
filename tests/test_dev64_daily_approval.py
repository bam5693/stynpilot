"""Dev64-F: the owner's daily grouped approval (immediate grouping, approvals.request-batch, is unchanged)."""
import os
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path

from stynpilot import daily_batch
from stynpilot.requests import RequestError, RequestStore

OWNER, DEVICE = "owner", "dev1"


class Proposer:
    def __init__(self, client):
        self.client, self.name = client, client.title()


class Broker:
    """The installer's challenge: refuses payloads marked bad, otherwise returns a summary."""

    def __init__(self):
        self.seen = []

    def challenge(self, payload, decision):
        self.seen.append(payload)
        if payload.get("project") == "bad" or any(s.get("project") == "bad" for s in payload.get("operations", [])):
            err = Exception("publish_destination_not_registered")
            err.code = "publish_destination_not_registered"
            raise err
        return {"summary": ["checked %s" % payload["action"]]}


def step(n, action="project_publish", **more):
    return {"kind": "runner", "action": action, "name": "shop.github", "owner": OWNER, "device": DEVICE,
            "client": "claude", "project": "shop", "branch": "work/x%d" % n, **more}


class Base(unittest.TestCase):
    def setUp(self):
        folder = tempfile.mkdtemp(dir=os.path.expanduser("~"))
        os.chmod(folder, 0o700)
        self.addCleanup(__import__("shutil").rmtree, folder)
        self.now = time.time()
        self.store = RequestStore(Path(folder) / "requests.sqlite3", clock=lambda: self.now)
        self.broker = Broker()

    def file(self, payload, client="claude"):
        receipt, _ = self.store.submit(kind="runner", software=payload["name"], device=DEVICE, owner=OWNER,
                                       proposer=Proposer(client), payload=dict(payload, client=client, expires_at="x"),
                                       summary=["s"], expires=self.now + 1200)
        return receipt["request_id"]

    def defer(self, rid, client="claude"):
        return self.store.defer(rid, owner=OWNER, device=DEVICE, client=client, batchable=daily_batch.batchable)

    def daily(self, active=lambda c: True):
        return daily_batch.run_once(self.store, self.broker, active=active,
                                    now=datetime.fromtimestamp(self.now, timezone.utc))


class DailyApprovalTests(Base):
    def test_waiting_requests_become_one_batch(self):
        rids = [self.file(step(n)) for n in range(3)]
        for rid in rids:
            self.assertEqual(self.defer(rid)["state"], "queued")
            self.assertEqual(self.store.status(rid, owner=OWNER, device=DEVICE)["state"], "withdrawn")
        (line,) = self.daily()
        self.assertEqual(line["steps"], 3)
        batch = self.store.payload(line["filed"])
        self.assertEqual((batch["action"], len(batch["operations"]), batch["supersedes"]), ("batch", 3, []))
        self.assertEqual([s["branch"] for s in batch["operations"]], ["work/x0", "work/x1", "work/x2"])
        self.assertTrue(all("expires_at" not in s for s in batch["operations"]))
        receipt = self.store.status(line["filed"], owner=OWNER, device=DEVICE)
        self.assertEqual(receipt["requested_by"], "Claude")
        self.assertIn("Daily grouped approval", receipt["summary"][0])
        self.assertEqual(self.daily(), [])                       # nothing filed twice

    def test_one_waiting_request_is_filed_alone(self):
        self.defer(self.file(step(1)))
        (line,) = self.daily()
        self.assertEqual(self.store.payload(line["filed"])["action"], "project_publish")

    def test_refused_steps_are_dropped_with_their_reason_not_changed(self):
        self.defer(self.file(step(1)))
        self.defer(self.file(step(2, project="bad")))
        (dropped, filed) = self.daily()
        self.assertEqual(dropped["reason"], "publish_destination_not_registered")
        listed = {d["state"]: d for d in self.store.deferred(owner=OWNER, device=DEVICE, client="claude")}
        self.assertEqual(listed["dropped"]["note"], "publish_destination_not_registered")
        self.assertEqual(self.store.payload(filed["filed"])["branch"], "work/x1")

    def test_not_approved_in_time_waits_for_tomorrow_denied_is_dropped(self):
        for n in range(2):
            self.defer(self.file(step(n)))
        first = self.daily()[0]["filed"]
        self.now += 3600                                       # the owner did not open it: it expired
        second = self.daily()[0]["filed"]
        self.assertNotEqual(first, second)
        with self.store._tx() as db:
            db.execute("UPDATE requests SET state='denied' WHERE request_id=?", (second,))
        self.assertEqual(self.daily(), [])
        self.assertEqual({d["note"] for d in self.store.deferred(owner=OWNER, device=DEVICE, client="claude")},
                         {"denied_by_owner"})

    def test_what_may_never_wait(self):
        for action in ("forgejo_merge", "forgejo_mirror_add", "publish_destination", "release", "tool_install"):
            with self.subTest(action=action):
                rid = self.file(step(1, action=action))
                with self.assertRaisesRegex(RequestError, "cannot_wait"):
                    self.defer(rid)
                self.assertEqual(self.store.status(rid, owner=OWNER, device=DEVICE)["state"], "pending")
                self.store.withdraw(rid, owner=OWNER, device=DEVICE, client="claude")

    def test_only_own_pending_requests_and_a_bounded_list(self):
        rid = self.file(step(1), client="chatgpt")
        with self.assertRaisesRegex(RequestError, "unknown_request"):
            self.defer(rid, "claude")
        self.assertEqual(self.store.deferred(owner=OWNER, device=DEVICE, client="claude"), [])
        for n in range(4):
            self.defer(self.file(step(10 + n)))
        for n in range(4):
            self.defer(self.file(step(20 + n)))
        with self.assertRaisesRegex(RequestError, "daily_approval_list_full"):
            self.defer(self.file(step(99)))

    def test_revoked_assistant_items_are_dropped_and_assistant_may_drop_its_own(self):
        a = self.defer(self.file(step(1)))["deferred_id"]
        self.store.drop_deferred(a, owner=OWNER, device=DEVICE, client="claude")
        with self.assertRaisesRegex(RequestError, "not_queued"):
            self.store.drop_deferred(a, owner=OWNER, device=DEVICE, client="claude")
        self.defer(self.file(step(2)))
        (line,) = self.daily(active=lambda c: False)
        self.assertEqual(line["reason"], "assistant_no_longer_enrolled")
        self.assertEqual(self.broker.seen, [])


if __name__ == "__main__":
    unittest.main()
