"""Dev64-F: the owner's daily grouped approval (owner decision 2026-12-03).

Assistants can already group their own pending requests into ONE fingerprint right away (approvals.request-batch).
For anything that can wait, an assistant moves a pending request here instead (approvals.defer). Once a day, at the
owner's hour, this files each assistant's waiting requests as one batch approval (or one single request if only one
is waiting), valid for just under an hour like every batch.

Nothing about what is approved changes: every step is the exact payload the assistant filed, the installer validates
each one again now (a step that would be refused is dropped with its reason, never silently changed), and again just
before it runs. Steps that may not be batched (credentials typed on the phone, releases, AI-named installs, merges
...) can never get here. A daily approval the owner does not open in time waits for the next day; a denied one is
dropped. Revoked assistants' items are dropped.
"""
from __future__ import annotations

import logging
import threading
import time
from datetime import datetime, timedelta, timezone

DAILY_HOUR = 18                 # local time; the phone shows the batch from then until it expires
BATCH_MINUTES = 55              # the installer accepts batch expiries of at most one hour

_LOG = logging.getLogger("stynpilot.daily-batch")


class _Proposer:
    def __init__(self, client, name):
        self.client, self.name = client, name


def batchable(kind, payload):
    """May this exact request ever be a batch step? (broker.batch decides; no other rule is invented here.)"""
    from .broker import batch
    if kind == "install":
        return batch.is_install(payload)
    return kind == "runner" and payload.get("action") in batch.STEP_ACTIONS


def _expiry(now):
    return (now + timedelta(minutes=BATCH_MINUTES)).strftime("%Y-%m-%dT%H:%M:%SZ")


def run_once(store, broker, *, active, now=None):
    """File today's grouped approvals. ``active(client)`` is the enrolled-and-not-revoked check. Returns a report."""
    from .broker import batch
    now = now or datetime.now(timezone.utc)
    expires_at = _expiry(now)
    report = []
    for (owner, device, client, name), items in store.daily_groups().items():
        if not active(client):
            store.mark_deferred([i["id"] for i in items], "dropped", note="assistant_no_longer_enrolled")
            report.append({"client": client, "dropped": len(items), "reason": "assistant_no_longer_enrolled"})
            continue
        good = []
        for item in items[:batch.MAX_STEPS]:
            single = dict(item["payload"], expires_at=expires_at)
            try:
                checked = broker.challenge(single, "approve")
            except Exception as error:                             # noqa: BLE001 - the installer's refusal code
                code = str(getattr(error, "code", None) or error or "refused_by_installer")[:80]
                store.mark_deferred([item["id"]], "dropped", note=code)
                report.append({"client": client, "dropped": item["id"], "reason": code})
                continue
            good.append((item, single, checked))
        if not good:
            continue
        proposer = _Proposer(client, name)
        try:
            if len(good) == 1:
                item, single, checked = good[0]
                receipt, _ = store.submit(kind=item["kind"], software=item["software"], device=device, owner=owner,
                                          proposer=proposer, payload=single, summary=checked["summary"],
                                          expires=now.timestamp() + BATCH_MINUTES * 60)
            else:
                payload = {"kind": "runner", "action": batch.ACTION, "name": "batch", "owner": owner, "device": device,
                           "expires_at": expires_at, "operations": [i["payload"] for i, _, _ in good],
                           "supersedes": []}
                checked = broker.challenge(payload, "approve")
                receipt, _ = store.submit_batch(device=device, owner=owner, proposer=proposer, payload=payload,
                                                summary=["Daily grouped approval for %s." % name] + checked["summary"],
                                                expires=now.timestamp() + BATCH_MINUTES * 60)
        except Exception as error:                                 # noqa: BLE001 - try again tomorrow, unchanged
            report.append({"client": client, "held": len(good), "reason": str(getattr(error, "code", error))[:80]})
            continue
        store.mark_deferred([i["id"] for i, _, _ in good], "filed", filed_rid=receipt["request_id"])
        report.append({"client": client, "filed": receipt["request_id"], "steps": len(good)})
    return report


def start(store, broker, *, active, hour=DAILY_HOUR, clock=time.time):
    """Background thread: once a day at ``hour`` local time. Returns the stop event."""
    stop = threading.Event()

    def next_run():
        now = datetime.fromtimestamp(clock()).astimezone()
        due = now.replace(hour=hour, minute=0, second=0, microsecond=0)
        return (due if due > now else due + timedelta(days=1)).timestamp()

    def loop():
        due = next_run()
        while not stop.wait(max(1.0, min(600.0, due - clock()))):
            if clock() < due:
                continue
            try:
                for line in run_once(store, broker, active=active):
                    _LOG.info("daily approval %s", line)
            except Exception:                                      # noqa: BLE001 - one bad day must not end it
                _LOG.warning("daily grouped approval failed; will try tomorrow")
            due = next_run()
    threading.Thread(target=loop, name="stynpilot-daily-approval", daemon=True).start()
    return stop
