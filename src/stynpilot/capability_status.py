"""Dev67 unified capability reporting: every refusal either assistant receives through the versioned door carries one
status, so the next step is obvious instead of a bare error code.

- available          GREEN   available and authorized (successes only)
- waiting            BLUE    temporarily busy: resources, another job, pressure; retry or queue
- needs_fingerprint  YELLOW  the owner must approve on the phone (passkey/fingerprint)
- needs_prerequisite ORANGE  missing software, hardware, setup, enrollment or a grant
- prohibited         RED     a security boundary; not changeable by policy or approval
- new_feature        WHITE   StyNpilot cannot do this yet; it needs a genuinely new feature
- failed             (none)  anything else: a bad request or an unexpected error; read the code

The classifier only reads codes that already exist; it never changes an outcome or grants anything.
"""
from __future__ import annotations

import re

COLORS = {"available": "green", "waiting": "blue", "needs_fingerprint": "yellow", "needs_prerequisite": "orange",
          "prohibited": "red", "new_feature": "white", "failed": None}

# Order matters: the first matching rule wins.
_RULES = (
    ("new_feature", re.compile(r"(not_implemented|capability_unknown|unsupported_yet|no_executor|not_supported_yet)")),
    ("prohibited", re.compile(r"(outside_safety_invariant|security|forbidden|not_allowed|_unsafe|unsafe_|denied|"
                              r"not_authorized|revoked|protected|credential|secret|path_is_or_contains_a_link|"
                              r"in_ai_writable_folder|prohibited)")),
    ("needs_fingerprint", re.compile(r"(approval|passkey|fingerprint|needs_owner|fresh_authorization_required|"
                                     r"not_approved|owner_must_approve|confirmation_required)")),
    ("waiting", re.compile(r"(temporarily|temperature_high|state_unverified|busy|budget_full|budget_low|pressure|too_many_jobs|try_again|rate_limited|"
                           r"queue_full|in_progress|stopping|claim_held|_paused|lease_held)")),
    ("needs_prerequisite", re.compile(r"(missing|not_installed|not_enrolled|enrollment_required|tools_|_unavailable|"
                                      r"needs_the_|not_ready|no_grant|grant_required|not_found|host_disk_low|"
                                      r"insufficient|unreadable|not_running|install_)")),
)

_FIX = {
    "available": "Go ahead.",
    "waiting": "Temporary. Retry shortly, or submit it with job_queue_submit so it starts when resources free up; "
               "system.capabilities and policy.ledger show what is using the machine.",
    "needs_fingerprint": "Ask the owner: the matching request appears on his phone for one fingerprint approval.",
    "needs_prerequisite": "Something it needs is missing. system.capabilities lists hardware and installed tools; "
                          "software from the catalog can be requested for the owner's approval.",
    "prohibited": "A security boundary. Do not retry or work around it; tell the owner if the task truly needs it.",
    "new_feature": "StyNpilot cannot do this yet. Record it on the shared board as a feature request.",
    "failed": "Check the request (arguments, names, versions) and the error code.",
}


def classify(code):
    if type(code) is not str or not code:
        return "failed"
    for status, pattern in _RULES:
        if pattern.search(code):
            return status
    return "failed"


def describe(code):
    status = classify(code)
    return {"status": status, "color": COLORS[status], "next_step": _FIX[status]}


def annotate(result):
    """Add ``status`` (and ``color``/``next_step``) to a refusal; successes get status available. Never changes ok/error
    or any other field; non-dict results are returned unchanged."""
    if not isinstance(result, dict) or "status" in result:
        return result
    if result.get("ok") is False and isinstance(result.get("error"), str):
        return {**result, **_tag(result["error"])}
    inner = result.get("result")
    if result.get("ok") is True and isinstance(inner, dict) and inner.get("ok") is False and isinstance(inner.get("error"), str):
        return {**result, **_tag(inner["error"])}
    return result                                         # success: available (green) is implied, nothing added


def _tag(code):
    info = describe(code)
    return {"status": info["status"], "color": info["color"], "next_step": info["next_step"]}
