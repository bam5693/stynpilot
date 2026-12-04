"""Network policy contract for the central Dev67 policy registry.

The privileged policy store remains the source of truth. Only passive
monitoring settings are covered here; a policy value cannot grant repair
authority. Read one complete versioned snapshot, never five separate reads.
"""
from __future__ import annotations

from dataclasses import dataclass

# key, default, unit, hard bounds, initial proposed GREEN envelope
FIELDS = (
    ("network.interval_seconds", 60, "s", (10, 3600), (30, 600)),
    ("network.diagnostic_budget_seconds", 12, "s", (1, 30), (2, 20)),
    ("network.confirm_samples", 3, "samples", (2, 10), (2, 5)),
    ("network.history_samples", 288, "samples", (2, 2048), (60, 1024)),
    ("network.history_age_seconds", 86400, "s", (60, 2592000), (3600, 604800)),
)


@dataclass(frozen=True)
class Settings:
    interval: int = 60
    budget: int = 12
    confirm: int = 3
    max_samples: int = 288
    max_age_seconds: int = 86400

    def __post_init__(self):
        for value, (_, _, _, bounds, _) in zip(
                (self.interval, self.budget, self.confirm,
                 self.max_samples, self.max_age_seconds), FIELDS):
            if type(value) is not int or not bounds[0] <= value <= bounds[1]:
                raise ValueError("invalid_network_policy_value")
        if self.budget >= self.interval:
            raise ValueError("network_budget_must_be_less_than_interval")


def register_tunables(register, Tunable):
    """Called by the central registry on both policy-reader and writer sides."""
    for key, default, unit, hard, envelope in FIELDS:
        register(Tunable(key, "int", default, unit, hard, envelope,
                         category="network", applies="next_admission",
                         doc="Passive network observation; applies on next collection."))


def from_description(description):
    """Resolve only a trusted complete policy.describe(category='network') result."""
    if (type(description) is not dict or description.get("status") != "ok"
            or type(description.get("version")) is not int
            or description["version"] < 0 or type(description.get("settings")) is not list
            or len(description["settings"]) != len(FIELDS)):
        raise ValueError("network_policy_unavailable")
    expected = {f[0] for f in FIELDS}
    values = {}
    for row in description["settings"]:
        if (type(row) is not dict or type(row.get("key")) is not str
                or row["key"] not in expected or row["key"] in values):
            raise ValueError("invalid_network_policy_snapshot")
        values[row["key"]] = row.get("effective")
    return description["version"], Settings(*(values[f[0]] for f in FIELDS))
