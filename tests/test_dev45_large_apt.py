"""Dev45: signed Ubuntu packages with large dependency sets (npm needs ~300 node-* packages) plan and summarize."""
import unittest
from datetime import datetime, timezone

from stynpilot import catalog, plan

OWNER, DEVICE = "acct_" + "a" * 40, "dtdev_SYNTHETIC900"


def analysis(count):
    installs = {"npm": "9.2.0~ds3-1"}
    installs.update({"node-dep%03d" % i: "1.%d.0-1" % i for i in range(count)})
    return {"installs": installs, "upgrades": {}, "removals": [],
            "origins": {name: ["Ubuntu:26.04/resolute"] for name in installs},
            "meta": {name: {"version": v, "priority": "optional", "essential": False, "installed_size_kb": 40}
                     for name, v in installs.items()}}


class LargeAptPlanTests(unittest.TestCase):
    def build(self, count):
        return catalog.generic_install_plan(["npm"], owner=OWNER, device=DEVICE, analyze=lambda n: analysis(count),
                                            installed=lambda n: {"npm": None}, now=datetime.now(timezone.utc))

    def test_npm_sized_closure_plans_with_every_package_visible_in_the_stored_summary(self):
        validated, summary, info = self.build(300)
        packages = validated.content()["steps"][0]["packages"]
        self.assertEqual(len(packages), 301)
        self.assertEqual(info["requested"], ["npm"])
        self.assertLessEqual(len(summary), 72)                         # RequestStore keeps 72 summary lines
        shown = " ".join(summary)
        for i in (0, 150, 299):
            self.assertIn("node-dep%03d 1.%d.0-1" % (i, i), shown)
        self.assertIn("300 other Ubuntu packages", shown)

    def test_bounded_and_the_reason_is_explicit(self):
        with self.assertRaises(plan.PlanError) as caught:
            self.build(plan.MAX_PACKAGES)
        self.assertIn("packages required", str(caught.exception))
        _, summary, _ = self.build(10)
        self.assertIn("Package node-dep003, exact version 1.3.0-1 (needed by it).", summary)


if __name__ == "__main__":
    unittest.main()
