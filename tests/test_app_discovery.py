import os
import tempfile
import unittest
from pathlib import Path

from stynpilot import app_discovery as d


def entry(name, exec_line="", extra=""):
    return f"[Desktop Entry]\nType=Application\nName={name}\nExec={exec_line}\n{extra}\n[Desktop Action new]\nName=Ignored\n"


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.user, self.flat, self.system = (self.root / n for n in ("user", "flatpak", "system"))
        for folder in (self.user, self.flat, self.system):
            folder.mkdir()
        self.sources = (("user", self.user), ("flatpak", self.flat), ("system", self.system),
                        ("snap", self.root / "missing"))

    def test_sources_override_hidden_and_program_names_only(self):
        (self.system / "org.gnome.Calculator.desktop").write_text(entry("Calculator", "/usr/bin/gnome-calculator %U",
                                                                         "Categories=Utility;Calculator;"))
        (self.system / "firefox.desktop").write_text(entry("Firefox", "env MOZ=1 firefox --token=SECRET %u"))
        (self.user / "firefox.desktop").write_text(entry("Firefox (mine)", "firefox-custom", "NoDisplay=true"))
        (self.flat / "org.example.Tool.desktop").write_text(entry("Tool", "/usr/bin/flatpak run org.example.Tool"))
        (self.system / "not-an-app.desktop").write_text("[Desktop Entry]\nType=Link\nName=Web\n")
        os.symlink(self.system / "firefox.desktop", self.system / "linked.desktop")
        result = d.discover(self.root, sources=self.sources, links=())
        apps = {a["id"]: a for a in result["applications"]}
        self.assertEqual(set(apps), {"org.gnome.Calculator", "org.example.Tool"})    # hidden user entry shadows
        self.assertEqual(apps["org.gnome.Calculator"]["program"], "gnome-calculator")
        self.assertEqual(apps["org.gnome.Calculator"]["categories"], ["Utility", "Calculator"])
        self.assertEqual(apps["org.example.Tool"]["program"], "flatpak")
        self.assertIsNone(result["sources"]["snap"])
        self.assertNotIn("SECRET", repr(result))
        hidden = {a["id"]: a for a in d.discover(self.root, sources=self.sources, include_hidden=True)["applications"]}
        self.assertEqual(hidden["firefox"]["source"], "user")
        self.assertTrue(hidden["firefox"]["hidden"])

    def test_flatpak_export_links_resolve_only_inside_the_export_tree(self):
        app_tree = self.root / "flatpak-app" / "org.example.Tool" / "current" / "active" / "export"
        app_tree.mkdir(parents=True)
        (app_tree / "org.example.Tool.desktop").write_text(entry("Tool", "/usr/bin/flatpak run org.example.Tool"))
        os.symlink(app_tree / "org.example.Tool.desktop", self.flat / "org.example.Tool.desktop")
        outside = self.root / "elsewhere.desktop"
        outside.write_text(entry("Sneaky", "sneaky"))
        os.symlink(outside, self.flat / "org.example.Sneaky.desktop")
        result = d.discover(self.root, sources=self.sources, links=(self.root / "flatpak-app",))
        ids = {a["id"] for a in result["applications"]}
        self.assertIn("org.example.Tool", ids)
        self.assertNotIn("org.example.Sneaky", ids)
        self.assertEqual(result["omitted"]["flatpak"], {"link_outside_export_tree": 1})

    def test_program_parsing_is_conservative(self):
        self.assertEqual(d.program_of("env A=1 B=2 code --new-window %F"), "code")
        self.assertEqual(d.program_of("sh -c 'x'"), "sh")
        self.assertIsNone(d.program_of(""))
        self.assertEqual(d.program_of('"/opt/My App/run" --x %U'), "run")
        self.assertIsNone(d.program_of('"/opt/unterminated'))
        self.assertIsNone(d.program_of("$(curl)"))

    def test_bounded_files_and_limits(self):
        (self.system / "big.desktop").write_text(entry("Big") + "x" * (d.MAX_FILE + 1))
        for n in range(5):
            (self.system / f"app{n}.desktop").write_text(entry(f"App {n}", "app"))
        result = d.discover(self.root, sources=self.sources, limit=3)
        self.assertEqual(len(result["applications"]), 3)
        self.assertTrue(result["truncated"])
        self.assertNotIn("big", [a["id"] for a in result["applications"]])
        self.assertIsNone(d.parse(entry("\x1b[31mevil")))                     # control characters: not a name
        self.assertEqual(d.parse(entry("Ok\x1b[31m"))["name"], "Ok")
        self.assertNotIn("\x1b", repr(d.discover(self.root, sources=self.sources)))


if __name__ == "__main__":
    unittest.main()
