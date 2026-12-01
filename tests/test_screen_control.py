"""Dev46: authorized screen viewing and keyboard/pointer input."""
import os
import struct
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from stynpilot import screen_control as sc
from stynpilot.broker import uinput_input as ui

PNG = b"\x89PNG\r\n\x1a\n" + struct.pack(">I", 13) + b"IHDR" + struct.pack(">II", 1920, 1080) + b"\x08\x06\x00\x00\x00"


class InputRules(unittest.TestCase):
    def test_validation(self):
        self.assertEqual(ui.combo_codes("ctrl+shift+t"), [29, 42, 20])
        for bad, code in (("ctrl+alt+delete", "input_key_not_allowed"), ("ctrl+alt+f2", "input_key_not_allowed"),
                          ("sysrq", "input_key_invalid"), ("ctrl+ctrl", "input_key_invalid"),
                          ("a+b+c+d+e", "input_key_invalid")):
            with self.assertRaises(ui.InputError) as caught:
                ui.combo_codes(bad)
            self.assertEqual(caught.exception.code, code)
        self.assertEqual(ui.text_codes("Hi!"), [[42, 35], [23], [42, 2]])
        with self.assertRaises(ui.InputError):
            ui.text_codes("héllo")
        for bad in ({"type": "move", "x": 1.5, "y": 0}, {"type": "click", "button": "x"}, {"type": "scroll", "amount": 0},
                    {"type": "exec", "cmd": "x"}, {"type": "click", "count": 9}):
            with self.assertRaises(ui.InputError):
                ui.validate(bad)

    def test_perform_emits_events_through_one_short_lived_device(self):
        events = []

        class Device:
            def __init__(self):
                events.append("open")
            emit = lambda self, kind, code, value: events.append((kind, code, value))
            sync = lambda self: events.append("sync")
            close = lambda self: events.append("close")
        sent = ui.perform([{"type": "click", "x": 0.5, "y": 0.25}, {"type": "key", "combo": "ctrl+c"}],
                          device_factory=Device, sleep=lambda s: None)
        self.assertEqual(sent, 2)
        self.assertEqual((events[0], events[-1]), ("open", "close"))
        self.assertIn((ui.EV_ABS, ui.ABS_X, round(0.5 * ui.ABS_MAX)), events)
        self.assertIn((ui.EV_KEY, ui.BTN["left"], 1), events)
        self.assertIn((ui.EV_KEY, ui.KEYS["c"], 1), events)
        with self.assertRaises(ui.InputError):
            ui.perform([{"type": "key", "combo": "ctrl+alt+delete"}], device_factory=Device, sleep=lambda s: None)


class SessionAndCapture(unittest.TestCase):
    def test_visible_time_limited_session(self):
        now = [1000.0]
        with tempfile.TemporaryDirectory() as tmp:
            sessions = sc.Sessions(Path(tmp) / "s.json", clock=lambda: now[0])
            with self.assertRaises(sc.ScreenError):
                sessions.require("chatgpt", "view")
            sessions.start("chatgpt", 5, True, False)
            sessions.require("chatgpt", "view")
            with self.assertRaises(sc.ScreenError):
                sessions.require("chatgpt", "input")
            with self.assertRaises(sc.ScreenError):
                sessions.start("claude", 5, True, False)
            with self.assertRaises(sc.ScreenError):
                sessions.start("chatgpt", 31, True, False)
            now[0] += 301
            with self.assertRaises(sc.ScreenError):
                sessions.require("chatgpt", "view")

    def test_capture_uses_the_first_working_tool(self):
        def run(argv, **kw):
            Path(argv[-1]).write_bytes(PNG)
            return SimpleNamespace(returncode=0)
        original = os.access
        os.access = lambda path, mode: path == "/usr/bin/grim" or original(path, mode) and False
        try:
            shot = sc.capture(1000, run=run)
        finally:
            os.access = original
        self.assertEqual((shot["tool"], shot["width"], shot["height"]), ("grim", 1920, 1080))
        self.assertEqual(sc.as_result(shot)["mime"], "image/png")


if __name__ == "__main__":
    unittest.main()
