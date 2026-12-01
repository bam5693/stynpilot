"""Dev46: keyboard and pointer input through a short-lived virtual device (/dev/uinput), installer side.

Works the same on Wayland and X11 because the compositor sees an ordinary input device. Every request creates one
virtual device ("StyNpilot assistant input"), waits for the compositor to pick it up, sends the bounded events and
removes the device. Pointer positions are absolute fractions of the screen (0.0-1.0). Text is limited to printable
US-ASCII. Key combinations come from a fixed name list; VT switching, SysRq and Ctrl+Alt+Delete/Backspace are never
sent. The owner-side checks (grant, unlocked and active session, a visible, time-limited control session) happen
before the installer is asked.
"""
from __future__ import annotations

import fcntl
import os
import re
import struct
import time

UINPUT = "/dev/uinput"
EV_SYN, EV_KEY, EV_REL, EV_ABS = 0, 1, 2, 3
SYN_REPORT = 0
REL_WHEEL = 8
ABS_X, ABS_Y = 0, 1
ABS_MAX = 32767
BTN = {"left": 0x110, "right": 0x111, "middle": 0x112}
UI_SET_EVBIT, UI_SET_KEYBIT, UI_SET_RELBIT, UI_SET_ABSBIT = 0x40045564, 0x40045565, 0x40045566, 0x40045567
UI_DEV_CREATE, UI_DEV_DESTROY = 0x5501, 0x5502
MAX_TEXT = 200
MAX_COMBO = 4

KEYS = {"esc": 1, "1": 2, "2": 3, "3": 4, "4": 5, "5": 6, "6": 7, "7": 8, "8": 9, "9": 10, "0": 11, "minus": 12,
        "equal": 13, "backspace": 14, "tab": 15, "q": 16, "w": 17, "e": 18, "r": 19, "t": 20, "y": 21, "u": 22,
        "i": 23, "o": 24, "p": 25, "leftbrace": 26, "rightbrace": 27, "enter": 28, "ctrl": 29, "a": 30, "s": 31,
        "d": 32, "f": 33, "g": 34, "h": 35, "j": 36, "k": 37, "l": 38, "semicolon": 39, "apostrophe": 40, "grave": 41,
        "shift": 42, "backslash": 43, "z": 44, "x": 45, "c": 46, "v": 47, "b": 48, "n": 49, "m": 50, "comma": 51,
        "dot": 52, "slash": 53, "alt": 56, "space": 57, "f1": 59, "f2": 60, "f3": 61, "f4": 62, "f5": 63, "f6": 64,
        "f7": 65, "f8": 66, "f9": 67, "f10": 68, "f11": 87, "f12": 88, "home": 102, "up": 103, "pageup": 104,
        "left": 105, "right": 106, "end": 107, "down": 108, "pagedown": 109, "insert": 110, "delete": 111,
        "super": 125}
_SHIFTED = {"!": "1", "@": "2", "#": "3", "$": "4", "%": "5", "^": "6", "&": "7", "*": "8", "(": "9", ")": "0",
            "_": "minus", "+": "equal", "{": "leftbrace", "}": "rightbrace", ":": "semicolon", '"': "apostrophe",
            "~": "grave", "|": "backslash", "<": "comma", ">": "dot", "?": "slash"}
_PLAIN = {"-": "minus", "=": "equal", "[": "leftbrace", "]": "rightbrace", ";": "semicolon", "'": "apostrophe",
          "`": "grave", "\\": "backslash", ",": "comma", ".": "dot", "/": "slash", " ": "space", "\n": "enter",
          "\t": "tab"}


class InputError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def combo_codes(combo):
    """'ctrl+shift+t' -> key codes, refusing VT switching, SysRq and Ctrl+Alt+Delete/Backspace."""
    if type(combo) is not str or not re.fullmatch(r"[a-z0-9]+(\+[a-z0-9]+){0,%d}" % (MAX_COMBO - 1), combo):
        raise InputError("input_key_invalid")
    names = combo.split("+")
    if any(name not in KEYS for name in names) or len(set(names)) != len(names):
        raise InputError("input_key_invalid")
    if {"ctrl", "alt"} <= set(names) and (set(names) & {"delete", "backspace"} or any(re.fullmatch(r"f[0-9]+", n)
                                                                                      for n in names)):
        raise InputError("input_key_not_allowed")
    return [KEYS[name] for name in names]


def text_codes(text):
    """[(codes held together), ...] for printable US-ASCII text."""
    if type(text) is not str or not 0 < len(text) <= MAX_TEXT:
        raise InputError("input_text_invalid")
    out = []
    for char in text:
        if char.isascii() and char.isalpha():
            out.append([KEYS["shift"], KEYS[char.lower()]] if char.isupper() else [KEYS[char]])
        elif char.isdigit():
            out.append([KEYS[char]])
        elif char in _PLAIN:
            out.append([KEYS[_PLAIN[char]]])
        elif char in _SHIFTED:
            out.append([KEYS["shift"], KEYS[_SHIFTED[char]]])
        else:
            raise InputError("input_text_not_typeable")
    return out


def validate(action):
    """Normalize one action dict; raises InputError. Pure."""
    if type(action) is not dict or type(action.get("type")) is not str:
        raise InputError("input_action_invalid")
    kind = action["type"]
    if kind == "move":
        x, y = action.get("x"), action.get("y")
        if set(action) != {"type", "x", "y"} or not all(type(v) in (int, float) and 0 <= v <= 1 for v in (x, y)):
            raise InputError("input_action_invalid")
        return {"type": "move", "x": float(x), "y": float(y)}
    if kind == "click":
        button, count = action.get("button", "left"), action.get("count", 1)
        if not set(action) <= {"type", "button", "count", "x", "y"} or button not in BTN or count not in (1, 2, 3):
            raise InputError("input_action_invalid")
        out = {"type": "click", "button": button, "count": count}
        if "x" in action or "y" in action:
            out.update(validate({"type": "move", "x": action.get("x"), "y": action.get("y")}))
            out["type"] = "click"
        return out
    if kind == "scroll":
        amount = action.get("amount")
        if set(action) != {"type", "amount"} or type(amount) is not int or not -15 <= amount <= 15 or not amount:
            raise InputError("input_action_invalid")
        return {"type": "scroll", "amount": amount}
    if kind == "type":
        if set(action) != {"type", "text"}:
            raise InputError("input_action_invalid")
        text_codes(action["text"])
        return {"type": "type", "text": action["text"]}
    if kind == "key":
        if set(action) != {"type", "combo"}:
            raise InputError("input_action_invalid")
        combo_codes(action["combo"])
        return {"type": "key", "combo": action["combo"]}
    raise InputError("input_action_invalid")


class _Device:
    def __init__(self, path=UINPUT):
        try:
            self.fd = os.open(path, os.O_WRONLY | os.O_NONBLOCK | os.O_CLOEXEC)
        except OSError:
            raise InputError("input_device_unavailable") from None
        try:
            for ev in (EV_KEY, EV_REL, EV_ABS, EV_SYN):
                fcntl.ioctl(self.fd, UI_SET_EVBIT, ev)
            for code in set(KEYS.values()) | set(BTN.values()):
                fcntl.ioctl(self.fd, UI_SET_KEYBIT, code)
            fcntl.ioctl(self.fd, UI_SET_RELBIT, REL_WHEEL)
            for axis in (ABS_X, ABS_Y):
                fcntl.ioctl(self.fd, UI_SET_ABSBIT, axis)
            name = b"StyNpilot assistant input".ljust(80, b"\0")
            absmax = [0] * 64
            absmax[ABS_X] = absmax[ABS_Y] = ABS_MAX
            # struct uinput_user_dev: name[80], input_id (4 x u16), ff_effects_max u32, absmax/min/fuzz/flat[64] s32
            os.write(self.fd, name + struct.pack("<HHHHI", 0x06, 0x5354, 0x0001, 1, 0)
                     + struct.pack("<64i", *absmax) + struct.pack("<64i", *([0] * 64)) * 3)
            fcntl.ioctl(self.fd, UI_DEV_CREATE)
        except OSError:
            os.close(self.fd)
            raise InputError("input_device_unavailable") from None

    def emit(self, kind, code, value):
        now = time.time()
        os.write(self.fd, struct.pack("<qqHHi", int(now), int((now % 1) * 1e6), kind, code, value))

    def sync(self):
        self.emit(EV_SYN, SYN_REPORT, 0)

    def close(self):
        try:
            fcntl.ioctl(self.fd, UI_DEV_DESTROY)
        finally:
            os.close(self.fd)


def perform(actions, *, device_factory=_Device, sleep=time.sleep, settle=0.35):
    """Send validated actions (≤ 20) through one short-lived virtual device. Returns the count sent."""
    if type(actions) is not list or not 1 <= len(actions) <= 20:
        raise InputError("input_actions_invalid")
    clean = [validate(a) for a in actions]
    device = device_factory()
    try:
        sleep(settle)                                   # let the compositor attach the new device

        def press(codes):
            for code in codes:
                device.emit(EV_KEY, code, 1)
            device.sync()
            sleep(0.01)
            for code in reversed(codes):
                device.emit(EV_KEY, code, 0)
            device.sync()
            sleep(0.01)
        for action in clean:
            if "x" in action:
                device.emit(EV_ABS, ABS_X, round(action["x"] * ABS_MAX))
                device.emit(EV_ABS, ABS_Y, round(action["y"] * ABS_MAX))
                device.sync()
                sleep(0.02)
            if action["type"] == "click":
                for _ in range(action["count"]):
                    press([BTN[action["button"]]])
            elif action["type"] == "scroll":
                device.emit(EV_REL, REL_WHEEL, action["amount"])
                device.sync()
            elif action["type"] == "type":
                for codes in text_codes(action["text"]):
                    press(codes)
            elif action["type"] == "key":
                press(combo_codes(action["combo"]))
        sleep(0.05)
    finally:
        device.close()
    return len(clean)
