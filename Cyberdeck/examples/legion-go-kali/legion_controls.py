#!/usr/bin/env python3
"""Legion Go stick lights and touchpad.  Window by default, or: legion_controls.py status | touchpad on/off |
lights on/off | color RRGGBB | restore | effect solid/breathe/chroma/rainbow | brightness 0-100 | speed 0-100

Uses the command format from the Linux hid-lenovo-go driver (GPL-2.0, Derek J. Clark). Only the commands
listed here are ever sent. Nothing touches firmware updates, calibration or resets.
"""
import glob, json, os, re, select, sys, time

GET_FEATURE, SET_FEATURE, GET_RGB, SET_RGB = 0x03, 0x04, 0x0F, 0x10
TOUCHPAD, LIGHTS = 0x07, 0x08          # features: 1 = on, 2 = off
MODE, PROFILE = 0x02, 0x03             # light settings; mode 2 = custom; profiles 1-3 are stored at 4-6
EFFECTS = {"solid": 0, "breathe": 1, "chroma": 2, "rainbow": 3}
SIZE = 64

class Problem(Exception):
    pass

def find(root="/sys/class/hidraw"):
    """The controller's settings channel: Lenovo 17ef:61eb to 61ee, interface 2, vendor page FFA0."""
    for h in sorted(glob.glob(f"{root}/hidraw*")):
        real = os.path.realpath(f"{h}/device")
        if not re.search(r":1\.2/0003:17EF:61E[BCDE]\.[0-9A-F]+$", real):
            continue
        try:
            with open(f"{real}/report_descriptor", "rb") as f:
                if f.read(3) == b"\x06\xa0\xff":
                    return "/dev/" + os.path.basename(h)
        except OSError:
            continue
    raise Problem("The controllers weren't found. Attach them and make sure the FPS switch is off.")

class Controller:
    def __init__(self, path=None):
        self.path = path or find()
        try:
            self.fd = os.open(self.path, os.O_RDWR | os.O_NONBLOCK)
        except PermissionError:
            raise Problem("No permission yet. Run this once: sudo bash controls-setup.sh")

    def close(self):
        os.close(self.fd)

    def ask(self, cmd, index, data=b""):
        """Send one command and return the reply's data."""
        while select.select([self.fd], [], [], 0)[0] and os.read(self.fd, SIZE):   # drop old replies
            pass
        out = bytes([0x05, 0x00, cmd, index, 0x00]) + bytes(data)
        if os.write(self.fd, out.ljust(SIZE, b"\0")) != SIZE:
            raise Problem("The controller didn't accept the command")
        end = time.monotonic() + 0.5
        while (left := end - time.monotonic()) > 0:
            if select.select([self.fd], [], [], left)[0]:
                r = os.read(self.fd, SIZE)
                if len(r) >= 6 and r[1] == 0 and r[2] == cmd and r[3] == index:
                    return r[5:]
        raise Problem("The controller didn't answer. Press a button to wake it, then try again.")

    def send(self, cmd, index, data):
        if self.ask(cmd, index, data)[0] != 0:
            raise Problem("The controller refused that setting")

    def feature(self, which):
        return {1: True, 2: False}.get(self.ask(GET_FEATURE, which)[0])

    def set_feature(self, which, on):
        self.send(SET_FEATURE, which, [1 if on else 2])

    def profile(self):
        n = self.ask(GET_RGB, PROFILE)[0]
        if n not in (1, 2, 3):
            raise Problem(f"Unexpected light profile {n}; nothing was changed")
        return n

    def light(self):
        d = self.ask(GET_RGB, self.profile() + 3)
        return {"effect": d[0], "rgb": tuple(d[1:4]), "brightness": d[4], "speed": max(0, 100 - d[5])}

    def set_light(self, **change):
        """Change only what was asked and keep the rest of the current profile."""
        n = self.profile(); v = {**self.light(), **change}
        if v["effect"] not in EFFECTS.values() or len(v["rgb"]) != 3 or not all(0 <= c <= 255 for c in v["rgb"]) \
                or not 0 <= v["brightness"] <= 100 or not 0 <= v["speed"] <= 100:
            raise Problem("That value is out of range")
        if self.feature(LIGHTS) is False:
            self.set_feature(LIGHTS, True)
        if self.ask(GET_RGB, MODE)[0] != 2:
            self.send(SET_RGB, MODE, [2])
        self.send(SET_RGB, n + 3, [v["effect"], *v["rgb"], v["brightness"], 100 - v["speed"]])

def color(text):
    m = re.fullmatch(r"#?([0-9a-fA-F]{6})", text)
    if not m:
        raise Problem("Give a color like 2777FF")
    return tuple(bytes.fromhex(m[1]))

def percent(text):
    if not re.fullmatch(r"\d{1,3}", text) or int(text) > 100:
        raise Problem("Give a number from 0 to 100")
    return int(text)

def status(c):
    word = {True: "on", False: "off", None: "unknown"}; v = c.light()
    effect = {n: k for k, n in EFFECTS.items()}.get(v["effect"], "unknown")
    return (f"Touchpad: {word[c.feature(TOUCHPAD)]}\nLights: {word[c.feature(LIGHTS)]}, {effect}, "
            f"#{bytes(v['rgb']).hex().upper()}, brightness {v['brightness']}%, speed {v['speed']}%")

SAVED = os.path.expanduser("~/.config/legion-controls.json")

def save(c):
    now = {"touchpad": c.feature(TOUCHPAD), "lights": c.feature(LIGHTS), **c.light()}
    os.makedirs(os.path.dirname(SAVED), exist_ok=True)
    with open(SAVED + ".new", "w") as f:
        json.dump(now, f)
    os.replace(SAVED + ".new", SAVED)

def restore(c):
    """Put back the last settings chosen here. Used at login; sends only what differs."""
    try:
        with open(SAVED) as f:
            want = json.load(f)
        light = {"effect": want["effect"], "rgb": tuple(want["rgb"]), "brightness": want["brightness"], "speed": want["speed"]}
    except FileNotFoundError:
        return "Nothing saved yet"
    except (ValueError, KeyError, TypeError):
        raise Problem("The saved settings can't be read. Choose them again in the app.")
    if want.get("lights") is not None:
        if want["lights"] and c.light() != light:
            c.set_light(**light)
        if c.feature(LIGHTS) != want["lights"]:
            c.set_feature(LIGHTS, want["lights"])
    if want.get("touchpad") is not None and c.feature(TOUCHPAD) != want["touchpad"]:
        c.set_feature(TOUCHPAD, want["touchpad"])
    return status(c)

def run(c, args):
    what, value = args[0], args[1] if len(args) > 1 else ""
    if what == "restore":
        return restore(c)
    if what in ("touchpad", "lights"):
        if value not in ("on", "off"):
            raise Problem(f"Use: legion_controls.py {what} on, or off")
        c.set_feature(TOUCHPAD if what == "touchpad" else LIGHTS, value == "on")
    elif what == "color": c.set_light(rgb=color(value))
    elif what == "effect":
        if value not in EFFECTS: raise Problem("Effects: " + ", ".join(EFFECTS))
        c.set_light(effect=EFFECTS[value])
    elif what in ("brightness", "speed"): c.set_light(**{what: percent(value)})
    elif what != "status": raise Problem(__doc__.split("\n\n")[0])
    if what != "status":
        save(c)
    return status(c)

COLORS = {"Blue": "2777FF", "Cyan": "22D3C5", "Green": "00FF40", "Red": "FF0000", "Orange": "FF5000", "Purple": "9000FF", "Pink": "FF0070", "White": "FFFFFF"}

def window():
    from PyQt6.QtCore import Qt
    from PyQt6.QtWidgets import (QApplication, QColorDialog, QGridLayout, QHBoxLayout, QLabel, QPushButton, QSlider, QVBoxLayout, QWidget)
    app = QApplication(sys.argv[:1]); app.setDesktopFileName("legion_controls.py")
    w = QWidget(); w.setWindowTitle("Legion Go Lights & Touchpad"); w.resize(860, 600)
    w.setStyleSheet("QWidget{background:#12161d;color:#e6edf3;font-size:17px}QPushButton{background:#1f2733;border:1px solid #344154;border-radius:10px;padding:12px}"
                    "QPushButton:pressed{background:#2f81f7}QSlider::groove:horizontal{height:12px;background:#344154;border-radius:6px}"
                    "QSlider::handle:horizontal{width:36px;margin:-13px 0;border-radius:18px;background:#2f81f7}")
    note = QLabel(); note.setWordWrap(True); sliders = {}
    def do(*args):
        try:
            c = Controller()
            try:
                note.setText(run(c, args)); v = c.light()
            finally:
                c.close()
            for k, s in sliders.items():
                s.blockSignals(True); s.setValue(v[k]); s.blockSignals(False)
        except (Problem, OSError) as e:
            note.setText(str(e))
    def button(text, *args, style=""):
        b = QPushButton(text); b.setMinimumHeight(62); b.clicked.connect(lambda: do(*args))
        if style: b.setStyleSheet(style)
        return b
    v = QVBoxLayout(w); v.setSpacing(12)
    def line(title, items):
        h = QHBoxLayout(); t = QLabel(title); t.setFixedWidth(110); h.addWidget(t); [h.addWidget(i, 1) for i in items]; v.addLayout(h)
    line("Touchpad", [button("On", "touchpad", "on"), button("Off", "touchpad", "off")])
    line("Lights", [button("On", "lights", "on"), button("Off", "lights", "off")])
    line("Effect", [button(e.capitalize(), "effect", e) for e in EFFECTS])
    g = QGridLayout()
    for i, (name, c) in enumerate(COLORS.items()):
        r, gr, b = bytes.fromhex(c); dark = 0.3 * r + 0.59 * gr + 0.11 * b > 125   # dark text on bright colors
        g.addWidget(button(name, "color", c, style=f"background:#{c};color:{'#111' if dark else '#fff'};font-weight:bold"), i // 4, i % 4)
    v.addLayout(g)
    def choose():
        c = QColorDialog.getColor(parent=w)
        if c.isValid(): do("color", c.name())
    other = QPushButton("Another color…"); other.setMinimumHeight(52); other.clicked.connect(choose); v.addWidget(other)
    for k in ("brightness", "speed"):
        s = QSlider(Qt.Orientation.Horizontal); s.setRange(0, 100); s.setMinimumHeight(44); s.setTracking(False)
        s.valueChanged.connect(lambda n, k=k: do(k, str(n))); sliders[k] = s; line(k.capitalize(), [s])
    v.addWidget(note); do("status"); w.show()
    if "--shot" in sys.argv: w.grab().save(sys.argv[sys.argv.index("--shot") + 1]); return 0
    return app.exec()

if __name__ == "__main__":
    args = sys.argv[1:]
    if not args or args[0] == "--shot":
        sys.exit(window())
    try:
        for attempt in range(10 if args[0] == "restore" else 1):   # the controllers can take a moment after login
            try:
                c = Controller(); print(run(c, args)); c.close(); break
            except (Problem, OSError):
                if args[0] != "restore" or attempt == 9: raise
                time.sleep(2)
    except (Problem, OSError) as e:
        print(e, file=sys.stderr); sys.exit(1)
