"""Offline tests for legion_controls.py against a pretend controller."""
import importlib.machinery, importlib.util, pathlib, socket, sys, tempfile, threading, unittest
sys.dont_write_bytecode = True
l = importlib.machinery.SourceFileLoader("go_controls", str(pathlib.Path(__file__).parents[1] / "examples/legion-go-kali/legion_controls.py"))
C = importlib.util.module_from_spec(importlib.util.spec_from_loader(l.name, l)); l.exec_module(C)
class Fake(C.Controller):
    """A pretend controller on the other end of a socket."""
    def __init__(self, reply=True):
        a, self.b = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET); a.setblocking(False); self.a = a; self.fd = a.fileno(); self.sent = []
        self.f = {7: 2, 8: 2}; self.mode = 1; self.prof = 2; self.p = {n: [3, 1, 2, 3, 80, 40] for n in (4, 5, 6)}
        threading.Thread(target=self.serve, args=(reply,), daemon=True).start()
    def serve(self, reply):
        while m := self.b.recv(64):
            self.sent.append(m); cmd, i, d = m[2], m[3], m[5:]; out = [0]
            if cmd == 3: out = [self.f[i]]
            elif cmd == 4: self.f[i] = d[0]
            elif cmd == 0x0F: out = [self.mode] if i == 2 else [self.prof] if i == 3 else self.p[i]
            elif cmd == 0x10:
                if i == 2: self.mode = d[0]
                else: self.p[i] = list(d[:6])
            if reply:
                self.b.send(bytes([4, 0, 0x55, 0]) + bytes(60))   # unrelated message first
                self.b.send((bytes([4, 0, cmd, i, 0]) + bytes(out)).ljust(64, b"\0"))
    def close(self): self.a.close(); self.b.close()
class T(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory(); self.addCleanup(t.cleanup); old = C.SAVED; C.SAVED = t.name + "/a/s.json"; self.addCleanup(setattr, C, "SAVED", old)
    def test_restore(self):
        d = self.dev(); self.assertEqual(C.run(d, ["restore"]), "Nothing saved yet"); C.run(d, ["color", "2777FF"]); C.run(d, ["touchpad", "on"])
        n = self.dev(); C.run(n, ["restore"]); self.assertEqual((n.f, n.p[5]), (d.f, d.p[5])); before = len([m for m in n.sent if m[2] in (4, 0x10)])
        C.run(n, ["restore"]); self.assertEqual(len([m for m in n.sent if m[2] in (4, 0x10)]), before)   # nothing to change
        C.run(n, ["lights", "off"]); e = self.dev(); e.f[8] = 1; C.run(e, ["restore"]); self.assertEqual(e.f[8], 2)
        open(C.SAVED, "w").write("{broken")
        with self.assertRaisesRegex(C.Problem, "can't be read"): C.run(n, ["restore"])
    def dev(self, **k): d = Fake(**k); self.addCleanup(d.close); return d
    def test_touchpad(self):
        d = self.dev(); self.assertIn("Touchpad: on", C.run(d, ["touchpad", "on"])); self.assertEqual(d.f[7], 1)
        self.assertEqual(d.sent[0][:6], bytes([5, 0, 4, 7, 0, 1])); self.assertEqual(len(d.sent[0]), 64)
        C.run(d, ["touchpad", "off"]); self.assertEqual(d.f, {7: 2, 8: 2})
    def test_color_keeps_the_rest(self):
        d = self.dev(); out = C.run(d, ["color", "#2777ff"]); self.assertEqual(d.p[5], [3, 0x27, 0x77, 0xFF, 80, 40]); self.assertEqual(d.p[4], [3, 1, 2, 3, 80, 40])
        self.assertEqual((d.f[8], d.mode), (1, 2)); self.assertIn("speed 60%", out)
        C.run(d, ["speed", "100"]); self.assertEqual(d.p[5][5], 0); C.run(d, ["effect", "solid"]); self.assertEqual(d.p[5][0], 0)
    def test_bad_values_send_nothing(self):
        d = self.dev()
        for a in (["color", "red"], ["brightness", "101"], ["brightness", "-1"], ["effect", "x"], ["lights", ""], ["reset"]):
            with self.assertRaises(C.Problem): C.run(d, a)
        self.assertEqual([m for m in d.sent if m[2] in (4, 0x10)], [])
    def test_odd_profile_is_refused(self):
        d = self.dev(); d.prof = 9
        with self.assertRaises(C.Problem): C.run(d, ["brightness", "10"])
        self.assertEqual([m for m in d.sent if m[2] == 0x10], [])
    def test_no_answer(self):
        with self.assertRaisesRegex(C.Problem, "didn't answer"): C.run(self.dev(reply=False), ["status"])
    def test_finds_only_the_settings_channel(self):
        with tempfile.TemporaryDirectory() as t:
            t = pathlib.Path(t); (t / "class").mkdir()
            for n, (p, d) in enumerate((("3:1.1/0003:17EF:61EB.0001", b"\x06\xa0\xff"), ("3:1.2/0003:1234:61EB.0002", b"\x06\xa0\xff"), ("3:1.2/0003:17EF:61EB.0003", b"\x05\x01\x09"), ("4:1.2/0003:17EF:61EB.0004", b"\x06\xa0\xff"))):
                h = t / p; h.mkdir(parents=True); (h / "report_descriptor").write_bytes(d); (t / f"class/hidraw{n}").mkdir(); (t / f"class/hidraw{n}/device").symlink_to(h)
            self.assertEqual(C.find(str(t / "class")), "/dev/hidraw3")
if __name__ == "__main__": unittest.main()
