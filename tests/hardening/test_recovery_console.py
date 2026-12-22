"""Safety and parsing tests for HardwareTesting/recovery (no root, drives or recovery tools needed)."""
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "HardwareTesting" / "recovery"))
import recovery_core as rc  # noqa: E402
import recovery_menu as menu  # noqa: E402


def dev(name, size=1000, mounts=(), children=(), **kw):
    return {"name": name, "path": f"/dev/{name}", "size": size, "type": "disk", "rota": True, "log-sec": 512,
            "mountpoints": list(mounts), "children": list(children), **kw}


def part(name, mounts=(), children=(), **kw):
    return {**dev(name, mounts=mounts, children=children, **kw), "type": "part"}


class DriveGuard(unittest.TestCase):
    def disks(self, *devs, storage=""):
        return {d["name"]: d for d in rc.parse_disks({"blockdevices": list(devs)}, storage)}

    def test_system_storage_and_customer_drives(self):
        lv = {**dev("dm-0", mounts=["/home"]), "type": "lvm"}
        d = self.disks(dev("sda", children=[part("sda1", ["/boot/efi"])]),
                       dev("sdb", children=[part("sdb1", ["[SWAP]"])]),
                       dev("sdc", children=[part("sdc1", children=[lv])]),
                       dev("sdd", children=[part("sdd1", ["/run/media/bench/STORE"])]),
                       dev("sde", children=[part("sde1", ["/run/media/bench/PHOTOS"])]),
                       dev("loop0"), dev("zram0"), dev("sdf", size=0), storage="/dev/sdd1")
        self.assertEqual(set(d), {"sda", "sdb", "sdc", "sdd", "sde"})
        for name in ("sda", "sdb", "sdc"):
            self.assertIn("runs from it", rc.why_not_source(d[name]))
        self.assertIn("stored on it", rc.why_not_source(d["sdd"]))
        self.assertEqual(rc.why_not_source(d["sde"]), "")

    def test_protect_refuses_system_drive_before_any_command(self):
        d = self.disks(dev("sda", mounts=["/"]))["sda"]
        with mock.patch.object(rc, "need_root"), mock.patch.object(rc, "out") as out:
            with self.assertRaises(rc.RecoveryError):
                rc.protect(d)
            out.assert_not_called()

    def test_protect_fails_when_readonly_does_not_stick(self):
        d = self.disks(dev("sdb"))["sdb"]
        with mock.patch.object(rc, "need_root"), mock.patch.object(rc, "out", return_value=(0, "0\n", "")):
            with self.assertRaises(rc.RecoveryError):
                rc.protect(d)

    def test_two_drives_in_the_same_dock_are_told_apart(self):
        a = self.disks(dev("sdb", serial="DOCK1", model="Dock", ptuuid="aaa"))["sdb"]
        b = self.disks(dev("sdb", serial="DOCK1", model="Dock", ptuuid="bbb"))["sdb"]
        self.assertFalse(rc.same_drive(rc.identity(a), b))
        self.assertTrue(rc.same_drive(rc.identity(a), {**a, "path": "/dev/sdz"}))


class ReadOnlyCommands(unittest.TestCase):
    def test_every_mount_is_readonly(self):
        for fs, tries in rc.MOUNTS.items():
            for _kind, opts in tries:
                self.assertEqual(opts.split(",")[0], "ro", fs)

    def test_imaging_never_uses_force(self):
        for which in rc.IMAGE_PASSES:
            cmd = rc.image_cmd("/dev/sdb", 4096, "/s/i.img", "/s/i.map", which)
            self.assertFalse({"-f", "--force"} & set(cmd))
            self.assertEqual(cmd[-3:], ["/dev/sdb", "/s/i.img", "/s/i.map"])

    def test_guard_rule_skips_virtual_devices(self):
        text = rc.guard_rule_text()
        self.assertIn("--setro $devnode", text)
        self.assertLess(text.index("loop*"), text.index("--setro"))


class Mapfile(unittest.TestCase):
    TEXT = "# Mapfile\n0x1000 / 1\n# pos size status\n0x0 0x1000 +\n0x1000 0x200 -\n0x1200 0x400 /\n0x1600 0xA00 ?\n"

    def test_totals(self):
        st = rc.parse_mapfile(self.TEXT)
        self.assertEqual((st["rescued"], st["bad"], st["untried"], st["bad_areas"], st["finished"]),
                         (0x1000, 0x600, 0xA00, 2, False))

    def test_incomplete_never_shows_100(self):
        self.assertEqual(rc.pct({"missing": 512, "percent": 99.99999999}), "99.9999%")
        self.assertEqual(rc.pct({"missing": 0, "percent": 100.0}), "100%")

    def test_garbage_counts_as_nothing_read(self):
        with tempfile.NamedTemporaryFile("w", suffix=".map") as fh:
            fh.write("0x0 ? 1\nnot a mapfile\n")
            fh.flush()
            self.assertEqual(rc.map_stats(fh.name, 1000)["missing"], 1000)


class Files(unittest.TestCase):
    def test_guess_os(self):
        for names, want in ((["Windows", "Users"], "Windows"), (["System", "Library", "Users"], "macOS"),
                            (["etc", "usr", "home"], "Linux"), (["@", "@home"], "Linux"),
                            (["DCIM"], "Camera / phone card"), (["Invoices"], "Data drive")):
            self.assertEqual(rc.guess_os(names), want)

    def test_judge(self):
        self.assertEqual(rc.judge("jpg", 10, b"\xff\xd8\xff\xe0", False), "ok")
        self.assertEqual(rc.judge("jpg", 10, b"nonsense", False), "damaged")
        self.assertEqual(rc.judge("jpg", 10, b"\0" * 10, True), "blank")
        self.assertEqual(rc.judge("jpg", 0, b"", True), "empty")
        self.assertEqual(rc.judge("xyz", 10, b"whatever", False), "ok")

    def test_photorec_logs_are_not_counted_as_customer_files(self):
        with tempfile.TemporaryDirectory() as case:
            run = Path(case, "carved", "run.1")
            run.mkdir(parents=True)
            for path in (run / "report.xml", run.parent / "photorec.log", run / "f1.txt"):
                path.write_text("data")
            self.assertEqual(rc.check_files(case, ["carved"])["files"], 1)

    def test_apfs_listing(self):
        vols = rc.parse_pstat("|   APSB Block Number: 77\n|   Name (Role): Data (Data)\n|   Encrypted: Yes\n"
                              "|   APSB Block Number: 99\n|   Name: Disk\n|   Encrypted: No\n")
        self.assertEqual([(v["block"], v["encrypted"]) for v in vols], [("77", True), ("99", False)])


class DeleteCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = tmp.name

    def test_only_a_marked_matching_folder_is_deleted(self):
        case = rc.make_case(self.root, "job1")
        plain = os.path.join(self.root, "job2")
        os.mkdir(plain)
        link = os.path.join(self.root, "job3")
        os.symlink(case, link)
        for path, name in ((case, "job2"), (plain, "job2"), (link, "job3"), (link, "job1"), (self.root, "job1")):
            with self.assertRaises(rc.RecoveryError):
                rc.delete_case(path, name)
        self.assertTrue(os.path.isdir(case))
        rc.delete_case(case, "job1")
        self.assertFalse(os.path.exists(case))
        self.assertTrue(os.path.isdir(plain))


class Email(unittest.TestCase):
    def test_customer_data_is_never_attached(self):
        with tempfile.TemporaryDirectory() as session:
            for name in ("FINDINGS_REPORT.md", "FINDINGS_REPORT.html", "smart.txt", "manifest.csv", "image.img"):
                Path(session, name).write_text("x")
            sent = []
            with mock.patch.object(menu, "SESSION", session), mock.patch.object(menu, "STATE", menu.new_state("A")), \
                    mock.patch.object(menu.bm, "send", lambda cfg, msg: sent.append(msg)):
                self.assertTrue(menu.send_email({**menu.bm.DEFAULTS, "from": "a@example.com", "to": "b@example.com",
                                                 "attach_zip": True}))
            names = {p.get_filename() for p in sent[0].iter_attachments()}
            self.assertEqual(names, {"FINDINGS_REPORT.md", "FINDINGS_REPORT.html"})


class Outcome(unittest.TestCase):
    def result(self, **stages):
        with mock.patch.object(menu, "STATE", {"stages": stages}):
            return menu.outcome()

    def test_outcomes(self):
        ok, rev = {"verdict": "PASS", "files": 5}, {"verdict": "REVIEW", "files": 5}
        self.assertEqual(self.result(), "IN PROGRESS")
        self.assertEqual(self.result(assess={"verdict": "FAIL"}, image=ok, copy=ok, check=ok), "RECOVERED")
        self.assertEqual(self.result(image=rev, copy=ok, check=ok), "PARTLY RECOVERED")
        self.assertEqual(self.result(carve=ok, check=ok), "PARTLY RECOVERED")
        self.assertEqual(self.result(check={"verdict": "FAIL", "files": 0}), "NOTHING RECOVERED")


if __name__ == "__main__":
    unittest.main()
