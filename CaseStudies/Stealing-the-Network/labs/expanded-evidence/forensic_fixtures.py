"""Synthetic FAT12 and byte-buffer recovery lab; never opens a physical device."""
import argparse
import hashlib
import json
import struct
import unittest
from pathlib import Path

SECTOR = 512
ROOT_OFFSET = 19 * SECTOR
DATA_OFFSET = 33 * SECTOR
ACTIVE = b"PNWC synthetic active file\n"
DELETED = b"PNWC synthetic deleted file\n"
MARKER = b"PNWC-MEMORY-TRAINING-42"


def entry(name, cluster, payload):
    record = bytearray(32)
    record[:11] = name
    record[11] = 0x20
    struct.pack_into("<H", record, 26, cluster)
    struct.pack_into("<I", record, 28, len(payload))
    return record


def disk_image():
    image = bytearray(2880 * SECTOR)
    image[:3] = b"\xeb\x3c\x90"
    image[3:11] = b"PNWCLAB "
    struct.pack_into("<HBHBHHBHHHII", image, 11, SECTOR, 1, 1, 2, 224, 2880, 0xf0, 9, 18, 2, 0, 0)
    image[38] = 0x29
    struct.pack_into("<I", image, 39, 0x20261216)
    image[43:54] = b"PNWC LAB   "
    image[54:62] = b"FAT12   "
    image[510:512] = b"\x55\xaa"
    # FAT12 entries 0/1 reserved, cluster 2 allocated (EOC), cluster 3 free.
    fat = b"\xf0\xff\xff\xff\x0f\x00"
    for offset in (SECTOR, 10 * SECTOR):
        image[offset:offset+len(fat)] = fat
    image[ROOT_OFFSET:ROOT_OFFSET+32] = entry(b"ACTIVE  TXT", 2, ACTIVE)
    image[ROOT_OFFSET+32:ROOT_OFFSET+64] = entry(b"\xe5ELETED TXT", 3, DELETED)
    image[DATA_OFFSET:DATA_OFFSET+len(ACTIVE)] = ACTIVE
    image[DATA_OFFSET+SECTOR:DATA_OFFSET+SECTOR+len(DELETED)] = DELETED
    return bytes(image)


def memory_buffer():
    data = bytearray(4096)
    data[256:256+len(MARKER)] = MARKER
    data[2048:2048+len(MARKER)] = MARKER
    return bytes(data)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def recover_deleted(image):
    # Only this fixture's one-cluster geometry is supported, not arbitrary FAT images.
    if len(image) != 2880*SECTOR or image[:62] != disk_image()[:62] or image[510:512] != b"\x55\xaa":
        raise ValueError("not the expected synthetic FAT12 geometry")
    record = image[ROOT_OFFSET+32:ROOT_OFFSET+64]
    cluster = struct.unpack_from("<H", record, 26)[0]
    size = struct.unpack_from("<I", record, 28)[0]
    if record[0] != 0xe5 or cluster != 3 or not 0 < size <= SECTOR:
        raise ValueError("unexpected deleted-entry layout")
    if image[SECTOR+4] >> 4 or image[SECTOR+5]:
        raise ValueError("cluster 3 no longer free")
    start = DATA_OFFSET + (cluster-2)*SECTOR
    return image[start:start+size]


def offsets(data, marker):
    if not marker:
        raise ValueError("empty marker")
    found = []
    start = 0
    while (index := data.find(marker, start)) >= 0:
        found.append(index)
        start = index + len(marker)
    return found


class Tests(unittest.TestCase):
    def test_repeatable(self):
        self.assertEqual(sha(disk_image()), sha(disk_image()))
        self.assertEqual(sha(memory_buffer()), sha(memory_buffer()))

    def test_active_and_deleted(self):
        disk = disk_image()
        self.assertEqual(disk[DATA_OFFSET:DATA_OFFSET+len(ACTIVE)], ACTIVE)
        self.assertEqual(recover_deleted(disk), DELETED)

    def test_reallocated_cluster_rejected(self):
        disk = bytearray(disk_image())
        disk[SECTOR+4] |= 0xf0
        with self.assertRaises(ValueError):
            recover_deleted(bytes(disk))

    def test_bad_geometry_rejected(self):
        with self.assertRaises(ValueError):
            recover_deleted(bytes(512))

    def test_memory_positive_negative(self):
        self.assertEqual(offsets(memory_buffer(), MARKER), [256, 2048])
        self.assertEqual(offsets(bytes(4096), MARKER), [])

    def test_copy_integrity(self):
        original = disk_image()
        work = bytearray(original)
        work[DATA_OFFSET] ^= 1
        self.assertNotEqual(sha(original), sha(work))
        self.assertEqual(sha(original), sha(disk_image()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, nargs="?")
    parser.add_argument("--test", action="store_true")
    args = parser.parse_args()
    if args.test:
        result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests))
        if not result.wasSuccessful():
            raise SystemExit(1)
    if args.output:
        args.output.mkdir(parents=True, exist_ok=False)
        disk, memory = disk_image(), memory_buffer()
        files = {"disk.img": disk, "memory.bin": memory, "memory-negative.bin": bytes(4096),
                 "recovered.txt": recover_deleted(disk)}
        for name, data in files.items():
            (args.output / name).write_bytes(data)
        manifest = {"sha256": {name: sha(data) for name, data in files.items()},
                    "marker_offsets": offsets(memory, MARKER), "scope": "synthetic only"}
        (args.output / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True)+"\n", encoding="utf-8")
    if not args.test and not args.output:
        parser.error("supply --test or a new output directory")


if __name__ == "__main__":
    main()
