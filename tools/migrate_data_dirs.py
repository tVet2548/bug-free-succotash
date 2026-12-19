"""Offline migration for clean, single-leaf D10 legacy VM volumes only."""
import fcntl
import hashlib
import os
from pathlib import Path
import shutil
import struct
import sys
import tempfile

CAT = 14346 * 4096
NODE = 8192
BAG = 25610 * 4096
SIZE = 1 << 30


def require(ok):
    if not ok:
        raise ValueError("not a supported clean legacy volume; original retained")


def word(buf, pos):
    return struct.unpack_from(">I", buf, pos)[0]


def put(buf, pos, value):
    struct.pack_into(">I", buf, pos, value)


def migrate(disk):
    def read(pos, size):
        disk.seek(pos)
        data = disk.read(size)
        require(len(data) == size)
        return data

    def write(pos, data):
        disk.seek(pos)
        require(disk.write(data) == len(data))

    bag = read(BAG, 144)
    require(bag.startswith(b"bplist00") and bag[41:45] == b"VSB1")
    for pos in (1024, SIZE - 1024):
        h = bytearray(read(pos, 512))
        require(word(h, 0) == 0x482b0004 and word(h, 4) & 0x100)
        require(word(h, 288) == 14346 and word(h, 40) == 4096)
        require((word(h, 32), word(h, 36), word(h, 64)) == (3, 1, 20))
        put(h, 36, 4)
        put(h, 64, 23)
        write(pos, h)

    require(read(CAT + 14, 10) == struct.pack(">HII", 1, 1, 10))
    leaf = bytearray(read(CAT + NODE, NODE))
    offsets = list(reversed(struct.unpack_from(">11H", leaf, NODE - 22)))
    require(offsets == [14, 118, 144, 416, 710, 820, 854, 910, 942, 1222, 1264])
    require(leaf[:12] == bytes(8) + b"\xff\x01\x00\x0a" and word(leaf, 34) == 3)
    require(leaf[718:732] == "keybags".encode("utf-16be") and word(leaf, 740) == 18)
    require(leaf[950:974] == "systembag.kb".encode("utf-16be") and word(leaf, 1078) == 25610)
    records = [leaf[a:b] for a, b in zip(offsets, offsets[1:])]

    def folder(parent, name, cnid, mode, children):
        text = struct.pack(">H", len(name)) + name.encode("utf-16be")
        body = leaf[732:820]
        put(body, 4, children)
        put(body, 8, cnid)
        struct.pack_into(">II", body, 32, 0, 0)
        struct.pack_into(">H", body, 42, 0o040000 | mode)
        entry = struct.pack(">HI", 4 + len(text), parent) + text + body
        thread = struct.pack(">HIHHHI", 6, cnid, 0, 3, 0, parent) + text
        return entry, thread

    db, db_thread = folder(2, "db", 20, 0o755, 1)
    tmp, tmp_thread = folder(2, "tmp", 21, 0o1777, 0)
    zone, zone_thread = folder(20, "timezone", 22, 0o755, 0)
    ordered = records[:4] + [db, records[4], tmp] + records[5:]
    ordered.extend([db_thread, zone, tmp_thread, zone_thread])
    end = 14
    for i, record in enumerate(ordered, 1):
        leaf[end:end + len(record)] = record
        end += len(record)
        struct.pack_into(">H", leaf, NODE - 2 * (i + 1), end)
    put(leaf, 34, 5)
    struct.pack_into(">H", leaf, 10, len(ordered))
    write(CAT + 20, struct.pack(">I", len(ordered)))
    write(CAT + NODE, leaf)
    require(read(BAG, 144) == bag)
    return hashlib.sha256(bag).hexdigest()


def main(directory):
    path = directory / "data-v1.hfs"
    lock = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        st = os.fstat(lock)
        require(st.st_uid == os.geteuid() and not st.st_mode & 0o077)
        require(not path.is_symlink() and path.is_file() and path.stat().st_size == SIZE)
        with tempfile.TemporaryDirectory(dir=directory) as staging:
            copy = Path(staging) / path.name
            shutil.copyfile(path, copy)
            copy.chmod(0o600)
            with copy.open("r+b") as disk:
                digest = migrate(disk)
                disk.flush()
                os.fsync(disk.fileno())
            os.replace(copy, path)
            os.fsync(lock)
            print("systembag.kb SHA-256:", digest)
    finally:
        os.close(lock)


if __name__ == "__main__":
    main(Path(sys.argv[1]))
