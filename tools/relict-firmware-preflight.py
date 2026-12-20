#!/usr/bin/env python3
"""Read-only inventory of Relict's iPhone9,1 / iOS 11.4.1 System inputs.

A passing inventory is not a signature, launch, or boot result.
"""
import argparse
from pathlib import Path
import plistlib
import stat
import struct
from xml.parsers.expat import ExpatError
import zipfile

VERSION = "11.4.1"
BUILD = "15G77"
PRODUCT = "iPhone9,1"
BOARD = "d10ap"
SYSTEM_VERSION = "System/Library/CoreServices/SystemVersion.plist"
MACH_IMAGES = {
    "usr/lib/dyld": 7,  # MH_DYLINKER
    "sbin/launchd": 2,  # MH_EXECUTE
    "System/Library/CoreServices/SpringBoard.app/SpringBoard": 2,
}
CACHE = "System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def rooted_file(root, name):
    path = (root / name).resolve(strict=True)
    require(path.is_relative_to(root), "path resolves outside the System directory")
    meta = path.stat()
    require(stat.S_ISREG(meta.st_mode), "not a regular file")
    return path


def system_version(path):
    require(path.stat().st_size <= 1024 * 1024, "oversized SystemVersion.plist")
    info = plistlib.loads(path.read_bytes())
    require(isinstance(info, dict) and
            (info.get("ProductVersion"), info.get("ProductBuildVersion")) == (VERSION, BUILD),
            f"expected iOS {VERSION} ({BUILD})")
    return f"iOS {VERSION} ({BUILD})"


def manifest_board(path):
    with zipfile.ZipFile(path) as archive:
        item = archive.getinfo("BuildManifest.plist")
        require(item.file_size <= 16 * 1024 * 1024, "oversized BuildManifest.plist")
        info = plistlib.loads(archive.read(item))
    require(isinstance(info, dict) and
            (info.get("ProductVersion"), info.get("ProductBuildVersion")) == (VERSION, BUILD) and
            PRODUCT in (info.get("SupportedProductTypes") or ()) and
            any(isinstance(entry, dict) and isinstance(entry.get("Info"), dict) and
                entry["Info"].get("DeviceClass") == BOARD
                for entry in info.get("BuildIdentities", [])),
            f"manifest must name {PRODUCT}/{BOARD} and iOS {VERSION} ({BUILD})")
    return f"{PRODUCT}/{BOARD} identity listed (manifest metadata only)"


def image_header(path, file_type):
    size = path.stat().st_size
    with path.open("rb") as file:
        header = file.read(32)
        require(len(header) == 32, "truncated Mach-O header")
        magic, cpu, subtype, kind, count, commands, _, _ = struct.unpack("<8I", header)
        require((magic, cpu, kind) == (0xFEEDFACF, 0x0100000C, file_type) and
                (subtype & 0xFFFFFF) <= 1, "wrong thin ARM64 Mach-O type")
        require(0 < count <= commands // 8 and commands <= min(1024 * 1024, size - 32),
                "invalid or oversized load-command table")
        table = file.read(commands)
    require(len(table) == commands, "truncated load-command table")
    pos = 0
    code_signature = False
    executable = False
    for _ in range(count):
        require(pos + 8 <= commands, "truncated load command")
        cmd, length = struct.unpack_from("<II", table, pos)
        require(length >= 8 and length % 8 == 0 and pos + length <= commands,
                "invalid load-command length")
        if cmd == 0x19:  # LC_SEGMENT_64
            require(length >= 72, "truncated segment command")
            _, _, off, span = struct.unpack_from("<4Q", table, pos + 24)
            require(off <= size and span <= size - off, "segment exceeds file bounds")
            executable |= bool(struct.unpack_from("<I", table, pos + 60)[0] & 4 and span)
        elif cmd == 0x1D:  # LC_CODE_SIGNATURE; inventory, not verification
            require(length == 16 and not code_signature, "invalid signature load command")
            off, span = struct.unpack_from("<II", table, pos + 8)
            require(32 + commands <= off <= size and 0 < span <= size - off,
                    "signature range exceeds file bounds")
            code_signature = True
        pos += length
    require(pos == commands and executable, "missing executable segment or invalid command table")
    return "ARM64 image; signature load command " + ("present" if code_signature else "absent")


def cache_header(path):
    size = path.stat().st_size
    with path.open("rb") as file:
        header = file.read(32)
        require(len(header) == 32 and header[:16].rstrip(b"\0").split() == [b"dyld_v1", b"arm64"],
                "expected dyld_v1 ARM64 cache")
        offset, count = struct.unpack_from("<II", header, 16)
        require(0 < count <= 64 and 32 <= offset <= size and count * 32 <= size - offset,
                "invalid cache mapping table")
        file.seek(offset)
        mappings = file.read(count * 32)
    require(len(mappings) == count * 32, "truncated cache mapping table")
    regions = []
    for address, length, offset, maximum, initial in struct.iter_unpack("<3Q2I", mappings):
        require(length and offset <= size and length <= size - offset and
                address + length <= 1 << 64 and maximum <= 7 and not initial & ~maximum,
                "invalid cache region")
        regions.append((address, address + length))
    regions.sort()
    require(all(left[1] <= right[0] for left, right in zip(regions, regions[1:])),
            "overlapping cache regions")
    return f"ARM64 cache; {count} mapping entries"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("system_root", type=Path, help="local, readable System tree")
    parser.add_argument("--ipsw", type=Path, help="optional matching local IPSW for board metadata")
    args = parser.parse_args()
    try:
        root = args.system_root.resolve(strict=True)
        require(root.is_dir(), "expected a System directory")
    except (OSError, ValueError) as error:
        parser.exit(2, f"System root: {error}\n")

    checks = [(SYSTEM_VERSION, system_version), (CACHE, cache_header)]
    checks.extend((name, lambda path, kind=kind: image_header(path, kind))
                  for name, kind in MACH_IMAGES.items())
    failed = 0
    for name, check in checks:
        try:
            print(f"OK {name}: {check(rooted_file(root, name))}")
        except (OSError, ValueError, plistlib.InvalidFileException, ExpatError) as error:
            failed += 1
            print(f"FAIL {name}: {error}")
    if args.ipsw:
        try:
            print(f"OK IPSW: {manifest_board(args.ipsw)}")
        except (OSError, ValueError, TypeError, KeyError, plistlib.InvalidFileException, ExpatError,
                zipfile.BadZipFile) as error:
            failed += 1
            print(f"FAIL IPSW: {error}")
    else:
        print("IPSW board metadata: not checked")
    print("Boot/signing status: not tested (inventory only)")
    return int(failed != 0)


if __name__ == "__main__":
    raise SystemExit(main())
