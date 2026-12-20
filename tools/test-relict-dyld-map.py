"""Host-only regression for mapping permissions; no guest instructions run.

Pass the path of a host build of tools/relict-dyld-probe.c.
"""
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

PAGE = 0x4000
CACHE = Path("System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64")


def macho(kind, vmaddr, maximum, *extra):
    segment = struct.pack("<II16s4Q4I", 0x19, 72, b"__TEXT", vmaddr, PAGE, 0, PAGE,
                          maximum, 5, 0, 0)
    if kind == 7:
        # LC_UNIXTHREAD with ARM_THREAD_STATE64 and an in-segment entry.
        entry = struct.pack("<4I33Q2I", 5, 288, 6, 68, *([0] * 32), vmaddr + 0x1000, 0, 0)
    else:
        entry = struct.pack("<III20s", 0xE, 32, 12, b"/usr/lib/dyld\0")
    commands = segment + entry + b"".join(extra)
    header = struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, kind, 2 + len(extra), len(commands), 0, 0)
    return (header + commands).ljust(PAGE, b"\0")


def cache(maximum):
    header = struct.pack("<16s4I", b"dyld_v1   arm64", 32, 1, 0, 0)
    mapping = struct.pack("<3Q2I", 0x180000000, PAGE, 0, maximum, 5)
    return (header + mapping).ljust(PAGE, b"\0")


def main():
    probe = Path(sys.argv[1]).resolve(strict=True)
    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch)
        dylinker = root / "usr/lib/dyld"
        dylinker.parent.mkdir(parents=True)
        executable = root / "main"
        cache_path = root / CACHE
        cache_path.parent.mkdir(parents=True)
        dylinker.write_bytes(macho(7, 0, 5))

        for label, macho_max, cache_max, status, line in (
            ("valid baseline", 5, 5, 0, "Mapped: dyld=1 main=1 cache=1 (inactive)"),
            ("Mach-O initial execute exceeds maximum", 1, 5, 1,
             "invalid Mach-O segment protection limits"),
            ("cache initial execute exceeds maximum", 5, 1, 1,
             "invalid shared-cache protection limits"),
        ):
            executable.write_bytes(macho(2, 0x100000000, macho_max))
            cache_path.write_bytes(cache(cache_max))
            result = subprocess.run([probe, root, executable, "--map-only"],
                                    capture_output=True, text=True, timeout=10, check=False)
            output = result.stdout + result.stderr
            if result.returncode != status or line not in output:
                raise AssertionError((label, result.returncode, output))
            print(f"PASS: {label}")

        for mode in (0o4600, 0o2600):
            executable.chmod(mode)
            result = subprocess.run([probe, root, executable, "--credentials"],
                                    capture_output=True, text=True, timeout=10)
            if result.returncode != 1 or "set-ID fixture unsupported" not in result.stderr:
                raise AssertionError(result)
        executable.chmod(0o600)
        print("PASS: credential trace rejects set-ID images")

        launchd = root / "sbin/launchd"
        launchd.parent.mkdir(exist_ok=True)
        cache_path.write_bytes(cache(5))
        def lc_main(offset):
            return struct.pack("<IIQQ", 0x80000028, 24, offset, 0)

        base = 0x100000000
        launchd.write_bytes(macho(2, base, 5, lc_main(0x1000)))
        result = subprocess.run([probe, root, "--map-launchd"], check=True,
                                capture_output=True, text=True, timeout=10)
        if "argv[0]=/sbin/launchd apple[0]=executable_path=/sbin/launchd" not in result.stdout:
            raise AssertionError(result.stdout)
        if "LC_MAIN entry=0x100001000" not in result.stdout:
            raise AssertionError(result.stdout)
        thread = struct.pack("<4I33Q2I", 5, 288, 6, 68, *([0] * 32), base + 0x2000, 0, 0)
        launchd.write_bytes(macho(2, base, 5, thread))
        result = subprocess.run([probe, root, "--map-launchd"], check=True,
                                capture_output=True, text=True, timeout=10)
        if "LC_UNIXTHREAD entry=0x100002000" not in result.stdout:
            raise AssertionError(result.stdout)
        for commands in ((), (lc_main(0),), (lc_main(0x1001),), (lc_main(PAGE),),
                         (lc_main(2**64 - 1),), (lc_main(0x1000), lc_main(0x2000))):
            launchd.write_bytes(macho(2, base, 5, *commands))
            result = subprocess.run([probe, root, "--map-launchd"], capture_output=True,
                                    text=True, timeout=10)
            if result.returncode != 1 or "launchd entry" not in result.stderr:
                raise AssertionError(result)
        print("PASS: launchd entry forms, missing, header, alignment, range, overflow, duplicate")
        launchd.write_bytes(dylinker.read_bytes())
        result = subprocess.run([probe, root, "--map-launchd"], capture_output=True,
                                text=True, timeout=10)
        if result.returncode != 1 or "unsupported thin ARM64" not in result.stderr:
            raise AssertionError(result)
        print("PASS: launchd stack identity and wrong image rejection")


if __name__ == "__main__":
    main()
