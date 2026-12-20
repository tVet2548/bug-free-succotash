"""Check one isolated ARM64 Linux launchd diagnostic, including init's wait status."""
import re
import argparse
from pathlib import Path


def check(text, jobs=False):
    if any(marker in text for marker in ("FAIL:", "Next unhandled", "Fault address:",
                                         "Launchd boundary:", "Entered shared cache")):
        raise ValueError("unexpected stop or execution")
    lines = text.splitlines()
    events = iter(lines)

    def expect(pattern):
        for line in events:
            match = re.fullmatch(pattern, line)
            if match:
                return match
        raise ValueError(f"missing or out of order: {pattern}")

    expect(r"Launchd LC_MAIN entry=0x10000e824 \(map only\)")
    expect(r"Entering dyld for a mapped /sbin/launchd .*")
    first = expect(r"First trap: x16=-28 .* dyld\+0x2d708 pc=(0x[0-9a-f]+) .*")
    base = int(first[1], 16) - 0x2d708
    expect(r"csops denied: EPERM x0=1 x1=0 carry=1; no status written")
    expect(r"Symbol lookups: 1024 stop=dyld\+0x12bb0 step=[0-9]+")
    expect(rf"After region path trap: x16=5 .* dyld\+0x2e6c4 pc={base + 0x2e6c4:#x} "
           rf"x0={base + 0x308ca:#x} x1=0x2 .*")
    expect("open: /dev/dtracehelper O_RDWR ENOENT x0=2 x1=0 carry=1")
    expect(rf"After region path trap: x16=-27 .* dyld\+0x2d6fc pc={base + 0x2d6fc:#x} .*")
    expect("thread_self_trap: port=3 send_refs=1")
    expect(rf"Cache boundary: pc=0x18002ca8c offset=0x2ca8c lr={base + 0xf1a4:#x} "
           r"\(stopped before execution\)")
    expect(r"Traced child wait status: 0x9 \(supervisor stopped the child\)")
    expect("QEMU init: / probe wait status=0")
    for prefix in ("Launchd LC_MAIN", "Cache boundary:", "Traced child wait status:",
                   "QEMU init: / probe wait status="):
        if sum(line.startswith(prefix) for line in lines) != 1:
            raise ValueError("expected one diagnostic session")

    if jobs:
        for path, entry in (("/usr/libexec/backboardd", "0x1000073bc"),
                            ("/System/Library/CoreServices/SpringBoard.app/SpringBoard", "0x100015d48")):
            expect(re.escape(f"{Path(path).name} LC_MAIN entry={entry} (map only)"))
            expect(re.escape(f"Map only: argv[0]={path} apple[0]=executable_path={path}"))
            expect(re.escape("QEMU init: /. probe wait status=0"))
        if sum(line.startswith("QEMU init: /. probe wait status=") for line in lines) != 2:
            raise ValueError("expected two isolated map probes")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path)
    parser.add_argument("--jobs", action="store_true",
                        help="require subsequent backboardd and SpringBoard mappings under /.")
    args = parser.parse_args()
    log = args.log.read_text()
    check(log, args.jobs)
    changes = [("ENOENT", "success"), ("0x18002ca8c", "0x18002ca90"),
               ("status: 0x9", "status: 0xb"), ("probe wait status=0", "probe wait status=0x100")]
    if args.jobs:
        changes.extend([("0x1000073bc", "0x1000073bd"), ("0x100015d48", "0x100015d44"),
                        ("QEMU init: /. probe wait status=0", "QEMU init: /. probe wait status=0xb")])
    for before, after in changes:
        try:
            check(log.replace(before, after), args.jobs)
        except ValueError:
            continue
        raise SystemExit(f"accepted corruption: {before}")
    print(f"PASS: launchd mapped, dyld reached libSystem boundary; rejected {len(changes)} altered logs")
