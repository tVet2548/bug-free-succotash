#!/usr/bin/env python3
"""Verify Apple CDN provenance and map sealed 15G77 inputs on Linux, without execution."""
import argparse
from contextlib import ExitStack
import fcntl
import hashlib
from http.client import HTTPException
import os
from pathlib import Path
import runpy
import subprocess

from relict_apple_manifest import fetch_system_digest
from relict_system_volume import system_volume

HERE = Path(__file__).parent
inventory = runpy.run_path(str(HERE / "relict-firmware-preflight.py"))
cache = runpy.run_path(str(HERE / "relict-cache-integrity.py"))
signature = cache["signature"]
require = signature["require"]
SPRING = inventory["SPRINGBOARD"]
BUNDLE = str(Path(SPRING).parent)
TARGETS = {"launchd": "sbin/launchd", "backboardd": inventory["BACKBOARDD"],
           "springboard": SPRING}
DYLD = "usr/lib/dyld"
CACHE = inventory["CACHE"]
SEALS = fcntl.F_SEAL_SEAL | fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK


def snapshot(stack, copy_file, name):
    fd = os.memfd_create(Path(name).name, os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC)
    stack.callback(os.close, fd)
    with os.fdopen(fd, "wb", closefd=False) as output:
        size = copy_file(name, output)
    fcntl.fcntl(fd, fcntl.F_ADD_SEALS, SEALS)
    require(os.fstat(fd).st_size == size, f"snapshot size mismatch: {name}")
    return fd


def descriptor(fd):
    return Path(f"/proc/self/fd/{fd}")


def check_images(files):
    def path(name):
        return descriptor(files[name])

    inventory["system_version"](path(inventory["SYSTEM_VERSION"]))
    inventory["job_metadata"](path(BUNDLE + "/Info.plist"), inventory["SPRINGBOARD_INFO"])
    for label, expected in inventory["JOBS"].items():
        inventory["job_metadata"](path(f"System/Library/LaunchDaemons/{label}.plist"), expected)
    for name in (DYLD, *TARGETS.values()):
        image = path(name).read_bytes()
        offset, slots = signature["signature_slots"](image)
        if name == SPRING:
            for slot, suffix in ((1, "/Info.plist"), (3, "/_CodeSignature/CodeResources")):
                require(slot not in slots, f"ambiguous special slot {slot}")
                slots[slot] = path(BUNDLE + suffix).read_bytes()
        cd, pages, flags = signature["check_code_directory"](image, offset, slots)
        require(flags & 2, f"expected ad hoc signature: {name}")
        print(f"{name}: {pages} pages, CDHash {hashlib.sha256(cd).hexdigest()[:40]}", flush=True)
    result = cache["verify_cache"](path(CACHE))
    print(f"{CACHE}: {result['pages']} pages, CDHash {result['cdhash']}", flush=True)


def verify_and_map(dmg, probe):
    digest = fetch_system_digest()
    print(f"Apple HTTPS 15G77 D10AP System SHA384 {digest.hex()}", flush=True)
    with ExitStack() as stack:
        names = [DYLD, *TARGETS.values(), CACHE, inventory["SYSTEM_VERSION"],
                 BUNDLE + "/Info.plist", BUNDLE + "/_CodeSignature/CodeResources"]
        names.extend(f"System/Library/LaunchDaemons/{label}.plist" for label in inventory["JOBS"])
        with system_volume(dmg, digest) as (copy_file, _):
            files = {name: snapshot(stack, copy_file, name) for name in names}
        check_images(files)
        for option, name in TARGETS.items():
            fds = (files[DYLD], files[name], files[CACHE])
            subprocess.run([probe, "--sealed", "--map-" + option, *map(str, fds)],
                           pass_fds=fds, check=True, timeout=60)
    print("System provenance and sealed mappings verified. Process authorization: unavailable.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dmg", type=Path)
    parser.add_argument("probe", type=Path, help="trusted local build of relict-dyld-probe.c")
    args = parser.parse_args()
    try:
        verify_and_map(args.dmg, args.probe.resolve(strict=True))
    except (OSError, ValueError, HTTPException, subprocess.SubprocessError) as error:
        parser.exit(1, f"Provenance check failed: {error}\n")
