"""Exercise the actual built-in fixture on native ARM64 Linux."""
import signal
import subprocess
import sys

program = sys.argv[1]
ok = subprocess.run([program], capture_output=True, text=True, timeout=8)
assert ok.returncode == 0, (ok.returncode, ok.stderr)
assert ok.stdout.splitlines() == [
    "Hello from the Relict ARM64 guest!",
    "PASS: ENOSYS continued; EFAULT; write and exit",
], ok.stdout
crash = subprocess.run([program, "--crash-test"], capture_output=True, text=True, timeout=8)
assert crash.returncode == -signal.SIGSEGV, (crash.returncode, crash.stderr)
assert crash.stderr.strip() == "Child entering intentional fault", crash.stderr
# Android's crash handler masks SIGSYS and calls getpid outside the guest.
handler = subprocess.run(
    [program, "--test-crash-handler-getpid"], capture_output=True, text=True, timeout=8
)
assert handler.returncode == 77, (handler.returncode, handler.stderr)
assert handler.stderr.strip() == "Child entering intentional fault", handler.stderr
assert subprocess.run([program], capture_output=True, timeout=8).returncode == 0
print("ARM64: guest, SIGSEGV isolation and masked-SIGSYS crash handler passed")
