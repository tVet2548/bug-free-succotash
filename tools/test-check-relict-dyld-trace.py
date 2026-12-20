"""Host-only tests using synthetic QEMU serial transcripts."""

from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


TOOL = Path(__file__).with_name("check-relict-dyld-trace.py").resolve()
TRACE = """Commpage: 0xfffffc000 read-only, version 3, ARM64/kernel page shift 14/14
Mapped: dyld=3 main=1 cache=3 (inactive) entry=0x1000 stack=0x2000
First trap: x16=-28 (-28) x8=0 dyld+0x2d708
PASS: task_self_trap returned guest port 1; dyld executed its next instruction
Second trap: x16=-26 (-26) x8=12 dyld+0x2d6f0
PASS: mach_reply_port returned guest port 2; dyld executed its next instruction
Third trap: x16=372 (372) x8=12 dyld+0x2eb50
PASS: thread_selfid returned guest thread ID 1; dyld executed its next instruction
Fourth trap: x16=2147483648 (-2147483648) x8=12 dyld+0x2eeb4
PASS: set cthread self recorded guest TPIDRRO_EL0=0x3000; dyld returned with unchanged x0 and condition flags
Emulated TPIDRRO_EL0 reads after set cthread: 0
Fifth trap: x16=169 (169) x8=1 dyld+0x2ec28
csops operands: pid=0 op=0 output=0x4000 size=4
Stopped at the next dyld event without a reply
Relict probe guest wait status: 0
[    9.239888] reboot: Power down
"""


class TraceTests(unittest.TestCase):
    def check(self, trace, exit_code, text):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "probe.log"
            path.write_bytes(trace.encode("utf-8"))
            result = subprocess.run(
                [sys.executable, TOOL, path], capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, exit_code, result.stdout + result.stderr)
        self.assertIn(text, result.stdout + result.stderr)
        if exit_code:
            self.assertNotIn("Trace check passed", result.stdout)

    def test_isolated_and_wrapped_serial_output(self):
        self.check(TRACE, 0, "unanswered csops status query")
        wrapped = "mode=0\nRelict probe guest wait status: 0\nmode=3\n" + TRACE
        self.check(wrapped.replace("\n", "\r\n"), 0, "unanswered csops status query")

    def test_rejects_truncated_or_reordered_events(self):
        self.check(TRACE[:TRACE.index("csops operands")], 1, "expected csops status operands")
        self.check(TRACE[:TRACE.index("[")], 1, "expected guest shutdown")
        lines = TRACE.splitlines()
        lines[4], lines[5] = lines[5], lines[4]
        self.check("\n".join(lines), 1, "expected mach_reply_port")

    def test_rejects_a_false_pass(self):
        cases = (
            ("guest port 2;", "guest port 1;", "expected mach_reply_port resume"),
            ("pid=0 op=0", "pid=0 op=1", "expected csops status operands"),
            ("without a reply", "after replying", "expected unanswered stop"),
            ("wait status: 0", "wait status: 256", "expected probe wait status"),
        )
        for original, replacement, message in cases:
            with self.subTest(original=original):
                self.check(TRACE.replace(original, replacement), 1, message)
        self.check(TRACE + "PASS: dyld booted\n", 1, "unexpected output after guest shutdown")

    def test_earlier_modes_cannot_fill_missing_evidence(self):
        partial = TRACE.replace("Third trap: x16=372 (372) x8=12 dyld+0x2eb50\n", "")
        self.check(TRACE + "mode=3\n" + partial, 1, "expected thread_selfid")


if __name__ == "__main__":
    unittest.main()
