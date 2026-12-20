"""Exercise the offline verifier with temporary test-only certificates."""
from pathlib import Path
import hashlib
import struct
import subprocess
import sys
import tempfile
import unittest

TOOL = Path(__file__).with_name("verify-macho-signature.py")


class SignatureTests(unittest.TestCase):
    def test_integrity_and_explicit_cms_trust_are_separate(self):
        with tempfile.TemporaryDirectory() as name:
            tmp = Path(name)

            def openssl(*args):
                return subprocess.run(["openssl", *args], cwd=tmp, check=True,
                                      capture_output=True).stdout

            for cert in ("trusted", "other"):
                openssl("req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-sha256", "-days", "1", "-subj", f"/CN={cert}",
                        "-keyout", f"{cert}.key", "-out", f"{cert}.pem")

            page = bytearray(4096)
            struct.pack_into("<8I", page, 0, 0xFEEDFACF, 0x0100000C, 0, 7, 1, 16, 0, 0)
            struct.pack_into("<4I", page, 32, 0x1D, 16, len(page), 8192)

            def directory(data, flags):
                return (struct.pack(">9I4BI", 0xFADE0C02, 80, 0x20001, flags, 48, 44,
                                    0, 1, len(data), 32, 2, 0, 12, 0)
                        + b"app\0" + hashlib.sha256(data).digest())

            def write_image(data, cd, cms=b""):
                wrapper = struct.pack(">2I", 0xFADE0B01, 8 + len(cms)) + cms
                header = struct.pack(">7I", 0xFADE0CC0, 28 + len(cd) + len(wrapper), 2,
                                     0, 28, 0x10000, 28 + len(cd))
                (tmp / "image").write_bytes(bytes(data) + (header + cd + wrapper).ljust(8192, b"\0"))

            def check(exit_code, expected, anchors="trusted.pem"):
                result = subprocess.run([sys.executable, str(TOOL.resolve()), str(tmp / "image"),
                                         "--anchors", str(tmp / anchors)], capture_output=True,
                                        text=True)
                self.assertEqual(result.returncode, exit_code, result.stdout + result.stderr)
                self.assertIn(expected, result.stdout + result.stderr)

            cd = directory(page, 0)
            (tmp / "directory").write_bytes(cd)
            cms = openssl("cms", "-sign", "-binary", "-in", "directory", "-signer",
                          "trusted.pem", "-inkey", "trusted.key", "-outform", "DER")
            write_image(page, cd, cms)
            check(0, "CMS authentication: signature and chain verified")
            check(1, "CMS signature or explicit trust chain failed", "other.pem")

            page[128] ^= 1
            write_image(page, cd, cms)
            check(1, "code page 0 hash mismatch")
            write_image(page, directory(page, 0), cms)
            check(1, "CMS signature or explicit trust chain failed")

            write_image(page, directory(page, 2))
            check(1, "no embedded CMS signature")
            check(1, "CodeDirectory integrity: 1 SHA-256 code pages")


if __name__ == "__main__":
    unittest.main()
