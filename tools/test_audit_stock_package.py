"""Small independent synthetic parser checks; no device access."""
import tempfile
import unittest
from pathlib import Path
from audit_stock_package import SECTIONS, audit, inventory

def fixture():
    parts = []
    for i, name in enumerate(SECTIONS):
        payload = bytes([i+1]) * (i+3)
        prefix = "" if i == 0 else name + " "
        header = (f"{prefix}LENGTH={len(payload)} F698C VER=F698C-132 "
                  f"DVR=1.81 SUM={sum(payload)}\r\n").encode()
        parts.append(header.ljust(256, b" ") + payload)
    return b"".join(parts)

class InventoryTest(unittest.TestCase):
    def test_valid(self):
        rows = inventory(fixture())
        self.assertEqual([x["section"] for x in rows], list(SECTIONS))
        self.assertEqual([x["bytes"] for x in rows], list(range(3, 9)))

    def test_cutoff(self):
        with self.assertRaises(ValueError):
            inventory(fixture()[:-1])

    def test_extra(self):
        with self.assertRaises(ValueError):
            inventory(fixture()+b"\x00")

    def test_payload_sum(self):
        damaged = bytearray(fixture())
        damaged[256] ^= 1
        with self.assertRaisesRegex(ValueError, "sum mismatch"):
            inventory(damaged)

    def test_unknown_exact_input(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "not-stock.bin"
            p.write_bytes(fixture())
            with self.assertRaisesRegex(ValueError, "not an exact known"):
                audit("1.8", p)

if __name__ == "__main__":
    unittest.main()
