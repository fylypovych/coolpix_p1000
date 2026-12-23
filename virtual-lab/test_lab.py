"""Integration tests exercise only the command-line entry point."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
LAB = HERE / "lab.py"
STOCK = HERE.parent / "P1000-1.6-extracted.bin"
REFERENCE = HERE.parent / "P1000-1.9.bin"
FIXTURE = HERE / "synthetic-2.0.fixture.json"
SHA16 = "91f5976e137d7f78afeb525d16b28555efe1bd2a964c5bad0898299c38cdb44b"
SHA19 = "30642a9ce083b2904cbbb797e8a3761b829ad94b45052eda41a7d40bde73c202"


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


class LifecycleCLI(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="p1000-host-sim-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "workspace"

    def run_lab(self, *args, error=False):
        result = subprocess.run([sys.executable, str(LAB), "--workspace", str(self.root),
                                 *map(str, args)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 2 if error else 0,
                         result.stdout + "\n" + result.stderr)
        if error:
            return result.stderr
        return json.loads(result.stdout)

    def test_roundtrip_exact_original(self):
        initial = self.run_lab("init")
        self.assertEqual(initial["active_version"], "1.6")
        self.assertEqual(digest(self.root / initial["active_file"]), SHA16)
        candidate = self.run_lab("upgrade")
        self.assertEqual(candidate["active_version"], "2.0")
        self.assertFalse(json.loads((self.root / candidate["active_file"]).read_text())
                         ["hardware_compatible"])
        restored = self.run_lab("rollback")
        self.assertEqual(restored["active_version"], "1.6")
        self.assertEqual(digest(self.root / restored["active_file"]), SHA16)
        self.assertEqual((self.root / restored["active_file"]).read_bytes(), STOCK.read_bytes())
        self.assertEqual(digest(STOCK), SHA16)

    def test_corrupted_fixture_rejected(self):
        self.run_lab("init")
        corrupt = Path(self.temp.name) / "corrupt.json"
        corrupt.write_bytes(FIXTURE.read_bytes() + b"x")
        error = self.run_lab("upgrade", "--fixture", corrupt, error=True)
        self.assertIn("integrity mismatch", error)
        status = self.run_lab("status")
        self.assertEqual(status["active_version"], "1.6")
        self.assertEqual(digest(self.root / status["active_file"]), SHA16)
        self.assertNotIn("synthetic-2.0.host-data", [p.name for p in self.root.iterdir()])

    def test_simulated_boot_failure_recovers(self):
        self.run_lab("init")
        error = self.run_lab("upgrade", "--simulate-boot-fail", error=True)
        self.assertIn("simulated boot failure", error)
        status = self.run_lab("status")
        self.assertEqual(status["active_version"], "1.6")
        self.assertEqual(digest(self.root / status["active_file"]), SHA16)
        self.assertTrue(any("automatic simulator recovery" in e["result"] for e in status["events"]))

    def test_bad_stock_never_initializes(self):
        bad = Path(self.temp.name) / "not-stock"
        bad.write_text("invalid")
        self.assertIn("integrity mismatch", self.run_lab("init", "--stock", bad, error=True))
        self.assertFalse(self.root.exists())

    def test_bad_backup_cannot_restore(self):
        self.run_lab("init")
        candidate = self.run_lab("upgrade")
        backup = self.root / "backup-stock-1.6.host-data"
        with backup.open("ab") as stream:
            stream.write(b"tamper")
        self.assertIn("integrity mismatch", self.run_lab("rollback", error=True))
        state = json.loads((self.root / "host-simulation-state.json").read_text())
        self.assertEqual(state["active_version"], "2.0")
        self.assertEqual(state["active_sha256"], candidate["active_sha256"])

    def test_active_corruption_rejects_upgrade(self):
        initial = self.run_lab("init")
        with (self.root / initial["active_file"]).open("ab") as stream:
            stream.write(b"tamper")
        self.assertIn("integrity mismatch", self.run_lab("upgrade", error=True))
        state = json.loads((self.root / "host-simulation-state.json").read_text())
        self.assertEqual(state["active_version"], "1.6")

    def test_stock_19_reference_read_only_demo(self):
        result = self.run_lab("demo", "--reference-1.9", REFERENCE)
        self.assertEqual(result["active_version"], "1.6")
        self.assertEqual(digest(self.root / result["active_file"]), SHA16)
        self.assertEqual(digest(STOCK), SHA16)
        self.assertEqual(digest(REFERENCE), SHA19)

    def test_refuse_existing_workspace(self):
        self.run_lab("init")
        self.assertIn("new directory", self.run_lab("init", error=True))
        self.assertEqual(self.run_lab("status")["active_version"], "1.6")


if __name__ == "__main__":
    unittest.main(verbosity=2)
