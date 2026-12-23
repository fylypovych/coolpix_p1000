#!/usr/bin/env python3
"""Read-only inventory of known P1000 decoded analysis files.

No USB access, no firmware output, no updater. Reports sizes and hashes only.
Use prepare_analysis.py first with a locally held original.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
SECTIONS = ("FIRM", "NDATA", "IPL", "PTBL", "A9262", "VRM")
HEADER_SIZE = 256

def sha(data):
    return hashlib.sha256(data).hexdigest()

def inventory(data):
    """Parse the six observed sections and validate their additive sums."""
    pos = 0
    rows = []
    for index, name in enumerate(SECTIONS):
        header = data[pos:pos + HEADER_SIZE]
        if len(header) != HEADER_SIZE or b"\r\n" not in header:
            raise ValueError(f"{name}: truncated or invalid header")
        first = header.split(b"\r\n", 1)[0].decode("ascii")
        prefix = "" if index == 0 else name + " "
        match = re.fullmatch(
            re.escape(prefix) + r"LENGTH=(\d+) +F698C VER=F698C-\d+"
            r"(?: DVR=\d+\.\d+)? SUM=(\d+)(?: NDATA IPL PTBL A9262 VRM| PID=\d+)?",
            first,
        )
        if not match:
            raise ValueError(f"{name}: unexpected header format")
        length, expected_sum = map(int, match.groups())
        start = pos + HEADER_SIZE
        end = start + length
        if length == 0 or end > len(data):
            raise ValueError(f"{name}: invalid payload size")
        payload = data[start:end]
        observed_sum = sum(payload)
        if observed_sum != expected_sum:
            raise ValueError(f"{name}: additive sum mismatch")
        rows.append({"section": name, "bytes": length, "sha256": sha(payload),
                     "sum_matches": True})
        pos = end
    if pos != len(data):
        raise ValueError("Unexpected trailing bytes: not the observed stock layout.")
    return rows

def audit(version, path):
    manifest = json.loads((ROOT / "official_firmware/manifest.json").read_text())
    entry = next(v for v in manifest["versions"] if v["version"] == version)
    data = path.read_bytes()
    if len(data) != entry["size"] or sha(data) != entry["decoded_sha256"]:
        raise ValueError(f"{version}: not an exact known decoded analysis input")
    rows = inventory(data)
    return {"version": version, "file_bytes": len(data),
            "header_bytes": len(rows) * HEADER_SIZE,
            "payload_bytes": sum(row["bytes"] for row in rows), "sections": rows,
            "note": "Container inventory only; not a dump or proof of flash coverage."}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("versions", nargs="+", choices=("1.6", "1.7", "1.8", "1.9"))
    args = parser.parse_args()
    reports = [audit(v, ROOT / f"P1000-{v}-decoded-analysis.bin") for v in args.versions]
    comparison = {}
    if len(reports) > 1:
        for i, name in enumerate(SECTIONS):
            comparison[name] = len({r["sections"][i]["sha256"] for r in reports}) == 1
    print(json.dumps({"packages": reports, "payload_sha256_identical": comparison},
                     indent=2))
if __name__ == "__main__":
    main()
