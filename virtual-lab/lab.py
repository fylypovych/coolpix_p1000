#!/usr/bin/env python3
"""Nikon P1000 host-only lifecycle simulator. No camera, driver or flash I/O."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile

STOCK_16_SHA = "91f5976e137d7f78afeb525d16b28555efe1bd2a964c5bad0898299c38cdb44b"
STOCK_19_SHA = "30642a9ce083b2904cbbb797e8a3761b829ad94b45052eda41a7d40bde73c202"
SYNTHETIC_20_SHA = "3c08908c4455b5ec6b4f9f923df0fd9a51bb9f2bf65082ff33602f9ce849de90"
FIXTURE = Path(__file__).with_name("synthetic-2.0.fixture.json")
DEFAULT_STOCK = Path(__file__).resolve().parent.parent / "P1000-1.6-extracted.bin"
STATE = "host-simulation-state.json"
SCHEMA = "p1000-host-simulator-v1"
BACKUP = "backup-stock-1.6.host-data"
ACTIVE_16 = "initial-stock-1.6.host-data"
ACTIVE_20 = "synthetic-2.0.host-data"
RESTORE = "restored-stock-1.6.host-data"


class LabError(Exception):
    pass


def sha(path):
    if path.is_symlink() or not path.is_file():
        raise LabError(f"not a regular file: {path}")
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def require_sha(path, expected):
    got = sha(path)
    if got != expected:
        raise LabError(f"integrity mismatch: {path.name}: expected {expected}, got {got}")
    return got


def atomic_bytes(dest, writer):
    if dest.is_symlink():
        raise LabError(f"symlink destination is not permitted: {dest}")
    fd, name = tempfile.mkstemp(prefix=".host-lab-", dir=dest.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            writer(stream)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, dest)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def copy_checked(source, dest, expected):
    require_sha(source, expected)
    def write(output):
        with source.open("rb") as inp:
            shutil.copyfileobj(inp, output)
    atomic_bytes(dest, write)
    require_sha(dest, expected)


def save_state(root, state):
    data = (json.dumps(state, indent=2, sort_keys=True) + "\n").encode()
    atomic_bytes(root / STATE, lambda stream: stream.write(data))


def event(state, action, result):
    state["events"].append({"sequence": len(state["events"]) + 1,
                            "action": action, "result": result})


def init(root, stock):
    require_sha(stock, STOCK_16_SHA)
    if root.exists():
        raise LabError("workspace must be a new directory")
    root.mkdir(parents=False)
    copy_checked(stock, root / BACKUP, STOCK_16_SHA)
    copy_checked(stock, root / ACTIVE_16, STOCK_16_SHA)
    state = {"schema": SCHEMA, "simulator_only": True, "active_version": "1.6",
             "active_file": ACTIVE_16, "active_sha256": STOCK_16_SHA,
             "backup_sha256": STOCK_16_SHA, "events": []}
    event(state, "init", "stock 1.6 loaded")
    event(state, "backup", "stock 1.6 backup verified")
    save_state(root, state)
    return state


def load_state(root):
    if not root.is_dir() or root.is_symlink():
        raise LabError("workspace must be a regular simulator directory")
    p = root / STATE
    if not p.is_file() or p.is_symlink():
        raise LabError("not a simulator workspace")
    try:
        state = json.loads(p.read_bytes())
        allowed = {"1.6": (STOCK_16_SHA, {ACTIVE_16, RESTORE}),
                   "2.0": (SYNTHETIC_20_SHA, {ACTIVE_20})}
        version = state["active_version"]
        if (state["schema"] != SCHEMA or state["simulator_only"] is not True
                or state["backup_sha256"] != STOCK_16_SHA or version not in allowed
                or state["active_sha256"] != allowed[version][0]
                or state["active_file"] not in allowed[version][1]
                or not isinstance(state["events"], list)):
            raise ValueError("invalid state")
    except (ValueError, KeyError, TypeError) as exc:
        raise LabError("invalid simulator state") from exc
    return state


def verified_state(root, state):
    require_sha(root / BACKUP, STOCK_16_SHA)
    require_sha(root / state["active_file"], state["active_sha256"])
    return state


def verify_fixture(fixture):
    require_sha(fixture, SYNTHETIC_20_SHA)
    value = json.loads(fixture.read_bytes())
    if (value.get("format") != "p1000-host-sim-fixture-v1"
        or value.get("version") != "2.0" or value.get("synthetic") is not True
        or value.get("hardware_compatible") is not False):
        raise LabError("fixture must be the non-flashable synthetic manifest")


def restore_stock(root, state, reason):
    copy_checked(root / BACKUP, root / RESTORE, STOCK_16_SHA)
    state.update(active_version="1.6", active_file=RESTORE, active_sha256=STOCK_16_SHA)
    event(state, "rollback", reason)
    save_state(root, state)
    return verified_state(root, state)


def upgrade(root, fixture, simulate_boot_fail=False):
    state = verified_state(root, load_state(root))
    if state["active_version"] != "1.6":
        raise LabError("upgrade requires active stock 1.6")
    try:
        verify_fixture(fixture)
    except LabError:
        event(state, "upgrade", "fixture integrity rejected; active unchanged")
        save_state(root, state)
        raise
    copy_checked(fixture, root / ACTIVE_20, SYNTHETIC_20_SHA)
    event(state, "upgrade", "synthetic candidate verified")
    if simulate_boot_fail:
        event(state, "boot", "simulated failure, no device boot attempted")
        restore_stock(root, state, "automatic simulator recovery to exact original stock")
        raise LabError("simulated boot failure: stock 1.6 restored and verified")
    event(state, "boot", "synthetic success condition, not real boot")
    state.update(active_version="2.0", active_file=ACTIVE_20, active_sha256=SYNTHETIC_20_SHA)
    save_state(root, state)
    return verified_state(root, state)


def rollback(root):
    state = verified_state(root, load_state(root))
    if state["active_version"] != "2.0":
        raise LabError("explicit rollback requires active synthetic 2.0")
    return restore_stock(root, state, "explicit rollback to exact original stock")


def report(root, state):
    result = {"simulator_only": True, "workspace": str(root), **verified_state(root, state)}
    print(json.dumps(result, indent=2, sort_keys=True))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", type=Path, required=True, help="host sandbox directory")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("init", "demo"):
        command = commands.add_parser(name)
        command.add_argument("--stock", type=Path, default=DEFAULT_STOCK)
        if name == "demo":
            command.add_argument("--reference-1.9", dest="reference_1_9", type=Path)
    command = commands.add_parser("upgrade")
    command.add_argument("--fixture", type=Path, default=FIXTURE)
    command.add_argument("--simulate-boot-fail", action="store_true")
    commands.add_parser("status")
    commands.add_parser("rollback")
    args = parser.parse_args(argv)
    root = args.workspace.absolute()
    try:
        if args.command == "init":
            state = init(root, args.stock)
        elif args.command == "demo":
            if args.reference_1_9:
                require_sha(args.reference_1_9, STOCK_19_SHA)
            init(root, args.stock)
            upgrade(root, FIXTURE)
            state = rollback(root)
        elif args.command == "upgrade":
            state = upgrade(root, args.fixture, args.simulate_boot_fail)
        elif args.command == "rollback":
            state = rollback(root)
        else:
            state = load_state(root)
        report(root, state)
    except (LabError, OSError, json.JSONDecodeError) as exc:
        print(f"HOST SIMULATOR ERROR: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
