#!/usr/bin/env python3
"""Verify a locally supplied stock firmware and prepare offline lab inputs.

No network, no USB, no repacking, no firmware installation. Only exact
known inputs accepted. Generated analysis files are deliberately gitignored.
"""
from pathlib import Path
import argparse, hashlib, json, struct, sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'virtual-lab-arm'))
from verify_timer import decompress_lzss

def sha(b):
    return hashlib.sha256(b).hexdigest()

def save_once(path, data):
    if path.exists():
        if path.read_bytes() != data:
            raise SystemExit(f'Existing file differs, refusing overwrite: {path.name}')
    else:
        with path.open('xb') as f:
            f.write(data)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('version', choices=['1.6','1.7','1.8','1.9'])
    parser.add_argument('file', type=Path)
    args = parser.parse_args()
    manifest = json.loads((ROOT/'official_firmware'/'manifest.json').read_text())
    entry = next(v for v in manifest['versions'] if v['version']==args.version)
    src = args.file.read_bytes()
    if len(src) != entry['size'] or sha(src)!=entry['sha256']:
        raise SystemExit('Not an exact known stock file; refusing analysis.')
    if len(src)%16:
        raise SystemExit('Invalid input alignment.')
    # Observed byte transformation and permutation of two four-byte pairs
    # per eight-byte block, alternating in sixteen-byte groups.
    translated = src.translate(bytes((0xbb-i)&255 for i in range(256)))
    decoded = bytearray(len(src))
    perm = (2,0,3,1,5,7,4,6,11,10,9,8,14,12,13,15)
    for i,j in enumerate(perm):
        decoded[i::16] = translated[j::16]
    if sha(decoded)!=entry['decoded_sha256']:
        raise SystemExit('Decoded SHA-256 mismatch; refusing output.')
    packed_len = struct.unpack_from('<I',decoded,0x1368)[0]
    ram_len = struct.unpack_from('<I',decoded,0x1460)[0]
    ram = decompress_lzss(decoded[0xc2a900:0xc2a900+packed_len],ram_len)
    save_once(ROOT/entry['local_filename'], src)
    save_once(ROOT/f'P1000-{args.version}-decoded-analysis.bin', decoded)
    ram_name = {'1.6':'root-1.6-ram-data.bin','1.7':'root-1.7-ram-data.bin','1.8':'root-1.8-ram-data.bin','1.9':'root-ram-data.bin'}[args.version]
    save_once(ROOT/ram_name, ram)
    print(f'{args.version}: original {sha(src)}; decoded {sha(decoded)}; RAM {sha(ram)}')
if __name__ == '__main__':
    main()
