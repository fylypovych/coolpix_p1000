# Nikon COOLPIX P1000 firmware research

[Українська версія](README.md) | English

An independent research project investigating the stock Nikon COOLPIX P1000 (model N1622): firmware structure, the video recording time limit, diagnostic interfaces, backup coverage, and recovery options.

**Project status (23 December 2026): paused.** This is a research repository, not a working custom firmware distribution. The project is paused because a complete, verified physical-memory backup and an independent recovery procedure have not been established. The physical camera (stock firmware 1.8) has been tested using information-only USB requests; no custom firmware, special SXC transaction, service write, or physical downgrade has been performed.

## Help wanted: verified Flash/NOR or BOOT dump

We are looking for evidence of a complete physical Flash/NOR read from a genuine P1000, or a separately verified image of its resident BOOT region. The official Nikon update packages are not full physical-memory backups.

- The package contains FIRM, NDATA, IPL, PTBL, A9262 and VRM components. IPL is 128 KiB.
- The logical partition table describes a nominal 32 MiB NOR address space, including a separate 512 KiB BOOT region and 256 KiB CAMDEF/CAMADJ regions each. The physical flash capacity and chip model are not independently confirmed.
- BOOT, CAMDEF and CAMADJ are not provided as separate images in the examined update packages.
- Repeated searches in English, Russian, Chinese and Japanese, including repair archives, GitHub and camera communities, did not locate a verified complete dump or separate BOOT image. This is a negative search result, not proof that no dump exists.

If you have relevant, lawfully shareable evidence, please contribute to **[Issue #1](https://github.com/fylypovych/coolpix_p1000/issues/1)**. Useful evidence includes:

- Clear photographs of the P1000 mainboard and readable flash-chip markings.
- A verified chip-level reading report, identifying the device, board revision, chip model, byte count and SHA-256, ideally from two independent reads.
- A documented manufacturer or repair procedure that restores firmware without relying on a functioning main FIRM.
- A reference to a lawfully accessible, independently verifiable BOOT or complete memory image.

Do not post proprietary binaries without permission, camera serial numbers, individual calibration data, or other private information. Do not attempt undocumented operations on a working camera solely for this project.

## Findings

| Area | Confirmed | Not established |
| --- | --- | --- |
| Video recording | A 1,740-second limit in original code; bounded tests of the normal recorder termination path, file finalization and independent safety checks | A safe change to the recording duration on real hardware |
| PTP | Physical P1000 1.8 advertised 38 operations and 20 properties; all 20 properties were read, with 44/44 successful raw PTP responses | Full internal memory access, firmware backup or recovery over PTP |
| SXC | Stock diagnostic objects and handlers; bounded offline activation, error response and cleanup tests | A useful end-to-end informational transaction, reliable exit or a full memory dump |
| MSC | Internal service transport and logical storage handling | A documented external entry point or raw NOR access |
| SD | Stock script interpreter and diagnostic output mechanisms | A proven temporary SD code loader or independent SD recovery |
| IPL / BOOT | The IPL is identical in inspected 1.6–1.9 packages. Stock loader selects NOR and can select a separate resident BOOT. The stock updater has an IPL rewrite path. | Physical mask-ROM behavior, hardware write protection, resident BOOT contents, and independent recovery from failed FIRM |
| Backup and rollback | Logical partition map, selected fixed calibration exports, bounded original package-validation paths | Complete physical backup, guaranteed recovery or physical downgrade |

## Research materials

- [Current findings](reports/current-findings.md)
- [Physical backup coverage and stock package inventory](reports/backup-coverage-followup.md)
- [Recovery and USB boundaries](reports/recovery-and-usb-boundaries.md)
- [Flash access and service recovery](reports/flash-access-and-service-recovery.md)
- [Physical dump search and static SXC audit](reports/dump-search-and-sxc-audit.md)
- [Physical passive SXC discovery](reports/physical-usb-passive-sxc-discovery.md)
- [Physical read-only PTP results (Issue #1)](https://github.com/fylypovych/coolpix_p1000/issues/1#issuecomment-7988419730)
- [SXC discovery and reset emulation](reports/sxc-discovery-reset-emulation.md)
- [Conditional startup clearing](reports/sxc-startup-conditional-clear.md)
- [Cold IPL loading versus retained RAM resume](reports/sxc-cold-boot-vs-resume.md)
- [IPL/BOOT findings (Issue #1)](https://github.com/fylypovych/coolpix_p1000/issues/1#issuecomment-7990758332)
- [Recorder stop and independent safety paths](reports/stock-recorder-stop-and-safety.md)
- [MP4 finalization](reports/stock-mp4-finalization.md)
- [Original ARM recorder boundary harness](reports/recorder-arm-boundary-harness.md)
- [Native P1000 MP4 structure audit](reports/native-mp4-structure.md)
- [Official firmware sources, provenance and checksums](official_firmware/README.md)
- [Bounded ARM tests](virtual-lab-arm/README.md)
- [Offline update/rollback model](virtual-lab/README.md)
- [Offline configuration model](virtual-lab-config/README.md)

## Offline reproduction

Use your own local, unmodified firmware copies from the [manifest](official_firmware/manifest.json) and verify their checksums. Original vendor binaries, decoded firmware images and physical memory contents are not distributed in this repository.

```sh
python -m pip install -r requirements.txt
python tools/prepare_analysis.py 1.8 /path/to/firmware.bin
```

The ARM harnesses execute bounded regions of original instructions in synthetic memory, not a complete camera or SoC simulation. Results therefore do not establish successful physical flashing, rollback or safe hardware operation. The model scripts do not communicate with a physical camera.

This research is independent of Nikon. Nikon and COOLPIX are trademarks of their respective owners.
