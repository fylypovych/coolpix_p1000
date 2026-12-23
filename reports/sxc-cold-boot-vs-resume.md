# P1000 v1.8: cold IPL boot versus retained RAM resume

23 December 2026. Six independent investigations (three into the normal/cold path, three into resume/USB shutdown and power behavior). Stock firmware only; no physical action, code patch or SXC command execution.

## Cold/normal loading

The original FIRM SECINFO descriptor for `.bss` describes RAM from 0xc1c00000 through 0xc1d6cccc (exclusive), size 0x16cccc. `.noinit` begins at 0xc1d6cce0: both observed SXC state words (0xc1c8c938 and 0xc1cc1024) are in BSS, not NOINIT. The initialized data and program sections do not overlap this range.

The normal IPL FIRM loader looks up the BSS section and calls the stock initialization helper regardless of the initial eight-word predicate examined in the later FIRM startup code. Three independent code reviews verified the descriptor/loader connection. The actual helper builds a hardware memory-fill request with destination, complete length, and zero-fill pattern. The hardware fill path includes normalized physical address, CPU cleanup of trailing bytes, hardware register setup/start and a later polling/cleanup path. A fill error is logged; complete error propagation has not been demonstrated.

In bounded independent ARM tests the original helper produced the exact descriptor-derived fill arguments before entering the hardware fill routine. No DMA itself or physical memory controller was emulated.

## Retained resume and USB close

The original IPL reads a hardware status word and branches on bit 0. Bit clear selects the normal media-loading boundary; bit set selects the self-refresh boundary, which skips that loader. Static analysis shows the self-refresh branch cleans caches, disables MMU/caching and branches to address 0. The actual physical alias/remap at zero is unknown: neither the FIRM reset vector (at 0xc0000) nor IPL vector (at 0x10000000) can be assumed to map there. Therefore it is not established which subsequent initialization runs or whether the SXC flag survives a real warm restart.

Independent PTP review confirmed that standard CloseSession and other teardown/control routes invoke the same mode-reset function. That routine resets only the mode word, not the discovery flag. Only the flag setter and getter were found among direct aligned literal references; indirect initialization/bulk clearing and hardware-descriptor cleanup remain unknown. Previous full CloseSession attempt stopped before mode reset.

## Reproduced stock ARM boundary tests

[Offline test](../virtual-lab-arm/verify_ipl_resume_bss_18.py). Decoded stock 1.8 and IPL SHA-256 verified. Input status word is a **synthetic read-only hardware-register fixture**, not a captured physical power state. No called firmware routines were stubbed in the bounded branch tests; they stop before normal/warm branch bodies. The fifth test uses the real FIRM descriptor and stops before hardware memory fill.

```text
0x0 steps 10 branch 0x10001a64 reads 1 stack writes 1
0x1 steps 10 branch 0x10001a3c reads 1 stack writes 1
0x80000000 steps 10 branch 0x10001a64 reads 1 stack writes 1
0x80000001 steps 10 branch 0x10001a3c reads 1 stack writes 1
steps 56 pc 0x10007464 stack writes 13 args ('0xc1c00000', '0x16cccc', '0x0', '0x0', '0x0')
5/5 PASS: branches and exact stock BSS fill arguments only, no DMA, physical power cycle or hardware operation
```

## Documented physical power behavior

The [Nikon P1000 reference manual](https://download.nikonimglib.com/archive5/QTihi00wBvge05wO1VM59BbqCc79/P1000RM_%28En%2908.pdf) distinguishes standby from off (p.24); Bluetooth background communication can remain enabled while off (p.162), computer USB connection may turn the camera on (p.179), and an internal clock battery can retain certain settings after the main battery is removed (p.201). This does **not** show that the backup battery powers DRAM. The manual does not document SXC state, DRAM power rails, or the IPL status-bit relationship to battery removal. It warns to turn off and wait for the lamp/screen to go out before removing the battery or SD card (pp.16,191).

## Decision

A normal **successful** cold FIRM-loading sequence is now strongly supported as a path intended to clear SXC state, more strongly than the later conditional startup clear alone. A warm resume/USB disconnect cannot be treated as equivalent, and no evidence proves that a particular physical battery-removal procedure always selects the tested normal path or that all hardware fill failure paths are safe. No physical SXC transaction has been attempted. This finding is a potential recovery path for transient state, **not** a recovery mechanism for corrupted persistent firmware and not a full memory-backup interface.
