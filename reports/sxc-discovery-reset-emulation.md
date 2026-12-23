# Stock SXC discovery metadata and PTP reset: offline ARM verification (P1000 v1.8)

23 December 2026. This is a bounded test of original ARM instructions, not a fully emulated camera or USB session. No physical camera action, firmware modification, or storage/flash write was performed.

## Reproduced observations

The SHA-256 of the original decoded v1.8 image was verified before execution. Unicorn used an ARM926 CPU, original ROM and decompressed RAM code as read/execute only, a synthetic metadata string and zeroed state. No called firmware routines were stubbed in the three completed tests. Only specified fixture/state RAM and stack writes were permitted.

| Case | Original instructions | Result |
| --- | ---: | --- |
| Discovery metadata | 190 | accepted; internal mode = 3, discovery flag = 1 |
| Neutral filename (negative control) | 94 | rejected; both internal state words unchanged |
| Stock PTP mode reset after discovery, in same instance | 5 | mode returns to sentinel 0xffffeeee; discovery flag **remains 1** |

Verified again independently on the original local analysis image:

```text
b'HDISCVRY.SXC' steps 190 r0 0x0 meta/mode/flag 0xc00032ca 0x3 0x1
mode reset steps 5 mode/flag 0xffffeeee 0x1 writes [('0xc1c8c938', 4, '0xffffeeee', '0xd2ad4')]
b'NEUTRAL.TXT' steps 94 r0 0xffffffff meta/mode/flag 0xa5a5a5a5 0x0 0x0
3/3 PASS: original instructions, synthetic RAM metadata only; reset is NOT full cleanup
```

[Reproducible offline test](../virtual-lab-arm/verify_discovery_metadata_18.py). It requires a local decoded stock image, as described in the repository README. No proprietary firmware included.

## What this establishes and what it does not

Discovery changes internal state before parsing a payload. No access to flash or SD storage occurs in the **completed bounded routines**. The mode reset tested is distinct from a full end-to-end PTP CloseSession, USB unplug, or system restart. It does not clear the discovery flag in the tested fixture, and no explicit direct-clear reference was found in the separately examined literal references. This does not exclude indirect initialization/cleanup.

Attempts to emulate the downstream send handler with empty or non-XML input stopped in the original parser on unmapped RAM, after 287/309 instructions; those are incomplete experiments, not passing error/cleanup cases. The full valid SXC transaction and all failure paths are not emulated. Physical reset and power-cycle behavior remain unverified.

**Practical recommendation:** do not initiate an SXC transaction on the working camera based solely on this test. Complete discovery/exit/reinitialization behavior, including the flag and failure paths, must be characterized separately. The already successful [physical passive PTP test](https://github.com/fylypovych/coolpix_p1000/issues/1#issuecomment-7988419730) is independent of this discovery path.
