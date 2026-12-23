# P1000 v1.8: USB session exit and conditional startup clearing of SXC state

23 December 2026. Follow-up to the [bounded discovery metadata and PTP mode reset audit](sxc-discovery-reset-emulation.md). Offline original ARM instructions, no physical camera operations and no modified firmware.

## Verified startup path

The stock startup code loads literal start and end addresses for a RAM segment and tests its first eight words; it calls the stock zero-fill routine only when at least one of these words is nonzero. Both previously observed discovery state words are within the original range.

The SHA-256 of the decoded original 1.8 image was checked. The CPU model was ARM926. The tested code had read/execute-only protection; the synthetic RAM segment and stack were writable. No callbacks or stock functions were mocked. The harness rejected any unexpected code or writes. It stops before the next stage of initialization.

Two cases were independently reproduced:

| Initial condition in test fixture | ARM steps | RAM writes | Mode / discovery flag after |
| --- | ---: | ---: | --- |
| First word nonzero; initial mode 3, flag 1 | 58,426 | 373,555 zero word writes, entire 1,494,220-byte segment | 0 / 0 |
| First eight words zero; initial mode 3, flag 1 | 13 | 0 | 3 / 1 |

```text
first 0xa5a5a5a5 range 0xc1c00000 0xc1d6cccc steps 58426 writes 373555 covered 0xc1c00000 0xc1d6cccc mode 0 flag 0 pc 0xc1884
first 0x0 range 0xc1c00000 0xc1d6cccc steps 13 writes 0 covered 0xc1d6cccc 0xc1c00000 mode 3 flag 1 pc 0xc1884
2/2 PASS conditional startup zero-fill; not full reboot or physical USB lifecycle
```

[Reproducible offline startup test](../virtual-lab-arm/verify_startup_discovery_clear_18.py).

## Session exit and USB runtime initialization

The stock PTP dispatcher has a CloseSession route, which reaches a cleanup routine before the previously tested PTP mode reset. An attempt to execute the cleanup path in an incomplete synthetic runtime executed 226 genuine instructions and 162 RAM/stack writes, then stopped at an original descriptor dereference with an unset pointer, before mode reset. The descriptor pointer is actually assigned by the separate stock runtime initializer from an allocator/queue response. It was not fabricated and the fault was not bypassed.

A separate execution attempt at the stock USB runtime initializer stopped after 66 instructions and 18 stack/RAM writes while accessing an unmapped hardware/runtime region. Neither incomplete test demonstrates successful close, disconnect, or USB restart. No storage or flash writes were observed in the executed boundaries; that is not proof of the unexecuted paths.

## Consequence for safety

A real conditional RAM clearing operation exists and covers the observed SXC flag. The test does **not** establish which condition physical cold or warm restart takes, whether an ordinary USB disconnect/reconnect enters this startup block, or whether the flag has indirect initialization/cleanup paths elsewhere. The prior PTP mode reset alone leaves the discovery flag set.

No reliable full-session recovery procedure has therefore been established. The physical SXC discovery transaction has not been attempted and should not be justified by this bounded test alone. Standard [PTP read-only physical verification](https://github.com/fylypovych/coolpix_p1000/issues/1#issuecomment-7988419730) is independent.
