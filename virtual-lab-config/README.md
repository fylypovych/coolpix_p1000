# Host-only volatile setting design model

This is **not camera firmware**. No SD card, camera, flash writer, register
access, or camera execution is involved. No firmware files are changed.
The only explicit extension in these tests is a hypothetical host-test cap
of 1800 seconds, not a supported or hardware-validated P1000 setting.

The default simulated policy authorizes stock 1740 seconds **only**.
The lab-only input syntax is exact ASCII, two lines with LF termination,
canonical decimal, a maximum of 64 bytes, and no unknown fields,
extra whitespace, duplicates, trailing bytes, or executable instructions.
No ready SD, absent file, invalid format, oversize, or out-of-policy value
means stock default. No stale preference is retained after failed refresh
or simulated reboot. No persistent state is written anywhere.

The model's native-stop predicate represents a desired fail-closed invariant:
a native stop event overrides the configured timer. It is not proof that
all physical safety paths in firmware are independent. In particular,
thermal, storage, file-size, and hardware-safe operating duration have not
been validated. No test fixture should be placed on a real camera.

Run:
```
cd virtual-lab-config
python -m unittest -v
```
