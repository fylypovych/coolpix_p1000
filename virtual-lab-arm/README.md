# Offline original ARM timer microbenchmark

The test runs the unaltered recording-limit calculation at file offset `0x50540` from the decoded Nikon COOLPIX P1000 v1.6 and v1.9 images in parent directory. Original-instruction division at RAM address `0xc0f6f684` is extracted in-memory from the package's original compressed block, never rewritten.

Install Unicorn 2.1.4 into a separate dependency directory and run:

```sh
python -m pip install --target virtual-lab-arm/deps unicorn==2.1.4
python virtual-lab-arm/verify_timer.py
```

The two required decoded images are verified by SHA256 before execution and after the test. The mode getter, which depends on external live camera state, is the **only stub**, made explicit in the code hook. The two test inputs are internal rate flag 1/selector return 29 and rate flag 0/selector return 24. The test only executes allowlisted code; memory reads are restricted to required literals and private stack, and writes to the private stack. All code/literal mappings are read-only after initialization. The virtual machine is ARM926 and the step limit is 1024, plus a 0.5-second execution timeout.

Observed results:

| Firmware | Input | Return | Steps (includes return/stub hook counts) |
|---|---|---:|---:|
| 1.6 | NTSC | 1740 seconds | 145 |
| 1.6 | PAL | 1740 seconds | 149 |
| 1.9 | NTSC | 1740 seconds | 145 |
| 1.9 | PAL | 1740 seconds | 149 |

Every case invokes the original division code exactly three times, and the stub exactly once. No original file is modified.

This microbenchmark is not full camera emulation: no recording task, live device configuration, SD card, sensor, thermal safety, actual stop event, loader or flash programming is executed. It does not show that an external override is available.

## Updater branch test
Run `python verify_update_dispatch.py` from this directory. Twelve tests
exercise stock ARM control flow at selected post-validation and final-dispatch
entry points; input register state is synthetic. Rejection returns an error
to the caller. Recognized final dispatch reaches the stock flash writer call
boundary; execution stops before it. This does not emulate SD I/O, full
validation, flash, the full boot process, or execution of SD payloads.

## IPL fallback test
Run `python verify_ipl_fallback.py`. Four original driver-selection cases
and three original fallback/lookup cases per stock version (14 total).
Only driver 3 initializes the NOR read callback. FIRM failure is simulated;
genuine PTBL then drives BOOT read request. No storage is connected and test
stops before the NOR read. Missing BOOT tests use an in-memory table fixture.

## Exact version 1.8 tests

`python virtual-lab-arm/verify_timer_18.py` and
`python virtual-lab-arm/verify_remaining_time_18.py` run the original
1.8 timer and remaining-time arithmetic. Prepare the locally supplied image
first using `tools/prepare_analysis.py`. The two timer cases return 1740 seconds;
ten separate stock arithmetic cases pass. Same bounds and synthetic mode
input apply. No extension of physical recording or thermal validation is
established.

## Recorder and safeguards boundary tests (1.8 / 1.9)

Six additional bounded original-instruction scripts run from repository root after preparing the local decoded images. See the [scope and results](../reports/recorder-arm-boundary-harness.md) and [full run output](../reports/recorder-arm-boundary-results.txt). All 46 checks passed; I/O and queue boundaries are simulated where noted. No camera, MP4 recording, thermal shutdown, or firmware install is emulated end-to-end.
