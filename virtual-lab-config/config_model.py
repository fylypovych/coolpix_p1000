"""Host-only model of a declarative, volatile setting. Not camera firmware.

The parser accepts a deliberately lab-only file format. It cannot authorize
an increased time on a real camera, has no camera I/O, and writes no files.
"""
from __future__ import annotations

from dataclasses import dataclass
import re

STOCK_SECONDS = 1740
MAX_INPUT_BYTES = 64
_MAX_INTEGER_SECONDS = 0x7FFFFFFF
_FORMAT = re.compile(rb"P1000-LAB-CONFIG/1\nrecord_seconds=([1-9][0-9]{0,9})\n")


@dataclass(frozen=True)
class Decision:
    seconds: int
    status: str


def decide(raw: bytes | None, *, ready: bool,
           hypothetical_test_max: int = STOCK_SECONDS) -> Decision:
    """Parse one complete, bounded in-memory snapshot; never perform SD I/O.

    Default policy locks the stock value. Providing a larger hypothetical
    limit is exclusively for host simulation; it is not evidence that such a
    value is safe or supported by a camera.
    """
    if (type(hypothetical_test_max) is not int
            or not STOCK_SECONDS <= hypothetical_test_max <= _MAX_INTEGER_SECONDS):
        raise ValueError("invalid host-test policy")
    if ready is not True:
        return Decision(STOCK_SECONDS, "not-ready")
    if raw is None:
        return Decision(STOCK_SECONDS, "absent")
    if type(raw) is not bytes:
        return Decision(STOCK_SECONDS, "invalid-type")
    if len(raw) > MAX_INPUT_BYTES:
        return Decision(STOCK_SECONDS, "oversize")
    match = _FORMAT.fullmatch(raw)
    if not match:
        return Decision(STOCK_SECONDS, "malformed")
    seconds = int(match.group(1))
    if not STOCK_SECONDS <= seconds <= hypothetical_test_max:
        return Decision(STOCK_SECONDS, "not-authorized")
    return Decision(seconds, "accepted")


class VolatileSettings:
    """Isolated RAM-state model, never saved to persistent storage."""
    def __init__(self) -> None:
        self.reboot()

    def reboot(self) -> None:
        self.decision = Decision(STOCK_SECONDS, "boot-default")

    def refresh(self, raw: bytes | None, *, ready: bool,
                hypothetical_test_max: int = STOCK_SECONDS) -> Decision:
        # Fail closed even if test policy/config changes after prior acceptance.
        self.reboot()
        self.decision = decide(raw, ready=ready,
                               hypothetical_test_max=hypothetical_test_max)
        return self.decision


def hypothetical_stop(decision: Decision, elapsed_seconds: int, *,
                      native_stop_requested: bool) -> bool:
    """A test-only invariant: native stop reasons override timer preferences.

    This models a *requirement*, not verified P1000 behaviour. No actual
    thermal, file-size, storage, battery, or firmware controls are accessed.
    """
    if type(native_stop_requested) is not bool:
        raise ValueError("unknown native stop state")
    if type(elapsed_seconds) is not int or elapsed_seconds < 0:
        raise ValueError("invalid elapsed time")
    return native_stop_requested or elapsed_seconds >= decision.seconds
