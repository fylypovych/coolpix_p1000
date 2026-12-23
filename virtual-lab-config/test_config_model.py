import unittest

from config_model import (
    STOCK_SECONDS, MAX_INPUT_BYTES, Decision, VolatileSettings,
    decide, hypothetical_stop,
)

def fixture(value: str) -> bytes:
    return f"P1000-LAB-CONFIG/1\nrecord_seconds={value}\n".encode("ascii")


class ConfigTests(unittest.TestCase):
    def assert_stock(self, raw, *, ready=True, reason=None, maximum=1800):
        result = decide(raw, ready=ready, hypothetical_test_max=maximum)
        self.assertEqual(result.seconds, STOCK_SECONDS)
        if reason is not None:
            self.assertEqual(result.status, reason)

    def test_ready_absent(self):
        self.assert_stock(None, reason="absent")

    def test_not_ready(self):
        self.assert_stock(fixture("1800"), ready=False, reason="not-ready")

    def test_readiness_strict(self):
        self.assert_stock(fixture("1800"), ready=1, reason="not-ready")

    def test_no_extension_default(self):
        self.assertEqual(decide(fixture("1800"), ready=True),
                         Decision(STOCK_SECONDS, "not-authorized"))

    def test_stock_explicit(self):
        self.assertEqual(decide(fixture("1740"), ready=True),
                         Decision(STOCK_SECONDS, "accepted"))

    def test_hypothetical_extension(self):
        self.assertEqual(decide(fixture("1800"), ready=True,
                                hypothetical_test_max=1800),
                         Decision(1800, "accepted"))

    def test_hypothetical_range(self):
        for value in ("1", "1739", "1801", "2147483648", "9999999999"):
            with self.subTest(value=value):
                self.assert_stock(fixture(value), reason="not-authorized")

    def test_oversize(self):
        self.assert_stock(b"x" * (MAX_INPUT_BYTES + 1), reason="oversize")

    def test_wrong_type(self):
        self.assert_stock(bytearray(fixture("1800")), reason="invalid-type")

    def test_malformed(self):
        for raw in (
            b"", b"P1000-LAB-CONFIG/2\nrecord_seconds=1800\n",
            fixture("01800"), fixture("-1800"), fixture("+1800"),
            fixture("1800.0"), fixture(" 1800"), fixture("1800 "),
            fixture("1800") + b"\x00", fixture("1800")[:-1],
            fixture("1800").replace(b"\n", b"\r\n"),
            fixture("1800") + b"record_seconds=1790\n",
            fixture("1800") + b"extra=1\n",
            fixture("1800").replace(b"seconds", b"seconds\xff"),
            fixture("10000000000"),
        ):
            with self.subTest(raw=raw):
                self.assert_stock(raw, reason="malformed")

    def test_boot_reset(self):
        ram = VolatileSettings()
        self.assertEqual(ram.decision, Decision(STOCK_SECONDS, "boot-default"))
        self.assertEqual(ram.refresh(fixture("1800"), ready=True,
                                     hypothetical_test_max=1800).seconds, 1800)
        ram.reboot()
        self.assertEqual(ram.decision, Decision(STOCK_SECONDS, "boot-default"))

    def test_no_stale_override(self):
        ram = VolatileSettings()
        for raw, ready in ((None, True), (b"invalid", True), (fixture("1800"), False)):
            with self.subTest(raw=raw, ready=ready):
                ram.refresh(fixture("1800"), ready=True,
                            hypothetical_test_max=1800)
                self.assertEqual(ram.refresh(raw, ready=ready,
                                             hypothetical_test_max=1800).seconds,
                                 STOCK_SECONDS)

    def test_invalid_policy(self):
        for cap in (1739, True, 1800.5, 0x80000000):
            with self.subTest(cap=cap), self.assertRaises(ValueError):
                decide(fixture("1800"), ready=True, hypothetical_test_max=cap)

    def test_bad_policy_clears_previous_setting(self):
        ram = VolatileSettings()
        ram.refresh(fixture("1800"), ready=True, hypothetical_test_max=1800)
        with self.assertRaises(ValueError):
            ram.refresh(fixture("1800"), ready=True, hypothetical_test_max=-1)
        self.assertEqual(ram.decision.seconds, STOCK_SECONDS)

    def test_native_stop_precedence(self):
        decision = decide(fixture("1800"), ready=True, hypothetical_test_max=1800)
        self.assertEqual(decision.seconds, 1800)
        self.assertTrue(hypothetical_stop(decision, 20, native_stop_requested=True))
        self.assertFalse(hypothetical_stop(decision, 1799, native_stop_requested=False))
        self.assertTrue(hypothetical_stop(decision, 1800, native_stop_requested=False))

    def test_unknown_native_state_rejected(self):
        with self.assertRaises(ValueError):
            hypothetical_stop(Decision(STOCK_SECONDS, "accepted"), 1,
                              native_stop_requested=None)


if __name__ == "__main__":
    unittest.main(verbosity=2)
