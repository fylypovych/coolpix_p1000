import unittest
from custom_menu_model import CustomMenu
from config_model import STOCK_SECONDS

VALID=b'P1000-LAB-CONFIG/1\nrecord_seconds=1800\n'

class CustomMenuTests(unittest.TestCase):
    def setUp(self):self.m=CustomMenu(hypothetical_test_max=1800)
    def enable(self):
        self.m.card_event(VALID,ready=True)
        self.m.set_enabled(True)
    def test_default_off(self):
        self.m.card_event(VALID,ready=True)
        self.assertFalse(self.m.enabled)
        self.assertEqual(self.m.active.seconds,1740)
    def test_enable(self):
        self.enable()
        self.assertEqual(self.m.active.seconds,1800)
    def test_invalid_falls_back(self):
        self.enable();self.m.card_event(b'invalid',ready=True)
        self.assertEqual(self.m.active.seconds,1740)
    def test_no_card(self):
        self.m.set_enabled(True)
        self.assertEqual(self.m.active.seconds,1740)
    def test_removal(self):
        self.enable();self.m.card_event()
        self.assertEqual(self.m.active.seconds,1740)
    def test_reinsert(self):
        self.enable();self.m.card_event();self.m.card_event(VALID,ready=True)
        self.assertEqual(self.m.active.seconds,1800)
    def test_disable(self):
        self.enable();self.m.set_enabled(False)
        self.assertEqual(self.m.active.seconds,1740)
    def test_reboot(self):
        self.enable();self.m.reboot()
        self.assertFalse(self.m.enabled)
        self.assertEqual(self.m.active.seconds,1740)
    def test_no_extension_default_policy(self):
        m=CustomMenu();m.card_event(VALID,ready=True);m.set_enabled(True)
        self.assertEqual(m.active.seconds,1740)
    def test_model_timer(self):
        self.enable();self.m.start()
        self.assertTrue(self.m.tick(1740,native_stop_requested=False))
        self.assertFalse(self.m.tick(1800,native_stop_requested=False))
        self.assertEqual(self.m.stop_reason,'timer')
    def test_native_stop(self):
        self.enable();self.m.start()
        self.assertFalse(self.m.tick(100,native_stop_requested=True))
        self.assertEqual(self.m.stop_reason,'native')
    def test_remove_past_stock_time(self):
        self.enable();self.m.start()
        self.assertTrue(self.m.tick(1750,native_stop_requested=False))
        self.m.card_event()
        self.assertFalse(self.m.recording)
        self.assertEqual(self.m.stop_reason,'timer')
    def test_unrecognized_native_state(self):
        self.enable();self.m.start()
        self.assertFalse(self.m.tick(1,native_stop_requested=None))
        self.assertEqual(self.m.stop_reason,'unknown-state')
    def test_recording_restarts_from_zero(self):
        self.enable();self.m.start();self.m.tick(1800,native_stop_requested=False)
        self.m.start()
        self.assertEqual(self.m.elapsed,0)
        self.assertTrue(self.m.recording)
    def test_bad_toggle_fails_closed(self):
        self.enable();self.m.set_enabled('yes')
        self.assertFalse(self.m.enabled)
        self.assertEqual(self.m.active.seconds,1740)

if __name__=='__main__':unittest.main(verbosity=2)
