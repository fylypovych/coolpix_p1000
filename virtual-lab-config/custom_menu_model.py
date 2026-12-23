"""Model of proposed Custom mode menu.

Not Nikon firmware or a modification. In-memory, host-only. A hypothetical
limit is used exclusively for simulated acceptance; default stays stock.
"""
from config_model import Decision, STOCK_SECONDS, decide, hypothetical_stop

class CustomMenu:
    def __init__(self, *, hypothetical_test_max=STOCK_SECONDS):
        self.test_max=hypothetical_test_max
        self.reboot()

    def reboot(self):
        self.enabled=False
        self.ready=False
        self.raw=None
        self.active=Decision(STOCK_SECONDS,'disabled')
        self.recording=False
        self.elapsed=0
        self.stop_reason=None

    def _refresh(self):
        self.active=Decision(STOCK_SECONDS,'disabled')
        if self.enabled:
            try:
                self.active=decide(self.raw,ready=self.ready,hypothetical_test_max=self.test_max)
            except ValueError:
                self.active=Decision(STOCK_SECONDS,'invalid-policy')
        if self.recording and self.elapsed>=self.active.seconds:
            self.recording=False
            self.stop_reason='timer'
        return self.active

    def set_enabled(self, enabled):
        if type(enabled) is not bool:
            self.enabled=False
        else:self.enabled=enabled
        return self._refresh()

    def card_event(self, raw=None, *, ready=False):
        self.ready=ready
        self.raw=raw
        return self._refresh()

    def start(self):
        if self.recording:raise RuntimeError('already recording')
        self._refresh()
        self.elapsed=0;self.stop_reason=None;self.recording=True

    def tick(self,elapsed, *, native_stop_requested):
        if not self.recording:return False
        if type(elapsed) is not int or elapsed<self.elapsed or type(native_stop_requested) is not bool:
            self.recording=False;self.stop_reason='unknown-state';return False
        self.elapsed=elapsed
        if hypothetical_stop(self.active,elapsed,native_stop_requested=native_stop_requested):
            self.recording=False
            self.stop_reason='native' if native_stop_requested else 'timer'
        return self.recording
