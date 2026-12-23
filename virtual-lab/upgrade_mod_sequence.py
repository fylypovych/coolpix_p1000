"""Section-level HOST MODEL 1.6 -> nonflashable 1.6.mod -> stock 1.9.

Uses original section hashes and byte sums, simulated state transitions.
No firmware is produced or modified. Models known whole-section replacement;
does not claim the camera accepts a same-version mod or can recover from failure.
"""
from pathlib import Path
from dataclasses import dataclass
import hashlib, json, re, sys, unittest
ROOT=Path(__file__).resolve().parent.parent
sys.path.insert(0,str(ROOT/'virtual-lab-config'))
from custom_menu_model import CustomMenu
from config_model import STOCK_SECONDS

DECODED={'1.6':'e0b28cf2f472a67da10588e18087bf9b52cd35077aaaffca803f29e67b4eb573','1.9':'84c3837702e70e378c5caaf0db92e07d1c77af922422e9f32043f3a51624fcee'}
ORDER=('PTBL','NDATA','IPL','VRM','A9262','FIRM')
VALID=b'P1000-LAB-CONFIG/1\nrecord_seconds=1800\n'
def original_digests(version):
    b=(ROOT/f'P1000-{version}-decoded-analysis.bin').read_bytes()
    assert hashlib.sha256(b).hexdigest()==DECODED[version]
    result={}
    offset=0
    while offset<len(b):
      header=b[offset:offset+256]
      m=re.match(rb'(?:(NDATA|IPL|PTBL|A9262|VRM) )?LENGTH=(\d+) .*?SUM=(\d+)',header)
      assert m,(version,offset)
      name=m[1].decode() if m[1] else 'FIRM'
      length=int(m[2]);payload=b[offset+256:offset+256+length]
      assert len(payload)==length and sum(payload)==int(m[3]),(version,name)
      result[name]=hashlib.sha256(payload).hexdigest()
      offset+=256+length
    assert set(result)==set(ORDER) and offset==len(b)
    return result

STOCK={v:original_digests(v) for v in DECODED}
class Machine:
    def __init__(self):
        self.version='1.6';self.sections=STOCK['1.6'].copy()
        self.private={'BOOT':'private-unknown-fixture','CAMADJ':'calibration-fixture','CAMDEF':'defaults-fixture'}
        self.mod=False;self.menu=None;self.events=[]
    def mod_install(self):
        assert self.version=='1.6' and not self.mod
        # A non-executable label, not a byte patch or a firmware image.
        self.sections['FIRM']='synthetic-mod-label:'+STOCK['1.6']['FIRM']
        self.version='1.6.mod';self.mod=True
        self.menu=CustomMenu(hypothetical_test_max=1800)
        self.events.append('synthetic 1.6.mod installed (assumed accepted)')
    def stock_upgrade(self, *, interrupt_before=None):
        assert self.version=='1.6.mod'
        for part in ORDER:
            if part==interrupt_before:
                self.events.append('interruption before '+part)
                self.version='unknown-partial';return False
            if self.sections[part]!=STOCK['1.9'][part]:
                self.sections[part]=STOCK['1.9'][part]
                self.events.append('replaced '+part)
            else:self.events.append('identical '+part)
        self.version='1.9';self.mod=False;self.menu=None
        return True

class Tests(unittest.TestCase):
    def test_components(self):
        self.assertEqual([p for p in ORDER if STOCK['1.6'][p]!=STOCK['1.9'][p]],['FIRM'])
    def test_sequence(self):
        m=Machine();m.mod_install();m.menu.card_event(VALID,ready=True);m.menu.set_enabled(True)
        self.assertEqual(m.menu.active.seconds,1800)
        self.assertTrue(m.stock_upgrade())
        self.assertEqual(m.version,'1.9')
        self.assertEqual(m.sections,STOCK['1.9'])
        self.assertFalse(m.mod);self.assertIsNone(m.menu)
    def test_private_partition_fixture(self):
        m=Machine();orig=m.private.copy();m.mod_install();m.stock_upgrade()
        self.assertEqual(m.private,orig)
    def test_reboot_in_mod(self):
        m=Machine();m.mod_install();m.menu.card_event(VALID,ready=True);m.menu.set_enabled(True);m.menu.reboot()
        self.assertEqual(m.menu.active.seconds,STOCK_SECONDS);self.assertFalse(m.menu.enabled);self.assertTrue(m.mod)
    def test_incomplete_is_not_success(self):
        m=Machine();m.mod_install();self.assertFalse(m.stock_upgrade(interrupt_before='FIRM'))
        self.assertEqual(m.version,'unknown-partial');self.assertNotEqual(m.sections,STOCK['1.9'])

if __name__=='__main__':
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(Tests)
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    if not result.wasSuccessful():sys.exit(1)
    m=Machine();m.mod_install();m.menu.card_event(VALID,ready=True);m.menu.set_enabled(True)
    print('hypothetical menu active (seconds):',m.menu.active.seconds)
    m.stock_upgrade()
    print(json.dumps({'version':m.version,'all_six_stock_payload_hashes_match':m.sections==STOCK['1.9'],'custom_menu_present':m.mod,'events':m.events,'physical_upgrade_tested':False,'same_version_mod_acceptance_proven':False},indent=2))
