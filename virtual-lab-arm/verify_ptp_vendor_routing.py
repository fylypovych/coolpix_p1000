"""Offline stock P1000 v1.6/v1.9 PTP selector routing only; no USB packets or device.
Starts at the post-prologue dispatch entry with synthetic internal selector.
Stops before the first operation-specific function call. No hardware I/O.
"""
from pathlib import Path
import sys, hashlib, struct
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE/'deps'))
from unicorn import *
from unicorn.arm_const import *
ROM_BASE=0xbff00
ENTRY=0x2fcda8
STACK=0x71000000
FIXTURE=0x72000000
EXPECTED_SHA={'1.9':'84c3837702e70e378c5caaf0db92e07d1c77af922422e9f32043f3a51624fcee','1.6':'e0b28cf2f472a67da10588e18087bf9b52cd35077aaaffca803f29e67b4eb573'}
# Stop before handler or first operation-specific action.
BOUNDARIES={0x2fcf54:'unidentified-9016',0x2fcf70:'unidentified-9520',
            0x2fcf78:'unidentified-9521',0x2fcf80:'unidentified-9522',
            0x2fce54:'known-afdrive',0x2fcf3c:'known-live-view-image',
            0x2fce40:'unsupported'}
def run(code,version):
    shift=0 if version=='1.9' else -0x1c
    entry=ENTRY+shift
    boundaries={a+shift:v for a,v in BOUNDARIES.items()}
    f=HERE.parent/f'P1000-{version}-decoded-analysis.bin'; b=f.read_bytes()
    assert hashlib.sha256(b).hexdigest()==EXPECTED_SHA[version]
    c=Uc(UC_ARCH_ARM,UC_MODE_ARM|UC_MODE_LITTLE_ENDIAN)
    c.ctl_set_cpu_model(UC_CPU_ARM_926)
    page=entry&~0xfff
    # Dispatch exits and literal pool span two pages.
    c.mem_map(page,0x2000,UC_PROT_ALL)
    c.mem_write(page,b[page-ROM_BASE:page-ROM_BASE+0x2000])
    c.mem_protect(page,0x2000,UC_PROT_READ|UC_PROT_EXEC)
    c.mem_map(STACK,0x1000,UC_PROT_READ|UC_PROT_WRITE)
    c.mem_map(FIXTURE,0x1000,UC_PROT_READ|UC_PROT_WRITE)
    # This is private emulator state, not a PTP transport packet.
    c.mem_write(FIXTURE+6,struct.pack('<H',code))
    c.mem_protect(FIXTURE,0x1000,UC_PROT_READ)
    c.reg_write(UC_ARM_REG_R4,FIXTURE)
    c.reg_write(UC_ARM_REG_SP,STACK+0x800)
    result=[]
    step=0
    def hook(uc,pc,size,_):
        nonlocal step
        step+=1
        if pc in boundaries:
            result.append(boundaries[pc]);uc.emu_stop();return
        if not (entry<=pc<0x2fce40+shift) or step>64:
            raise RuntimeError(f'unexpected execute {pc:x}')
    def write(*_):raise RuntimeError('unexpected write')
    c.hook_add(UC_HOOK_CODE,hook)
    c.hook_add(UC_HOOK_MEM_WRITE,write)
    c.emu_start(entry,entry+0x300,count=64,timeout=500000)
    assert len(result)==1,result
    assert hashlib.sha256(f.read_bytes()).hexdigest()==EXPECTED_SHA[version]
    print(version,hex(code),result[0],step)
    return result[0]
if __name__=='__main__':
    expected={0x9016:'unidentified-9016',0x9520:'unidentified-9520',
              0x9521:'unidentified-9521',0x9522:'unidentified-9522',
              0x90c1:'known-afdrive',0x9203:'known-live-view-image',
              0x9523:'unsupported',0x9000:'unsupported'}
    for version in ('1.6','1.9'):
        for code,want in expected.items():assert run(code,version)==want
    print(f'{2*len(expected)}/{2*len(expected)} PASS: routing only, before handlers; source unchanged')
