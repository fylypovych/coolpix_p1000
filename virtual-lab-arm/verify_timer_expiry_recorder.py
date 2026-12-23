"""Original ARM duration-comparator/caller-boundary regression, offline only.

Uses fixed 1740 stock numeric threshold and synthetic control metadata. Never
patches firmware, runs the hardware recorder, accesses files/SD, or performs
any physical operation. Starts after recorder initialization and stops before
either caller continuation or RecEndProc path is executed. Other comparator
threshold is an unrelated synthetic fixture; this test does not qualify it.
No external routine is stubbed: original comparator, shared return epilogue
and original caller status propagation/branch instructions all execute.
"""
import hashlib, struct
from pathlib import Path
import sys
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE/'deps'))
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_MODE_LITTLE_ENDIAN, UC_PROT_ALL, UC_PROT_READ, UC_PROT_EXEC, UC_PROT_WRITE, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_HOOK_MEM_INVALID
from unicorn.arm_const import *
BASE=0xbff00
PAGE=4096
STACK=0x70000000
CTRL=0x71000000
REC=0x71001000
OBJ=0x71002000
RUNTIME=0x71003000
PTR=0x71004000
VERSIONS={
 '1.8':('20bb702a7c8403de8daa73ec075489fb35b6c3c926487a7145e6970b7224b835',0x3091f0,0xef7d4,0x30c32c,0x30c37c,0x30e378),
 '1.9':('84c3837702e70e378c5caaf0db92e07d1c77af922422e9f32043f3a51624fcee',0x3091f8,0xef7dc,0x30c334,0x30c384,0x30e380),
}
def run(version,elapsed):
    digest,start,epilogue,caller,continue_path,end_path=VERSIONS[version]
    path=HERE.parent/f'P1000-{version}-decoded-analysis.bin'
    original=path.read_bytes()
    assert hashlib.sha256(original).hexdigest()==digest
    u=Uc(UC_ARCH_ARM,UC_MODE_ARM|UC_MODE_LITTLE_ENDIAN)
    u.ctl_set_cpu_model(UC_CPU_ARM_926)
    windows=[(start,start+0x80),(epilogue,epilogue+12),(caller,caller+0x54)]
    for p in {a&~(PAGE-1) for lo,hi in windows for a in range(lo,hi,4)}|{a&~(PAGE-1) for a in (continue_path,end_path)}:
        u.mem_map(p,PAGE,UC_PROT_ALL)
        data=original[p-BASE:p-BASE+PAGE]
        assert len(data)==PAGE
        u.mem_write(p,data)
        u.mem_protect(p,PAGE,UC_PROT_READ|UC_PROT_EXEC)
    for p in (STACK,CTRL,REC,OBJ,RUNTIME,PTR):
        u.mem_map(p,PAGE,UC_PROT_READ|UC_PROT_WRITE)
    def put(addr,value):u.mem_write(addr,struct.pack('<I',value))
    def get(addr):return struct.unpack('<I',u.mem_read(addr,4))[0]
    # Synthetic metadata for the reachable original comparator block; fixed stock
    # duration threshold. Independent threshold has not been reached in fixtures.
    for off,value in [(0x24,1740),(0x28,1),(0x2c,2000),(0x30,elapsed),(0x40,0x80),(0x48,3)]:
        put(CTRL+off,value)
    put(REC+0x43c,0)
    put(PTR,CTRL);put(PTR+4,REC)
    frame=STACK+0x100
    post_sp=frame+0x58+9*4
    # Original shared epilogue restores caller register state and return address.
    u.mem_write(frame+0x58,struct.pack('<9I',0,0,PTR+4,OBJ,RUNTIME,0,0,0,caller))
    put(post_sp+0x98,PTR)
    for reg,val in [(UC_ARM_REG_R4,CTRL),(UC_ARM_REG_R6,REC),(UC_ARM_REG_R7,OBJ),(UC_ARM_REG_SP,frame)]:
        u.reg_write(reg,val)
    trace=[]
    outcome=None
    def code(uc,addr,size,_):
        nonlocal outcome
        if addr in (continue_path,end_path):
            outcome='rec-end-path' if addr==end_path else 'continue-path'
            uc.emu_stop();return
        if len(trace)>=128 or not any(lo<=addr and addr+size<=hi for lo,hi in windows):
            raise RuntimeError(f'unexpected execute {addr:#x}')
        trace.append(addr)
    allowed={CTRL+0x40,REC+4,RUNTIME+0x78,post_sp+0x26c,OBJ+4}
    def write(uc,access,addr,size,value,_):
        if size!=4 or addr not in allowed:raise RuntimeError(f'unexpected write {addr:#x}')
    def invalid(uc,access,addr,size,value,_):
        raise RuntimeError(f'unexpected unmapped access {addr:#x}')
    for event,cb in [(UC_HOOK_CODE,code),(UC_HOOK_MEM_WRITE,write),(UC_HOOK_MEM_INVALID,invalid)]:
        u.hook_add(event,cb)
    u.emu_start(start,0xffffffff,timeout=500_000,count=128)
    expired=elapsed>1740
    expected_status=0x1080 if expired else 0x80
    assert outcome==('rec-end-path' if expired else 'continue-path'),outcome
    assert get(CTRL+0x40)==get(REC+4)==get(RUNTIME+0x78)==expected_status
    assert u.reg_read(UC_ARM_REG_R0)==(1 if expired else 5)
    assert hashlib.sha256(path.read_bytes()).hexdigest()==digest
    print(f'PASS stock {version} elapsed={elapsed} outcome={outcome} status={expected_status:#x} instructions={len(trace)}')

if __name__=='__main__':
    for version in VERSIONS:
        for elapsed in (1739,1740,1741):
            run(version,elapsed)
    print('6/6 original ARM boundary tests passed; not full camera or file closure.')
