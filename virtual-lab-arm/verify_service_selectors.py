"""Offline stock ARM table lookup test. No vendor command payloads.
Only execute the shared bounded table-selection routine, never any target.
"""
from verify_timer import HERE, BASE, RAM_BASE, PAGE, VERSIONS, hashlib, struct
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_MODE_LITTLE_ENDIAN, UC_PROT_ALL, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from unicorn.arm_const import UC_CPU_ARM_926, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_SP, UC_ARM_REG_LR
ENTRY=0xc0f6f5d0
END=0xc0f6f620
STACK=0x71000000
TABLE=0x72000000
cases=[('preprocessor-low',0x4df618,46),('preprocessor-high',0x4df67a,25),('service-outer',0x4df6ce,28),('service-inner',0x4df7d8,79),('evaluation-mode',0x5294d4,12)]

def run(ver):
    p=HERE.parent/f'P1000-{ver}-decoded-analysis.bin'
    rom=p.read_bytes()
    assert hashlib.sha256(rom).hexdigest()==VERSIONS[ver]
    ref=(HERE.parent/'P1000-1.9-decoded-analysis.bin').read_bytes()
    ram=(HERE.parent/('root-ram-data.bin' if ver=='1.9' else 'root-1.6-ram-data.bin')).read_bytes()
    cpu=Uc(UC_ARCH_ARM,UC_MODE_ARM|UC_MODE_LITTLE_ENDIAN)
    cpu.ctl_set_cpu_model(UC_CPU_ARM_926)
    page=ENTRY&~(PAGE-1)
    cpu.mem_map(page,PAGE,UC_PROT_ALL)
    cpu.mem_write(page,ram[page-RAM_BASE:page-RAM_BASE+PAGE])
    cpu.mem_protect(page,PAGE,UC_PROT_READ|UC_PROT_EXEC)
    cpu.mem_map(STACK,PAGE,UC_PROT_READ|UC_PROT_WRITE)
    cpu.mem_map(TABLE,PAGE,UC_PROT_ALL)
    stopped=False
    def code(uc,addr,size,_):
        nonlocal stopped
        if addr==END:
            stopped=True
            uc.emu_stop()
        elif not ENTRY<=addr<END: raise RuntimeError(f'unexpected execute {addr:#x}')
    def write(uc,access,addr,size,value,_):
        if not (STACK<=addr and addr+size<=STACK+PAGE): raise RuntimeError('write outside scratch stack')
    cpu.hook_add(UC_HOOK_CODE,code)
    cpu.hook_add(UC_HOOK_MEM_WRITE,write)
    for name,runtime,n in cases:
        k=runtime-BASE
        span=2*n+2
        block=ref[k-span:k+n]
        position=rom.find(block)
        assert position>=0 and rom.find(block,position+1)==-1
        cpu.mem_protect(TABLE,PAGE,UC_PROT_ALL)
        cpu.mem_write(TABLE,block)
        cpu.mem_protect(TABLE,PAGE,UC_PROT_READ)
        keys=list(block[span:])
        assert len(keys)==n and keys==sorted(set(keys))
        hits=misses=0
        dests=set()
        for v in range(256):
            stopped=False
            cpu.reg_write(UC_ARM_REG_R0,TABLE+span)
            cpu.reg_write(UC_ARM_REG_R1,n)
            cpu.reg_write(UC_ARM_REG_R2,v)
            cpu.reg_write(UC_ARM_REG_SP,STACK+PAGE-0x80)
            cpu.reg_write(UC_ARM_REG_LR,0)
            cpu.emu_start(ENTRY,END+4,timeout=500000,count=1000)
            assert stopped
            i=keys.index(v) if v in keys else None
            expected=struct.unpack_from('<H',block,span-(2 if i is None else 4+2*i))[0]
            assert cpu.reg_read(UC_ARM_REG_R0)==expected
            if i is None: misses+=1
            else:
                hits+=1
                dests.add(expected)
        print(f'{ver} | {name}: {hits} known, {misses} unknown, {len(dests)} distinct branch offsets, 256/256 PASS')
    assert hashlib.sha256(p.read_bytes()).hexdigest()==VERSIONS[ver]

if __name__=='__main__':
    for version in ('1.6','1.9'): run(version)
    print('2560/2560 pure routing tests; no target executed, no camera or payload.')
