"""Offline-only check of original v1.9 DVR display-string parser tail.
Does not execute full update preflight, validation or any flash operation.
"""
from verify_timer import HERE, VERSIONS, BASE, RAM_BASE, PAGE, STACK, decompress_lzss, hashlib, struct
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_MODE_LITTLE_ENDIAN, UC_PROT_ALL, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_HOOK_MEM_INVALID, UC_HOOK_INTR
from unicorn.arm_const import UC_CPU_ARM_926, UC_ARM_REG_R0, UC_ARM_REG_R4, UC_ARM_REG_R6, UC_ARM_REG_SP
HEADER=0x71000000
OUT=0x71001000
LIMIT=2048
def run(candidate_ver):
    original=(HERE.parent/'P1000-1.9-decoded-analysis.bin').read_bytes()
    candidate=(HERE.parent/f'P1000-{candidate_ver}-decoded-analysis.bin').read_bytes()
    assert hashlib.sha256(original).hexdigest()==VERSIONS['1.9']
    assert hashlib.sha256(candidate).hexdigest()==VERSIONS[candidate_ver]
    n,=struct.unpack_from('<I',original,0x1368)
    expected,=struct.unpack_from('<I',original,0x1460)
    ram=decompress_lzss(original[0xc2a900:0xc2a900+n],expected)
    cpu=Uc(UC_ARCH_ARM,UC_MODE_ARM|UC_MODE_LITTLE_ENDIAN)
    cpu.ctl_set_cpu_model(UC_CPU_ARM_926)
    exec_intervals=[
        (BASE+0x8e514,BASE+0x8e560),
        (BASE+0x8e7b0,BASE+0x8e7b4),
        (BASE+0xc9c14,BASE+0xc9c24),
        (BASE+0x25f4,BASE+0x25f8),
        (0xc0f6fae8,0xc0f6fb40),
        (0xc0f6fcd8,0xc0f6fcf0),
        (0xc0f725f8,0xc0f72604),
    ]
    literals=[(BASE+0x8e5d0,BASE+0x8e5d8),(BASE+0x8e7b4,BASE+0x8e7b8),(BASE+0x25f8,BASE+0x25fc)]
    for p in sorted({lo&~(PAGE-1) for lo,hi in exec_intervals}):
        cpu.mem_map(p,PAGE,UC_PROT_ALL)
        data = ram[p-RAM_BASE:p-RAM_BASE+PAGE] if p>=RAM_BASE else original[p-BASE:p-BASE+PAGE]
        assert len(data)==PAGE
        cpu.mem_write(p,data);cpu.mem_protect(p,PAGE,UC_PROT_READ|UC_PROT_EXEC)
    cpu.mem_map(HEADER,PAGE,UC_PROT_ALL);cpu.mem_write(HEADER,candidate[:96]+b'\0');cpu.mem_protect(HEADER,PAGE,UC_PROT_READ)
    cpu.mem_map(OUT,PAGE,UC_PROT_READ|UC_PROT_WRITE)
    cpu.mem_map(STACK,PAGE,UC_PROT_READ|UC_PROT_WRITE)
    outcome=None;steps=0
    def allowed(addr,size,ranges):
        return any(lo<=addr and addr+size<=hi for lo,hi in ranges)
    def code(uc,addr,size,_):
        nonlocal steps,outcome
        steps+=1
        if steps>LIMIT:raise RuntimeError('instruction limit')
        if not allowed(addr,size,exec_intervals):raise RuntimeError(f'unexpected execute {addr:#x}')
        if addr in (BASE+0x8e55c,BASE+0x8e554):
            outcome=addr==BASE+0x8e55c
            uc.emu_stop()
    def read(uc,access,addr,size,value,_):
        if not allowed(addr,size,literals+[(HEADER,HEADER+97),(STACK,STACK+PAGE),(OUT,OUT+16)]):
            raise RuntimeError(f'unexpected read {addr:#x}')
    def write(uc,access,addr,size,value,_):
        if not allowed(addr,size,[(STACK,STACK+PAGE),(OUT,OUT+16)]):
            raise RuntimeError(f'unexpected write {addr:#x}')
    def invalid(uc,access,addr,size,value,_):
        raise RuntimeError(f'unexpected access {addr:#x} type={access}')
    def interrupt(uc,num,_):raise RuntimeError(f'unexpected interrupt {num}')
    cpu.hook_add(UC_HOOK_CODE,code);cpu.hook_add(UC_HOOK_MEM_READ,read);cpu.hook_add(UC_HOOK_MEM_WRITE,write);cpu.hook_add(UC_HOOK_MEM_INVALID,invalid);cpu.hook_add(UC_HOOK_INTR,interrupt)
    cpu.reg_write(UC_ARM_REG_R4,HEADER+candidate[:96].index(b'F698C'))
    cpu.reg_write(UC_ARM_REG_R6,OUT);cpu.reg_write(UC_ARM_REG_SP,STACK+PAGE-16)
    cpu.emu_start(BASE+0x8e514,BASE+0x8e560,timeout=500_000,count=LIMIT)
    assert outcome is True
    parsed=bytes(cpu.mem_read(OUT,16)).split(b'\0',1)[0].decode('ascii')
    assert parsed==('1.60' if candidate_ver=='1.6' else '1.90')
    assert cpu.reg_read(UC_ARM_REG_R0)==4
    return parsed,steps
if __name__=='__main__':
    for candidate in ('1.6','1.9'):
        print(f'PASS v1.9 parser, candidate {candidate}: extracted {run(candidate)}; version display length accepted only')
    print('No actual update permission, payload checks or flash code executed.')
