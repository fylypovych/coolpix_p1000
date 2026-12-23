"""Stock v1.9 package-header length/sum parsing and real ARM checksum loop.

Entry after file decode and first format classification; candidate originals
loaded into private non-executable RAM. Stop before any programming or
post-check processing. Not the complete updater, no hardware I/O.
"""
from verify_timer import HERE, BASE, RAM_BASE, PAGE, VERSIONS, hashlib, struct
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_MODE_LITTLE_ENDIAN, UC_PROT_ALL, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC, UC_HOOK_CODE, UC_HOOK_MEM_INVALID
from unicorn.arm_const import UC_CPU_ARM_926, UC_ARM_REG_R0, UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R8, UC_ARM_REG_FP, UC_ARM_REG_SP, UC_ARM_REG_PC
CAND=0x50000000
STACK=0x70000000
META=0x71000000
def align(n):return (n+PAGE-1)&~(PAGE-1)
def run(version, corrupt=False):
    orig=(HERE.parent/'P1000-1.9-decoded-analysis.bin').read_bytes()
    cand=bytearray((HERE.parent/f'P1000-{version}-decoded-analysis.bin').read_bytes())
    ram=(HERE.parent/'root-ram-data.bin').read_bytes()
    assert hashlib.sha256(orig).hexdigest()==VERSIONS['1.9']
    assert hashlib.sha256(cand).hexdigest()==VERSIONS[version]
    assert hashlib.sha256(ram).hexdigest()=='c6fde28012aba24ff111ab1c9f1a4a16c71cde6e25b43e09f8969b960a0c1d8d'
    # Negative case changes a single byte in private RAM only.
    if corrupt:cand[0x1100]^=1
    first=cand[0x100];cand[0x100]=0
    cpu=Uc(UC_ARCH_ARM,UC_MODE_ARM|UC_MODE_LITTLE_ENDIAN)
    cpu.ctl_set_cpu_model(UC_CPU_ARM_926)
    rom_floor=BASE&~(PAGE-1)
    cpu.mem_map(rom_floor,align(BASE-rom_floor+len(orig)),UC_PROT_ALL)
    cpu.mem_write(BASE,orig)
    cpu.mem_protect(rom_floor,align(BASE-rom_floor+len(orig)),UC_PROT_READ|UC_PROT_EXEC)
    cpu.mem_map(RAM_BASE,align(len(ram)),UC_PROT_ALL);cpu.mem_write(RAM_BASE,ram)
    cpu.mem_protect(RAM_BASE,align(len(ram)),UC_PROT_READ|UC_PROT_EXEC)
    cpu.mem_map(CAND,align(len(cand)),UC_PROT_READ|UC_PROT_WRITE);cpu.mem_write(CAND,bytes(cand))
    cpu.mem_map(STACK,0x10000,UC_PROT_READ|UC_PROT_WRITE)
    cpu.mem_map(META,PAGE,UC_PROT_READ|UC_PROT_WRITE)
    cpu.mem_map(0xc1d0e000,PAGE,UC_PROT_READ|UC_PROT_WRITE)
    cpu.reg_write(UC_ARM_REG_R8,0xffffffff)
    cpu.reg_write(UC_ARM_REG_FP,0xc1d0ef70)
    frame=STACK+0x8000
    cpu.mem_write(frame+2,bytes([first]))
    cpu.reg_write(UC_ARM_REG_R4,CAND)
    cpu.reg_write(UC_ARM_REG_R0,CAND)
    cpu.reg_write(UC_ARM_REG_R5,META)
    cpu.reg_write(UC_ARM_REG_SP,frame)
    outcome=None
    def mark(uc,addr,size,_):
        nonlocal outcome
        outcome='metadata-passed' if uc.reg_read(UC_ARM_REG_R8)==0 else 'rejected'
        uc.emu_stop()
    for off in (0x8de68,):
        cpu.hook_add(UC_HOOK_CODE,mark,begin=BASE+off,end=BASE+off)
    def invalid(uc,access,addr,size,value,_):
        print('UNMAPPED',hex(addr),'PC',hex(uc.reg_read(UC_ARM_REG_PC)),flush=True);return False
    cpu.hook_add(UC_HOOK_MEM_INVALID,invalid)
    cpu.emu_start(BASE+0x8dcdc,BASE+0x8de6c,timeout=15_000_000,count=100_000_000)
    assert outcome is not None,hex(cpu.reg_read(UC_ARM_REG_PC))
    length,=struct.unpack('<I',bytes(cpu.mem_read(META+4,4)))
    expected='rejected' if corrupt else 'metadata-passed'
    assert outcome==expected,(outcome,expected,length)
    slots=struct.unpack('<14I',bytes(cpu.mem_read(META,56)))
    return outcome,length,slots

if __name__=='__main__':
    for candidate,corrupted in [('1.6',False),('1.9',False),('1.6',True)]:
        print('PASS',candidate,'corrupt' if corrupted else 'original',run(candidate,corrupted),flush=True)
    print('Real ARM parses main FIRM LENGTH/SUM and component descriptors; no write, no actual update, no hardware.')
