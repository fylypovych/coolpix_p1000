"""Offline stock SCSI opcode selector, not USB controller emulation.
One synthetic opcode byte at function-internal buffer location. No packet
constructed or sent. Stops before the selected operation executes.
"""
from verify_timer import HERE,BASE,RAM_BASE,PAGE,VERSIONS,STACK,hashlib,struct
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_ARM,UC_MODE_LITTLE_ENDIAN,UC_PROT_ALL,UC_PROT_READ,UC_PROT_EXEC,UC_PROT_WRITE,UC_HOOK_CODE,UC_HOOK_MEM_WRITE,UC_HOOK_MEM_INVALID
from unicorn.arm_const import UC_CPU_ARM_926,UC_ARM_REG_R4,UC_ARM_REG_SP,UC_ARM_REG_PC
INPUT=0x71000000
KNOWN=bytes.fromhex('00 03 04 08 0a 12 15 1a 1b 1e 25 28 2a 2e 2f 55 5a a8 aa')
def fixtures(v):
    b=(HERE.parent/f'P1000-{v}-decoded-analysis.bin').read_bytes()
    assert hashlib.sha256(b).hexdigest()==VERSIONS[v]
    ram=(HERE.parent/('root-1.6-ram-data.bin' if v=='1.6' else 'root-ram-data.bin')).read_bytes()
    assert hashlib.sha256(ram).hexdigest()=={'1.6':'640436f466c18ddfa397d64c743c45356976195323e33661e1ffc4872cbb4d0d','1.9':'c6fde28012aba24ff111ab1c9f1a4a16c71cde6e25b43e09f8969b960a0c1d8d'}[v]
    entry=0x3021d8-(0x28 if v=='1.6' else 0)
    veneer=0xcc41c-(12 if v=='1.6' else 0)
    table,=struct.unpack_from('<I',b,entry+8+0x11c-BASE)
    dispatch,=struct.unpack_from('<I',b,entry+0x14+8+0x10c-BASE)
    assert b[table+0x28-BASE:table+0x28-BASE+19]==KNOWN
    helper,=struct.unpack_from('<I',b,veneer+4-BASE)
    return b,ram,entry,veneer,table,dispatch,helper
def run(f,opcode):
    b,ram,entry,veneer,table,dispatch,helper=f
    cpu=Uc(UC_ARCH_ARM,UC_MODE_ARM|UC_MODE_LITTLE_ENDIAN);cpu.ctl_set_cpu_model(UC_CPU_ARM_926)
    ranges=[(entry,entry+0x20),(veneer,veneer+4),(helper,helper+0x60),(RAM_BASE+0x20,RAM_BASE+0x28)]
    literals=[(table,table+0x28+19),(entry+0x124,entry+0x12c),(veneer+4,veneer+8)]
    pages={a&~(PAGE-1) for a,z in ranges+literals}|{(z-1)&~(PAGE-1) for a,z in ranges+literals}
    for p in pages:
        data=ram[p-RAM_BASE:p-RAM_BASE+PAGE] if p>=RAM_BASE else b[p-BASE:p-BASE+PAGE]
        assert len(data)==PAGE
        cpu.mem_map(p,PAGE,UC_PROT_ALL);cpu.mem_write(p,data);cpu.mem_protect(p,PAGE,UC_PROT_READ|UC_PROT_EXEC)
    cpu.mem_map(STACK,PAGE,UC_PROT_READ|UC_PROT_WRITE)
    cpu.mem_map(INPUT,PAGE,UC_PROT_ALL);cpu.mem_write(INPUT+15,bytes([opcode]));cpu.mem_protect(INPUT,PAGE,UC_PROT_READ)
    cpu.reg_write(UC_ARM_REG_R4,INPUT);cpu.reg_write(UC_ARM_REG_SP,STACK+PAGE-16)
    offset=struct.unpack_from('<H',b,table+0x28-4-2*KNOWN.index(opcode)-BASE)[0] if opcode in KNOWN else struct.unpack_from('<H',b,table+0x28-2-BASE)[0]
    expected=dispatch+offset;observed=None
    def code(uc,addr,size,_):
        nonlocal observed
        if addr==expected:observed=addr;uc.emu_stop();return
        if not any(a<=addr and addr+size<=z for a,z in ranges):raise RuntimeError(f'unexpected execute {addr:#x} expected {expected:#x}')
    def write(uc,access,addr,size,value,_):
        if not STACK<=addr<=STACK+PAGE-size:raise RuntimeError(f'unexpected write {addr:#x}')
    def invalid(uc,access,addr,size,value,_):
        print("invalid",hex(addr),"pc",hex(uc.reg_read(UC_ARM_REG_PC)),flush=True);return False
    cpu.hook_add(UC_HOOK_CODE,code);cpu.hook_add(UC_HOOK_MEM_WRITE,write);cpu.hook_add(UC_HOOK_MEM_INVALID,invalid)
    cpu.emu_start(entry,0xdead0000,timeout=500_000,count=1000)
    assert observed==expected,(observed,expected,opcode,hex(cpu.reg_read(UC_ARM_REG_PC)))
    return offset
if __name__=='__main__':
    scans={}
    for v in ['1.6','1.9']:
        f=fixtures(v)
        results={i:run(f,i) for i in [*KNOWN,0xff]}
        scans[v]=results
        print(v,'PASS',len(results),'selectors; unknown uses default branch')
    assert scans['1.6']==scans['1.9']
    print('40 original routing tests passed. No selected handler executed.')
