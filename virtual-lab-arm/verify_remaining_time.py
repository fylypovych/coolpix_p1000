"""Offline diagnostic of stock remaining-time arithmetic. No device I/O, no
firmware edits; synthesized RAM state only. Scope: local stock ARM instructions,
not physical recording, thermal control, or file-size control."""
from verify_timer import HERE,BASE,PAGE, VERSIONS, hashlib, struct
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_MODE_LITTLE_ENDIAN, UC_PROT_ALL, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from unicorn.arm_const import UC_CPU_ARM_926, UC_ARM_REG_R0, UC_ARM_REG_R1
COUNTER=0xc1c01b94

def run(version,task,initial,stock_limit=1740):
    b=(HERE.parent/f'P1000-{version}-decoded-analysis.bin').read_bytes()
    assert hashlib.sha256(b).hexdigest()==VERSIONS[version]
    starts={'decrement':0x4a29c,'clamp':0x4d308 if version=='1.9' else 0x4d30c,'recompute':0x4aeb8 if version=='1.9' else 0x4aebc}
    start=starts[task]
    sz=20 if task=='recompute' else 16
    def literal(off):
        x=struct.unpack_from('<I',b,off)[0]
        p=off+8+(x&0xfff)*(1 if x&(1<<23) else -1)
        return p,struct.unpack_from('<I',b,p)[0]
    p,target=literal(start)
    assert target==COUNTER
    pool=[p]
    extra=None
    if task=='recompute':
        p,extra=literal(start+8)
        pool.append(p)
    u=Uc(UC_ARCH_ARM,UC_MODE_ARM|UC_MODE_LITTLE_ENDIAN)
    u.ctl_set_cpu_model(UC_CPU_ARM_926)
    for page in {((BASE+o)//PAGE)*PAGE for o in [start,start+sz,*pool]}:
        u.mem_map(page,PAGE,UC_PROT_ALL)
        data=b[page-BASE:page-BASE+PAGE]
        assert len(data)==PAGE
        u.mem_write(page,data);u.mem_protect(page,PAGE,UC_PROT_READ|UC_PROT_EXEC)
    allowed_write={COUNTER}
    if extra: allowed_write.add(extra+4)
    for page in {x&~(PAGE-1) for x in allowed_write}: u.mem_map(page,PAGE,UC_PROT_READ|UC_PROT_WRITE)
    u.mem_write(COUNTER,struct.pack('<I',initial))
    if task=='clamp': u.reg_write(UC_ARM_REG_R0,stock_limit)
    elif task=='recompute':
        u.reg_write(UC_ARM_REG_R0,stock_limit);u.reg_write(UC_ARM_REG_R1,initial)
        # initial is elapsed here, not prior counter contents.
    steps=0
    def insn(uc,addr,size,_):
        nonlocal steps
        if not BASE+start<=addr<BASE+start+sz: raise RuntimeError('unexpected instruction')
        steps+=1
    def write(uc,access,addr,size,value,_):
        if size!=4 or addr not in allowed_write: raise RuntimeError('unexpected write')
    u.hook_add(UC_HOOK_CODE,insn);u.hook_add(UC_HOOK_MEM_WRITE,write)
    u.emu_start(BASE+start,BASE+start+sz,timeout=500_000,count=10)
    value=struct.unpack('<I',u.mem_read(COUNTER,4))[0]
    want=max(0,initial-1) if task=='decrement' else min(initial,stock_limit) if task=='clamp' else stock_limit-initial
    assert value==want,(version,task,value,want)
    if extra:
        assert struct.unpack('<I',u.mem_read(extra+4,4))[0]==stock_limit
    print(version,task,initial,'->',value,'steps',steps)

if __name__=='__main__':
    for v in VERSIONS:
        for x in (0,1,1740):run(v,'decrement',x)
        for x in (0,120,1740,1800):run(v,'clamp',x)
        for x in (0,120,1740):run(v,'recompute',x)
    print('20 stock arithmetic tests passed; not hardware or safety-guard validation.')
