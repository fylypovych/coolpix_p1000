"""Offline-only original ARM timer microbenchmark. No firmware modifications or device I/O."""
import hashlib
from pathlib import Path
import struct
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / 'deps'))
from unicorn import Uc, UcError, UC_ARCH_ARM, UC_MODE_ARM, UC_MODE_LITTLE_ENDIAN, UC_PROT_ALL, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_HOOK_MEM_INVALID, UC_HOOK_INTR
from unicorn.arm_const import UC_CPU_ARM_926, UC_ARM_REG_R0, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_SP

BASE = 0x000bff00
RAM_BASE = 0xc0f67000
STACK = 0x70000000
STOP = 0x70002000
PAGE = 0x1000
MAX_INSNS = 1024
VERSIONS = {
    '1.6': 'e0b28cf2f472a67da10588e18087bf9b52cd35077aaaffca803f29e67b4eb573',
    '1.9': '84c3837702e70e378c5caaf0db92e07d1c77af922422e9f32043f3a51624fcee',
}

def decompress_lzss(data, expected):
    window = bytearray(4096)
    pos, off = 4096-18, 0
    out = bytearray()
    while len(out) < expected and off < len(data):
        flag = data[off]; off += 1
        for bit in range(8):
            if len(out) >= expected or off >= len(data): break
            if flag & (1 << bit):
                seq = [data[off]]; off += 1
                for x in seq:
                    out.append(x); window[pos] = x; pos = (pos+1)&4095
            else:
                if off+2 > len(data): raise ValueError('truncated LZSS')
                a,b = data[off:off+2]; off+=2
                idx = a | ((b&0xf0)<<4)
                for j in range((b&15)+3):
                    if len(out) >= expected: break
                    x=window[(idx+j)&4095]
                    out.append(x); window[pos] = x; pos=(pos+1)&4095
    assert len(out) == expected
    assert data[off:] in (b'', b'\xff'), 'unexpected packed tail'
    return bytes(out)

def run(version, rate_flag, stub_mode_return):
    firmware_path = HERE.parent / f'P1000-{version}-decoded-analysis.bin'
    original = firmware_path.read_bytes()
    assert hashlib.sha256(original).hexdigest() == VERSIONS[version]
    compressed_len, = struct.unpack_from('<I',original,0x1368)
    unpacked_len, = struct.unpack_from('<I',original,0x1460)
    ram = decompress_lzss(original[0xc2a900:0xc2a900+compressed_len],unpacked_len)
    cpu = Uc(UC_ARCH_ARM, UC_MODE_ARM | UC_MODE_LITTLE_ENDIAN)
    cpu.ctl_set_cpu_model(UC_CPU_ARM_926)
    exec_intervals = [
       (BASE+0x50540, BASE+0x505c4),
       (BASE+0x50624, BASE+0x50644),
       (BASE+0x2b6c, BASE+0x2b74),
       (BASE+0x6b54, BASE+0x6b58),
       (BASE+0x4a014, BASE+0x4a018),
       (0xc0f6f684,0xc0f6f74c),
    ]
    readable_literals = [(BASE+0x50614,BASE+0x50624),(BASE+0x6b58,BASE+0x6b5c)]
    # Only pages containing the real firmware instructions/literals in the microbenchmark.
    for p in sorted({lo & ~(PAGE-1) for lo,hi in exec_intervals}):
        cpu.mem_map(p,PAGE,UC_PROT_ALL)
        data = (ram[p-RAM_BASE:p-RAM_BASE+PAGE] if p >= RAM_BASE else original[p-BASE:p-BASE+PAGE])
        assert len(data)==PAGE
        cpu.mem_write(p,data)
        cpu.mem_protect(p,PAGE,UC_PROT_READ|UC_PROT_EXEC)
    cpu.mem_map(STACK,PAGE,UC_PROT_READ|UC_PROT_WRITE)
    # Sentinel only for emu_stop; no instruction bytes are fabricated.
    cpu.mem_map(STOP,PAGE,UC_PROT_READ|UC_PROT_EXEC)
    steps=0; stub_calls=0; division_calls=0; completed=False
    def in_ranges(addr,size,ranges):
        return any(lo <= addr and addr+size <= hi for lo,hi in ranges)
    def code(uc,addr,size,_):
        nonlocal steps,stub_calls,division_calls,completed
        steps += 1
        if steps>MAX_INSNS: raise RuntimeError('instruction bound exceeded')
        if addr==STOP:
            completed=True; uc.emu_stop(); return
        if not in_ranges(addr,size,exec_intervals):
            raise RuntimeError(f'unexpected execute {addr:#x}')
        if addr==BASE+0x4a014:
            stub_calls+=1
            uc.reg_write(UC_ARM_REG_R0,stub_mode_return)
            uc.reg_write(UC_ARM_REG_PC,uc.reg_read(UC_ARM_REG_LR))
        elif addr==0xc0f6f684:
            division_calls+=1
    def memory_read(uc,access,addr,size,value,_):
        if not in_ranges(addr,size,[(STACK,STACK+PAGE)]+readable_literals):
            raise RuntimeError(f'unexpected read {addr:#x}, {size}')
    def memory_write(uc,access,addr,size,value,_):
        if not in_ranges(addr,size,[(STACK,STACK+PAGE)]):
            raise RuntimeError(f'unexpected write {addr:#x}, {size}')
    def invalid(uc,access,addr,size,value,_):
        raise RuntimeError(f'unexpected access {addr:#x}, type {access}, size {size}')
    def interrupt(uc,num,_):
        raise RuntimeError(f'unexpected interrupt {num}')
    cpu.hook_add(UC_HOOK_CODE,code)
    cpu.hook_add(UC_HOOK_MEM_READ,memory_read)
    cpu.hook_add(UC_HOOK_MEM_WRITE,memory_write)
    cpu.hook_add(UC_HOOK_MEM_INVALID,invalid)
    cpu.hook_add(UC_HOOK_INTR,interrupt)
    cpu.reg_write(UC_ARM_REG_SP,STACK+PAGE-16)
    cpu.reg_write(UC_ARM_REG_R0,rate_flag)
    cpu.reg_write(UC_ARM_REG_LR,STOP)
    # End address outside mapping, with explicit return sentinel hook and instruction count.
    cpu.emu_start(BASE+0x50540,STOP+PAGE,timeout=500_000,count=MAX_INSNS)
    assert completed and stub_calls==1 and division_calls==3, (completed,stub_calls,division_calls,steps)
    assert cpu.reg_read(UC_ARM_REG_SP)==STACK+PAGE-16
    result=cpu.reg_read(UC_ARM_REG_R0)
    assert result==1740, (version,rate_flag,stub_mode_return,result)
    assert hashlib.sha256(firmware_path.read_bytes()).hexdigest()==VERSIONS[version]
    return result, steps, stub_calls, division_calls

if __name__=='__main__':
    for v in VERSIONS:
        for label,flag,mode in [('NTSC',1,29),('PAL',0,24)]:
            result,steps,stub_calls,division_calls = run(v,flag,mode)
            print(f'PASS {v} {label}: {result} sec; {steps} ARM instructions; {stub_calls} mode stub; {division_calls} original divides.')
    print('All four original-code runs passed. ROM and unpacked code execute/read-only; only private stack writable.')
