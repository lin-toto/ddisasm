"""A retained branch and HI/LO pair whose needed symbols exceed LIEF's cap."""
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from elftools.elf.elffile import ELFFile

SOURCE = r'''
.option norvc
.option norelax
.text
.global _start
.type _start,@function
_start:
  li a0,0
  li a7,93
  ecall
.size _start,.-_start
.global worker
.type worker,@function
worker:
branch:
  bltu a4,a5,target
  addi a0,a0,1
  ret
.global target
target:
  lui a4,0x555
  addi a4,a4,1365
hi:
  auipc a5,%pcrel_hi(value)
  .reloc hi,R_RISCV_NONE,4
low:
  addi a5,a5,%pcrel_lo(hi)
  lw a0,0(a5)
  ret
.size worker,.-worker
.global unused_tail
.type unused_tail,@function
unused_tail:
  ret
.size unused_tail,.-unused_tail
.type leaf,@function
leaf:
  li a0,7
  ret
.size leaf,.-leaf
.data
.global value
.type value,@object
value: .word 7
.size value,.-value
leaf_pointer: .quad .text + (leaf - _start)
'''


def move_symbols_past_cap(binary):
    with binary.open('rb') as stream:
        elf=ELFFile(stream);sym=elf.get_section_by_name('.symtab')
        symbols=list(sym.iter_symbols());offset=sym['sh_offset'];width=sym['sh_entsize']
        sections=list(elf.iter_sections());sym_index=next(i for i,s in enumerate(sections) if s.name=='.symtab')
        header=elf['e_shoff']+sym_index*elf['e_shentsize']
        relocations=[(s['sh_offset'],s['sh_size'],s['sh_entsize']) for s in sections
                     if s['sh_type']=='SHT_RELA' and s['sh_link']==sym_index]
    data=bytearray(binary.read_bytes());entries=[data[offset+i*width:offset+(i+1)*width] for i in range(len(symbols))]
    late_local=[i for i,s in enumerate(symbols) if s.name=='leaf']
    late=late_local+[i for i,s in enumerate(symbols) if s['st_info']['bind']!='STB_LOCAL']
    early=[i for i in range(len(symbols)) if i not in late]
    first_late=1_000_001
    mapping={old:new for new,old in enumerate(early)}
    mapping.update({old:first_late+i for i,old in enumerate(late)})
    for begin,size,stride in relocations:
        for at in range(begin,begin+size,stride):
            info=struct.unpack_from('<Q',data,at+8)[0]
            struct.pack_into('<Q',data,at+8,(mapping[info>>32]<<32)|(info&0xffffffff))
    new_offset=(len(data)+7)&~7;data.extend(bytes(new_offset-len(data)))
    for i in early:data.extend(entries[i])
    data.extend(bytes((first_late-len(early))*width))
    for i in late:data.extend(entries[i])
    struct.pack_into('<Q',data,header+24,new_offset)
    struct.pack_into('<Q',data,header+32,(first_late+len(late))*width)
    # Prefix, padding and late leaf are local; every global follows them.
    first_global=first_late+len(late_local)
    struct.pack_into('<I',data,header+44,first_global)
    binary.write_bytes(data)
    return {s.name:s['st_value'] for s in symbols},mapping[next(i for i,s in enumerate(symbols) if s.name=='unused_tail')]


class SparseSymbolTests(unittest.TestCase):
    def test_late_branch_and_pair_select_code(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);source=root/'input.S';source.write_text(SOURCE)
            binary=root/'input'
            subprocess.run(['riscv64-linux-gnu-gcc','-nostdlib','-static','-no-pie',
                            '-Wl,--emit-relocs,--no-relax',str(source),'-o',str(binary)],
                           check=True,capture_output=True)
            addresses,unused=move_symbols_past_cap(binary)
            facts=root/'facts'
            result=subprocess.run([os.environ.get('DDISASM','ddisasm'),str(binary),'--ir',str(root/'ir'),
                                   '--debug-dir',str(facts),'-j','1'],capture_output=True,text=True)
            self.assertEqual(result.returncode,0,result.stderr)
            def rows(name):
                paths=list(facts.rglob(name+'.csv'))
                if not paths:paths=list(facts.rglob(name+'.facts'))
                self.assertEqual(len(paths),1,name)
                return [line.rstrip('\n').split('\t') for line in paths[0].open()]
            branch,target,hi,low=(hex(addresses[n]) for n in ('branch','target','hi','low'))
            self.assertIn([branch,target],rows('riscv_retained_decoded_transfer'))
            self.assertTrue(any(r[0]==target and r[1]=='code' and
                                r[3]=='retained decoded RISC-V transfer' for r in rows('known_block')))
            self.assertTrue(any(r[0]==target for r in rows('code_in_block')))
            self.assertNotIn('block intervals have equal weights',result.stderr)
            self.assertIn([hi,low],rows('riscv_retained_split_pair'))
            self.assertNotIn('unresolved RISC-V AUIPC',result.stderr)
            loaded=rows('symbol')
            self.assertFalse(any(r[6]=='.symtab' and int(r[7])==unused for r in loaded))
            self.assertTrue(any(r[0]==hex(addresses['worker']) and r[2]=='FUNC' for r in loaded))
            self.assertTrue(any(r[0]==hex(addresses['leaf']) and r[2]=='FUNC' for r in loaded))


if __name__=='__main__':unittest.main(verbosity=2)
