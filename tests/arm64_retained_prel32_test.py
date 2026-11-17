"""Retained PREL32 lookup fields must survive independent data relayout."""
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import unittest
import gtirb
from elftools.elf.elffile import ELFFile

SOURCE = r'''
.text
.global _start
.type _start,%function
_start:
 adrp x0,reltable.test
 add x0,x0,:lo12:reltable.test
 bl mixed_lookup
 mov x0,#0
 mov x8,#93
 svc #0
.size _start,.-_start
.type mixed_lookup,%function
mixed_lookup:
 mov w0,#0
 adr x1,reltable.mixed
 ldrsw x2,[x1,w0,uxtw #2]
 add x1,x1,x2
 br x1
mixed_case: ret
.size mixed_lookup,.-mixed_lookup
.section .targets.back,"a",%progbits
.global backward
backward: .asciz "Backward"
.section .targets.front,"a",%progbits
.global forward
forward: .asciz "Forward"
.section .rodata,"a",%progbits
.p2align 2
.type reltable.test,%object
reltable.test:
 .word backward-reltable.test
 .word .Lsection_target-reltable.test
 .word forward-reltable.test
.size reltable.test,.-reltable.test
.type reltable.mixed,%object
reltable.mixed:
 .word mixed_case-reltable.mixed
 .word backward-reltable.mixed
 .word forward-reltable.mixed
.size reltable.mixed,.-reltable.mixed
.type reltable.control,%object
reltable.control:
 .word control_string-reltable.control
.size reltable.control,.-reltable.control
control_string: .asciz "raw control"
.section .rodata.str1.1,"aMS",%progbits,1
.Lsection_target: .asciz "SectionTarget"
.section .note.GNU-stack,"",%progbits
'''

def run(args):
    p = subprocess.run(list(map(str,args)), capture_output=True, text=True, timeout=90)
    if p.returncode: raise AssertionError(str(args)+'\n'+p.stderr)
    return p

def read_table(path, name):
    with open(path,'rb') as f:
        elf=ELFFile(f)
        sym=next(s for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name==name)
        base=sym['st_value']
        segments=[(s['p_vaddr'],s.data()) for s in elf.iter_segments() if s['p_type']=='PT_LOAD']
        def read(a,n):
            return next(b[a-v:a-v+n] for v,b in segments if v<=a and a+n<=v+len(b))
        return [read(base+v,8) for v in struct.unpack('<iii',read(base,12))]

class RetainedArmPrel32Test(unittest.TestCase):
    def lift(self, root, retained=True):
        (root/'input.S').write_text(SOURCE)
        run(['aarch64-linux-gnu-gcc','-nostdlib','-no-pie',*(['-Wl,--emit-relocs'] if retained else []),
             '-Wl,--section-start=.rodata=0x500000','-Wl,--section-start=.targets.back=0x480000',
             '-Wl,--section-start=.targets.front=0x600000',root/'input.S','-o',root/'input'])
        run([os.environ['DDISASM_BINARY'],root/'input','--ir',root/'lift.gtirb','-j','1'])
        return gtirb.IR.load_protobuf(root/'lift.gtirb')

    def fields(self,m,name):
        s=next(m.symbols_named(name));b=s.referent
        return [b.byte_interval.symbolic_expressions.get(b.offset+i*4) for i in range(3)]

    def test_forward_backward_and_section_target_relayout(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);ir=self.lift(root);m=ir.modules[0];fields=self.fields(m,'reltable.test')
            self.assertTrue(all(isinstance(e,gtirb.SymAddrAddr) for e in fields))
            table=next(m.symbols_named('reltable.test')).referent.address
            for e in fields:
                self.assertEqual(e.offset,0)
                self.assertEqual(e.symbol2.referent.address,table)
            # The local string is represented by a section-symbol relocation.
            relocs=run(['readelf','-rW',root/'input']).stdout
            self.assertRegex(relocs,r'R_AARCH64_PREL32\s+[^\n]*\.rodata\s+\+')
            run(['/opt/teapot-frontend/bin/gtirb-pprinter','--ir',root/'lift.gtirb','--asm',root/'out.S','--policy','complete','--shared','no'])
            text=(root/'out.S').read_text();label=fields[1].symbol1.name
            text,n=re.subn(r'^'+re.escape(label)+r':', '.zero 256\n'+label+':',text,count=1,flags=re.M)
            self.assertEqual(n,1,'target label must be independently movable')
            (root/'out.S').write_text(text)
            run(['aarch64-linux-gnu-gcc','-nostdlib','-no-pie','-Wa,--fatal-warnings',
                 '-Wl,--section-start=.rodata=0x700000','-Wl,--section-start=.targets.back=0x490000',
                 '-Wl,--section-start=.targets.front=0x610000',root/'out.S','-o',root/'moved'])
            self.assertEqual(read_table(root/'input','reltable.test'),read_table(root/'moved','reltable.test'))

    def test_unrelocated_control_stays_raw(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);m=self.lift(root).modules[0];s=next(m.symbols_named('reltable.control'));b=s.referent
            self.assertNotIsInstance(b.byte_interval.symbolic_expressions.get(b.offset),gtirb.SymAddrAddr)

    def test_pattern_recovered_and_fallback_entries_mix(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);m=self.lift(root).modules[0]
            fields=self.fields(m,'reltable.mixed')
            self.assertTrue(all(isinstance(e,gtirb.SymAddrAddr) for e in fields))
            self.assertIsInstance(fields[0].symbol1.referent,gtirb.CodeBlock)
            self.assertTrue(all(isinstance(e.symbol1.referent,gtirb.DataBlock) for e in fields[1:]))

    def test_no_retained_relocations_does_not_invent_fallback(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);m=self.lift(root,retained=False).modules[0]
            self.assertFalse(any(isinstance(e,gtirb.SymAddrAddr) for e in self.fields(m,'reltable.test')))

if __name__=='__main__':unittest.main()
