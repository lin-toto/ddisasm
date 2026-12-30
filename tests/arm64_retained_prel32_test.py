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
 mov x0,#0
 mov x8,#93
 svc #0
.size _start,.-_start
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
.type reltable.control,%object
reltable.control:
 .word control_string-reltable.control
.size reltable.control,.-reltable.control
control_string: .asciz "raw control"
.section .rodata.extra,"a",%progbits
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
    def lift(self, root, retained=True, source=SOURCE):
        (root/'input.S').write_text(source)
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

    def test_anonymous_section_first_entry_and_relayout(self):
        source = SOURCE.replace('reltable.test', 'anonymous_table')
        source = source.replace('.type anonymous_table,%object', '.global anonymous_table')
        source = source.replace('.size anonymous_table,.-anonymous_table', '')
        source = source.replace(' .word backward-anonymous_table\n .word .Lsection_target-anonymous_table',
                                ' .word .Lsection_target-anonymous_table\n .word backward-anonymous_table')
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);ir=self.lift(root,source=source);m=ir.modules[0]
            with (root/'input').open('rb') as f:
                elf=ELFFile(f)
                symbol=next(s for s in elf.get_section_by_name('.symtab').iter_symbols()
                            if s.name=='anonymous_table')
                self.assertNotEqual(symbol['st_info']['type'],'STT_OBJECT')
            fields=self.fields(m,'anonymous_table')
            self.assertTrue(all(isinstance(e,gtirb.SymAddrAddr) for e in fields))
            base=next(m.symbols_named('anonymous_table')).referent.address
            for e in fields:
                self.assertEqual(e.scale,1);self.assertEqual(e.offset,0)
                self.assertEqual(e.symbol2.referent.address,base)
            run(['/opt/teapot-frontend/bin/gtirb-pprinter','--ir',root/'lift.gtirb',
                 '--asm',root/'out.S','--policy','complete','--shared','no'])
            text=(root/'out.S').read_text();label=fields[0].symbol1.name
            text,n=re.subn(r'^'+re.escape(label)+r':','.zero 256\n'+label+':',text,count=1,flags=re.M)
            self.assertEqual(n,1);(root/'out.S').write_text(text)
            run(['aarch64-linux-gnu-gcc','-nostdlib','-no-pie','-Wa,--fatal-warnings',
                 '-Wl,--section-start=.rodata=0x700000','-Wl,--section-start=.targets.back=0x490000',
                 '-Wl,--section-start=.targets.front=0x610000',root/'out.S','-o',root/'moved'])
            self.assertEqual(read_table(root/'input','anonymous_table'),
                             read_table(root/'moved','anonymous_table'))

    def section_table(self):
        """All fields name sections, and the load and the addition have other instructions between them."""
        source = SOURCE.replace('reltable.test', 'section_table').replace('.type section_table,%object', '.global section_table')
        source = source.replace('.size section_table,.-section_table', '')
        for name in ('backward', 'forward'):
            source = source.replace(f' .word {name}-', f' .word .L{name}-').replace(f'\n{name}:', f'\n.L{name}:\n{name}:')
        return source.replace(' mov x0,#0\n', """ mov x20,x0
 mov w8,#1
 mov w0,#24
 ldrsw x21,[x20,w8,uxtw #2]
 bl other
 add x1,x20,x21
 mov x0,#0
""", 1).replace('.size _start,.-_start', '.size _start,.-_start\n.type other,%function\nother: ret\n.size other,.-other')

    def test_table_of_section_targets_and_relayout(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);m=self.lift(root,source=self.section_table()).modules[0]
            named=[line for line in run(['readelf','-rW',root/'input']).stdout.splitlines() if 'R_AARCH64_PREL32' in line and 'control' not in line]
            self.assertTrue(all(re.search(r' \.(targets|rodata)\S* \+', line) for line in named[:3]),named)
            fields=self.fields(m,'section_table');base=next(m.symbols_named('section_table')).referent.address
            for e in fields:
                self.assertIsInstance(e,gtirb.SymAddrAddr)
                self.assertEqual((e.scale,e.offset,e.symbol2.referent.address),(1,0,base))
            run(['/opt/teapot-frontend/bin/gtirb-pprinter','--ir',root/'lift.gtirb',
                 '--asm',root/'out.S','--policy','complete','--shared','no'])
            run(['aarch64-linux-gnu-gcc','-nostdlib','-no-pie','-Wa,--fatal-warnings',
                 '-Wl,--section-start=.rodata=0x700000','-Wl,--section-start=.targets.back=0x490000',
                 '-Wl,--section-start=.targets.front=0x610000',root/'out.S','-o',root/'moved'])
            self.assertEqual(read_table(root/'input','section_table'),read_table(root/'moved','section_table'))

    def test_table_with_two_named_places_stays_raw(self):
        source=self.section_table().replace(' mov w8,#1\n',' mov w8,#1\n adrp x3,section_table+4\n add x3,x3,:lo12:section_table+4\n')
        with tempfile.TemporaryDirectory() as d:
            fields=self.fields(self.lift(Path(d),source=source).modules[0],'section_table')
            self.assertFalse(any(isinstance(e,gtirb.SymAddrAddr) for e in fields))

    def test_unproved_section_target_stays_raw(self):
        source=SOURCE.replace('control_string: .asciz "raw control"',
            'control_string: .asciz "raw control"\n.global unknown_table\nunknown_table: .word .Lsection_target-unknown_table')
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);m=self.lift(root,source=source).modules[0]
            s=next(m.symbols_named('unknown_table'));b=s.referent
            self.assertNotIsInstance(b.byte_interval.symbolic_expressions.get(b.offset),gtirb.SymAddrAddr)

    def test_unrelocated_control_stays_raw(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);m=self.lift(root).modules[0];s=next(m.symbols_named('reltable.control'));b=s.referent
            self.assertNotIsInstance(b.byte_interval.symbolic_expressions.get(b.offset),gtirb.SymAddrAddr)

    def test_pattern_recovered_and_fallback_entries_mix(self):
        # Feed one already-recovered field and one fallback field from the same
        # table through the exact production ARM rules. No heuristic timing is
        # needed to establish that !symbol_minus_symbol preserves the first.
        rules=(Path(__file__).parents[1]/'src/datalog/arch/arm64_symbolization.dl').read_text()
        rules=rules[rules.index('.decl arm64_retained_prel32'):]
        rules=rules[:rules.index('relative_table_relocation(EA)')]
        facts = r'''
.type address <: unsigned
.decl binary_format(A:symbol)
.decl binary_type(A:symbol)
.decl relocation(A:address,T:symbol,N:symbol,V:number,I:unsigned,S:symbol,R:symbol)
.decl elf_static_relocation_section(S:symbol)
.decl data_section(S:symbol)
.decl loaded_section(A:address,B:address,S:symbol)
.decl data_segment(A:address,B:address)
.decl symbol(A:address,Z:unsigned,T:symbol,B:symbol,V:symbol,S:unsigned,R:symbol,I:unsigned,N:symbol)
.decl data_word(A:address,Z:unsigned,V:number)
.decl symbol_minus_symbol(A:address,Z:unsigned,B:address,C:address,S:unsigned,O:number)
.decl split_load(A:address,B:address,C:address,T:symbol)
.decl instruction_get_dest_op(A:address,I:unsigned,O:unsigned)
.decl op_regdirect_contains_reg(O:unsigned,R:symbol)
.decl next(A:address,B:address)
.decl instruction_get_operation(A:address,O:symbol)
.decl instruction_get_op(A:address,I:unsigned,O:unsigned)
.decl op_indirect_mapped(O:unsigned,S:symbol,B:symbol,I:symbol,M:number,D:number,Z:unsigned)

binary_format("ELF"). binary_type("EXEC").
elf_static_relocation_section(".rodata"). data_section(".rodata").
loaded_section(4096,8192,".rodata"). data_segment(4096,8192).
symbol(5376,8,"OBJECT","LOCAL","DEFAULT",1,".symtab",1,"reltable.mix").
symbol(4352,8,"OBJECT","LOCAL","DEFAULT",1,".symtab",2,"a").
symbol(4608,8,"OBJECT","LOCAL","DEFAULT",1,".symtab",3,"b").
relocation(5376,"PREL32","a",0,2,".rodata","RELA").
relocation(5380,"PREL32","b",4,3,".rodata","RELA").
data_word(5376,4,-1024). data_word(5380,4,-768).
symbol_minus_symbol(5376,4,5376,4352,1,0).
'''
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);(root/'mix.dl').write_text(facts+rules+'\n.output arm64_prel32_data\n.output symbol_minus_symbol\n')
            run(['/opt/teapot-frontend/bin/souffle','-D',root,root/'mix.dl'])
            rows=(root/'arm64_prel32_data.csv').read_text().splitlines()
            self.assertEqual(rows,['5380\t5376\t4608\t0'])
            self.assertEqual((root/'symbol_minus_symbol.csv').read_text().strip(),
                             '5376\t4\t5376\t4352\t1\t0')

    def test_no_retained_relocations_does_not_invent_fallback(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);m=self.lift(root,retained=False).modules[0]
            self.assertFalse(any(isinstance(e,gtirb.SymAddrAddr) for e in self.fields(m,'reltable.test')))

if __name__=='__main__':unittest.main()
