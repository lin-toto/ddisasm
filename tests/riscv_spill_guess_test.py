"""Guessed spill groups must be complete, section-bounded, and digest-scoped."""
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
import gtirb
import riscv_spill_certificate_test as f

class SpillGuessTests(unittest.TestCase):
    def lift(self, change='', optin=True, code=False, wrong_key=False, sized=True, addi=False, offset=0, tls=False, return_page=False, setjmp=False, cross_section=False, escape=True, one_past_end=False):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            call='mv a0,sp\ncall helper\n' if escape else f.CALL
            body=f.PRO+f.HI+f.SPILL+call+change+f.RELOAD+'ld t1,8(sp)\nlo_again: ld t2,%pcrel_lo(.Lhi)(t1)\n'+f.EPI
            source=f.program(f.FAR,body).replace('target: .dword 1','.type target,@object\ntarget: .dword 1\n.size target,8')
            if not sized: source=source.replace('.type target,@object\n','').replace('.size target,8','')
            if addi: source=source.replace('ld t2,%pcrel_lo(.Lhi)(t1)', 'addi t2,t1,%pcrel_lo(.Lhi)\nld t2,0(t2)')
            if offset: source=source.replace('%pcrel_hi(target)',f'%pcrel_hi(target+{offset})')
            if tls: source=source.replace('.data\n', '.section .tdata,"awT",@progbits\n')
            if return_page: source=source.replace('li a0,0\nld ra,40(sp)', 'ld a0,8(sp)\nld ra,40(sp)')
            if setjmp: source=source.replace('helper','setjmp')
            if code: source=source.replace('%pcrel_hi(target)','%pcrel_hi(helper)')
            layout=f.FAR
            if cross_section:
                source=source.replace('lo_again: ld t2,%pcrel_lo(.Lhi)(t1)', 'lo_again: ld t2,84(t1)')+'\n.section .sdata,"aw",@progbits\n.zero 8\n'
                layout=layout.replace('  .bss 0x30000', '  .sdata 0x20080 : { *(.sdata) }\n  .bss 0x30000')
            if one_past_end:
                # The review's realistic ADDI anchor: end of .data == .sdata start.
                source=source.replace('%pcrel_hi(target)', '%pcrel_hi(target+128)')
                source=source.replace('lo_first: ld s1,%pcrel_lo(.Lhi)(a0)', 'lo_first: addi s1,a0,%pcrel_lo(.Lhi)')
                source=source.replace('lo_reload: sd s1,%pcrel_lo(.Lhi)(a0)', 'lo_reload: addi t3,a0,%pcrel_lo(.Lhi)')
                source=source.replace('ld t2,0(t2)', 'ld t2,-8(t2)')
                source+='\n.section .sdata,"aw",@progbits\nsd0: .dword 7\n'
                layout=layout.replace('  .bss 0x30000', '  .sdata 0x20080 : { *(.sdata) }\n  .bss 0x30000')
            binary=f.RiscvSpillCertificateTests().build(root,layout,source)
            args=[os.environ.get('DDISASM','ddisasm'),str(binary),'--ir',str(root/'out.gtirb'),'-j','1']
            if optin: args+=['--riscv-spill-guess-sha256','0'*64 if wrong_key else hashlib.sha256(binary.read_bytes()).hexdigest()]
            result=subprocess.run(args,capture_output=True,text=True)
            ir=gtirb.IR.load_protobuf(str(root/'out.gtirb')) if result.returncode==0 else None
            return result,ir

    def test_positive_two_reloads(self):
        p,ir=self.lift()
        self.assertEqual(p.returncode,0,p.stderr)
        self.assertEqual(p.stderr.count('guessed RISC-V spill pairing'),1,p.stderr)
        A=gtirb.SymbolicExpression.Attribute
        exprs=[e for m in ir.modules for b in m.byte_intervals for e in b.symbolic_expressions.values() if A.LO in e.attributes]
        # Three lows: direct use plus two distinct reloads.
        anchors={e.symbol.referent.address for e in exprs if isinstance(e,gtirb.SymAddrConst)}
        self.assertTrue(any(sum(e.symbol.referent.address==a for e in exprs)==3 for a in anchors))

    def test_strict_refuses_positive(self):
        p,_=self.lift(optin=False)
        self.assertNotEqual(p.returncode,0,p.stderr)
        self.assertIn('complete certificate',p.stderr)

    def test_second_store(self):
        p,_=self.lift('beqz s0,1f\nsd s0,8(sp)\n1:\n')
        self.assertNotEqual(p.returncode,0,p.stderr)

    def test_code_target(self):
        p,_=self.lift(code=True)
        self.assertNotEqual(p.returncode,0,p.stderr)

    def test_register_jump(self):
        p,_=self.lift('ld t1,8(sp)\njalr ra,t1,0\n')
        self.assertNotEqual(p.returncode,0,p.stderr)

    def test_lz4_recoloured_slot(self):
        p,_=self.lift('sd s0,8(sp)\nld t5,8(sp)\nsb a3,0(t5)\n')
        self.assertNotEqual(p.returncode,0,p.stderr)
        self.assertIn('candidate reload has another reaching value',p.stderr)

    def test_overlapping_alias_store(self):
        p,_=self.lift('mv t1,sp\nsw zero,12(t1)\n')
        self.assertNotEqual(p.returncode,0,p.stderr)

    def test_untyped_section_target(self):
        p,_=self.lift(sized=False)
        self.assertEqual(p.returncode,0,p.stderr)
        self.assertEqual(p.stderr.count('guessed RISC-V spill pairing'),1)

    def test_addi_low_refuses(self):
        p,_=self.lift(addi=True)
        self.assertNotEqual(p.returncode,0,p.stderr)

    def test_addi_without_object_refuses(self):
        p,_=self.lift(addi=True,sized=False)
        self.assertNotEqual(p.returncode,0,p.stderr)

    def test_section_straddle(self):
        p,_=self.lift(offset=124,sized=False)
        self.assertNotEqual(p.returncode,0,p.stderr)

    def test_section_gap(self):
        p,_=self.lift(offset=4096,sized=False)
        self.assertNotEqual(p.returncode,0,p.stderr)

    def test_tls_target(self):
        p,_=self.lift(tls=True)
        self.assertNotEqual(p.returncode,0,p.stderr)

    def test_page_return_still_refuses(self):
        p,_=self.lift(return_page=True)
        self.assertNotEqual(p.returncode,0,p.stderr)
        self.assertIn('page may be returned',p.stderr)

    def test_setjmp_still_refuses(self):
        p,_=self.lift(setjmp=True)
        self.assertNotEqual(p.returncode,0,p.stderr)
        self.assertIn('setjmp-family',p.stderr)

    def test_mixed_low_value(self):
        p,_=self.lift('ld t3,8(sp)\nbeqz s0,1f\nmv t3,s0\n1: ld t2,%pcrel_lo(.Lhi)(t3)\n')
        self.assertNotEqual(p.returncode,0,p.stderr)
        self.assertIn('low half may see another value',p.stderr)

    def test_different_sections(self):
        p,_=self.lift(cross_section=True)
        self.assertNotEqual(p.returncode,0,p.stderr)
        self.assertIn('low halves complete different sections',p.stderr)

    def test_addi_without_frame_escape_refuses(self):
        p,_=self.lift(addi=True,escape=False)
        self.assertNotEqual(p.returncode,0,p.stderr)

    def test_new_addi_cannot_bypass_section_bounds(self):
        p,_=self.lift(addi=True,escape=False,code=True)
        self.assertNotEqual(p.returncode,0,p.stderr)

    def test_addi_one_past_end_refuses(self):
        p,_=self.lift(addi=True,escape=False,one_past_end=True)
        self.assertNotEqual(p.returncode,0,p.stderr)

    def test_digest_mismatch(self):
        p,_=self.lift(wrong_key=True)
        self.assertNotEqual(p.returncode,0,p.stderr)
        self.assertIn('does not match input',p.stderr)

if __name__=='__main__': unittest.main()
