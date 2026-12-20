"""Guessed spill groups must be complete, object-bounded, and digest-scoped."""
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
import gtirb
import riscv_spill_certificate_test as f

class SpillGuessTests(unittest.TestCase):
    def lift(self, change='', optin=True, code=False, wrong_key=False):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            body=f.PRO+f.HI+f.SPILL+'mv a0,sp\ncall helper\n'+change+f.RELOAD+'ld t1,8(sp)\nlo_again: ld t2,%pcrel_lo(.Lhi)(t1)\n'+f.EPI
            source=f.program(f.FAR,body).replace('target: .dword 1','.type target,@object\ntarget: .dword 1\n.size target,8')
            if code: source=source.replace('%pcrel_hi(target)','%pcrel_hi(helper)')
            binary=f.RiscvSpillCertificateTests().build(root,f.FAR,source)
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

    def test_digest_mismatch(self):
        p,_=self.lift(wrong_key=True)
        self.assertNotEqual(p.returncode,0,p.stderr)
        self.assertIn('does not match input',p.stderr)

if __name__=='__main__': unittest.main()
