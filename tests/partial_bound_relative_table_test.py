"""A bound on one incoming switch path must not truncate retained PC32 fields."""
from pathlib import Path
import subprocess
import tempfile
import unittest
import gtirb
from gtirb_functions import Function
from gtirb_rewriting import Patch, RewritingContext, patch_constraints

class PartialBoundTableTest(unittest.TestCase):
    def test_retained_entries_survive_code_growth(self):
        source=Path(__file__).resolve().parents[1]/'examples/asm_examples/ex_partial_bound_relative_table/input.S'
        with tempfile.TemporaryDirectory() as temp:
            r=Path(temp)
            subprocess.run(['gcc','-nostdlib','-no-pie','-Wl,--emit-relocs',str(source),'-o',str(r/'input')],check=True,capture_output=True)
            subprocess.run([str(r/'input')],check=True)
            subprocess.run(['ddisasm',str(r/'input'),'--ir',str(r/'lift.gtirb'),'-j','1'],check=True,capture_output=True)
            ir=gtirb.IR.load_protobuf(r/'lift.gtirb');m=ir.modules[0];ro=next(s for s in m.sections if s.name=='.rodata');bi=next(iter(ro.byte_intervals))
            self.assertEqual([type(bi.symbolic_expressions[i]).__name__ for i in range(0,32,4)],['SymAddrAddr']*8)
            context=RewritingContext(m,Function.build_functions(m))
            @patch_constraints()
            def grow(ctx):return 'nop\nnop\nnop'
            for block in list(m.code_blocks):
                context.insert_at(block,0,Patch.from_function(grow))
            context.apply();ir.save_protobuf(r/'moved.gtirb')
            subprocess.run(['gtirb-pprinter','--ir',str(r/'moved.gtirb'),'--asm',str(r/'out.S'),'--policy','complete','--shared','no','--skip-section','.interp','.dynamic'],check=True,capture_output=True)
            subprocess.run(['gcc','-nostdlib','-no-pie',str(r/'out.S'),'-Wl,--section-start=.text=0x600000','-Wl,--section-start=.rodata=0x800000','-o',str(r/'out')],check=True,capture_output=True)
            subprocess.run([str(r/'out')],check=True,timeout=10)

if __name__=='__main__':unittest.main()
