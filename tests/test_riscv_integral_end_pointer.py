"""A biased array terminator inside the next object must remain relocatable."""
from pathlib import Path
import shutil,subprocess,tempfile,unittest
import gtirb
@unittest.skipUnless(all(shutil.which(t) for t in ['ddisasm','gtirb-pprinter','riscv64-linux-gnu-gcc','qemu-riscv64']),'RV toolchain required')
class RiscvIntegralEndPointerTests(unittest.TestCase):
 def test_array_terminator_inside_following_pointer(self):
  with tempfile.TemporaryDirectory() as td:
   p=Path(td);source=Path(__file__).parent/'data/rv_pair_classes/interior_end.S';flags=['riscv64-linux-gnu-gcc','-nostdlib','-static','-no-pie','-Wl,--no-relax,--build-id=none,-Ttext=0x10000'];original=p/'original';lift=p/'lift.gtirb'
   subprocess.run([*flags,'-Wl,--emit-relocs,--section-start=.data=0x20000',str(source),str(source.with_name('interior_end_duplicate.S')),'-o',str(original)],check=True,capture_output=True)
   subprocess.run(['qemu-riscv64',str(original)],check=True,timeout=5)
   result=subprocess.run(['ddisasm',str(original),'--ir',str(lift),'-j','1','--relocation-complete-data'],check=True,capture_output=True,text=True)
   m=gtirb.IR.load_protobuf(lift).modules[0];block=next(s.referent for s in m.symbols if s.name=='end_hi');bi=block.byte_interval;hi=bi.symbolic_expressions[block.offset]
   self.assertIsInstance(hi,gtirb.SymAddrConst)
   self.assertIsNotNone(hi.symbol.referent,'end pointer must have a movable referent')
   self.assertEqual(hi.symbol.referent.address,0x20000)
   self.assertEqual(hi.offset,468)
   lo=bi.symbolic_expressions[block.offset+4];self.assertEqual(lo.symbol.referent.address,block.address);self.assertEqual(lo.offset,0)
   self.assertIn(gtirb.SymbolicExpression.Attribute.HI,hi.attributes);self.assertIn(gtirb.SymbolicExpression.Attribute.PCREL,hi.attributes);self.assertIn(gtirb.SymbolicExpression.Attribute.LO,lo.attributes)
   self.assertNotIn('integral symbol',result.stderr)
   asm=p/'out.S';rebuilt=p/'rebuilt';subprocess.run(['gtirb-pprinter','--ir',str(lift),'--asm',str(asm),'--policy','complete','--shared','no'],check=True,capture_output=True)
   subprocess.run([*flags,'-Wl,--section-start=.data=0x30000',str(asm),'-o',str(rebuilt)],check=True,capture_output=True)
   subprocess.run(['qemu-riscv64',str(rebuilt)],check=True,timeout=5)
if __name__=='__main__':unittest.main(verbosity=2)
