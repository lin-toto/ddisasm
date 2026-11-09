"""Retained evidence must match instruction bytes, anchors, and symbol identity."""
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from elftools.elf.elffile import ELFFile

SOURCE = '''
.option norvc
.option norelax
.text
.global _start
.type _start,@function
_start:
branch:
  beq a0,zero,target
  li a0,1
  j done
target:
anchor:
  auipc a5,%pcrel_hi(value)
low:
  addi a5,a5,%pcrel_lo(anchor)
  lw a0,0(a5)
done:
  li a7,93
  ecall
.size _start,.-_start
.data
value: .word 0
'''


class RetainedEvidenceTests(unittest.TestCase):
    def check(self, mode):
        with tempfile.TemporaryDirectory() as directory:
            p=Path(directory); source=p/'input.S';source.write_text(SOURCE)
            binary=p/'input'
            flags=[] if mode=='absent' else ['-Wl,--emit-relocs']
            subprocess.run(['riscv64-linux-gnu-gcc','-nostdlib','-static','-no-pie',
                            '-Wl,--no-relax',*flags,str(source),'-o',str(binary)],
                           check=True,capture_output=True)
            if mode in ('wrong-high','wrong-anchor','wrong-branch'):
                with binary.open('rb') as f:
                    elf=ELFFile(f);section=elf.get_section_by_name('.rela.text')
                    target_type={'wrong-high':23,'wrong-anchor':24,'wrong-branch':16}[mode]
                    offsets=[section['sh_offset']+i*section['sh_entsize']+16
                             for i,r in enumerate(section.iter_relocations())
                             if r['r_info_type']==target_type]
                self.assertTrue(offsets)
                with binary.open('r+b') as f:
                    f.seek(offsets[0]);value=struct.unpack('<q',f.read(8))[0]
                    f.seek(offsets[0]);f.write(struct.pack('<q',value+4))
            facts=p/'facts'
            result=subprocess.run(['ddisasm',str(binary),'--ir',str(p/'ir.gtirb'),
                                   '--debug-dir',str(facts),'-j','1'],text=True,capture_output=True)
            self.assertEqual(result.returncode,0,result.stderr)
            def rows(name):
                paths=list(facts.rglob(name+'.csv'))
                self.assertEqual(len(paths),1,(name,result.stderr))
                return paths[0].read_text().strip().splitlines()
            pairs=rows('riscv_retained_split_pair')
            transfers=rows('riscv_retained_decoded_transfer')
            if mode in ('valid','wrong-branch'):
                self.assertEqual(len(pairs),1)
            else:
                self.assertEqual(pairs,[])
            if mode=='absent': self.assertEqual(transfers,[])
            elif mode=='wrong-branch':
                # The unconditional jump remains valid; the tampered branch does not.
                self.assertEqual(len(transfers),1)
            else: self.assertEqual(len(transfers),2)

    def test_valid(self): self.check('valid')
    def test_absent(self): self.check('absent')
    def test_wrong_high(self): self.check('wrong-high')
    def test_wrong_anchor(self): self.check('wrong-anchor')
    def test_wrong_branch(self): self.check('wrong-branch')

if __name__=='__main__': unittest.main(verbosity=2)
