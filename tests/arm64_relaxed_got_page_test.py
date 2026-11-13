"""Retained GOT relocations on Cortex-A53 erratum ADR page loads."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
import gtirb
from gtirb_capstone.instructions import GtirbInstructionDecoder


@unittest.skipUnless(shutil.which('aarch64-linux-gnu-gcc'), 'AArch64 toolchain required')
class Arm64RelaxedGotPageTest(unittest.TestCase):
    def test_retained_got_page_with_and_without_page_object(self):
        for page_object in (False, True):
            with self.subTest(page_object=page_object), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root/'input.S').write_text('''
.text
.globl got_read
.type got_read,%function
got_read:
 adrp x0,:got:__stack_chk_guard
 ldr x0,[x0,:got_lo12:__stack_chk_guard]
 ldr x0,[x0]
 ret
.size got_read,.-got_read
.data
.globl page_object
.type page_object,%object
page_object: .xword 0
.size page_object,8
.section .note.GNU-stack,"",%progbits
''')
                subprocess.run(['aarch64-linux-gnu-gcc','-nostdlib','-shared',
                    '-Wl,--emit-relocs,--fix-cortex-a53-843419,--build-id=none',
                    '-Wl,-Ttext=0x400ff8', '-Wl,--section-start=.got=0x480800',
                    '-Wl,-Tdata='+('0x480000' if page_object else '0x490000'),
                    root/'input.S','-o',root/'original'],check=True,capture_output=True)
                # Verify that this really exercises ld's ADR substitution.
                dump=subprocess.check_output(['aarch64-linux-gnu-objdump','-d',root/'original'],text=True)
                self.assertRegex(dump, r'\badr\s+x0,')
                subprocess.run(['ddisasm',root/'original','--ir',root/'lift.gtirb','-j','1'],
                               check=True,capture_output=True,timeout=30)
                module=gtirb.IR.load_protobuf(root/'lift.gtirb').modules[0]
                block=next(module.symbols_named('got_read')).referent
                instructions=list(GtirbInstructionDecoder(module.isa).get_instructions(block))
                self.assertEqual(instructions[0].mnemonic,'adrp')
                for index,attrs in [(0, {'GOT'}),(1, {'GOT','LO12'})]:
                    expr=block.byte_interval.symbolic_expressions[block.offset+4*index]
                    self.assertIsInstance(expr,gtirb.SymAddrConst)
                    self.assertEqual({a.name for a in expr.attributes},attrs)
                subprocess.run(['gtirb-pprinter','--ir',root/'lift.gtirb','--asm',root/'printed.S'],
                               check=True,capture_output=True)
                subprocess.run(['aarch64-linux-gnu-gcc','-nostdlib','-shared',root/'printed.S',
                                '-o',root/'relinked.so'],check=True,capture_output=True)


if __name__ == '__main__':
    unittest.main()
