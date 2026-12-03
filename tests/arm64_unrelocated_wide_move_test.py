"""Unrelocated MOVZ/MOVK integers must survive a change in data layout."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import gtirb


@unittest.skipUnless(shutil.which('aarch64-linux-gnu-gcc') and shutil.which('qemu-aarch64'),
                     'AArch64 compiler and QEMU required')
class Arm64UnrelocatedWideMoveTest(unittest.TestCase):
    def test_integer_collision_and_pointer_controls(self):
        for register in ('w0', 'x0'):
            with self.subTest(register=register), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                source = root/'literal.S'
                source.write_text(f'''
                    .text
                    .globl _start
                    .type _start,%function
                _start:
                    mov x2, #0x50
                    lsl x2, x2, #16
                numeric_low:
                    movz {register}, #0
                numeric_high:
                    movk {register}, #0x50, lsl #16
                    cmp x0, x2
                    b.ne fail
                pointer_low:
                    movz x3, #:abs_g0_nc:data
                pointer_high:
                    movk x3, #:abs_g1_nc:data
                pointer_page:
                    adrp x4, data
                    add x4, x4, :lo12:data
                    cmp x3, x4
                    b.ne fail
                    mov x0, #0
                    b finish
                fail:
                    mov x0, #42
                finish:
                    mov x8, #93
                    svc #0
                    .size _start,.-_start
                    .section .rodata
                    .balign 8
                    .globl data
                    .type data,%object
                data:
                    .quad 0
                    .size data,.-data
                    .section .note.GNU-stack,"",%progbits
                ''')
                compiler = ['aarch64-linux-gnu-gcc', '-nostdlib', '-static', '-no-pie']
                binary, lifted = root/'original', root/'lift.gtirb'
                original = compiler + ['-Wl,--section-start=.rodata=0x500000',
                                       source, '-o', binary]
                subprocess.run(original + ['-Wl,--emit-relocs'], check=True, capture_output=True)
                subprocess.run(['qemu-aarch64', binary], check=True, timeout=10)
                subprocess.run(['ddisasm', binary, '--ir', lifted, '-j', '1'],
                               check=True, capture_output=True)
                module = gtirb.IR.load_protobuf(lifted).modules[0]

                def expression(label):
                    block = next(module.symbols_named(label)).referent
                    return block.byte_interval.symbolic_expressions.get(block.offset)

                assembly, relinked = root/'relinked.S', root/'relinked'
                subprocess.run(['gtirb-pprinter', '--ir', lifted, '--asm', assembly,
                                '--policy', 'complete', '--shared', 'no'], check=True, capture_output=True)
                subprocess.run(compiler + [assembly, '-o', relinked], check=True, capture_output=True)
                # The ordinary relink moves .rodata away from 0x500000.
                subprocess.run(['qemu-aarch64', relinked], check=True, timeout=10)
                for label in ('numeric_low', 'numeric_high'):
                    self.assertIsNone(expression(label), label)
                for label in ('pointer_low', 'pointer_high', 'pointer_page'):
                    self.assertIsInstance(expression(label), gtirb.SymAddrConst, label)
                # Without retained relocations, keep existing pointer inference.
                subprocess.run(original, check=True, capture_output=True)
                subprocess.run(['ddisasm', binary, '--ir', lifted, '-j', '1'],
                               check=True, capture_output=True)
                module = gtirb.IR.load_protobuf(lifted).modules[0]
                for label in ('pointer_low', 'pointer_high'):
                    self.assertIsInstance(expression(label), gtirb.SymAddrConst, label)


if __name__ == '__main__':
    unittest.main(verbosity=2)
