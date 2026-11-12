"""A named RIP relocation must not invent an absolute table-interior reference."""
from pathlib import Path
import subprocess
import tempfile
import unittest

import gtirb


SOURCE = '''
    .text
    .globl _start
    .type _start,@function
_start:
    mov (%rsp),%rax
    lea table(%rip),%rdx
    movslq (%rdx,%rax,4),%rax
    add %rdx,%rax
    jmp *%rax
case0:
case2:
    mov $42,%edi
    jmp finish
case1:
    xor %edi,%edi
finish:
    mov $60,%eax
    syscall
    .size _start,.-_start
    .section .rodata
table:
    .long case0-table
    .long case1-table
    .long case2-table
    .section .probe,"ax",@progbits
    .globl unrelated
    .type unrelated,@function
unrelated:
    lea named_target(%rip),%rdi
    ret
    .size unrelated,.-unrelated
    .bss
    .globl named_target
    .type named_target,@object
named_target:
    .zero 8
    .size named_target,.-named_target
    .section .note.GNU-stack,"",@progbits
'''


class RipDisplacementTableTest(unittest.TestCase):
    def check_table(self, retained):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root/'original.S').write_text(SOURCE)
            subprocess.run(['as', root/'original.S', '-o', root/'original.o'],
                           check=True, capture_output=True)
            subprocess.run(['ld', *(['--emit-relocs'] if retained else []), '-e', '_start',
                            '--section-start=.text=0x400000', '--section-start=.rodata=0x401000',
                            '--section-start=.probe=0x410000', '--section-start=.bss=0x81100e',
                            root/'original.o', '-o', root/'original'], check=True, capture_output=True)
            subprocess.run([root/'original'], check=True, timeout=10)
            subprocess.run(['ddisasm', root/'original', '--ir', root/'lift.gtirb', '-j', '1'],
                           check=True, capture_output=True)
            ir = gtirb.IR.load_protobuf(root/'lift.gtirb')
            module = ir.modules[0]
            table, = module.symbols_named('table')
            probe, = module.symbols_named('unrelated')
            target, = module.symbols_named('named_target')
            block = probe.referent
            field = block.offset+3
            raw = int.from_bytes(block.byte_interval.contents[field:field+4], 'little')
            self.assertEqual(raw, table.referent.address+7)
            pointer = block.byte_interval.symbolic_expressions[field]
            self.assertIsInstance(pointer, gtirb.SymAddrConst)
            self.assertEqual(pointer.symbol.referent.address+pointer.offset, target.referent.address)
            interval = table.referent.byte_interval
            for offset in (0, 4, 8):
                entry = interval.symbolic_expressions[table.referent.offset+offset]
                self.assertIsInstance(entry, gtirb.SymAddrAddr)
                self.assertIsInstance(entry.symbol1.referent, gtirb.CodeBlock)
                self.assertEqual(entry.symbol2.referent.address, table.referent.address)
            interval.address = 0x500000
            ir.save_protobuf(root/'moved.gtirb')
            subprocess.run(['gtirb-pprinter', '--ir', root/'moved.gtirb', '--asm', root/'moved.S',
                            '--policy', 'complete', '--shared', 'no'], check=True, capture_output=True)
            subprocess.run(['gcc', '-nostdlib', '-no-pie', '-Wl,--section-start=.rodata=0x500000',
                            root/'moved.S', '-o', root/'moved'], check=True, capture_output=True)
            subprocess.run([root/'moved'], check=True, timeout=10)

    def test_named_relocation_does_not_truncate_unbounded_table(self):
        self.check_table(retained=True)

    def test_no_retained_relocation_keeps_relative_inference(self):
        self.check_table(retained=False)


if __name__ == '__main__':
    unittest.main(verbosity=2)
