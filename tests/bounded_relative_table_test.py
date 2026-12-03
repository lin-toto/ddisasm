"""An interior data reference must not cut a proven bounded PC32 switch table."""
from pathlib import Path
import subprocess
import tempfile
import unittest

import gtirb


class BoundedRelativeTableTest(unittest.TestCase):
    def test_interior_reference_preserves_bounded_relative_entries(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root/'switch.S'
            source.write_text('''
                .text
                .globl _start
                .type _start,@function
            _start:
                mov $2,%eax
                cmp $2,%eax
                ja case0
                lea table(%rip),%rdx
                movslq (%rdx,%rax,4),%rax
                add %rdx,%rax
                jmp *%rax
            case0:
                mov $42,%edi
                jmp finish
            case1:
                mov $43,%edi
                jmp finish
            case2:
                xor %edi,%edi
            finish:
                mov $60,%eax
                syscall
                .size _start,.-_start
                .globl interior
                .type interior,@function
            interior:
                lea table+4(%rax),%rdi
                ret
                .size interior,.-interior
                .section .rodata
                .p2align 2
            table:
                .long case0-table
                .long case1-table
                .long case2-table
                .section .note.GNU-stack,"",@progbits
            ''')
            binary, lifted = root/'original', root/'lift.gtirb'
            subprocess.run(['gcc', '-nostdlib', '-no-pie', '-Wl,--emit-relocs',
                            source, '-o', binary], check=True, capture_output=True)
            subprocess.run([binary], check=True, timeout=10)
            result = subprocess.run(['ddisasm', binary, '--ir', lifted, '-j', '1'],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            module = gtirb.IR.load_protobuf(lifted).modules[0]
            table, = module.symbols_named('table')
            interval = table.referent.byte_interval
            for offset in (0, 4, 8):
                expression = interval.symbolic_expressions[table.referent.offset+offset]
                self.assertIsInstance(expression, gtirb.SymAddrAddr)
                self.assertIsInstance(expression.symbol1.referent, gtirb.CodeBlock)
                self.assertEqual(expression.symbol2.referent.address, table.referent.address)
            assembly, relinked = root/'relinked.S', root/'relinked'
            subprocess.run(['gtirb-pprinter', '--ir', lifted, '--asm', assembly,
                            '--policy', 'complete', '--shared', 'no'], check=True, capture_output=True)
            subprocess.run(['gcc', '-nostdlib', '-no-pie', assembly, '-o', relinked],
                            check=True, capture_output=True)
            subprocess.run([relinked], check=True, timeout=10)


if __name__ == '__main__':
    unittest.main(verbosity=2)
