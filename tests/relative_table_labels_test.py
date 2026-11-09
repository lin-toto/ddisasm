"""Retained PC32 switch entries must not label their raw S+A value."""
from pathlib import Path
import subprocess
import tempfile
import unittest

import gtirb


class RelativeTableLabelsTest(unittest.TestCase):
    def test_table_entry_offset_does_not_create_integral_symbol(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'switch.S'
            source.write_text('''
                .text
                .globl _start
                .type _start,@function
            _start:
                mov $1,%eax
                lea table(%rip),%rdx
                movslq (%rdx,%rax,4),%rax
                add %rdx,%rax
                jmp *%rax
            case0:
                mov $0,%edi
                jmp finish
            case1:
                mov $0,%edi
                jmp finish
            case2:
                mov $0,%edi
                jmp finish
            finish:
                mov $60,%eax
                syscall
                .size _start,.-_start
                .section .rodata
                .align 4
            table:
                .long case0-table
                .long case1-table
                .long case2-table
                .section .note.GNU-stack,"",@progbits
            ''')
            binary = root / 'switch'
            subprocess.run(['gcc', '-nostdlib', '-no-pie', '-Wl,--emit-relocs',
                            str(source), '-o', str(binary)], check=True, capture_output=True)
            subprocess.run([str(binary)], check=True, timeout=10)
            ir_path = root / 'switch.gtirb'
            result = subprocess.run(['ddisasm', str(binary), '--ir', str(ir_path), '-j', '1'],
                                    text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn('Found integral symbol pointing into existing block', result.stderr)
            module = gtirb.IR.load_protobuf(ir_path).modules[0]
            for symbol in module.symbols:
                if symbol.value is not None:
                    self.assertFalse(any(b.address < symbol.value < b.address + b.size
                                         for b in module.code_blocks), symbol.name)


if __name__ == '__main__':
    unittest.main(verbosity=2)
