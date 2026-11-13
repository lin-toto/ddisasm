"""Retained PC32 data keeps S+A-P even when table analysis misses its use."""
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
    mov (%rsp),%eax
    and $3,%eax
    cmp $3,%rax
    je fail
    lea table(%rip),%rcx
    movslq (%rcx,%rax,4),%rsi
    add %rcx,%rsi
    movzbl (%rsi),%eax
    cmp $66,%eax
    jne fail
    xor %edi,%edi
    jmp finish
fail:
    mov $42,%edi
finish:
    mov $60,%eax
    syscall
.size _start,.-_start
.section .strings,"a",@progbits
prefix0: .asciz "Alpha"
prefix1: .asciz "Beta"
prefix2: .asciz "Zulu"
.section .rodata,"a",@progbits
.p2align 2
table:
    .long prefix0-table
    .long prefix1-table
    .long prefix2-table
.section .note.GNU-stack,"",@progbits
'''


class RetainedPC32DataTest(unittest.TestCase):
    def check(self, walked=False, retained=True, forward=False, named=False,
              addends=False, absolute=False):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = SOURCE
            if named:
                source = source.replace('.section .strings',
                                        '.globl prefix0,prefix1,prefix2\n.section .strings')
            if addends:
                source = source.replace('prefix0-table', 'prefix0+1-table')
                source = source.replace('prefix1-table', 'prefix1+1-table')
                source = source.replace('prefix2-table', 'prefix2-1-table')
                source = source.replace('cmp $66,%eax', 'cmp $101,%eax')
            if absolute:
                source = source.replace('-table', '').replace('    add %rcx,%rsi\n', '')
            if walked:
                source = source.replace('    mov (%rsp),%eax\n    and $3,%eax\n'
                                        '    cmp $3,%rax\n    je fail\n', '')
                source = source.replace('    movslq (%rcx,%rax,4),%rsi',
                                        '    mov %rcx,%rdx\n    add $4,%rdx\n'
                                        '    movslq (%rdx),%rsi')
            (root/'original.S').write_text(source)
            # Moving strings independently exercises both signs of the offset
            # and ensures that an absolute expression cannot accidentally pass.
            strings = 0x600000 if forward else 0x480000
            subprocess.run(['gcc', '-nostdlib', '-no-pie',
                            *(['-Wl,--emit-relocs'] if retained else []),
                            '-Wl,--section-start=.rodata=0x500000',
                            f'-Wl,--section-start=.strings={strings:#x}',
                            root/'original.S', '-o', root/'original'],
                           check=True, capture_output=True)
            subprocess.run([root/'original'], check=True, timeout=10)
            subprocess.run(['ddisasm', root/'original', '--ir', root/'lift.gtirb',
                            '-j', '1'], check=True, capture_output=True, timeout=30)
            ir = gtirb.IR.load_protobuf(root/'lift.gtirb')
            module = ir.modules[0]
            table, = module.symbols_named('table')
            interval = table.referent.byte_interval
            for index in range(3):
                at = table.referent.offset+4*index
                expr = interval.symbolic_expressions.get(at)
                if not retained or absolute:
                    self.assertNotIsInstance(expr, gtirb.SymAddrAddr)
                    continue
                self.assertIsInstance(expr, gtirb.SymAddrAddr)
                self.assertIsInstance(expr.symbol1.referent, gtirb.DataBlock)
                self.assertIsInstance(expr.symbol2.referent, gtirb.DataBlock)
                value = ((expr.symbol1.referent.address-expr.symbol2.referent.address)
                         // expr.scale+expr.offset)
                raw = int.from_bytes(interval.contents[at:at+4], 'little', signed=True)
                self.assertEqual(value, raw)
            if not retained or absolute:
                return
            interval.address = 0x700000
            ir.save_protobuf(root/'moved.gtirb')
            subprocess.run(['gtirb-pprinter', '--ir', root/'moved.gtirb', '--asm',
                            root/'moved.S', '--policy', 'complete', '--shared', 'no'],
                           check=True, capture_output=True)
            subprocess.run(['gcc', '-nostdlib', '-no-pie',
                            '-Wl,--section-start=.rodata=0x700000',
                            '-Wl,--section-start=.strings=0x800000',
                            root/'moved.S', '-o', root/'moved'], check=True, capture_output=True)
            subprocess.run([root/'moved'], check=True, timeout=10)

    def test_masked_index(self):
        self.check()

    def test_forward_masked_index(self):
        self.check(forward=True)

    def test_walked_pointer(self):
        self.check(walked=True)

    def test_named_symbols_with_positive_and_negative_addends(self):
        self.check(named=True, addends=True)

    def test_no_retained_relocations(self):
        self.check(retained=False)

    def test_absolute_relocations_stay_absolute(self):
        self.check(absolute=True)

    def test_executable_rodata_keeps_instruction_relocations(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            # Section names do not determine whether a PC32 field is in an
            # instruction. This LEA still needs its normal PC adjustment.
            source = '''
.text
.globl _start
.type _start,@function
_start:
    call lookup
    movzbl (%rax),%edi
    sub $66,%edi
    mov $60,%eax
    syscall
.size _start,.-_start
.section .rodata,"ax",@progbits
.type lookup,@function
lookup:
    lea text(%rip),%rax
    ret
.size lookup,.-lookup
.section .strings,"a",@progbits
text: .asciz "Beta"
.section .note.GNU-stack,"",@progbits
'''
            (root/'original.S').write_text(source)
            subprocess.run(['gcc', '-nostdlib', '-no-pie', '-Wl,--emit-relocs',
                            root/'original.S', '-o', root/'original'],
                           check=True, capture_output=True)
            subprocess.run([root/'original'], check=True, timeout=10)
            result = subprocess.run(['ddisasm', root/'original', '--ir', root/'lift.gtirb',
                                     '-j', '1'], check=True, capture_output=True, timeout=30)
            self.assertNotIn(b'WARNING', result.stderr)
            module = gtirb.IR.load_protobuf(root/'lift.gtirb').modules[0]
            lookup, = module.symbols_named('lookup')
            block = lookup.referent
            expression = block.byte_interval.symbolic_expressions[block.offset+3]
            self.assertIsInstance(expression, gtirb.SymAddrConst)
            self.assertEqual(expression.offset, 0)
            subprocess.run(['gtirb-pprinter', '--ir', root/'lift.gtirb', '--asm',
                            root/'relinked.S', '--policy', 'complete', '--shared', 'no'],
                           check=True, capture_output=True)
            subprocess.run(['gcc', '-nostdlib', '-no-pie', root/'relinked.S',
                            '-o', root/'relinked'], check=True, capture_output=True)
            subprocess.run([root/'relinked'], check=True, timeout=10)


if __name__ == '__main__':
    unittest.main(verbosity=2)
