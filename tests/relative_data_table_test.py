"""Bounded PC32 tables can select data addresses rather than jump targets."""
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
    mov $2,%eax
    cmp $2,%eax
    ja fail
    lea table(%rip),%rdx
    movslq (%rdx,%rax,4),%rdi
    add %rdx,%rdi
    movzbl (%rdi),%eax
    cmp $90,%eax
    jne fail
    xor %edi,%edi
    jmp finish
fail:
    mov $42,%edi
finish:
    mov $60,%eax
    syscall
    .size _start,.-_start
    .section .rodata.str1.1,"aMS",@progbits,1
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


class RelativeDataTableTest(unittest.TestCase):
    def lift(self, root, retained=True, bounded=True, forward=False, object_size=None,
             returned=False, narrow_add=False, large_bound=False):
        source = SOURCE
        if large_bound:
            source = source.replace('cmp $2,%eax', 'cmp $2147483647,%eax')
            source = source.replace('    .long prefix2-table',
                                    '    .long prefix2-table\n    .rept 4093\n'
                                    '    .long prefix2-table\n    .endr')
        if returned:
            source = source.replace('    lea table(%rip),%rdx\n    movslq (%rdx,%rax,4),%rdi\n'
                                    '    add %rdx,%rdi\n    movzbl (%rdi),%eax',
                                    '    call lookup\n    movzbl (%rax),%eax')
            helper = '''
    .type lookup,@function
lookup:
    lea table(%rip),%rdx
    movslq (%rdx,%rax,4),%rax
    add %rdx,%rax
    ret
    .size lookup,.-lookup
'''
            if narrow_add:
                helper = helper.replace('add %rdx,%rax', 'add %edx,%eax')
            source = source.replace('    .section .rodata.str1.1', helper+'    .section .rodata.str1.1')
        if object_size is not None:
            source = source.replace('table:\n',
                                    '.type table,@object\n    .size table,'+str(object_size)+'\ntable:\n')
        if forward:
            start = source.index('    .section .rodata.str1.1')
            middle = source.index('    .section .rodata,"a"')
            end = source.index('    .section .note.GNU-stack')
            source = source[:start]+source[middle:end]+source[start:middle]+source[end:]
        if not bounded:
            source = source.replace('mov $2,%eax\n    cmp $2,%eax\n    ja fail',
                                    'mov (%rsp),%eax').replace('cmp $90,%eax', 'cmp $66,%eax')
        (root/'original.S').write_text(source)
        subprocess.run(['gcc', '-nostdlib', '-no-pie',
                        *(['-Wl,--emit-relocs'] if retained else []), root/'original.S',
                        '-o', root/'original'], check=True, capture_output=True)
        subprocess.run([root/'original'], check=True, timeout=10)
        subprocess.run(['ddisasm', root/'original', '--ir', root/'lift.gtirb', '-j', '1'],
                       check=True, capture_output=True, timeout=30)
        return gtirb.IR.load_protobuf(root/'lift.gtirb')

    def entries(self, module):
        table, = module.symbols_named('table')
        block = table.referent
        return table, [block.byte_interval.symbolic_expressions.get(block.offset+offset)
                       for offset in (0, 4, 8)]

    def test_relative_data_targets_survive_relayout(self):
        self.check_relayout(forward=False)

    def test_forward_relative_data_targets_survive_relayout(self):
        self.check_relayout(forward=True)

    def test_symbol_bounded_data_targets_survive_relayout(self):
        self.check_relayout(forward=False, bounded=False, object_size=12)

    def test_forward_symbol_bounded_data_targets_survive_relayout(self):
        self.check_relayout(forward=True, bounded=False, object_size=12)

    def test_returned_data_targets_survive_relayout(self):
        self.check_relayout(forward=False, bounded=False, object_size=12, returned=True)

    def test_forward_returned_data_targets_survive_relayout(self):
        self.check_relayout(forward=True, bounded=False, object_size=12, returned=True)

    def check_relayout(self, forward, bounded=True, object_size=None, returned=False):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ir = self.lift(root, forward=forward, bounded=bounded, object_size=object_size,
                           returned=returned)
            module = ir.modules[0]
            table, entries = self.entries(module)
            for index, expression in enumerate(entries):
                target, = module.symbols_named('prefix'+str(index))
                self.assertIsInstance(expression, gtirb.SymAddrAddr)
                self.assertEqual(expression.symbol1.referent.address, target.referent.address)
                self.assertEqual(expression.symbol2.referent.address, table.referent.address)
                self.assertEqual(expression.offset, 0)
                self.assertEqual(target.referent.address > table.referent.address, forward)
            table.referent.byte_interval.address = 0x500000
            ir.save_protobuf(root/'moved.gtirb')
            subprocess.run(['gtirb-pprinter', '--ir', root/'moved.gtirb', '--asm', root/'moved.S',
                            '--policy', 'complete', '--shared', 'no'], check=True, capture_output=True)
            subprocess.run(['gcc', '-nostdlib', '-no-pie', '-Wl,--section-start=.rodata=0x500000',
                            root/'moved.S', '-o', root/'moved'], check=True, capture_output=True)
            subprocess.run([root/'moved'], check=True, timeout=10)

    def test_no_retained_relocations_preserves_existing_inference(self):
        with tempfile.TemporaryDirectory() as directory:
            _, entries = self.entries(self.lift(Path(directory), retained=False).modules[0])
            self.assertTrue(all(not isinstance(e, gtirb.SymAddrAddr) for e in entries))

    def check_field_relative(self, table, entries):
        # Without a table proof, retained PC32 still proves S+A-P. Each field
        # must use its own place, rather than claiming the common table base.
        for index, expression in enumerate(entries):
            self.assertIsInstance(expression, gtirb.SymAddrAddr)
            self.assertEqual(expression.symbol2.referent.address,
                             table.referent.address+4*index)

    def test_unbounded_access_preserves_retained_pc32(self):
        with tempfile.TemporaryDirectory() as directory:
            table, entries = self.entries(self.lift(Path(directory), bounded=False).modules[0])
            self.check_field_relative(table, entries)

    def test_symbol_bound_does_not_extend_to_following_word(self):
        with tempfile.TemporaryDirectory() as directory:
            table, entries = self.entries(self.lift(Path(directory), bounded=False, object_size=8).modules[0])
            self.assertTrue(all(isinstance(e, gtirb.SymAddrAddr) for e in entries[:2]))
            self.assertTrue(all(e.symbol2.referent.address == table.referent.address
                                for e in entries[:2]))
            self.assertIsInstance(entries[2], gtirb.SymAddrAddr)
            self.assertEqual(entries[2].symbol2.referent.address, table.referent.address+8)

    def test_symbol_bound_requires_retained_relocations(self):
        with tempfile.TemporaryDirectory() as directory:
            _, entries = self.entries(self.lift(Path(directory), bounded=False,
                                               object_size=12, retained=False).modules[0])
            self.assertTrue(all(not isinstance(e, gtirb.SymAddrAddr) for e in entries))

    def test_narrow_add_does_not_prove_a_common_table_base(self):
        with tempfile.TemporaryDirectory() as directory:
            table, entries = self.entries(self.lift(Path(directory), bounded=False,
                object_size=12, returned=True, narrow_add=True).modules[0])
            self.check_field_relative(table, entries)

    def test_large_bound_visits_retained_entries(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ir = self.lift(root, large_bound=True)
            module = ir.modules[0]
            table, _ = self.entries(module)
            block = table.referent
            for index in range(4096):
                expression = block.byte_interval.symbolic_expressions[block.offset+index*4]
                target, = module.symbols_named('prefix'+str(min(index, 2)))
                self.assertIsInstance(expression, gtirb.SymAddrAddr)
                self.assertEqual(expression.symbol1.referent.address, target.referent.address)
                self.assertEqual(expression.symbol2.referent.address, table.referent.address)
                self.assertEqual((expression.scale, expression.offset), (1, 0))
            block.byte_interval.address = 0x500000
            ir.save_protobuf(root/'moved.gtirb')
            subprocess.run(['gtirb-pprinter', '--ir', root/'moved.gtirb', '--asm', root/'moved.S',
                            '--policy', 'complete', '--shared', 'no'], check=True, capture_output=True)
            subprocess.run(['gcc', '-nostdlib', '-no-pie', '-Wl,--section-start=.rodata=0x500000',
                            root/'moved.S', '-o', root/'moved'], check=True, capture_output=True)
            subprocess.run([root/'moved'], check=True, timeout=10)


if __name__ == '__main__':
    unittest.main(verbosity=2)
