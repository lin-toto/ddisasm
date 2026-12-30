"""Literal integers coinciding with movable data addresses must keep their value."""
from pathlib import Path
import subprocess
import tempfile
import unittest

import gtirb


class UnrelocatedAbsoluteOperandTest(unittest.TestCase):
    def test_absolute_literals_survive_data_relayout(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root/'literal.S'
            source.write_text('''
                .text
                .globl _start
                .type _start,@function
            _start:
                mov $0x50,%edx
                shl $16,%edx
                add $4,%edx
            numeric_mov:
                mov $0x500004,%eax
                cmp %edx,%eax
                jne fail
                xor %r15d,%r15d
            numeric_lea:
                lea 0x500004(%r15),%edi
                cmp %edx,%edi
                jne fail
            pointer_mov:
                movabs $data,%r8
            pointer_lea:
                lea data(%rip),%r9
                cmp %r8,%r9
                jne fail
                xor %edi,%edi
                jmp finish
            fail:
                mov $42,%edi
            finish:
                mov $60,%eax
                syscall
                .size _start,.-_start
                .section .rodata
                .globl data
                .type data,@object
            data:
                .quad 0
                .size data,.-data
                .section .note.GNU-stack,"",@progbits
            ''')
            binary, lifted = root/'original', root/'lift.gtirb'
            subprocess.run(['gcc', '-nostdlib', '-no-pie', '-Wl,--emit-relocs',
                            '-Wl,--section-start=.rodata=0x500000', source, '-o', binary],
                            check=True, capture_output=True)
            subprocess.run([binary], check=True, timeout=10)
            result = subprocess.run(['ddisasm', binary, '--ir', lifted, '-j', '1'],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            module = gtirb.IR.load_protobuf(lifted).modules[0]
            def expression(name, displacement):
                symbol, = module.symbols_named(name)
                block = symbol.referent
                return block.byte_interval.symbolic_expressions.get(block.offset+displacement)
            assembly, relinked = root/'relinked.S', root/'relinked'
            subprocess.run(['gtirb-pprinter', '--ir', lifted, '--asm', assembly,
                            '--policy', 'complete', '--shared', 'no'], check=True, capture_output=True)
            subprocess.run(['gcc', '-nostdlib', '-no-pie', assembly, '-o', relinked],
                            check=True, capture_output=True)
            # The original .rodata was at 0x500000; this ordinary relink moves it.
            subprocess.run([relinked], check=True, timeout=10)
            self.assertIsNone(expression('numeric_mov', 1))
            self.assertIsNone(expression('numeric_lea', 3))
            self.assertIsInstance(expression('pointer_mov', 2), gtirb.SymAddrConst)
            self.assertIsInstance(expression('pointer_lea', 3), gtirb.SymAddrConst)
            # Without retained relocations, preserve inference for real pointers.
            subprocess.run(['gcc', '-nostdlib', '-no-pie',
                            '-Wl,--section-start=.rodata=0x500000', source, '-o', binary],
                            check=True, capture_output=True)
            subprocess.run(['ddisasm', binary, '--ir', lifted, '-j', '1'],
                            check=True, capture_output=True)
            module = gtirb.IR.load_protobuf(lifted).modules[0]
            self.assertIsInstance(expression('pointer_mov', 2), gtirb.SymAddrConst)

    def test_fixed_address_outside_of_the_program_stays_a_number(self):
        """An access at a fixed address, such as memory that the program maps there itself, is not relative to a section."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root/'fixed.S').write_text('''
                .text
                .globl _start
                .type _start,@function
            _start:
            fixed_load:
                movabs 0x800000000,%rax
            fixed_store:
                movabs %al,0x7fff80001234
            named_load:
                movabs external,%rax
            data_load:
                movabs data,%rax
                ret
                .size _start,.-_start
                .data
                .globl data
            data: .quad 1
                .section .tbss,"awT",@nobits
                .skip 32
                .section .note.GNU-stack,"",@progbits
            ''')
            subprocess.run(['gcc', '-nostdlib', '-no-pie', '-Wl,--emit-relocs', '-Wl,--defsym=external=0x800000000',
                            root/'fixed.S', '-o', root/'original'], check=True, capture_output=True)
            result = subprocess.run(['ddisasm', root/'original', '--ir', root/'lift.gtirb', '-j', '1'],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            module = gtirb.IR.load_protobuf(root/'lift.gtirb').modules[0]
            for name, symbolic in (('fixed_load', False), ('fixed_store', False), ('named_load', True), ('data_load', True)):
                with self.subTest(name):
                    symbol, = module.symbols_named(name)
                    interval, offset = symbol.referent.byte_interval, symbol.referent.offset
                    found = [at for at in interval.symbolic_expressions if offset <= at < offset+10]
                    self.assertEqual(bool(found), symbolic)


if __name__ == '__main__':
    unittest.main(verbosity=2)
