"""Retained RIP-relative pointers into switch entries must follow IR relayout."""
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
    movslq (%rdx,%rax,4),%rax
    add %rdx,%rax
    jmp *%rax
case0:
case1:
fail:
    mov $42,%edi
    jmp finish
case2:
    call probe
    cmp $79,%eax
    jne fail
    xor %edi,%edi
finish:
    mov $60,%eax
    syscall
    .size _start,.-_start
    .type probe,@function
probe:
    lea masks-1(%rip),%rdi
    movzbl 1(%rdi),%eax
    ret
    .size probe,.-probe
    .type probe_outside,@function
probe_outside:
    lea outside+1(%rip),%rdi
    ret
    .size probe_outside,.-probe_outside
    .section .rodata
    .p2align 2
table:
    .long case0-table
    .long case1-table
    .long case2-table
    .type masks,@object
masks:
    .byte 79,3
    .size masks,.-masks
    .p2align 3
    .type outside,@object
outside:
    .quad 0x0203040506070809
    .size outside,.-outside
    .section .note.GNU-stack,"",@progbits
'''


class RelativeTableInteriorPointerTest(unittest.TestCase):
    def lift(self, directory, retained=True, named=False):
        source = directory/'original.S'
        source.write_text(SOURCE + ('.set named_interior,table+11\n' if named else ''))
        binary, irpath = directory/'original', directory/'lift.gtirb'
        subprocess.run(['gcc', '-nostdlib', '-no-pie',
                        *(['-Wl,--emit-relocs'] if retained else []), source, '-o', binary],
                       check=True, capture_output=True)
        subprocess.run([binary], check=True, timeout=10)
        subprocess.run(['ddisasm', binary, '--ir', irpath, '-j', '1'],
                       check=True, capture_output=True)
        return gtirb.IR.load_protobuf(irpath)

    def pointer(self, module, name='probe'):
        probe, = module.symbols_named(name)
        block = probe.referent
        return block.byte_interval.symbolic_expressions[block.offset+3]

    def test_pointer_tracks_entry_after_ir_relayout(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ir = self.lift(root)
            module = ir.modules[0]
            table, = module.symbols_named('table')
            interval = table.referent.byte_interval
            for offset in (0, 4, 8):
                self.assertIsInstance(interval.symbolic_expressions[table.referent.offset+offset],
                                      gtirb.SymAddrAddr)
            pointer = self.pointer(module)
            self.assertIsInstance(pointer, gtirb.SymAddrConst)
            self.assertIsInstance(pointer.symbol.referent, gtirb.DataBlock)
            self.assertEqual(pointer.symbol.referent.address, table.referent.address+8)
            self.assertEqual(pointer.offset, 3)
            interval.address = 0x500000
            ir.save_protobuf(root/'moved.gtirb')
            subprocess.run(['gtirb-pprinter', '--ir', root/'moved.gtirb', '--asm', root/'moved.S',
                            '--policy', 'complete', '--shared', 'no'], check=True, capture_output=True)
            subprocess.run(['gcc', '-nostdlib', '-no-pie', '-Wl,--section-start=.rodata=0x500000',
                            root/'moved.S', '-o', root/'moved'], check=True, capture_output=True)
            subprocess.run([root/'moved'], check=True, timeout=10)

    def test_no_retained_relocation_keeps_existing_inference(self):
        with tempfile.TemporaryDirectory() as directory:
            module = self.lift(Path(directory), retained=False).modules[0]
            self.assertEqual(self.pointer(module).offset, 0)

    def test_pointer_outside_table_keeps_existing_inference(self):
        with tempfile.TemporaryDirectory() as directory:
            module = self.lift(Path(directory)).modules[0]
            self.assertEqual(self.pointer(module, 'probe_outside').offset, 0)

    def test_original_named_target_keeps_its_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            module = self.lift(Path(directory), named=True).modules[0]
            pointer = self.pointer(module)
            self.assertEqual(pointer.symbol.name, 'named_interior')
            self.assertEqual(pointer.offset, 0)


if __name__ == '__main__':
    unittest.main(verbosity=2)
