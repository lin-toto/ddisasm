"""Retained relocations distinguish absolute pointers from coincident integers."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import gtirb
from elftools.elf.elffile import ELFFile


@unittest.skipUnless(all(shutil.which(t) for t in (
    'ddisasm', 'gtirb-pprinter', 'riscv64-linux-gnu-gcc', 'qemu-riscv64')),
    'RISC-V frontend and toolchain required')
class RiscvUnrelocatedAbsoluteTests(unittest.TestCase):
    def check(self, compressed):
        base, low = (0x1d000, 4) if compressed else (0x92000, 0x7c0)
        literal = (f'c.lui a0,{base >> 12}\nliteral_lo:\nc.addi a0,{low}'
                   if compressed else
                   f'lui a0,{base >> 12}\nliteral_lo:\naddi a0,a0,{low}')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root/'literal.S'
            source.write_text(f'''
                .text
                .globl _start
                .type _start,@function
            _start:
                li t0,{base >> 12}
                slli t0,t0,12
                addi t0,t0,{low}
            literal_hi:
                {literal}
                bne a0,t0,fail
                .option norvc
                li t0,{base >> 12}
                slli t0,t0,12
            zero_hi:
                lui a0,{base >> 12}
            zero_lo:
                addi a0,a0,0
                bne a0,t0,fail
            pointer_hi:
                lui a1,%hi(data)
            pointer_lo:
                addi a1,a1,%lo(data)
            pcrel_hi:
                auipc a2,%pcrel_hi(data)
            pcrel_lo:
                addi a2,a2,%pcrel_lo(pcrel_hi)
                bne a1,a2,fail
            load_hi:
                lui a3,%hi(data)
            load_lo:
                lw a3,%lo(data)(a3)
                li t0,123
                bne a3,t0,fail
                li a0,0
                j done
            fail:
                li a0,42
            done:
                li a7,93
                ecall
                .size _start,.-_start
                .data
                .globl data
                .type data,@object
            data:
                .word 123
                .zero {low}
                .size data,.-data
                .section .note.GNU-stack,"",@progbits
            ''')
            binary, lifted = root/'original', root/'lift.gtirb'
            flags = ['riscv64-linux-gnu-gcc', '-nostdlib', '-static', '-no-pie',
                     '-Wl,--no-relax']
            for retained in (True, False):
                subprocess.run([*flags, f'-Wl,--section-start=.data={base:#x}',
                                *(['-Wl,--emit-relocs'] if retained else []),
                                str(source), '-o', str(binary)], check=True, capture_output=True)
                subprocess.run(['qemu-riscv64', str(binary)], check=True, timeout=10)
                with binary.open('rb') as stream:
                    symbols = ELFFile(stream).get_section_by_name('.symtab')
                    addresses = {s.name: s['st_value'] for s in symbols.iter_symbols()}
                subprocess.run(['ddisasm', str(binary), '--ir', str(lifted), '-j', '1'],
                               check=True, capture_output=True)
                module = gtirb.IR.load_protobuf(lifted).modules[0]
                def expression(name):
                    ea = addresses[name]
                    bi = next(b for b in module.byte_intervals
                              if b.address <= ea < b.address+b.size)
                    return bi.symbolic_expressions.get(ea-bi.address)
                for name in ('pointer_hi', 'pointer_lo', 'pcrel_hi', 'pcrel_lo',
                             'load_hi', 'load_lo'):
                    with self.subTest(retained=retained, pointer=name):
                        self.assertIsInstance(expression(name), gtirb.SymAddrConst)
                if not retained:
                    continue
                for name in ('literal_hi', 'literal_lo', 'zero_hi', 'zero_lo'):
                    with self.subTest(literal=name):
                        self.assertIsNone(expression(name))
                asm, rebuilt = root/'out.S', root/'rebuilt'
                subprocess.run(['gtirb-pprinter', '--ir', str(lifted), '--asm', str(asm),
                                '--policy', 'complete', '--shared', 'no'],
                               check=True, capture_output=True)
                subprocess.run([*flags, str(asm), '-o', str(rebuilt)],
                               check=True, capture_output=True)
                subprocess.run(['qemu-riscv64', str(rebuilt)], check=True, timeout=10)

    def test_unrelocated_lui_addi_literals(self):
        self.check(compressed=False)

    def test_unrelocated_compressed_literals(self):
        self.check(compressed=True)


if __name__ == '__main__':
    unittest.main(verbosity=2)
