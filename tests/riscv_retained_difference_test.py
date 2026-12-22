"""Retained differences survive a spilled table base and duplicated local names."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import gtirb


@unittest.skipUnless(all(shutil.which(t) for t in (
    'ddisasm', 'gtirb-pprinter', 'riscv64-linux-gnu-gcc', 'qemu-riscv32', 'qemu-riscv64')),
    'RISC-V frontend and tools required')
class RiscvRetainedDifferenceTests(unittest.TestCase):
    def test_spilled_table_and_addend_controls(self):
        for bits, retained in ((32, True), (64, True), (64, False)):
            with self.subTest(bits=bits, retained=retained), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                cc = ['riscv64-linux-gnu-gcc', f'-march=rv{bits}imac',
                      f'-mabi={"ilp32" if bits == 32 else "lp64"}', '-nostdlib',
                      '-static', '-no-pie', '-Wl,--no-relax,--build-id=none']
                objects = []
                for i in range(2):
                    source = root/f'part{i}.S'
                    source.write_text(f'''
.option norelax
.text
.globl dispatch_{i}
.type dispatch_{i},@function
dispatch_{i}:
    addi sp,sp,-16
hi_{i}: auipc t0,%pcrel_hi(table_{i})
    addi t0,t0,%pcrel_lo(hi_{i})
    {'sd' if bits == 64 else 'sw'} t0,0(sp)
    li t0,0
    {'ld' if bits == 64 else 'lw'} t1,0(sp)
    li a0,0
    slli a0,a0,2
    add a0,a0,t1
    lw a0,0(a0)
    add a0,a0,t1
    addi sp,sp,16
    jr a0
.size dispatch_{i},.-dispatch_{i}
.globl case_{i}
.type case_{i},@function
case_{i}:
local_case:
    li a0,{7 + 2*i}
    ret
.size case_{i},.-case_{i}
.section .rodata
.balign 4
.globl table_{i},extra_{i},invalid_{i}
local_table:
table_{i}: .word 0
.reloc table_{i},R_RISCV_ADD32,local_case
.reloc table_{i},R_RISCV_SUB32,local_table
# GAS folds the constant into ADD32, avoiding old ld's SUB32-addend bug.
extra_{i}: .word (local_case+7)-(local_table+3)
invalid_{i}: .word 1
.reloc invalid_{i},R_RISCV_ADD32,local_case
.reloc invalid_{i},R_RISCV_SUB32,local_table
.section .note.GNU-stack,"",@progbits
''')
                    obj = source.with_suffix('.o')
                    subprocess.run(cc + ['-c', str(source), '-o', str(obj)], check=True, capture_output=True)
                    objects.append(str(obj))
                start = root/'start.S'
                start.write_text('''
.text
.globl _start
.type _start,@function
_start:
    call dispatch_0
    mv s2,a0
    call dispatch_1
    add a0,a0,s2
    addi a0,a0,-16
    li a7,93
    ecall
.size _start,.-_start
.section .note.GNU-stack,"",@progbits
''')
                original, lift = root/'original', root/'lift.gtirb'
                subprocess.run(cc + [str(start), *objects, '-o', str(original)] +
                               (['-Wl,--emit-relocs'] if retained else []), check=True, capture_output=True)
                subprocess.run([f'qemu-riscv{bits}', str(original)], check=True, capture_output=True, timeout=10)
                command = ['ddisasm', str(original), '--ir', str(lift), '-j', '1']
                if bits == 64 and not retained:
                    # The entries stay numbers, so the lift is refused without the override.
                    self.assertNotEqual(subprocess.run(command, capture_output=True, timeout=60).returncode, 0)
                    command.append('--allow-ambiguous-data-pointers')
                log = subprocess.run(command, check=True, capture_output=True, text=True, timeout=60)
                self.assertEqual('unrecognized RISC-V switch at' in log.stdout + log.stderr, bits == 64 and not retained)
                module = gtirb.IR.load_protobuf(lift).modules[0]
                if retained:
                    assembly, rebuilt = root/'printed.S', root/'rebuilt'
                    subprocess.run(['gtirb-pprinter', '--ir', str(lift), '--asm', str(assembly),
                                    '--policy', 'complete'], check=True, capture_output=True)
                    linked = subprocess.run(cc + [str(assembly), '-o', str(rebuilt),
                        '-Wl,--section-start=.text=0x500000,--section-start=.rodata=0x680000'],
                        capture_output=True)
                    self.assertEqual(linked.returncode, 0, linked.stderr.decode())
                    self.assertEqual(subprocess.run([f'qemu-riscv{bits}', str(rebuilt)],
                                     capture_output=True, timeout=10).returncode, 0)
                for i in range(2):
                    target = next(module.symbols_named(f'case_{i}')).referent.address
                    base = next(module.symbols_named(f'table_{i}')).referent.address
                    for name, addend in ((f'table_{i}', 0), (f'extra_{i}', 4), (f'invalid_{i}', None)):
                        block = next(module.symbols_named(name)).referent
                        expr = block.byte_interval.symbolic_expressions.get(block.offset)
                        if not retained or addend is None:
                            self.assertIsNone(expr)
                        else:
                            self.assertIsInstance(expr, gtirb.SymAddrAddr, name)
                            self.assertEqual(expr.symbol1.referent.address, target)
                            self.assertEqual(expr.symbol2.referent.address, base)
                            self.assertEqual(expr.offset, addend)


if __name__ == '__main__':
    unittest.main(verbosity=2)
