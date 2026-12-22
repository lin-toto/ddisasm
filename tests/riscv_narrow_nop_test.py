"""A 32-bit operation that keeps the low word still sign-extends its register: it is never padding."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import gtirb

CC = 'riscv64-linux-gnu-gcc'
SOURCE = '''
    .option norelax
    .text
    .globl _start
    .type _start,@function
_start:
    .cfi_startproc
    li s0,0
again:
    mv a0,s0
    li a1,1
    slli a1,a1,32
    call pick
    bnez a0,failed
    addi s0,s0,1
    li t0,4
    bltu s0,t0,again
    li a0,0
    j leave
failed:
    li a0,1
leave:
    li a7,93
    ecall
    .cfi_endproc
    .size _start,.-_start
    .type pick,@function
pick:
    .cfi_startproc
    li t0,3
    bltu t0,a0,.Lother
    slli a0,a0,2
1:  auipc a4,%pcrel_hi(table)
    addi a4,a4,%pcrel_lo(1b)
    add a0,a0,a4
    lw a0,0(a0)
    add a0,a0,a4
    jr a0
.Lcompressed:
    c.addiw a1,0
    snez a0,a1
    ret
.Lwide:
    .option push
    .option norvc
    addiw a1,a1,0
    .option pop
    snez a0,a1
    ret
.Lshift:
    slliw a1,a1,0
    snez a0,a1
    ret
.Lnothing:
    c.nop
    li a0,0
    ret
.Lother:
    li a0,2
    ret
    .cfi_endproc
    .size pick,.-pick
    .section .rodata
    .balign 4
table:
    .word .Lcompressed-table, .Lwide-table, .Lshift-table, .Lnothing-table
    .section .note.GNU-stack,"",@progbits
'''


@unittest.skipUnless(all(shutil.which(t) for t in ('ddisasm', 'gtirb-pprinter', CC, 'qemu-riscv64')),
                     'RISC-V frontend and toolchain required')
class RiscvNarrowNopTests(unittest.TestCase):
    def test_sign_extension_at_a_switch_target_is_kept(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            flags = [CC, '-nostdlib', '-static', '-no-pie', '-Wl,--no-relax']
            (root/'t.S').write_text(SOURCE)
            subprocess.run([*flags, str(root/'t.S'), '-o', str(root/'original')], check=True, capture_output=True)
            subprocess.run(['qemu-riscv64', str(root/'original')], check=True, timeout=10)
            subprocess.run(['ddisasm', str(root/'original'), '--ir', str(root/'lift.gtirb'), '-j', '1'],
                           check=True, capture_output=True)
            module = gtirb.IR.load_protobuf(root/'lift.gtirb').modules[0]
            code = set()
            for block in module.code_blocks:
                code.update(range(block.address, block.address+block.size, 2))
            listing = subprocess.run(['riscv64-linux-gnu-objdump', '-d', '--no-show-raw-insn', '-M', 'no-aliases',
                                      str(root/'original')], check=True, capture_output=True, text=True).stdout
            narrow = [int(l.split(':')[0], 16) for l in listing.splitlines()
                      if '\taddiw\t' in l or '\tc.addiw\t' in l or '\tslliw\t' in l]
            self.assertEqual(len(narrow), 3, listing)
            for address in narrow:
                self.assertIn(address, code, hex(address))
            subprocess.run(['gtirb-pprinter', '--ir', str(root/'lift.gtirb'), '--asm', str(root/'out.S'),
                            '--policy', 'complete', '--shared', 'no'], check=True, capture_output=True)
            subprocess.run([*flags, str(root/'out.S'), '-o', str(root/'rebuilt')], check=True, capture_output=True)
            subprocess.run(['qemu-riscv64', str(root/'rebuilt')], check=True, timeout=10)


if __name__ == '__main__':
    unittest.main(verbosity=2)
