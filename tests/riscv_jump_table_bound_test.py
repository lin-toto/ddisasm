"""The end of a jump table: a bound counts only if it holds on every path to the switch."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import gtirb

CC = 'riscv64-linux-gnu-gcc'
CASES = 10


def source(check):
    """`pick` adds up a different number for each case. `check` runs before the switch, with the index in a0."""
    return f'''
    .option norelax
    .text
    .globl _start
    .type _start,@function
_start:
    .cfi_startproc
    li s0,0
    li s1,0
again:
    mv a0,s0
    li a1,0
    call pick
    add s1,s1,a0
    addi s0,s0,1
    li t0,{CASES}
    bltu s0,t0,again
    li t0,{sum(3**i for i in range(CASES))}
    sub a0,s1,t0
    snez a0,a0
    li a7,93
    ecall
    .cfi_endproc
    .size _start,.-_start
    .type pick,@function
pick:
    .cfi_startproc
    {check}
    lla a4,table
    slli a5,a0,2
    add a5,a5,a4
    lw a5,0(a5)
    add a5,a5,a4
    jr a5
''' + ''.join(f'.Lcase{i}: li a0,{3**i}\n ret\n' for i in range(CASES)) + '''
.Lnone:
    li a0,0
    ret
    .cfi_endproc
    .size pick,.-pick
    .section .rodata
    .balign 4
table:
''' + ''.join(f'.word .Lcase{i}-table\n' for i in range(CASES)) + '''
    .word 0x7fffffff
    .section .note.GNU-stack,"",@progbits
'''


OUTER = f'li t0,{CASES-1}\nbltu t0,a0,.Lnone\n'
INNER = 'li t0,5\nbgeu a0,t0,1f\naddi a1,a1,1\n1:\n'
WARNING = 'end not proven, the bound holds on some paths only'


@unittest.skipUnless(all(shutil.which(t) for t in ('ddisasm', CC, 'qemu-riscv64')),
                     'RISC-V frontend and toolchain required')
class RiscvJumpTableBoundTests(unittest.TestCase):
    def check(self, check, named):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root/'t.S').write_text(source(check))
            subprocess.run([CC, '-nostdlib', '-static', '-no-pie', '-Wl,--no-relax', str(root/'t.S'), '-o',
                            str(root/'original')], check=True, capture_output=True)
            subprocess.run(['qemu-riscv64', str(root/'original')], check=True, timeout=10)
            names = subprocess.run(['riscv64-linux-gnu-nm', str(root/'original')], check=True, capture_output=True,
                                   text=True).stdout
            table = next(int(l.split()[0], 16) for l in names.splitlines() if l.endswith(' table'))
            subprocess.run(['riscv64-linux-gnu-strip', str(root/'original')], check=True)
            lift = subprocess.run(['ddisasm', str(root/'original'), '--ir', str(root/'lift.gtirb'), '-j', '1'],
                                  capture_output=True, text=True)
            self.assertEqual(lift.returncode, 0, lift.stdout+lift.stderr)
            module = gtirb.IR.load_protobuf(root/'lift.gtirb').modules[0]
            interval = next(i for i in module.byte_intervals if i.address <= table < i.address+i.size)
            entries = [isinstance(interval.symbolic_expressions.get(table+4*i-interval.address), gtirb.SymAddrAddr)
                       for i in range(CASES+1)]
            self.assertEqual(entries, [True]*CASES+[False])
            (self.assertIn if named else self.assertNotIn)(WARNING, lift.stdout+lift.stderr)

    def test_one_bound(self):
        self.check(OUTER, named=False)

    def test_narrower_check_on_one_path(self):
        self.check(OUTER+INNER, named=False)

    def test_no_bound_on_the_other_path(self):
        """Nothing bounds the index if the only check is skipped: the table goes on, and the switch is named."""
        self.check(INNER, named=True)


if __name__ == '__main__':
    unittest.main(verbosity=2)
