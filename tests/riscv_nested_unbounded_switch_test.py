"""An inner switch behind an outer one whose bound is checked only after the index is scaled (harfbuzz lookups)."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import gtirb

CC = 'riscv64-linux-gnu-gcc'
OUTER, INNER = 5, 4
SOURCE = f'''
    .option norelax
    .text
    .globl _start
    .type _start,@function
_start:
    .cfi_startproc
    li s0,0
    li s3,0
again:
    mv a0,s0
    andi a1,s0,{INNER-1}
    call pick
    add s3,s3,a0
    addi s0,s0,1
    li t0,{OUTER*INNER}
    bltu s0,t0,again
    li t0,TOTAL
    sub a0,s3,t0
    snez a0,a0
    li a7,93
    ecall
    .cfi_endproc
    .size _start,.-_start
    .type pick,@function
pick:
    .cfi_startproc
    srli a0,a0,2
    slli a4,a0,2
    lla a5,outer
    add a4,a4,a5
    lla a6,inner
    li a7,{OUTER-1}
    bltu a7,a0,.Lnone
    lw a4,0(a4)
    add a4,a4,a5
    jr a4
''' + ''.join(f'.Louter{i}: li a2,{i*100}\n' + ('j .Linner\n' if i else 'j .Lsum\n') for i in range(OUTER)) + f'''
.Linner:
    li a3,{INNER-1}
    bltu a3,a1,.Lnone
    slli a1,a1,2
    add a1,a1,a6
    lw a1,0(a1)
    add a1,a1,a6
    jr a1
''' + ''.join(f'.Linner{i}: addi a2,a2,{i*7+1}\n j .Lsum\n' for i in range(INNER)) + f'''
.Lsum:
    mv a0,a2
    ret
.Lnone:
    li a0,0
    ret
    .cfi_endproc
    .size pick,.-pick
    .section .rodata
    .balign 4
outer:
''' + ''.join(f'.word .Louter{i}-outer\n' for i in range(OUTER)) + 'inner:\n' + ''.join(
    f'.word .Linner{i}-inner\n' for i in range(INNER)) + '.word 0x7fffffff\n.section .note.GNU-stack,"",@progbits\n'
TOTAL = sum(i*100+(i > 0)*(j*7+1) for i in range(OUTER) for j in range(INNER))


@unittest.skipUnless(all(shutil.which(t) for t in ('ddisasm', 'gtirb-pprinter', CC, 'qemu-riscv64')),
                     'RISC-V frontend and toolchain required')
class RiscvNestedUnboundedSwitchTests(unittest.TestCase):
    # The page register is used twice in a row, 16 bytes apart. The first page with the second low half is the
    # second entry of `outer`: cut there, no known case leads to the inner switch.
    REUSED = """1: auipc a6,%pcrel_hi(outer)
    addi a5,a6,%pcrel_lo(1b)
    add a4,a4,a5
    nop
    nop
    nop
2: auipc a6,%pcrel_hi(inner)
    addi a6,a6,%pcrel_lo(2b)
"""

    def test_reused_page_register(self):
        plain = '    lla a5,outer\n    add a4,a4,a5\n    lla a6,inner\n'
        self.assertIn(plain, SOURCE)
        self.check(SOURCE.replace(plain, self.REUSED))

    def test_both_tables_are_complete(self):
        self.check(SOURCE)

    def check(self, source):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            flags = [CC, '-nostdlib', '-static', '-no-pie', '-Wl,--no-relax']
            (root/'t.S').write_text(source.replace('TOTAL', str(TOTAL)))
            subprocess.run([*flags, str(root/'t.S'), '-o', str(root/'original')], check=True, capture_output=True)
            subprocess.run(['qemu-riscv64', str(root/'original')], check=True, timeout=10)
            names = subprocess.run(['riscv64-linux-gnu-nm', str(root/'original')], check=True, capture_output=True,
                                   text=True).stdout
            address = {l.split()[2]: int(l.split()[0], 16) for l in names.splitlines()}
            subprocess.run(['riscv64-linux-gnu-strip', str(root/'original')], check=True)
            subprocess.run(['ddisasm', str(root/'original'), '--ir', str(root/'lift.gtirb'), '-j', '1'],
                           check=True, capture_output=True)
            module = gtirb.IR.load_protobuf(root/'lift.gtirb').modules[0]
            expressions = {i.address+o: e for i in module.byte_intervals for o, e in i.symbolic_expressions.items()}
            for table, count in (('outer', OUTER), ('inner', INNER)):
                for k in range(count):
                    with self.subTest(table=table, entry=k):
                        self.assertIsInstance(expressions.get(address[table]+4*k), gtirb.SymAddrAddr)
            self.assertNotIn(address['inner']+4*INNER, expressions)
            fans = sorted(len({e.target for e in b.outgoing_edges if isinstance(e.target, gtirb.CodeBlock)})
                          for b in module.code_blocks)[-2:]
            self.assertEqual(fans, [INNER, OUTER])


if __name__ == '__main__':
    unittest.main(verbosity=2)
