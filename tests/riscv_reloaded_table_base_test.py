"""A switch whose table address is spilled and reloaded into another register before the target is formed (libcrypto, ossl_rsa_todata)."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import gtirb

CC = 'riscv64-linux-gnu-gcc'
CASES = 6


def switch(number):
    """One of several switches that share the stack slot of their table address."""
    labels = [f'.Lcase{number}_{(i*5+1) % CASES}' for i in range(CASES)]
    return f'''
    mv s7,a0
    li a2,{CASES-1}
    bltu a2,s7,.Lout
    slli s7,s7,2
    lla a2,table{number}
    sd a2,0(sp)
    add s7,s7,a2
    lw a2,0(s7)
    ld a5,0(sp)
    add a2,a2,a5
    jr a2
''' + '\n'.join(f'.Lcase{number}_{i}: addi s3,s3,{i+number*10}\n j .Ldone{number}' for i in range(CASES)) + f'''
.Ldone{number}:
''', f'''
    .balign 4
table{number}:
''' + '\n'.join(f'.word {l}-table{number}' for l in labels)


@unittest.skipUnless(all(shutil.which(t) for t in ('ddisasm', 'gtirb-pprinter', CC, 'qemu-riscv64')),
                     'RISC-V frontend and toolchain required')
class RiscvReloadedTableBaseTests(unittest.TestCase):
    def test_every_entry_is_relocated(self):
        code, tables = zip(*[switch(k) for k in range(3)])
        total = sum(i+k*10 for k in range(3) for i in range(CASES))
        source = f'''
    .option norelax
    .text
    .globl _start
    .type _start,@function
_start:
    .cfi_startproc
    addi sp,sp,-16
    li s0,0
    li s3,0
loop:
    mv a0,s0
    call dispatch
    addi s0,s0,1
    li t0,{CASES}
    bltu s0,t0,loop
    li t0,{total}
    sub a0,s3,t0
    snez a0,a0
    li a7,93
    ecall
    .cfi_endproc
    .size _start,.-_start
    .type dispatch,@function
dispatch:
    .cfi_startproc
    addi sp,sp,-16
    {''.join(code)}
.Lout:
    addi sp,sp,16
    ret
    .cfi_endproc
    .size dispatch,.-dispatch
    .section .rodata
    {''.join(tables)}
    .section .note.GNU-stack,"",@progbits
'''
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            flags = [CC, '-nostdlib', '-static', '-no-pie', '-Wl,--no-relax']
            (root/'t.S').write_text(source)
            subprocess.run([*flags, str(root/'t.S'), '-o', str(root/'original')], check=True, capture_output=True)
            subprocess.run(['qemu-riscv64', str(root/'original')], check=True, timeout=10)
            names = subprocess.run(['riscv64-linux-gnu-nm', str(root/'original')], check=True,
                                   capture_output=True, text=True).stdout
            subprocess.run(['ddisasm', str(root/'original'), '--ir', str(root/'lift.gtirb'), '-j', '1'],
                           check=True, capture_output=True)
            module = gtirb.IR.load_protobuf(root/'lift.gtirb').modules[0]
            expressions = {i.address+o: e for i in module.byte_intervals for o, e in i.symbolic_expressions.items()}
            for line in names.splitlines():
                if 'table' in line:
                    start = int(line.split()[0], 16)
                    for k in range(CASES):
                        with self.subTest(table=line.split()[2], entry=k):
                            self.assertIsInstance(expressions.get(start+4*k), gtirb.SymAddrAddr)
            # Relocated entries are not enough: each switch must know its targets.
            fans = [len({e.target for e in b.outgoing_edges if isinstance(e.target, gtirb.CodeBlock)})
                    for b in module.code_blocks]
            self.assertEqual(sum(f == CASES for f in fans), 3, fans)
            subprocess.run(['gtirb-pprinter', '--ir', str(root/'lift.gtirb'), '--asm', str(root/'out.S'),
                            '--policy', 'complete', '--shared', 'no'], check=True, capture_output=True)
            text = (root/'out.S').read_text().replace('jr a2', 'jr a2\n.zero 64', 1)
            (root/'out.S').write_text(text)
            subprocess.run([*flags, str(root/'out.S'), '-o', str(root/'rebuilt')], check=True, capture_output=True)
            subprocess.run(['qemu-riscv64', str(root/'rebuilt')], check=True, timeout=10)


if __name__ == '__main__':
    unittest.main(verbosity=2)
