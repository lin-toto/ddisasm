"""A loop that stops at the end of its section, where the next section starts: the bound belongs to the first one."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import gtirb

CC = 'riscv64-linux-gnu-gcc'


def source(step, bound_first):
    """Add up `values`, the last object of .data, plus one per round: running on into .bss would only add zeros."""
    bound = 'lla a7,values+48'
    cursor = 'lla a5,values'
    return f'''
    .option norelax
    .text
    .globl _start
    .type _start,@function
_start:
    .cfi_startproc
    li a0,0
    {bound if bound_first else cursor}
    {cursor if bound_first else bound}
loop:
    ld a1,0(a5)
    add a0,a0,a1
    addi a0,a0,1
    {step}
    bne a5,a7,loop
    lla a2,flag
    sb zero,0(a2)
    addi a0,a0,-27
    snez a0,a0
    li a7,93
    ecall
    .cfi_endproc
    .size _start,.-_start
    .data
    .balign 8
    .type values,@object
values:
    .dword 1,2,3,4,5,6
    .size values,.-values
    .bss
    .type flag,@object
flag:
    .zero 8
    .size flag,.-flag
    .section .note.GNU-stack,"",@progbits
'''


@unittest.skipUnless(all(shutil.which(t) for t in ('ddisasm', 'gtirb-pprinter', CC, 'qemu-riscv64')),
                     'RISC-V frontend and toolchain required')
class RiscvSectionEndLoopTests(unittest.TestCase):
    def check(self, step, bound_first):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            flags = [CC, '-nostdlib', '-static', '-no-pie', '-Wl,--no-relax']
            (root/'t.S').write_text(source(step, bound_first))
            subprocess.run([*flags, str(root/'t.S'), '-o', str(root/'original')], check=True, capture_output=True)
            subprocess.run(['qemu-riscv64', str(root/'original')], check=True, timeout=10)
            names = subprocess.run(['riscv64-linux-gnu-nm', str(root/'original')], check=True, capture_output=True,
                                   text=True).stdout
            address = {l.split()[2]: int(l.split()[0], 16) for l in names.splitlines()}
            self.assertEqual(address['flag'], address['values']+48, 'the sections must touch')
            subprocess.run(['ddisasm', str(root/'original'), '--ir', str(root/'lift.gtirb'), '-j', '1'],
                           check=True, capture_output=True)
            subprocess.run(['gtirb-pprinter', '--ir', str(root/'lift.gtirb'), '--asm', str(root/'out.S'),
                            '--policy', 'complete', '--shared', 'no'], check=True, capture_output=True)
            # Move the sections apart: a bound tied to .bss would now lie behind the end of .data.
            text = (root/'out.S').read_text()
            self.assertIn('\n.bss', text)
            (root/'out.S').write_text(text.replace('\n.bss', '\n.bss\n.balign 4096\n.zero 4096', 1))
            subprocess.run([*flags, str(root/'out.S'), '-o', str(root/'rebuilt')], check=True, capture_output=True)
            rebuilt = subprocess.run(['qemu-riscv64', str(root/'rebuilt')], timeout=10)
            self.assertEqual(rebuilt.returncode, 0, 'the loop ran past the end of .data')

    def test_advanced_cursor(self):
        for step in ('addi a5,a5,8', 'addi a4,a5,8\n mv a5,a4'):
            for bound_first in (False, True):
                with self.subTest(step=step, bound_first=bound_first):
                    self.check(step, bound_first)


if __name__ == '__main__':
    unittest.main(verbosity=2)
