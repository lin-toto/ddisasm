"""A loop that stops at the end of its section, where the next section starts: the bound belongs to the first one."""
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

import gtirb

CC = 'riscv64-linux-gnu-gcc'


def source(step, bound_first, start='', values='1,2,3,4,5,6', bound='lla a7,values+48'):
    """Add up `values`, the last object of .data, plus one per round: running on into .bss would only add zeros."""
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
    {start}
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
    .dword {values}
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
    def check(self, step, bound_first, named=False, relax=False, **options):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            flags = [CC, '-nostdlib', '-static', '-no-pie', '-Wl,--no-relax']
            (root/'t.S').write_text(source(step, bound_first, **options))
            link = [f for f in flags if not relax or 'relax' not in f]
            subprocess.run([*link, str(root/'t.S'), '-o', str(root/'original')], check=True, capture_output=True)
            if relax:
                code = subprocess.run(['riscv64-linux-gnu-objdump', '-d', str(root/'original')], check=True,
                                      capture_output=True, text=True).stdout
                self.assertRegex(code, r'addi\s+a7,gp,', 'the linker must have relaxed the address')
            subprocess.run(['qemu-riscv64', str(root/'original')], check=True, timeout=10)
            names = subprocess.run(['riscv64-linux-gnu-nm', str(root/'original')], check=True, capture_output=True,
                                   text=True).stdout
            address = {l.split()[2]: int(l.split()[0], 16) for l in names.splitlines()}
            self.assertEqual(address['flag'], address['values']+48, 'the sections must touch')
            lift = subprocess.run(['ddisasm', str(root/'original'), '--ir', str(root/'lift.gtirb'), '-j', '1'],
                                  check=True, capture_output=True, text=True)
            warning = 'section boundary taken as the start of the next section without proof'
            if named:
                self.assertIn(warning, lift.stdout+lift.stderr)
                return
            self.assertNotIn(warning, lift.stdout+lift.stderr)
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

    def test_every_start_in_the_section(self):
        """Two starts, one per path. Both lie in the section, so the bound is its end."""
        self.check('addi a5,a5,8', False, start='bnez a0,loop\n lla a5,values')

    def test_variable_step(self):
        """The step comes from memory: no proof."""
        self.check('ld a4,0(sp)\n li a4,8\n add a5,a5,a4', False, named=True)

    def test_end_formed_from_the_global_pointer(self):
        """This form is not corrected, but it is named."""
        self.check('addi a5,a5,8', False, bound='lla gp,__global_pointer$\n .option push\n .option relax\n'
                                                ' lla a7,values+48\n .option pop', relax=True, named=True)

    def test_startup_code_needs_no_message(self):
        """It compares an address with itself. The linker forms both from the global pointer."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root/'t.c').write_text('long data = 3; int main(int c, char **v) { return data - 3; }')
            for flags in ((), ('-no-pie',)):
                with self.subTest(flags=flags):
                    subprocess.run([CC, *flags, str(root/'t.c'), '-o', str(root/'t')], check=True, capture_output=True)
                    if flags:
                        sections = subprocess.run(['riscv64-linux-gnu-readelf', '-SW', str(root/'t')], check=True,
                                                  capture_output=True, text=True).stdout
                        end, start = (re.search(r'\.'+n+r'\s+PROGBITS\s+(\w+)\s+\w+\s+(\w+)', sections).groups()
                                      for n in ('data', 'sdata'))
                        self.assertEqual(sum(int(x, 16) for x in end), int(start[0], 16), 'the sections must touch')
                    lift = subprocess.run(['ddisasm', str(root/'t'), '--ir', str(root/'t.gtirb'), '-j', '1'],
                                          check=True, capture_output=True, text=True)
                    self.assertNotIn('without proof', lift.stdout+lift.stderr)

    def test_one_unknown_start(self):
        """On one path the pointer comes from memory or from the caller: no proof, and never in silence."""
        for start in ('beqz a0,loop\n ld a5,0(sp)', 'beqz a0,loop\n mv a5,a3', 'beqz a0,loop\n lla a5,flag'):
            with self.subTest(start=start):
                self.check('addi a5,a5,8', False, named=True, start=start)


if __name__ == '__main__':
    unittest.main(verbosity=2)
