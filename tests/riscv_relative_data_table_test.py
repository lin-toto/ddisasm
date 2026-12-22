"""Tables of 32-bit distances to data in another section: complete, or refused, or guessed with a named warning."""
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

import gtirb

CC = 'riscv64-linux-gnu-gcc'
FLAGS = [CC, '-nostdlib', '-static', '-no-pie', '-Wl,--no-relax', '-Wl,--build-id=none']


@unittest.skipUnless(all(shutil.which(t) for t in ('ddisasm', 'gtirb-pprinter', CC, 'qemu-riscv64')),
                     'RISC-V frontend and toolchain required')
class RiscvRelativeDataTableTests(unittest.TestCase):
    ENTRIES = 5

    def source(self, guard, symbol, spill=False, target='.data.rel.ro', reference_inside=False, behind=0x7fffffff):
        """`pick` returns the pointer stored as a distance in `table`; the program adds up what the pointers point to."""
        n = self.ENTRIES
        targets = '\n'.join(f'value{i}: .dword {3**i}' for i in range(n))
        index = '\n'.join(f'.word value{(i*2) % n}-table' for i in range(n))
        check = f'li t0,{guard}\nbgeu a0,t0,none' if guard else ''
        spills = ('sd s2,8(sp)', 'ld s2,8(sp)') if spill else ('', '')
        interior = 'lla t3,after\nlw t3,0(t3)' if reference_inside else ''
        return f'''
            .option norelax
            .text
            .globl _start
            .type _start,@function
        _start:
            li s0,0
            li s1,0
        loop:
            mv a0,s1
            call pick
            ld a0,0(a0)
            add s0,s0,a0
            addi s1,s1,1
            li t0,{n}
            bltu s1,t0,loop
            {interior}
            li t0,{sum(3**i for i in range(n))}
            sub a0,s0,t0
            snez a0,a0
            li a7,93
            ecall
            .size _start,.-_start
            .type pick,@function
        pick:
            .cfi_startproc
            addi sp,sp,-16
            {check}
            lla s2,table
            {spills[0]}
            slli a0,a0,2
            add a1,a0,s2
            {spills[1]}
            lw a1,0(a1)
            add a0,s2,a1
            addi sp,sp,16
            ret
        none:
            lla a0,value0
            addi sp,sp,16
            ret
            .cfi_endproc
            .size pick,.-pick
            .section .rodata
            .balign 4
            {'.type table,@object' if symbol else ''}
        table:
            {index}
            {'.size table,.-table' if symbol else ''}
        after:
            .word {behind:#x}, 11, 12, 13
            .section {target},"{'a' if target == '.rodata' else 'aw'}",@progbits
            .balign 8
            {targets}
            .section .note.GNU-stack,"",@progbits
        '''

    def build(self, strip=False, **options):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        (self.root/'t.S').write_text(self.source(**options))
        binary = self.root/'original'
        subprocess.run([*FLAGS, str(self.root/'t.S'), '-o', str(binary)], check=True, capture_output=True)
        table = subprocess.run(['riscv64-linux-gnu-nm', str(binary)], check=True, capture_output=True, text=True)
        self.address = {l.split()[2]: int(l.split()[0], 16) for l in table.stdout.splitlines()}
        subprocess.run(['qemu-riscv64', str(binary)], check=True, timeout=10)
        if strip:
            subprocess.run(['riscv64-linux-gnu-strip', str(binary)], check=True)
        return binary

    def lift(self, binary, *flags):
        out = self.root/'lift.gtirb'
        run = subprocess.run(['ddisasm', str(binary), '--ir', str(out), '-j', '1', *flags],
                             capture_output=True, text=True)
        text = run.stdout+run.stderr
        if run.returncode:
            return None, text
        module = gtirb.IR.load_protobuf(out).modules[0]
        start = self.address['table']
        interval = next(i for i in module.byte_intervals if i.address <= start < i.address+i.size)
        entries = [isinstance(interval.symbolic_expressions.get(start+4*k-interval.address), gtirb.SymAddrAddr)
                   for k in range(self.ENTRIES+2)]
        return entries, text

    def check_rebuilt(self):
        """Move the sections apart, link again and run: a distance that stayed a number gives a wrong sum or a crash."""
        asm, rebuilt = self.root/'out.S', self.root/'rebuilt'
        subprocess.run(['gtirb-pprinter', '--ir', str(self.root/'lift.gtirb'), '--asm', str(asm),
                        '--policy', 'complete', '--shared', 'no'], check=True, capture_output=True)
        text = asm.read_text()
        self.assertRegex(text, r'\.section \.rodata')
        asm.write_text(re.sub(r'(\.section \.rodata[^\n]*\n)', r'\1.zero 4096\n', text, count=1))
        subprocess.run([*FLAGS, str(asm), '-o', str(rebuilt)], check=True, capture_output=True)
        subprocess.run(['qemu-riscv64', str(rebuilt)], check=True, timeout=10)

    complete = [True]*ENTRIES+[False, False]
    numbers = [False]*(ENTRIES+2)

    def assert_complete(self, *flags, **options):
        entries, log = self.lift(self.build(**options), *flags)
        self.assertEqual(entries, self.complete, log)
        self.assertNotIn('relative data table', log)
        self.check_rebuilt()

    def assert_unproven(self, **options):
        binary = self.build(**options)
        entries, log = self.lift(binary)
        self.assertIsNone(entries)
        self.assertRegex(log, f'relative data table at 0x{self.address["table"]:x} read at 0x[0-9a-f]+: .*end not proven')
        entries, log = self.lift(binary, '--allow-ambiguous-data-pointers')
        self.assertEqual(entries, self.complete, log)
        self.assertRegex(log, f'relative data table at 0x{self.address["table"]:x} read at 0x[0-9a-f]+: .*end not proven')
        self.check_rebuilt()

    def test_index_bound(self):
        for options in ({}, dict(spill=True), dict(strip=True)):
            with self.subTest(**options):
                self.assert_complete(guard=5, symbol=False, **options)

    def test_symbol_size(self):
        self.assert_complete(guard=None, symbol=True)

    def test_unknown_end_is_never_silent(self):
        self.assert_unproven(guard=None, symbol=False, strip=True)

    def test_word_behind_a_guessed_table_is_left_alone(self):
        """A small number behind the table decodes into the table's own section. It is not an entry."""
        self.assert_unproven(guard=None, symbol=False, strip=True, behind=12)

    def test_bound_beyond_the_table_is_no_proof(self):
        """An index range of 256 reaches past the table: the word behind it does not decode as an entry."""
        self.assert_unproven(guard=256, symbol=False, strip=True)

    def test_bound_across_another_object_is_no_proof(self):
        self.assert_unproven(guard=7, symbol=False, strip=True, reference_inside=True)

    def test_targets_in_the_same_section_stay_numbers(self):
        """Nothing breaks when the section moves as a whole, so nothing changes, not even without a proven end."""
        for guard in (5, None):
            with self.subTest(guard=guard):
                entries, log = self.lift(self.build(guard=guard, symbol=False, target='.rodata', strip=True))
                self.assertEqual(entries, self.numbers, log)
                self.assertNotIn('relative data table', log)
                self.check_rebuilt()


if __name__ == '__main__':
    unittest.main(verbosity=2)
