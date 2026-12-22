"""A LUI constant that equals an address: a number stays a number, an address stays an address, and an undecided case is never silent."""
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

import gtirb

CC = 'riscv64-linux-gnu-gcc'
MEDLOW = ['-fno-pie', '-mcmodel=medlow']
MEDANY = ['-fno-pie', '-mcmodel=medany']

NUMBER = '''
#include <stdio.h>
#include <stdlib.h>
static const char text[256] = "read-only data that the number falls into";
%s long limit(long v) { %s return v > K ? K : v; }
int main(int c, char **v) {
    printf("%%ld %%c\\n", limit(c > 1 ? atol(v[1]) : 1L << 40), text[c]);
    return 0;
}
'''
STRINGS = '''
#include <stdio.h>
static const int tab[8] = {3, 1, 4, 1, 5, 9, 2, 6};
static long g[64];
__attribute__((noinline)) long f(long i) { return tab[i & 7] + g[i & 63]; }
__attribute__((noinline)) void h(const char *s) { puts(s); }
int main(int c, char **v) {
    g[c] = c;
    h("only passed to a call");
    printf("%ld\\n", f(c));
    return 0;
}
'''


@unittest.skipUnless(all(shutil.which(t) for t in ('ddisasm', CC, 'qemu-riscv64')),
                     'RISC-V frontend and toolchain required')
class RiscvLuiConstantTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def compile(self, name, source, flags):
        path = self.root/(name+'.c')
        path.write_text(source)
        subprocess.run([CC, *(['-O2'] if not any(f.startswith('-O') for f in flags) else []), *flags, '-c', str(path), '-o', str(self.root/(name+'.o'))],
                       check=True, capture_output=True)
        return self.root/(name+'.o')

    def link(self, objects, strip=False, relocations=False):
        out = self.root/'program'
        subprocess.run([CC, '-no-pie', '-Wl,--no-relax', *(['-Wl,--emit-relocs'] if relocations else []),
                        *map(str, objects), '-o', str(out)], check=True, capture_output=True)
        if strip:
            subprocess.run(['riscv64-linux-gnu-strip', str(out)], check=True)
        return out

    def symbols(self, binary):
        table = subprocess.run(['riscv64-linux-gnu-nm', str(binary)], check=True,
                               capture_output=True, text=True).stdout
        return {l.split()[2]: int(l.split()[0], 16) for l in table.splitlines() if len(l.split()) == 3}

    def lui_pairs(self, binary):
        """(address of the LUI, address of the ADDI, value) for every pair that forms an address of the image, from objdump"""
        text = subprocess.run(['riscv64-linux-gnu-objdump', '-d', '--no-show-raw-insn', '-M', 'no-aliases',
                               str(binary)], check=True, capture_output=True, text=True).stdout
        pairs, high = [], {}
        for line in text.splitlines():
            if line.endswith('>:'):
                high = {}
            m = re.match(r'\s+([0-9a-f]+):\s+(?:c\.)?(\w+)\s+(\w+),(\S+)', line)
            if m and m[2] == 'lui':
                high[m[3]] = (int(m[1], 16), int(m[4], 0) << 12)
            elif m and m[2] == 'addi' and m[4].split(',')[0] in high and ',' in m[4]:
                at, base = high[m[4].split(',')[0]]
                pairs.append((at, int(m[1], 16), base+int(m[4].split(',')[1].split()[0], 0)))
        return [p for p in pairs if p[2] >= 0x10000]

    def in_section(self, binary, name, address):
        table = subprocess.run(['riscv64-linux-gnu-readelf', '-SW', str(binary)], check=True,
                               capture_output=True, text=True).stdout
        found = re.search(r'\]\s+'+re.escape(name)+r'\s+\S+\s+([0-9a-f]+)\s+\S+\s+([0-9a-f]+)', table)
        start, size = (int(x, 16) for x in found.groups())
        return start <= address < start+size

    def lift(self, binary, *flags):
        out = self.root/'lift.gtirb'
        run = subprocess.run(['ddisasm', str(binary), '--ir', str(out), '-j', '1', *flags],
                             capture_output=True, text=True)
        text = run.stdout+run.stderr
        if run.returncode:
            return None, text
        module = gtirb.IR.load_protobuf(out).modules[0]
        return {i.address+o: e for i in module.byte_intervals for o, e in i.symbolic_expressions.items()}, text

    def number_program(self, inline, use, extra=(), strip=False):
        """a program whose constant K lies inside its own read-only data, 0x31 bytes into `text`"""
        source, value = NUMBER % (inline, use), 1 << 20
        for _ in range(3):
            obj = self.compile('number', source, [*extra[1:], f'-DK={value}'] if extra else [*MEDANY, f'-DK={value}'])
            binary = self.link([obj, *self.others])
            value = self.symbols(binary)['text']+0x31
        self.assertIn(value, [v for _, _, v in self.lui_pairs(binary)])
        if strip:
            subprocess.run(['riscv64-linux-gnu-strip', str(binary)], check=True)
        return binary, value

    others = ()
    MEDLOW_FILE = 'LUI constant kept as an address only because no compiled function reaches data with AUIPC'

    def sites(self, binary, value):
        return [(h, l) for h, l, v in self.lui_pairs(binary) if v == value]

    def assert_number(self, binary, value, *flags):
        expressions, log = self.lift(binary, *flags)
        self.assertIsNotNone(expressions, log)
        self.assertNotIn('ambiguous LUI', log)
        for high, low in self.sites(binary, value):
            self.assertNotIn(high, expressions)
            self.assertNotIn(low, expressions)
        return log

    def assert_named_as_number(self, log, high, low):
        self.assertIn(f'LUI constant kept as a number although it equals an address: 0x{high:x} '
                      f'with low half at 0x{low:x} ', log)

    def test_number_next_to_auipc_addresses(self):
        """`limit` is inlined into main, which forms its own data addresses with AUIPC: a number, and named as one."""
        for strip in (False, True):
            for flags in ((), ('--allow-ambiguous-data-pointers',)):
                with self.subTest(strip=strip, flags=flags):
                    binary, value = self.number_program('static inline', '', strip=strip)
                    log = self.assert_number(binary, value, *flags)
                    for high, low in self.sites(binary, value):
                        self.assert_named_as_number(log, high, low)

    def test_number_without_proof_is_reported(self):
        """The function shows no code model. The rest of the program does not prove anything about it."""
        for strip in (False, True):
            binary, value = self.number_program('__attribute__((noinline))', '', strip=strip)
            (high, low), = self.sites(binary, value)
            expressions, log = self.lift(binary)
            self.assertIsNone(expressions)
            self.assertIn(f'ambiguous LUI constant at 0x{high:x} with low half at 0x{low:x} ', log)
            expressions, log = self.lift(binary, '--allow-ambiguous-data-pointers')
            self.assertIsNotNone(expressions, log)
            self.assertIn(high, expressions)
            self.assertIn(f'ambiguous LUI constant at 0x{high:x} with low half at 0x{low:x} ', log)

    def test_medlow_program_that_only_passes_addresses(self):
        """No LUI address is ever dereferenced here, so nothing shows that the program forms addresses with LUI."""
        source = '''
            #include <stdio.h>
            int main(int c, char **v) { puts("first text"); puts("second text"); printf("%d %s\\n", c, "third text"); }
        '''
        for optimize in ('-O0', '-O1', '-O2', '-O3', '-Os'):
            for strip in (False, True):
                with self.subTest(optimize=optimize, strip=strip):
                    binary = self.link([self.compile('calls', source, [*MEDLOW, optimize])], strip=strip)
                    pairs = [p for p in self.lui_pairs(binary) if self.in_section(binary, '.rodata', p[2])]
                    self.assertGreaterEqual(len(pairs), 3)
                    for flags in ((), ('--allow-ambiguous-data-pointers',)):
                        expressions, log = self.lift(binary, *flags)
                        self.assertIsNotNone(expressions, log)
                        for high, low, _ in pairs:
                            self.assertIn(high, expressions)
                            self.assertIn(low, expressions)
                            self.assertIn(f'{self.MEDLOW_FILE}: 0x{high:x} with low half at 0x{low:x} ', log)

    def test_medlow_addresses_with_symbols_or_uses(self):
        binary = self.link([self.compile('strings', STRINGS, MEDLOW)], relocations=True)
        expressions, log = self.lift(binary)
        self.assertIsNotNone(expressions, log)
        pairs = self.lui_pairs(binary)
        self.assertGreaterEqual(len(pairs), 5)
        for high, low, _ in pairs:
            self.assertIn(high, expressions)
            self.assertIn(low, expressions)

    def test_medlow_string_argument_is_never_silent(self):
        """No symbol, no use, and no compiled AUIPC address in the file: an address, with a warning that names the site."""
        binary = self.link([self.compile('strings', STRINGS, MEDLOW)], strip=True)
        for flags in ((), ('--allow-ambiguous-data-pointers',)):
            expressions, log = self.lift(binary, *flags)
            self.assertIsNotNone(expressions, log)
            self.assertIn(self.MEDLOW_FILE, log)
            for high, low, _ in self.lui_pairs(binary):
                self.assertIn(high, expressions)
                self.assertIn(low, expressions)

    CALLBACK = '''
        #include <stdlib.h>
        #include <stdio.h>
        static int compare(const void *a, const void *b) { return *(const int *)a - *(const int *)b; }
        static void bye(void) { puts("bye"); }
        int main(int c, char **v) { int x[4] = {5, 3, c, 1}; %s qsort(x, 4, sizeof *x, compare); return x[0] - 1; }
    '''

    def callbacks(self, register):
        obj = self.compile('callbacks', self.CALLBACK % register, MEDLOW)
        symbols = self.symbols(self.link([obj]))
        binary = self.link([obj], strip=True)
        return binary, [p for p in self.lui_pairs(binary) if p[2] in (symbols['compare'], symbols.get('bye'))]

    def test_callback_in_stripped_medlow_program(self):
        """Without symbols the start of a function counts as an address in a medlow file, and is named."""
        binary, callbacks = self.callbacks('')
        self.assertEqual(len(callbacks), 1)
        expressions, log = self.lift(binary)
        self.assertIsNotNone(expressions, log)
        for high, low, _ in callbacks:
            self.assertIn(high, expressions)
            self.assertIn(low, expressions)
            self.assertIn(f'{self.MEDLOW_FILE}: 0x{high:x} with low half at 0x{low:x} ', log)

    def test_callback_next_to_library_code_is_named(self):
        """The C library's own `atexit` reaches data with AUIPC, so the file is not taken for medlow."""
        binary, callbacks = self.callbacks('atexit(bye);')
        self.assertEqual(len(callbacks), 2)
        self.assertIsNone(self.lift(binary)[0])
        expressions, log = self.lift(binary, '--allow-ambiguous-data-pointers')
        self.assertIsNotNone(expressions, log)
        for high, low, _ in callbacks:
            if high not in expressions:
                self.assert_named_as_number(log, high, low)

    def test_medany_program_that_only_reads_globals(self):
        """No address is formed, only words are read and written: not a medlow file."""
        source, value = '''
            static long g[512] = {1};
            __attribute__((noinline)) long limit(long v) { return v > K ? K : v; }
            int main(int c, char **v) { g[1] += c; return limit(g[1] + g[2]) != c; }
        ''', 1 << 20
        for _ in range(3):
            binary = self.link([self.compile('number', source, [*MEDANY, f'-DK={value}'])])
            value = self.symbols(binary)['g']+0x31
        (high, low), = self.sites(binary, value)
        expressions, log = self.lift(binary)
        self.assertIsNone(expressions)
        self.assertIn(f'ambiguous LUI constant at 0x{high:x} with low half at 0x{low:x} ', log)

    def test_number_equal_to_a_section_boundary_is_reported(self):
        source, value = NUMBER % ('__attribute__((noinline))', ''), 1 << 20
        for _ in range(3):
            binary = self.link([self.compile('number', source, [*MEDANY, f'-DK={value}'])], strip=True)
            table = subprocess.run(['riscv64-linux-gnu-readelf', '-SW', str(binary)], check=True,
                                   capture_output=True, text=True).stdout
            value = int(re.search(r'\.rodata\s+\S+\s+([0-9a-f]+)', table)[1], 16)
        (high, low), = self.sites(binary, value)
        expressions, log = self.lift(binary)
        self.assertIsNotNone(expressions, log)
        self.assertRegex(log, f'only because a name is at its value: 0x{high:x} with low half at 0x{low:x} '
                              r'\(value 0x[0-9a-f]+, (start|end) of \.')

    def test_mixed_code_models(self):
        """With medlow code in the program, AUIPC in the same function proves nothing: every open site is named."""
        medlow = self.compile('strings', STRINGS.replace('main(', 'other(').replace('return 0;', 'return c;'), MEDLOW)
        self.others = (medlow,)
        binary, value = self.number_program('static inline', '')
        self.assert_every_pair_is_an_address_or_named(binary)
        self.assertIn(f'ambiguous LUI constant at 0x{self.sites(binary, value)[0][0]:x} ',
                      self.lift(binary, '--allow-ambiguous-data-pointers')[1])

    def test_inline_assembly_address_in_medlow_code(self):
        """`la` in inline assembly is AUIPC in every code model."""
        source = '''
            #include <stdio.h>
            int counter[2000] = {5};
            __attribute__((noinline)) void f(int n) {
                int *p; __asm__("lla %0, counter" : "=r"(p)); p[1] = n; puts("text printed by f"); }
            int main(int c, char **v) { f(c); printf("%d\\n", counter[1]); return 0; }
        '''
        for strip in (False, True):
            with self.subTest(strip=strip):
                self.assert_every_pair_is_an_address_or_named(
                    self.link([self.compile('asm', source, MEDLOW)], strip=strip))

    def assert_every_pair_is_an_address_or_named(self, binary):
        expressions, log = self.lift(binary)
        self.assertIsNone(expressions)
        self.assertIn('Refusing ambiguous LUI constants', log)
        expressions, log = self.lift(binary, '--allow-ambiguous-data-pointers')
        self.assertIsNotNone(expressions, log)
        for high, low, _ in self.lui_pairs(binary):
            self.assertIn(high, expressions)
            self.assertIn(low, expressions)

    def test_undecided_number_next_to_medlow_is_reported(self):
        """The number's function has no AUIPC address and the program has medlow ones: named, not decided."""
        medlow = self.compile('strings', STRINGS.replace('main(', 'other(').replace('return 0;', 'return c;'), MEDLOW)
        self.others = (medlow,)
        binary, value = self.number_program('__attribute__((noinline))', '')
        high, _ = self.sites(binary, value)[0]
        expressions, log = self.lift(binary)
        self.assertIsNone(expressions)
        self.assertIn(f'ambiguous LUI constant at 0x{high:x} ', log)

    def test_number_equal_to_a_symbol_is_reported(self):
        """A symbol at the target is weak evidence: the address is kept, and the warning names site and symbol."""
        source, value = NUMBER % ('__attribute__((noinline))', ''), 1 << 20
        for _ in range(3):
            binary = self.link([self.compile('number', source, [*MEDANY, f'-DK={value}'])])
            value = self.symbols(binary)['text']
        sites = self.sites(binary, value)
        self.assertTrue(sites)
        for flags in ((), ('--allow-ambiguous-data-pointers',)):
            expressions, log = self.lift(binary, *flags)
            self.assertIsNotNone(expressions, log)
            for high, low in sites:
                self.assertIn(high, expressions)
                self.assertIn(low, expressions)
                self.assertRegex(log, f'only because a name is at its value: 0x{high:x} with low half at 0x{low:x} '
                                      r'\(value 0x[0-9a-f]+, symbol text\)')

    def test_label_inside_code_is_no_symbol_evidence(self):
        """A number that equals the address of a local label in the middle of a function stays a number."""
        source, value = NUMBER % ('static inline', '__asm__ volatile("spot%=:" ::);'), 1 << 20
        for _ in range(3):
            binary = self.link([self.compile('number', source, [*MEDANY, f'-DK={value}'])])
            value = min(v for n, v in self.symbols(binary).items() if n.startswith('spot'))
        self.assertTrue(self.sites(binary, value))
        self.assert_number(binary, value)
        _, log = self.lift(binary)
        self.assertNotIn('LUI constant', log)

    def test_startup_code_is_not_refused(self):
        """Its section boundaries keep their addresses. With symbols, or stripped, it needs no message."""
        for strip in (False, True):
            binary = self.link([self.compile('plain', 'int main(void){return 0;}', MEDANY)], strip=strip)
            expressions, log = self.lift(binary)
            self.assertIsNotNone(expressions, log)
            self.assertNotIn('LUI constant', log)


if __name__ == '__main__':
    unittest.main(verbosity=2)
