"""Retained RV operands preserve section ownership and physical value semantics."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import gtirb
from elftools.elf.elffile import ELFFile


@unittest.skipUnless(all(shutil.which(t) for t in (
    'ddisasm', 'gtirb-pprinter', 'riscv64-linux-gnu-gcc', 'qemu-riscv64')),
    'RV frontend and toolchain required')
class RiscvPairClassesTests(unittest.TestCase):
    def check(self, kind, variant="same-register"):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = Path(__file__).parent/'data'/'rv_pair_classes'/f'{kind}.S'
            if kind == 'retained_switch' and variant == 'different-register':
                text = source.read_text().replace(
                    'auipc t0,%pcrel_hi(table)\n addi t0,t0,%pcrel_lo(table_hi)',
                    'auipc a1,%pcrel_hi(table)\n addi t0,a1,%pcrel_lo(table_hi)')
                self.assertNotEqual(text, source.read_text())
                source = root/'input.S'
                source.write_text(text)
            if kind == 'exception_selector' and variant in ('compressed', 'saved-compressed'):
                text = source.read_text().replace('.option norvc', '.option rvc')
                source = root/'input.S'
                source.write_text(text)
            if kind == 'exception_selector' and variant.startswith('saved-'):
                text = source.read_text().replace(
                    'landing:\n sext.w a1,a1',
                    'landing:\n mv s5,a0\nselector:\n sext.w a1,a1')
                source = root/'input.S'
                source.write_text(text)
            binary, lift = root/'original', root/'lift.gtirb'
            flags = ['riscv64-linux-gnu-gcc', '-nostdlib', '-static', '-no-pie',
                     '-Wl,--build-id=none,--no-relax']
            layout = (['-Wl,--eh-frame-hdr'] if kind == 'rodata_end' else
                      ['-Wl,-Ttext=0x10000,-Tdata=0x30000,--section-start=.rodata=0x20000'])
            subprocess.run([*flags, *layout, '-Wl,--emit-relocs', str(source),
                            '-o', str(binary)], check=True, capture_output=True)
            subprocess.run(['qemu-riscv64', str(binary)], check=True,
                           capture_output=True, timeout=10)
            with binary.open('rb') as stream:
                elf = ELFFile(stream)
                addresses = {s.name: s['st_value'] for s in
                             elf.get_section_by_name('.symtab').iter_symbols()}
                rodata = elf.get_section_by_name('.rodata')
                end = rodata['sh_addr'] + rodata['sh_size'] if rodata else None
            result = subprocess.run(['ddisasm', str(binary), '--ir', str(lift),
                                     '-j', '1', '--relocation-complete-data'],
                                    text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            module = gtirb.IR.load_protobuf(lift).modules[0]
            def expression(name):
                ea = addresses[name]
                bi = next(b for b in module.byte_intervals
                          if b.address <= ea < b.address+b.size)
                return bi.symbolic_expressions.get(ea-bi.address)
            self.assertEqual(module.aux_data['riscvUnresolvedPcrelReferences'].data, [])
            if kind == 'rodata_end':
                for site, target in [('hi_end', 'rodata_end'), ('hi_biased', 'biased_anchor')]:
                    expr = expression(site)
                    self.assertIsInstance(expr, gtirb.SymAddrConst)
                    self.assertEqual(expr.symbol.referent.section.name, '.rodata')
                    symbol_address = expr.symbol.referent.address
                    if expr.symbol.at_end:
                        symbol_address += expr.symbol.referent.size
                    self.assertEqual(symbol_address, end)
                    self.assertEqual(symbol_address+expr.offset, addresses[target])
            elif kind == 'retained_switch':
                # These are ordinary loads from a locally defined base. A false
                # switch edge used to carry the earlier raw AUIPC into them.
                self.assertIsNone(expression('ordinary_load'))
                self.assertIsNone(expression('ordinary_load2'))
            else:
                self.assertIsNone(expression('selector' if variant.startswith('saved-') else 'landing'))
                self.assertIsInstance(expression('producer_hi'), gtirb.SymAddrConst)
            asm, rebuilt = root/'out.S', root/'rebuilt'
            subprocess.run(['gtirb-pprinter', '--ir', str(lift), '--asm', str(asm),
                            '--policy', 'complete', '--shared', 'no'],
                           check=True, capture_output=True)
            result = subprocess.run([*flags, '-Wl,-Ttext=0x40000', str(asm),
                                     '-o', str(rebuilt)], text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            subprocess.run(['qemu-riscv64', str(rebuilt)], check=True,
                           capture_output=True, timeout=10)

    def test_rodata_end_and_biased_anchor(self):
        self.check('rodata_end')

    def test_retained_switch_uses_decoded_register_values(self):
        for variant in ('same-register', 'different-register'):
            with self.subTest(variant=variant):
                self.check('retained_switch', variant)

    def test_unwind_selector_is_not_a_returned_auipc_low(self):
        for variant in ('full-width', 'compressed'):
            with self.subTest(variant=variant):
                self.check('exception_selector', variant)

    def test_unwind_selector_after_saved_exception(self):
        for variant in ('saved-full-width', 'saved-compressed'):
            with self.subTest(variant=variant):
                self.check('exception_selector', variant)


if __name__ == '__main__':
    unittest.main(verbosity=2)
