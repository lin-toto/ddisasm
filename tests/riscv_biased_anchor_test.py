"""A retained biased data anchor survives independent section placement."""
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
class RiscvBiasedAnchorTests(unittest.TestCase):
    def check_bias(self, fixture, owner, sites):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = Path(__file__).parent/'data'/'rv_pair_classes'/f'{fixture}.S'
            # GCC reuses these local names in different translation units.
            peer = root/'peer.S'
            peer.write_text('.data\nbiased_anchor:\n.quad 0\n'
                            '.section .note.GNU-stack,"",@progbits\n')
            flags = ['riscv64-linux-gnu-gcc', '-nostdlib', '-static', '-no-pie',
                     '-Wl,--build-id=none,--no-relax,-Ttext=0x10000']
            original, lift = root/'original', root/'lift.gtirb'
            subprocess.run([*flags, '-Wl,--emit-relocs',
                            '-Wl,--section-start=.data=0x20000,--section-start=.bss=0x20108',
                            str(source), str(peer), '-o', str(original)],
                           check=True, capture_output=True)
            with original.open('rb') as stream:
                symbols = ELFFile(stream).get_section_by_name('.symtab')
                self.assertEqual(sum(s.name == 'biased_anchor' for s in symbols.iter_symbols()), 2)
            subprocess.run(['qemu-riscv64', str(original)], check=True, timeout=10)
            subprocess.run(['ddisasm', str(original), '--ir', str(lift), '-j', '1',
                            '--relocation-complete-data'], check=True, capture_output=True)
            asm, rebuilt = root/'out.S', root/'rebuilt'
            subprocess.run(['gtirb-pprinter', '--ir', str(lift), '--asm', str(asm),
                            '--policy', 'complete', '--shared', 'no'],
                           check=True, capture_output=True)
            subprocess.run([*flags,
                            '-Wl,--section-start=.data=0x30000,--section-start=.bss=0x40000',
                            str(asm), '-o', str(rebuilt)], check=True, capture_output=True)
            result = subprocess.run(['qemu-riscv64', str(rebuilt)], timeout=10)
            self.assertEqual(result.returncode, 0, 'biased loads followed the wrong section')
            module = gtirb.IR.load_protobuf(lift).modules[0]
            for name, bias in sites:
                block = next(s.referent for s in module.symbols if s.name == name)
                expr = block.byte_interval.symbolic_expressions[block.offset]
                self.assertIsInstance(expr, gtirb.SymAddrConst)
                self.assertEqual(expr.symbol.referent.section.name, owner)
                self.assertEqual(expr.offset, bias)

    def test_bss_bias_keeps_its_owner_when_sections_move(self):
        self.check_bias('bss_bias', '.bss', [('bias64', -64), ('bias16', -16)])

    def test_data_bias_keeps_its_owner_when_sections_move(self):
        self.check_bias('data_bias', '.data', [('bias256', 256), ('bias264', 264)])


if __name__ == '__main__':
    unittest.main(verbosity=2)
