"""A mapping label in debug data must not replace the actual LSDA symbol."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import gtirb
from elftools.elf.elffile import ELFFile


@unittest.skipUnless(shutil.which('aarch64-linux-gnu-gcc') and shutil.which('ddisasm'),
                     'AArch64 compiler and DDisasm required')
class Arm64CfiSymbolIdentityTests(unittest.TestCase):
    def test_duplicate_mapping_label_selects_loaded_lsda(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/'debug.S').write_text('''
.section .debug_info
.local $d.31
$d.31: .word 0
''')
            (root/'app.S').write_text('''
.text
.global _start
_start:
.cfi_startproc
.cfi_lsda 0x1c, $d.31
ret
.cfi_endproc
.section .gcc_except_table,"a",@progbits
.local $d.31
$d.31:
.byte 255,255,1,0
''')
            for name in ('debug', 'app'):
                subprocess.run(['aarch64-linux-gnu-gcc', '-c', root/(name+'.S'),
                                '-o', root/(name+'.o')], check=True, capture_output=True)
            binary = root/'app'
            subprocess.run(['aarch64-linux-gnu-gcc', '-nostdlib', '-static', '-no-pie',
                            '-Wl,--emit-relocs', root/'debug.o', root/'app.o', '-o', binary],
                           check=True, capture_output=True)
            with binary.open('rb') as stream:
                elf = ELFFile(stream)
                target = elf.get_section_by_name('.gcc_except_table')['sh_addr']
            subprocess.run(['ddisasm', binary, '--ir', root/'app.gtirb', '-j', '1'],
                           check=True, capture_output=True)
            ir = gtirb.IR.load_protobuf(root/'app.gtirb')
            module = ir.modules[0]
            symbols = [symbol if isinstance(symbol, gtirb.Symbol) else ir.get_by_uuid(symbol) for directives in
                       module.aux_data['cfiDirectives'].data.values()
                       for directive, _, symbol in directives if directive == '.cfi_lsda']
            self.assertEqual(len(symbols), 1)
            self.assertIsInstance(symbols[0].referent, gtirb.DataBlock)
            self.assertEqual(symbols[0].referent.address, target)
            self.assertEqual(symbols[0].referent.section.name, '.gcc_except_table')


if __name__ == '__main__':
    unittest.main()
