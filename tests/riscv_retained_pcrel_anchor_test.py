"""Retained LO provenance is complete per physical HI, including aliases."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import gtirb
from elftools.elf.elffile import ELFFile


@unittest.skipUnless(all(shutil.which(t) for t in (
    'ddisasm', 'riscv64-linux-gnu-gcc', 'qemu-riscv64')), 'RV tools required')
class RiscvRetainedPcrelAnchorTests(unittest.TestCase):
    def test_retained_spill_reload_and_mixed_alias_group(self):
        for retained, inferred_member in ((True, False), (True, True), (False, False)):
            with self.subTest(retained=retained, inferred_member=inferred_member), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                source = root/'pair.S'
                source.write_text('''
.option norvc
.option norelax
.text
.globl _start
.type _start,@function
_start:
hi:
hi_alias:
    auipc s0,%pcrel_hi(value)
    addi sp,sp,-16
    sd s0,0(sp)
    ld s1,0(sp)
low_load:
    lw a0,%pcrel_lo(hi)(s1)
low_store:
    sw a0,%pcrel_lo(hi_alias)(s1)
''' + ('low_plain:\n    lw a2,0(s0)\n' if inferred_member else '') + '''
    addi a0,a0,-37
    addi sp,sp,16
    li a7,93
    ecall
.size _start,.-_start
.data
value: .word 37
.section .note.GNU-stack,"",@progbits
''')
                binary, lift = root/'original', root/'lift.gtirb'
                command = ['riscv64-linux-gnu-gcc', '-nostdlib', '-static', '-no-pie',
                           '-Wl,--no-relax,-Ttext=0x10000,-Tdata=0x20000',
                           str(source), '-o', str(binary)]
                if retained:
                    command.append('-Wl,--emit-relocs')
                subprocess.run(command, check=True, capture_output=True)
                subprocess.run(['qemu-riscv64', str(binary)], check=True, capture_output=True, timeout=10)
                with binary.open('rb') as stream:
                    symbols = ELFFile(stream).get_section_by_name('.symtab')
                    addresses = {s.name: s['st_value'] for s in symbols.iter_symbols()}
                subprocess.run(['ddisasm', str(binary), '--ir', str(lift), '-j', '1'],
                               check=True, capture_output=True)
                module = gtirb.IR.load_protobuf(lift).modules[0]
                proof = module.aux_data.get('riscvRelocationBackedPcrelAnchors')
                self.assertIsNotNone(proof)
                proven = {getattr(s, 'uuid', s) for s in proof.data}
                if not retained:
                    self.assertFalse(proven)
                    continue
                attrs = gtirb.SymbolicExpression.Attribute
                wanted = ['low_load', 'low_store'] + (['low_plain'] if inferred_member else [])
                for name in wanted:
                    ea = addresses[name]
                    interval = next(bi for bi in module.byte_intervals
                                    if bi.address <= ea < bi.address + bi.size)
                    expression = interval.symbolic_expressions[ea - interval.address]
                    self.assertTrue({attrs.PCREL, attrs.LO} <= expression.attributes)
                    self.assertEqual(expression.symbol.referent.address, addresses['hi'])
                    self.assertEqual(expression.symbol.uuid in proven, not inferred_member)


if __name__ == '__main__':
    unittest.main(verbosity=2)
