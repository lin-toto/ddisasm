"""Retained local-anchor addends must survive disassembly and relayout once."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import gtirb
from elftools.elf.elffile import ELFFile


@unittest.skipUnless(all(shutil.which(t) for t in (
    'ddisasm', 'gtirb-pprinter', 'riscv64-linux-gnu-gcc', 'qemu-riscv64')),
    'RISC-V frontend and toolchain required')
class RiscvLocalRelocationAddendTests(unittest.TestCase):
    def check(self, duplicate):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            objects, sites, checks = [], {}, []
            for i in range(2):
                anchor = '.LANCHOR0' if duplicate else f'.LANCHOR{i}'
                asm = ['.option norvc', '.option norelax', '.text']
                for kind, offset, value in [('low', -16, 11+i),
                                            ('zero', 0, 21+i), ('high', 16, 31+i)]:
                    name = f'get_{kind}_{i}'
                    site = f'site_{name}'
                    sites[site] = f'data_{kind}_{i}'
                    asm += [f'.globl {name}', f'.type {name},@function', f'{name}:',
                            f'{site}:', f'auipc a1,%pcrel_hi({anchor}{offset:+d})',
                            f'lw a0,%pcrel_lo({site})(a1)', 'ret',
                            f'.size {name},.-{name}']
                    checks += [f'call {name}', f'li t0,{value}', 'bne a0,t0,fail']
                # Exercise both a store low relocation and an address-forming
                # ADDI. All three low forms share the same nonzero high addend.
                name = f'set_low_{i}'
                site = f'site_{name}'
                sites[site] = f'data_low_{i}'
                asm += [f'.globl {name}', f'.type {name},@function', f'{name}:',
                        f'{site}:', f'auipc a1,%pcrel_hi({anchor}-16)',
                        f'sw a0,%pcrel_lo({site})(a1)', 'ret',
                        f'.size {name},.-{name}']
                checks += [f'li a0,{71+i}', f'call {name}', f'call get_low_{i}',
                           f'li t0,{71+i}', 'bne a0,t0,fail']
                name = f'addr_high_{i}'
                site = f'site_{name}'
                sites[site] = f'data_high_{i}'
                asm += [f'.globl {name}', f'.type {name},@function', f'{name}:',
                        f'{site}:', f'auipc a0,%pcrel_hi({anchor}+16)',
                        f'addi a0,a0,%pcrel_lo({site})', 'ret',
                        f'.size {name},.-{name}']
                checks += [f'call {name}', 'lw a0,0(a0)', f'li t0,{31+i}',
                           'bne a0,t0,fail']
                asm += ['.data', '.balign 8']
                for kind, value in [('low', 11+i), ('zero', 21+i), ('high', 31+i)]:
                    if kind == 'zero':
                        asm.append(f'{anchor}:')
                    asm += [f'.globl data_{kind}_{i}', f'data_{kind}_{i}:',
                            f'.word {value}', '.zero 12']
                asm += ['.section .note.GNU-stack,"",@progbits']
                source = root/f'part{i}.S'
                source.write_text('\n'.join(asm)+'\n')
                obj = source.with_suffix('.o')
                subprocess.run(['riscv64-linux-gnu-gcc', '-c', str(source), '-o', str(obj)],
                               check=True, capture_output=True)
                objects.append(str(obj))
            start = root/'start.S'
            start.write_text('\n'.join([
                '.text', '.globl _start', '.type _start,@function', '_start:',
                *checks, 'li a0,0', 'j done', 'fail:', 'li a0,1',
                'done:', 'li a7,93', 'ecall', '.size _start,.-_start',
                '.section .note.GNU-stack,"",@progbits'])+'\n')
            binary, ir = root/'original', root/'lift.gtirb'
            flags = ['riscv64-linux-gnu-gcc', '-nostdlib', '-static', '-no-pie',
                     '-Wl,--no-relax']
            subprocess.run([*flags, '-Wl,--emit-relocs', str(start), *objects,
                            '-o', str(binary)], check=True, capture_output=True)
            subprocess.run(['qemu-riscv64', str(binary)], check=True, capture_output=True)
            with binary.open('rb') as stream:
                symbols = ELFFile(stream).get_section_by_name('.symtab')
                addresses = {s.name: s['st_value'] for s in symbols.iter_symbols()}
            subprocess.run(['ddisasm', str(binary), '--ir', str(ir), '-j', '1'],
                           check=True, capture_output=True)
            module = gtirb.IR.load_protobuf(ir).modules[0]
            for site, target in sites.items():
                with self.subTest(site=site):
                    address = addresses[site]
                    interval = next(bi for bi in module.byte_intervals
                                    if bi.address <= address < bi.address+bi.size)
                    expr = interval.symbolic_expressions[address-interval.address]
                    self.assertIsInstance(expr, gtirb.SymAddrConst)
                    self.assertEqual(expr.symbol.referent.address+expr.offset,
                                     addresses[target])
            asm, rebuilt = root/'out.S', root/'rebuilt'
            subprocess.run(['gtirb-pprinter', '--ir', str(ir), '--asm', str(asm),
                            '--policy', 'complete', '--shared', 'no'],
                           check=True, capture_output=True)
            subprocess.run([*flags, '-Wl,-Ttext=0x20000', str(asm), '-o', str(rebuilt)],
                           check=True, capture_output=True)
            subprocess.run(['qemu-riscv64', str(rebuilt)], check=True, capture_output=True)

    def test_duplicate_local_anchor_addends(self):
        self.check(duplicate=True)

    def test_unique_local_anchor_addends(self):
        self.check(duplicate=False)


if __name__ == '__main__':
    unittest.main(verbosity=2)
