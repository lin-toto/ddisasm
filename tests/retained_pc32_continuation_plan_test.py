"""Unrelated data limits must not multiply retained-field lookups."""
from pathlib import Path
import subprocess
import tempfile
import unittest


class RetainedPC32ContinuationPlanTest(unittest.TestCase):
    def test_missing_adjacent_relocations_are_rejected_before_limits(self):
        source = (Path(__file__).resolve().parents[1] /
                  'src/datalog/arch/x86_64_symbolization.dl').read_text()
        rule = source[source.index('relative_jump_table_entry(EA,TableStart,4,TableStart,Dest,1,0):-'):]
        declarations = '''
.type address = unsigned
.decl binary_format(X:symbol)
.decl binary_type(X:symbol)
.decl relative_jump_table_entry(EA:address,Base:address,Size:unsigned,Ref:address,Dest:address,Scale:number,Offset:number)
.decl jump_table_max(Base:address,End:address)
.decl symbol(EA:address,Size:unsigned,Type:symbol,Binding:symbol,Visibility:symbol,Section:unsigned,Table:symbol,Index:unsigned,Name:symbol)
.decl data_segment(Beg:address,End:address)
.decl next_data_limit(Beg:address,End:address)
.decl relocation(EA:address,Type:symbol,Name:symbol,Addend:number,Index:unsigned,Section:symbol,Format:symbol)
.decl elf_static_relocation_section(Section:symbol)
.decl data_word(EA:address,Size:unsigned,Diff:number) inline
data_word(EA,Size,Diff) :- EA > 0, Size = 4, Diff = 2147483648 - as(EA,number) + 4.
.decl code(EA:address)
.input relative_jump_table_entry
.input jump_table_max
.input next_data_limit
.input relocation
.output relative_jump_table_entry
binary_format("ELF").
binary_type("EXEC").
elf_static_relocation_section(".rodata").
symbol(2147483648,0,"","","",1,".symtab",1,"target").
code(2147483648).
data_segment(1,2147483647).
'''
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bases = [0x100000 + 16 * n for n in range(5000)]
            (root / 'relative_jump_table_entry.facts').write_text(''.join(
                f'{b}\t{b}\t4\t{b}\t2147483648\t1\t0\n' for b in bases))
            (root / 'jump_table_max.facts').write_text(''.join(f'{b}\t{b}\n' for b in bases))
            (root / 'next_data_limit.facts').write_text(''.join(
                f'{n * 4}\t{n * 4 + 4}\n' for n in range(10000)) + '1048575\t2147483647\n')
            last = bases[-1]
            (root / 'relocation.facts').write_text(''.join(
                f'{b}\tPC32\ttarget\t0\t1\t.rodata\tRELA\n' for b in bases) +
                f'{last + 4}\tPC32\ttarget\t4\t1\t.rodata\tRELA\n')
            program = root / 'test.dl'
            program.write_text(declarations + rule)
            subprocess.run(['souffle', str(program), '-F', str(root), '-D', str(root)],
                           capture_output=True, check=True, timeout=5)
            rows = (root / 'relative_jump_table_entry.csv').read_text().splitlines()
            self.assertEqual(len(rows), 5001)
            self.assertIn(f'{last + 4}\t{last}\t4\t{last}\t2147483648\t1\t0', rows)


if __name__ == '__main__':
    unittest.main()
