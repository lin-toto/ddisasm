"""The bound of an index table must not make DDisasm read addresses again and again."""
from pathlib import Path
import subprocess
import tempfile
import unittest

DECLARATIONS = """
.type address = unsigned
.decl jump_table_element_access(EA:address,Size:unsigned,Start:address,Reg:symbol)
.decl jump_table_max(Start:address,End:address)
.decl def_used(EA1:address,Reg:symbol,EA2:address,N:unsigned)
.decl byte_interval(Beg:address,End:address)
.decl data_uword(EA:address,Size:unsigned,Value:unsigned)
.decl result(Start:address,End:address)
.output result
result(Start,End):- jump_table_max(Start,End), Start != 101.

// The table at 101 holds the index for the tables at 1000 and 2000.
jump_table_element_access(10,4,101,"A").
jump_table_element_access(20,4,1000,"R").
jump_table_element_access(30,2,2000,"R").
def_used(10,"R",20,0).
def_used(10,"R",30,0).
data_uword(105,4,3).
data_uword(129,4,5).
// Not an entry: the table starts one byte behind a multiple of four.
data_uword(128,4,99).
"""
EXPECTED = {"1000\t1012", "1000\t1020", "2000\t2006", "2000\t2010"}


class TableBoundEnumerationTest(unittest.TestCase):
    def run_rules(self, facts):
        source = Path(__file__).resolve().parents[1] / "src/datalog/relative_jump_tables.dl"
        rules = source.read_text()
        rules = rules[rules.index("jump_table_max(TableStart2,"):]
        rules = rules[:rules.index("/**\nA jump table begins")]
        with tempfile.TemporaryDirectory() as directory:
            program = Path(directory) / "test.dl"
            program.write_text(DECLARATIONS + facts + rules.replace("reg_def_use.def_used", "def_used"))
            subprocess.run(["souffle", str(program), "-D", directory],
                           check=True, capture_output=True, timeout=10)
            return set((Path(directory) / "result.csv").read_text().splitlines())

    def test_only_loaded_bytes_are_read(self):
        for bound in (147, 2**40):
            with self.subTest(bound=bound):
                self.assertEqual(EXPECTED, self.run_rules(f"""
                    byte_interval(100,120).
                    byte_interval(128,148).
                    jump_table_max(101,{bound}).
                """))

    def test_equal_ranges_are_read_once(self):
        self.assertEqual(EXPECTED, self.run_rules("""
            byte_interval(100,262244).
            jump_table_max(101,1099511627776+I):- I = range(0,10000).
        """))


if __name__ == "__main__":
    unittest.main()
