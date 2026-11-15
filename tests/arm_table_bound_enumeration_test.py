"""A huge inferred table bound must not enumerate unmapped addresses."""
from pathlib import Path
import subprocess,tempfile,unittest

def nested_rules(source):
    start=source.index('// Alternatively, we could use subsumption')
    return source[start:].split('\n',1)[1].split('/**\nA jump table begins',1)[0].replace('reg_def_use.def_used','def_used')

class ArmTableBoundEnumerationTest(unittest.TestCase):
    def test_loaded_intersections_preserve_table_stride(self):
        source=(Path(__file__).resolve().parents[1]/'src/datalog/relative_jump_tables.dl').read_text()
        rule=nested_rules(source)
        declarations='''
.type address = unsigned
.decl jump_table_element_access(EA:unsigned,Size:unsigned,Start:unsigned,Reg:symbol)
.decl jump_table_max(Start:unsigned,End:unsigned)
.decl def_used(EA1:unsigned,Reg:symbol,EA2:unsigned,N:unsigned)
.decl loaded_section(Beg:unsigned,End:unsigned,Name:symbol)
.decl data_uword(EA:unsigned,Size:unsigned,Value:unsigned)
.output jump_table_max
jump_table_element_access(10,4,101,"A").
jump_table_element_access(20,4,1000,"R").
def_used(10,"R",20,0).
loaded_section(100,120,"first").
loaded_section(128,148,"second").
data_uword(105,4,3).
data_uword(129,4,5).
// Complete reads only, and the table's alignment is one byte past section start.
data_uword(128,4,99).
'''
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);results=[]
            for bound in [147,2**40]:
                p=root/'test.dl';p.write_text(declarations+f'jump_table_max(101,{bound}).\n'+rule)
                subprocess.run(['souffle','-MARCH_ARM64',str(p),'-D',str(root)],check=True,capture_output=True,timeout=3)
                rows=(root/'jump_table_max.csv').read_text().splitlines()
                results.append({x for x in rows if x.startswith('1000\t')})
            self.assertEqual(results,[{'1000\t1012','1000\t1020'}]*2)
    def test_equivalent_bounds_read_each_loaded_range_once(self):
        source=(Path(__file__).resolve().parents[1]/'src/datalog/relative_jump_tables.dl').read_text()
        declarations = """
.type address = unsigned
.decl jump_table_element_access(EA:unsigned,Size:unsigned,Start:unsigned,Reg:symbol)
.decl jump_table_max(Start:unsigned,End:unsigned)
.decl def_used(EA1:unsigned,Reg:symbol,EA2:unsigned,N:unsigned)
.decl loaded_section(Beg:unsigned,End:unsigned,Name:symbol)
.decl data_uword(EA:unsigned,Size:unsigned,Value:unsigned)
.decl result(Start:unsigned,End:unsigned)
.output result
result(S,E) :- jump_table_max(S,E), S != 101.
jump_table_element_access(10,4,101,"A").
jump_table_element_access(20,4,1000,"R").
jump_table_element_access(30,2,2000,"R").
def_used(10,"R",20,0).
def_used(10,"R",30,0).
loaded_section(100,262244,"first").
jump_table_max(101,1099511627776+I) :- I=range(0,10000).
data_uword(105,4,3).
data_uword(129,4,5).
"""
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);p=root/'test.dl';p.write_text(declarations+nested_rules(source))
            subprocess.run(['souffle','-MARCH_ARM64',str(p),'-D',str(root)],check=True,capture_output=True,timeout=3)
            self.assertEqual(set((root/'result.csv').read_text().splitlines()),
                             {'1000\t1012','1000\t1020','2000\t2006','2000\t2010'})

if __name__=='__main__':unittest.main()
