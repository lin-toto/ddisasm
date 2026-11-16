"""Adjacent switch tables must not acquire competing data-table expressions."""
from pathlib import Path
import subprocess,tempfile,unittest
DECLS='''
.type address = unsigned
.decl symbol_minus_symbol_candidate(E:address,S:unsigned,A:address,B:address,C:unsigned,O:number)
.decl relative_jump_table_entry(E:address,T:address,S:unsigned,R:address,D:address,C:number,O:number)
.decl binary_format(X:symbol)
.decl binary_isa(X:symbol)
.decl binary_type(X:symbol)
.decl jump_table_element_access(E:address,S:unsigned,T:address,R:symbol)
.decl arch_extend_load(E:address,O:unsigned,B:unsigned)
.decl value_reg(E:address,R:symbol,D:address,U:symbol,M:number,V:number,N:unsigned)
.decl reg_def_use_def_used(E:address,R:symbol,U:address,N:unsigned)
.decl const_value_reg_used(E:address,I:unsigned,D:address,R:symbol,V:number)
.decl arch_reg_reg_arithmetic_operation(E:address,D:symbol,A:symbol,B:symbol,M:number,O:number)
.decl instruction_get_dest_op(E:address,I:unsigned,O:unsigned)
.decl op_regdirect(O:unsigned,R:symbol)
.decl arch_register_size_bytes(R:symbol,S:unsigned)
.decl code(E:address)
.decl jump_table_max(T:address,E:address)
.decl defined_symbol(E:address,S:unsigned,T:symbol,B:symbol,V:symbol,I:unsigned,K:symbol,N:unsigned,Name:symbol)
.decl relocation(E:address,T:symbol,N:symbol,A:number,I:unsigned,S:symbol,K:symbol)
.decl elf_static_relocation_section(S:symbol)
.decl data_segment(B:address,E:address)
.decl data_word(E:address,S:unsigned,V:number)
.output symbol_minus_symbol_candidate
binary_format("ELF"). binary_isa("X64"). binary_type("EXEC").
jump_table_element_access(16,4,256,"R"). arch_extend_load(16,1,32).
value_reg(20,"D",16,"R",1,256,0). code(20).
// The first table has nine words. An inflated maximum reaches the next table.
jump_table_max(256,65536).
relocation(256,"PC32","",0,0,".rodata","RELA").
elf_static_relocation_section(".rodata"). data_segment(256,512).
// Genuine data-only entry must retain the fallback.
relocation(256,"PC32","",0,0,".rodata","RELA").
data_word(256,4,2048). data_segment(2304,2320).
'''
class AdjacentRelativeTableTest(unittest.TestCase):
 def test_code_entries_win_and_data_fallback_remains(self):
  source=(Path(__file__).resolve().parents[1]/'src/datalog/symbolization.dl').read_text();start=source.index('symbol_minus_symbol_candidate(EA,Size,Symbol1,Symbol2,as(Scale,unsigned),Offset):-');end=source.index('// Displacements in indirect operands',start);rules=source[start:end]
  for a,b in [('reg_def_use.def_used','reg_def_use_def_used'),('arch.extend_load','arch_extend_load'),('arch.reg_reg_arithmetic_operation','arch_reg_reg_arithmetic_operation'),('arch.register_size_bytes','arch_register_size_bytes')]:rules=rules.replace(a,b)
  facts='''
// Second table starts at 292 = 256 + 9*4; targets misbased by -36 land in data.
relative_jump_table_entry(300,292,4,292,2048,1,0).
relative_jump_table_entry(308,292,4,292,2112,1,0).
relocation(300,"PC32","",0,0,".rodata","RELA").
relocation(308,"PC32","",0,0,".rodata","RELA").
data_word(300,4,1756). data_word(308,4,1820).
data_segment(2012,2016). data_segment(2076,2080).
'''
  with tempfile.TemporaryDirectory() as td:
   p=Path(td);(p/'test.dl').write_text(DECLS+facts+rules)
   r=subprocess.run(['souffle','-MARCH_AMD64',str(p/'test.dl'),'-D',str(p)],capture_output=True,timeout=10)
   self.assertEqual(r.returncode,0,r.stderr.decode())
   self.assertEqual(set((p/'symbol_minus_symbol_candidate.csv').read_text().splitlines()),{'256\t4\t256\t2304\t1\t0','300\t4\t292\t2048\t1\t0','308\t4\t292\t2112\t1\t0'})
 def test_adjacent_data_selector_owns_its_fields(self):
  source=(Path(__file__).resolve().parents[1]/'src/datalog/symbolization.dl').read_text();start=source.index('symbol_minus_symbol_candidate(EA,Size,Symbol1,Symbol2,as(Scale,unsigned),Offset):-');end=source.index('// Displacements in indirect operands',start);rules=source[start:end]
  for a,b in [('reg_def_use.def_used','reg_def_use_def_used'),('arch.extend_load','arch_extend_load'),('arch.reg_reg_arithmetic_operation','arch_reg_reg_arithmetic_operation'),('arch.register_size_bytes','arch_register_size_bytes')]:rules=rules.replace(a,b)
  facts="""
// Both interpretations land in data, so the code-entry exclusion cannot help.
jump_table_element_access(32,4,292,"S"). arch_extend_load(32,1,32).
value_reg(36,"D",32,"S",1,292,0). code(36).
jump_table_max(292,296).
relocation(292,"PC32","",0,0,".rodata","RELA").
relocation(296,"PC32","",0,0,".rodata","RELA").
data_word(292,4,1756). data_word(296,4,1771).
data_segment(2012,2040). data_segment(2048,2080).
"""
  with tempfile.TemporaryDirectory() as td:
   p=Path(td);(p/'test.dl').write_text(DECLS+facts+rules)
   r=subprocess.run(['souffle','-MARCH_AMD64',str(p/'test.dl'),'-D',str(p)],capture_output=True,timeout=10)
   self.assertEqual(r.returncode,0,r.stderr.decode())
   self.assertEqual(set((p/'symbol_minus_symbol_candidate.csv').read_text().splitlines()),{'256\t4\t256\t2304\t1\t0','292\t4\t292\t2048\t1\t0','296\t4\t292\t2063\t1\t0'})
if __name__=='__main__':unittest.main()
