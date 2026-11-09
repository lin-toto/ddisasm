"""Global caller assertion covers scalar-only sections, never stripped inputs."""
import subprocess
import unittest
import gtirb
import ambiguous_data_pointer_test as baseline


class RelocationCompleteDataTest(unittest.TestCase):
    setUp = baseline.AmbiguousDataPointerTest.setUp
    build = baseline.AmbiguousDataPointerTest.build
    lift = baseline.AmbiguousDataPointerTest.lift
    data_expressions = baseline.AmbiguousDataPointerTest.data_expressions

    def scalar_only_source(self):
        return baseline.SOURCE.replace('    .globl numbers',
                                       '    .section .scalar_words,"a"\n    .globl numbers')

    def test_scalar_only_section_preserves_bytes_after_relayout(self):
        binary = self.build(('-Wl,--emit-relocs',), self.scalar_only_source())
        subprocess.run([str(binary)], check=True, timeout=10)
        sections = subprocess.check_output(['readelf','-SW',str(binary)], text=True)
        self.assertNotIn('.rela.scalar_words', sections)
        refused, _ = self.lift(binary)
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn('Refusing ambiguous data pointers', refused.stderr)
        result, ir = self.lift(binary, '--relocation-complete-data')
        self.assertEqual(result.returncode, 0, result.stderr)
        module = gtirb.IR.load_protobuf(ir).modules[0]
        self.assertEqual(self.data_expressions(module,'numbers',24), {})
        self.assertEqual(set(self.data_expressions(module,'pointer',8)), {0})
        assembly, rebuilt = self.root/'output.S', self.root/'rebuilt'
        subprocess.run(['gtirb-pprinter','--ir',str(ir),'--asm',str(assembly),
                        '--policy','complete','--shared','no'],check=True,capture_output=True)
        subprocess.run(['gcc','-nostdlib','-no-pie',str(assembly),'-o',str(rebuilt)],
                       check=True,capture_output=True)
        subprocess.run([str(rebuilt)], check=True, timeout=10)

    def test_without_static_tables_still_refuses(self):
        result, _ = self.lift(self.build(source=self.scalar_only_source()),
                              '--relocation-complete-data')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Refusing ambiguous data pointers',result.stderr)

    def test_default_covered_section_policy_is_unchanged(self):
        binary = self.build(('-Wl,--emit-relocs',))
        for options in ((), ('--relocation-complete-data',)):
            result, ir = self.lift(binary,*options)
            self.assertEqual(result.returncode, 0,result.stderr)
            m=gtirb.IR.load_protobuf(ir).modules[0]
            self.assertEqual(self.data_expressions(m,'numbers',24),{})
            self.assertEqual(set(self.data_expressions(m,'pointer',8)),{0})

    def test_abi_array_remains_symbolic(self):
        source = self.scalar_only_source() + '\n.section .init_array,"aw",@init_array\n.quad _start\n'
        result, ir = self.lift(self.build(('-Wl,--emit-relocs',),source),
                              '--relocation-complete-data')
        self.assertEqual(result.returncode,0,result.stderr)
        m=gtirb.IR.load_protobuf(ir).modules[0]
        section=next(s for s in m.sections if s.name=='.init_array')
        self.assertTrue(any(b.symbolic_expressions for b in section.byte_intervals))

if __name__=='__main__': unittest.main(verbosity=2)
