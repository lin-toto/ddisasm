"""LSDA successors contribute only unwind-preserved registers to liveness."""
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import gtirb


def disassemble(binary):
    output = binary.with_suffix('.gtirb')
    subprocess.run(['ddisasm', str(binary), '--ir', str(output), '-j', '1'],
                   check=True, capture_output=True)
    return gtirb.IR.load_protobuf(output).modules[0]


class ExceptionLiveRegistersTest(unittest.TestCase):
    def test_direct_and_indirect_exception_edges(self):
        cases = (
            ("gcc", "rbx", "r10", "xor %edx,%edx", "call __cxa_throw@PLT", "call *%r11",
             "mov %r10,%rsi\nmov %rbx,%rdi", "call _exit@PLT", "jmp",
             "push %rbx\n.cfi_adjust_cfa_offset 8\n.cfi_offset 3,-16", "pop %rbx", "mov %rsp,%rbx", 3),
            ("aarch64-linux-gnu-gcc", "x19", "x9", "mov x2,#0", "bl __cxa_throw", "blr x10",
             "mov x1,x9\nmov x0,x19", "bl _exit", "b",
             "stp x19,x30,[sp,#-16]!\n.cfi_adjust_cfa_offset 16\n.cfi_offset 19,-16\n.cfi_offset 30,-8",
             "ldp x19,x30,[sp],#16", "mov x19,sp", 19),
            ("riscv64-linux-gnu-gcc", "s2", "t0", "li a2,0", "call __cxa_throw@plt", "jalr t1",
             "mv a1,t0\nmv a0,s2", "call _exit@plt", "j",
             "addi sp,sp,-16\nsd s2,0(sp)\nsd ra,8(sp)\n.cfi_adjust_cfa_offset 16\n.cfi_offset 18,-16\n.cfi_offset 1,-8",
             "ld s2,0(sp)\nld ra,8(sp)\naddi sp,sp,16", "mv s2,sp", 18),
        )
        for cc, saved, volatile, prepare, direct, indirect, consume, finish, jump, save, restore, cfa, column in cases:
            if not shutil.which(cc):
                continue
            with self.subTest(compiler=cc), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                source = '.text\n'
                for name, call, has_pad in (("direct", direct, True),
                                            ("indirect", indirect, True),
                                            ("no_pad", direct, False)):
                    source += f'''
.globl {name}, {name}_before, {name}_call, {name}_pad
.type {name},@function
{name}:
.cfi_startproc
.cfi_personality 0x9b, personality_ref
.cfi_lsda 0x1b, {name}_lsda
{save}
{name}_before:
{prepare}
{name}_call:
{call}
{name}_end:
{jump} {name}_end
{name}_pad:
{consume}
{finish}
{jump} {name}_end
.cfi_endproc
.size {name},.-{name}
.section .gcc_except_table,"a",@progbits
{name}_lsda:
.byte 0xff,0xff,0x01
.uleb128 {name}_table_end-{name}_table
{name}_table:
.uleb128 {name}_call-{name}
.uleb128 {name}_end-{name}_call
.uleb128 {name + '_pad-' + name if has_pad else '0'}
.uleb128 0
{name}_table_end:
.text
'''
                # The function has no personality/LSDA of its own. Its saved
                # column is free at the first call, but becomes an unwind input
                # after restoring the initial CFI state (including its CFA).
                source += f'''.globl restored, restored_saved_call, restored_unsaved_call
.type restored,@function
restored:
.cfi_startproc
.cfi_remember_state
{save}
restored_saved_call:
{direct.replace('__cxa_throw', '__cxa_allocate_exception')}
{restore}
.cfi_restore_state
restored_unsaved_call:
{direct}
restored_end:
{jump} restored_end
.cfi_endproc
.size restored,.-restored
.globl cfa_frame, cfa_call
.type cfa_frame,@function
cfa_frame:
.cfi_startproc
{save}
{cfa}
.cfi_def_cfa_register {column}
cfa_call:
{direct}
cfa_end:
{jump} cfa_end
.cfi_endproc
.size cfa_frame,.-cfa_frame
'''
                source += '''.data
.balign 8
personality_ref: .quad __gxx_personality_v0
.section .note.GNU-stack,"",@progbits
'''
                assembly, binary = root / 'input.S', root / 'input.so'
                assembly.write_text(source)
                command = [cc, '-shared', '-nostdlib', '-Wl,--emit-relocs', str(assembly), '-o', str(binary)]
                result = subprocess.run(command, capture_output=True)
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                module = disassemble(binary)
                names = module.aux_data['liveRegisterNames'].data
                masks = module.aux_data['liveRegisterSets'].data

                def live(label, register):
                    block = next(module.symbols_named(label)).referent
                    return bool(masks[gtirb.Offset(block, 0)] & (1 << names.index(register)))

                for label in ('direct_call', 'direct_pad', 'direct_before', 'indirect_call', 'indirect_before'):
                    self.assertTrue(live(label, saved), (cc, label, saved))
                # The synthetic landing pad reads a volatile register too;
                # the unwinder does not carry that value from the call site.
                self.assertTrue(live('direct_pad', volatile))
                self.assertFalse(live('direct_call', volatile))
                self.assertFalse(live('direct_before', volatile))
                self.assertFalse(live('no_pad_before', saved))
                self.assertFalse(live('no_pad_call', saved))
                self.assertFalse(live('restored_saved_call', saved))
                self.assertTrue(live('restored_unsaved_call', saved))
                self.assertTrue(live('cfa_call', saved))

    @unittest.skipUnless(shutil.which('clang++') and shutil.which('riscv64-linux-gnu-g++'),
                         'Clang and RV64 toolchain required')
    def test_type_indirection_at_section_boundary(self):
        # Clang's RV64 DW.stub is the first object in .data and shares its
        # address with the end of .fini_array. The LSDA must follow the stub.
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, binary = root / 'input.cpp', root / 'input'
            source.write_text('namespace { struct Error {}; }\n'
                              'int main() { try { throw Error{}; } catch (Error&) {} }\n')
            subprocess.run(['clang++', '--target=riscv64-linux-gnu', '-O2', '-g',
                            '-no-pie', '-Wl,--emit-relocs', str(source), '-o', str(binary)],
                           check=True, capture_output=True)
            module = disassemble(binary)
            stub = next(s for s in module.symbols if s.name.endswith('.DW.stub'))
            table = next(s for s in module.sections if s.name == '.gcc_except_table')
            references = [s for interval in table.byte_intervals
                          for expr in interval.symbolic_expressions.values()
                          for s in expr.symbols
                          if isinstance(s.referent, gtirb.DataBlock)
                          and s.referent.address + (s.referent.size if s.at_end else 0)
                          == stub.referent.address]
            self.assertTrue(references)
            for symbol in references:
                self.assertFalse(symbol.at_end)
                self.assertEqual(symbol.referent.section, stub.referent.section)


if __name__ == '__main__':
    unittest.main()
