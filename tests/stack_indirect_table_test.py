"""A relative table destination spilled to a stack-indirect jump must relocate."""
from pathlib import Path
import subprocess
import tempfile
import unittest

import gtirb


class StackIndirectTableTest(unittest.TestCase):
    def test_relative_table_used_by_stack_indirect_jump(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root/'switch.S'
            source.write_text('''
                .text
                .globl _start
                .type _start,@function
            _start:
                mov $1,%edi
                lea table(%rip),%rdx
                movslq (%rdx,%rdi,4),%rax
                add %rdx,%rax
                sub $16,%rsp
                mov %rax,8(%rsp)
                xor %eax,%eax
                jmp *8(%rsp)
            case0:
                mov $42,%edi
                jmp finish
            case1:
                xor %edi,%edi
                jmp finish
            case2:
                mov $43,%edi
            finish:
                mov $60,%eax
                syscall
                .size _start,.-_start
                .section .rodata
                .p2align 2
            table:
                .long case0-table
                .long case1-table
                .long case2-table
                .section .note.GNU-stack,"",@progbits
            ''')
            original = root/'original'
            subprocess.run(['gcc','-nostdlib','-no-pie','-Wl,--emit-relocs',
                            str(source),'-o',str(original)],check=True,capture_output=True)
            subprocess.run([str(original)],check=True,timeout=10)
            lifted = root/'lift.gtirb'
            result = subprocess.run(['ddisasm',str(original),'--ir',str(lifted),'-j','1'],
                                    text=True,capture_output=True)
            self.assertEqual(result.returncode,0,result.stderr)
            module = gtirb.IR.load_protobuf(lifted).modules[0]
            table, = module.symbols_named('table')
            bi = table.referent.byte_interval
            for displacement in (0,4,8):
                expression = bi.symbolic_expressions[table.referent.offset+displacement]
                self.assertIsInstance(expression,gtirb.SymAddrAddr)
                self.assertIsInstance(expression.symbol1.referent,gtirb.CodeBlock)
                self.assertEqual(expression.symbol2.referent,table.referent)
            self.assertNotIn('Found integral symbol pointing into existing block',result.stderr)
            assembly, rewritten = root/'rewritten.S',root/'rewritten'
            subprocess.run(['gtirb-pprinter','--ir',str(lifted),'--asm',str(assembly),
                            '--policy','complete','--shared','no'],check=True,capture_output=True)
            subprocess.run(['gcc','-nostdlib','-no-pie',str(assembly),'-o',str(rewritten)],
                            check=True,capture_output=True)
            subprocess.run([str(rewritten)],check=True,timeout=10)


if __name__ == '__main__':
    unittest.main(verbosity=2)
