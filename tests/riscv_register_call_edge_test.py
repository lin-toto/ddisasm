"""A register call with one known target may have others: it never looks as if the known one were the only one."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import gtirb

CC = 'riscv64-linux-gnu-gcc'
SOURCE = '''
    .option norelax
    .text
    .globl _start
    .type _start,@function
_start:
    lla t1,callee
callsite:
    jalr t1
direct:
    call callee
    li a0,0
    li a7,93
    ecall
    .size _start,.-_start
    .type callee,@function
callee:
    ret
    .size callee,.-callee
    .section .note.GNU-stack,"",@progbits
'''


@unittest.skipUnless(all(shutil.which(t) for t in ('ddisasm', CC)), 'RISC-V frontend and toolchain required')
class RiscvRegisterCallEdgeTests(unittest.TestCase):
    def test_unknown_target_is_kept(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root/'t.S').write_text(SOURCE)
            subprocess.run([CC, '-nostdlib', '-static', '-no-pie', '-Wl,--no-relax', str(root/'t.S'), '-o',
                            str(root/'original')], check=True, capture_output=True)
            subprocess.run(['ddisasm', str(root/'original'), '--ir', str(root/'lift.gtirb'), '-j', '1'],
                           check=True, capture_output=True)
            module = gtirb.IR.load_protobuf(root/'lift.gtirb').modules[0]
            address = {s.name: s.referent.address for s in module.symbols if isinstance(s.referent, gtirb.CodeBlock)}
            calls = {b.address+b.size: [e.target for e in b.outgoing_edges if e.label.type == gtirb.EdgeType.Call]
                     for b in module.code_blocks}
            register = calls[address['direct']]
            self.assertEqual(sum(isinstance(t, gtirb.ProxyBlock) for t in register), 1)
            self.assertIn(address['callee'], [t.address for t in register if isinstance(t, gtirb.CodeBlock)])

    def targets(self, definitions):
        """The call edges of a call through t1 after `definitions`, in a shared library that imports `free`."""
        source = f'''
            .option norelax
            .text
            .globl caller
            .type caller,@function
        caller:
            .cfi_startproc
            addi sp,sp,-16
            sd ra,8(sp)
            {definitions}
        callsite:
            jalr t1
        after:
            ld ra,8(sp)
            addi sp,sp,16
            ret
            .cfi_endproc
            .size caller,.-caller
            .section .note.GNU-stack,"",@progbits
        '''
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root/'t.S').write_text(source)
            subprocess.run([CC, '-nostdlib', '-shared', '-Wl,--no-relax', str(root/'t.S'), '-o', str(root/'original')],
                           check=True, capture_output=True)
            names = subprocess.run(['riscv64-linux-gnu-nm', str(root/'original')], check=True, capture_output=True,
                                   text=True).stdout
            after = next(int(l.split()[0], 16) for l in names.splitlines() if l.endswith(' after'))
            subprocess.run(['ddisasm', str(root/'original'), '--ir', str(root/'lift.gtirb'), '-j', '1'],
                           check=True, capture_output=True)
            module = gtirb.IR.load_protobuf(root/'lift.gtirb').modules[0]
            block = next(b for b in module.code_blocks if b.address+b.size == after)
            named = {s.referent: s.name for s in module.symbols if isinstance(s.referent, gtirb.ProxyBlock)}
            return sorted(named.get(e.target, 'unknown') for e in block.outgoing_edges
                          if e.label.type == gtirb.EdgeType.Call)

    def test_imported_function_is_the_only_target(self):
        self.assertEqual(self.targets('la t1,free'), ['free'])
        self.assertEqual(self.targets('la t1,free\nbeqz a1,1f\nla t1,malloc\n1:'), ['free', 'malloc'])

    def test_imported_function_next_to_an_unknown_one(self):
        """Loaded, passed in by the caller, or both, and in both orders: the call must not look like a call to free."""
        for definitions in ('ld t1,0(a0)\nbnez t1,1f\nla t1,free\n1:',
                            'la t1,free\nbeqz a0,1f\nld t1,0(a0)\n1:',
                            'bnez t1,1f\nla t1,free\n1:',
                            'mv t1,a1\nbnez t1,1f\nla t1,free\n1:'):
            with self.subTest(definitions=definitions):
                self.assertEqual(self.targets(definitions), ['unknown'])


if __name__ == '__main__':
    unittest.main(verbosity=2)
