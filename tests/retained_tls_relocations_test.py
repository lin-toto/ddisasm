"""x64 Initial-Exec and Local-Exec TLS operands, with and without retained --emit-relocs relocations."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import gtirb

TPOFF = gtirb.SymbolicExpression.Attribute.TPOFF
GOT = gtirb.SymbolicExpression.Attribute.GOT

PROVIDER = """
    .section .tdata,"awT",@progbits
    .globl external_tls
    .type external_tls,@object
    .size external_tls,4
external_tls:
    .long 19
    .section .note.GNU-stack,"",@progbits
"""

EXECUTABLE = """
    .text
    .globl _start
    .type _start,@function
_start:
external_ie:
    movq external_tls@GOTTPOFF(%rip),%rax
    movl %fs:(%rax),%edi
own_ie:
    movq own_tls@GOTTPOFF(%rip),%rcx
    addl %fs:(%rcx),%edi
    movq %fs:0,%rax
le_add:
    addq $own_tls@tpoff,%rax
    addl (%rax),%edi
    movq %fs:0,%rax
    movq %rax,%rdx
le_copy:
    addl own_tls@tpoff(%rdx),%edi
own_ie_add_fs:
    movq own_tls@GOTTPOFF(%rip),%rsi
    addq %fs:0,%rsi
    addl (%rsi),%edi
own_ie_add_tp:
    movq own_tls@GOTTPOFF(%rip),%rbp
    movq %fs:0,%rdx
    addq %rbp,%rdx
    addl (%rdx),%edi
own_ie_stored_fs:
    movq own_tls@GOTTPOFF(%rip),%rsi
    addq %fs:0,%rsi
    movq %rsi,sink(%rip)
own_ie_stored_tp:
    movq own_tls@GOTTPOFF(%rip),%rsi
    movq %fs:0,%r14
    addq %r14,%rsi
    movq %rsi,sink(%rip)
own_ie_spilled:
    movq own_tls@GOTTPOFF(%rip),%rax
    movq %rax,%rsi
    movq %rax,-8(%rsp)
    addq %fs:0,%rsi
    movq %rsi,sink(%rip)
    movq -8(%rsp),%rax
    addl %fs:(%rax),%edi
    movl $60,%eax
    syscall
    .size _start,.-_start
    .bss
    .p2align 3
sink:
    .zero 8
    .section .tdata,"awT",@progbits
    .p2align 4
    .long 7
    .globl own_tls
    .type own_tls,@object
    .size own_tls,4
own_tls:
    .long 23
    .section .note.GNU-stack,"",@progbits
"""


@unittest.skipUnless(shutil.which("gcc") and shutil.which("objcopy"), "requires an x64 ELF toolchain")
class RetainedTlsRelocationsTest(unittest.TestCase):
    def lift(self, root, binary):
        lifted = root / (binary.name + ".gtirb")
        subprocess.run(["ddisasm", str(binary), "--ir", str(lifted), "-j", "1"], check=True, capture_output=True)
        return gtirb.IR.load_protobuf(lifted).modules[0]

    def expression(self, module, label, field):
        # The labelled instruction's 32-bit displacement or immediate is at 'field'.
        block = next(module.symbols_named(label)).referent
        found = list(block.byte_interval.symbolic_expressions_at(range(block.address, block.address + 8)))
        self.assertEqual(len(found), 1, label)
        self.assertEqual(found[0][1], block.address - block.byte_interval.address + field, label)
        return found[0][2]

    def test_initial_exec_with_and_without_retained_relocations(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "provider.S").write_text(PROVIDER)
            (root / "main.S").write_text(EXECUTABLE)
            subprocess.run(["gcc", "-shared", "-nostdlib", str(root / "provider.S"), "-Wl,-soname,libprovider.so",
                            "-o", str(root / "libprovider.so")], check=True, capture_output=True)
            retained = root / "retained"
            subprocess.run(["gcc", "-no-pie", "-nostdlib", str(root / "main.S"), "-L" + str(root), "-lprovider",
                            "-Wl,--emit-relocs", "-o", str(retained)], check=True, capture_output=True)
            stripped = root / "stripped"
            subprocess.run(["objcopy", "--remove-relocations=.text", str(retained), str(stripped)],
                           check=True, capture_output=True)
            listing = subprocess.check_output(["objdump", "-d", str(retained)], text=True)
            # GNU ld relaxes the executable's own IE access to an immediate TP offset.
            self.assertIn("mov    $0xfffffffffffffff4,%rcx", listing)
            self.assertIn("R_X86_64_GOTTPOFF", subprocess.check_output(["readelf", "-r", str(retained)], text=True))
            self.assertNotIn(".rela.text", subprocess.check_output(["readelf", "-S", str(stripped)], text=True))
            for binary in (retained, stripped):
                with self.subTest(binary=binary.name):
                    module = self.lift(root, binary)
                    forwarding = module.aux_data["symbolForwarding"].data
                    external = self.expression(module, "external_ie", 3)
                    self.assertIsInstance(external, gtirb.SymAddrConst)
                    self.assertEqual(external.attributes, {GOT, TPOFF})
                    self.assertEqual(forwarding.get(external.symbol, external.symbol).name, "external_tls")
                    # Relaxed IE (movq $imm32,%rcx), LE added to %fs:0 (addq $imm32,%rax) and LE
                    # through a copy of %fs:0 (addl disp32(%rdx),%edi).
                    # The relaxed IE offset may also be added to %fs:0 or to a copy of the thread pointer,
                    # also when the resulting address is only stored, never dereferenced.
                    for label, field in (("own_ie", 3), ("le_add", 2), ("le_copy", 2), ("own_ie_add_fs", 3),
                                         ("own_ie_add_tp", 3), ("own_ie_stored_fs", 3), ("own_ie_stored_tp", 3),
                                         ("own_ie_spilled", 3)):
                        local = self.expression(module, label, field)
                        self.assertIsInstance(local, gtirb.SymAddrConst)
                        self.assertEqual(local.attributes, {TPOFF}, label)
                        self.assertEqual((local.symbol.name, local.offset), ("own_tls", 0), label)


if __name__ == "__main__":
    unittest.main()
