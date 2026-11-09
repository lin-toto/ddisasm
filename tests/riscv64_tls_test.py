"""RISC-V Local-Exec and Initial-Exec TLS operands, with and without retained --emit-relocs relocations."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import gtirb

A = gtirb.SymbolicExpression.Attribute

PROVIDER = """
    .section .tdata,"awT",@progbits
    .globl external_tls
    .type external_tls,@object
    .size external_tls,4
external_tls:
    .word 19
    .section .note.GNU-stack,"",@progbits
"""

# GNU ld relaxes Local-Exec to tp-relative accesses and keeps Initial-Exec GOT
# slots; the executable's own slot holds a constant TP offset.
EXECUTABLE = """
    .text
    .globl _start
    .type _start,@function
_start:
external_ie:
    la.tls.ie a0, external_tls
    add a0, a0, tp
    lw a1, 0(a0)
own_ie:
    la.tls.ie a2, own_tls
    add a2, a2, tp
    lw a3, 0(a2)
    lui a4, %tprel_hi(own_tls)
    add a4, a4, tp, %tprel_add(own_tls)
le_load:
    lw a5, %tprel_lo(own_tls)(a4)
    lui a6, %tprel_hi(own_tls)
    add a6, a6, tp, %tprel_add(own_tls)
le_address:
    addi a6, a6, %tprel_lo(own_tls)
    li a7, 93
    ecall
    .size _start,.-_start
    .section .tdata,"awT",@progbits
    .p2align 4
    .word 7
    # Local: objcopy --remove-relocations renumbers sections but not .dynsym's indices.
    .type own_tls,@object
    .size own_tls,4
own_tls:
    .word 23
    .section .note.GNU-stack,"",@progbits
"""


@unittest.skipUnless(shutil.which("riscv64-linux-gnu-gcc") and shutil.which("riscv64-linux-gnu-objcopy"),
                     "requires a RISC-V cross toolchain")
class Riscv64TlsTest(unittest.TestCase):
    def expression(self, module, label):
        block = next(module.symbols_named(label)).referent
        found = list(block.byte_interval.symbolic_expressions_at(range(block.address, block.address + 4)))
        self.assertEqual(len(found), 1, label)
        return found[0][2]

    def test_local_exec_and_initial_exec(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "provider.S").write_text(PROVIDER)
            (root / "main.S").write_text(EXECUTABLE)
            subprocess.run(["riscv64-linux-gnu-gcc", "-shared", "-nostdlib", str(root / "provider.S"),
                            "-Wl,-soname,libprovider.so", "-o", str(root / "libprovider.so")],
                           check=True, capture_output=True)
            retained = root / "retained"
            subprocess.run(["riscv64-linux-gnu-gcc", "-no-pie", "-nostdlib", str(root / "main.S"), "-L" + str(root),
                            "-lprovider", "-Wl,--emit-relocs", "-o", str(retained)], check=True, capture_output=True)
            stripped = root / "stripped"
            subprocess.run(["riscv64-linux-gnu-objcopy", "--remove-relocations=.text", str(retained), str(stripped)],
                           check=True, capture_output=True)
            listing = subprocess.check_output(["riscv64-linux-gnu-objdump", "-d", str(retained)], text=True)
            self.assertIn("lw\ta5,4(tp)", listing)
            self.assertIn("addi\ta6,tp,4", listing)
            for binary in (retained, stripped):
                with self.subTest(binary=binary.name):
                    lifted = root / (binary.name + ".gtirb")
                    subprocess.run(["ddisasm", str(binary), "--ir", str(lifted), "-j", "1"],
                                   check=True, capture_output=True)
                    module = gtirb.IR.load_protobuf(lifted).modules[0]
                    forwarding = module.aux_data["symbolForwarding"].data
                    for label, name, attributes in (("external_ie", "external_tls", {A.GOT, A.TPREL}),
                                                    ("own_ie", "own_tls", {A.GOT, A.TPREL}),
                                                    ("le_load", "own_tls", {A.TPREL, A.LO}),
                                                    ("le_address", "own_tls", {A.TPREL, A.LO})):
                        expression = self.expression(module, label)
                        self.assertEqual(expression.attributes, attributes, label)
                        self.assertEqual(forwarding.get(expression.symbol, expression.symbol).name, name, label)
                        self.assertEqual(expression.offset, 0, label)


if __name__ == "__main__":
    unittest.main()
