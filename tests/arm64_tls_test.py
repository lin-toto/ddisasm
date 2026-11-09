"""AArch64 Local-Exec and Initial-Exec TLS operands, with and without retained --emit-relocs relocations."""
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
    .type external_tls,%object
    .size external_tls,4
external_tls:
    .word 19
    .section .note.GNU-stack,"",@progbits
"""

EXECUTABLE = """
    .text
    .globl _start
    .type _start,%function
_start:
    mrs x8, tpidr_el0
external_ie:
    adrp x0, :gottprel:external_tls
external_ie_lo:
    ldr x0, [x0, :gottprel_lo12:external_tls]
    ldr w1, [x8, x0]
own_ie:
    adrp x2, :gottprel:own_tls
own_ie_lo:
    ldr x2, [x2, :gottprel_lo12:own_tls]
    ldr w3, [x8, x2]
own_ie_gap:
    adrp x6, :gottprel:own_tls
    add x7, x7, #1
own_ie_gap_lo:
    ldr x6, [x6, :gottprel_lo12:own_tls]
    ldr w7, [x8, x6]
le_hi:
    add x4, x8, :tprel_hi12:own_tls
le_lo:
    add x4, x4, :tprel_lo12_nc:own_tls
    ldr w5, [x4]
    bl wrapper
    mov x8, #93
    svc #0
    .size _start,.-_start
    .type wrapper,%function
wrapper:
    mrs x9, tpidr_el0
wrapper_hi:
    add x9, x9, :tprel_hi12:own_tls
wrapper_lo:
    add x0, x9, :tprel_lo12_nc:own_tls
    ret
    .size wrapper,.-wrapper
    .section .tdata,"awT",@progbits
    .p2align 4
    .word 7
    .globl own_tls
    .type own_tls,%object
    .size own_tls,4
own_tls:
    .word 23
    .section .note.GNU-stack,"",@progbits
"""


@unittest.skipUnless(shutil.which("aarch64-linux-gnu-gcc") and shutil.which("aarch64-linux-gnu-objcopy"),
                     "requires an AArch64 cross toolchain")
class Arm64TlsTest(unittest.TestCase):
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
            subprocess.run(["aarch64-linux-gnu-gcc", "-shared", "-nostdlib", str(root / "provider.S"),
                            "-Wl,-soname,libprovider.so", "-o", str(root / "libprovider.so")],
                           check=True, capture_output=True)
            retained = root / "retained"
            subprocess.run(["aarch64-linux-gnu-gcc", "-no-pie", "-nostdlib", str(root / "main.S"), "-L" + str(root),
                            "-lprovider", "-Wl,--emit-relocs", "-o", str(retained)], check=True, capture_output=True)
            stripped = root / "stripped"
            subprocess.run(["aarch64-linux-gnu-objcopy", "--remove-relocations=.text", str(retained), str(stripped)],
                           check=True, capture_output=True)
            listing = subprocess.check_output(["aarch64-linux-gnu-objdump", "-d", str(retained)], text=True)
            # GNU ld relaxes the executable's own IE access to MOVZ/MOVK of its TP offset.
            self.assertIn("movz\tx2, #0x0, lsl #16", listing)
            for binary in (retained, stripped):
                with self.subTest(binary=binary.name):
                    lifted = root / (binary.name + ".gtirb")
                    lift = subprocess.run(["ddisasm", str(binary), "--ir", str(lifted), "-j", "1"],
                                          check=True, capture_output=True, text=True)
                    # Mapping symbols in the rebased .tdata keep their place.
                    self.assertNotIn("Moving symbol", lift.stderr)
                    module = gtirb.IR.load_protobuf(lifted).modules[0]
                    forwarding = module.aux_data["symbolForwarding"].data
                    for label, attributes in (("external_ie", {A.GOT, A.TPREL}),
                                              ("external_ie_lo", {A.GOT, A.TPREL, A.LO12})):
                        expression = self.expression(module, label)
                        self.assertEqual(expression.attributes, attributes, label)
                        self.assertEqual(forwarding.get(expression.symbol, expression.symbol).name, "external_tls")
                    # The second relaxed pair is not adjacent: the compiler scheduled an ADD between them.
                    for label, attributes in (("own_ie", {A.TPREL, A.G1}), ("own_ie_lo", {A.TPREL, A.G0}),
                                              ("own_ie_gap", {A.TPREL, A.G1}), ("own_ie_gap_lo", {A.TPREL, A.G0}),
                                              ("le_hi", {A.TPREL, A.HI12}), ("le_lo", {A.TPREL, A.LO12}),
                                              ("wrapper_hi", {A.TPREL, A.HI12}), ("wrapper_lo", {A.TPREL, A.LO12})):
                        expression = self.expression(module, label)
                        self.assertEqual(expression.attributes, attributes, label)
                        self.assertEqual((expression.symbol.name, expression.offset), ("own_tls", 0), label)


if __name__ == "__main__":
    unittest.main()
