"""AArch64: "add w1,w1,#0" clears the upper half of x1. It is never padding."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import gtirb

CC = "aarch64-linux-gnu-gcc"
TOOLS = ("ddisasm", "gtirb-pprinter", CC, "qemu-aarch64")
SOURCE = """
    .text
    .globl _start
    .type _start, %function
_start:
    ldr w0, [sp]  // argc, 1
    sub w0, w0, #1
    mov x5, #0x100000000
    adrp x3, table
    add x3, x3, :lo12:table
again:
    cmp w0, #3
    b.hi out
    ldrb w0, [x3, w0, uxtw]
    adr x1, base
    add x0, x1, w0, sxtb #2
    br x0
base:
narrow_add:
    add w5, w5, #0
    cbnz x5, failed
    mov x5, #0x100000000
    mov w0, #1
    b again
narrow_sub:
    sub w5, w5, #0
    cbnz x5, failed
    mov w0, #2
    b again
nothing:
    nop
    mov w0, #3
    b again
last:
    mov w0, #4
    b again
out:
    mov x0, #0
    b leave
failed:
    mov x0, #1
leave:
    mov x8, #93
    svc #0
    .size _start, .-_start
    .section .rodata
table:
    .byte (narrow_add - base) / 4
    .byte (narrow_sub - base) / 4
    .byte (nothing - base) / 4
    .byte (last - base) / 4
    .section .note.GNU-stack,"",%progbits
"""


@unittest.skipUnless(
    all(shutil.which(tool) for tool in TOOLS),
    "AArch64 frontend and toolchain required",
)
class Arm64NarrowNopTests(unittest.TestCase):
    def test_zero_extension_at_a_switch_target_is_kept(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)

            def run(*argv, **options):
                return subprocess.run(
                    [str(a) for a in argv],
                    check=True, capture_output=True, text=True, **options
                ).stdout

            flags = [CC, "-nostdlib", "-static", "-no-pie"]
            (root / "t.S").write_text(SOURCE)
            run(*flags, root / "t.S", "-o", root / "original")
            run("qemu-aarch64", root / "original", timeout=10)
            run("ddisasm", root / "original", "--ir", root / "lift.gtirb")
            module = gtirb.IR.load_protobuf(root / "lift.gtirb").modules[0]
            listing = run(
                "aarch64-linux-gnu-objdump", "-d", "--no-show-raw-insn",
                root / "original",
            )
            narrow = [
                int(line.split(":")[0], 16)
                for line in listing.splitlines()
                if line.endswith("w5, w5, #0x0")
            ]
            self.assertEqual(len(narrow), 2, listing)
            [jump] = [
                block
                for block in module.code_blocks
                if any(
                    edge.label.type == gtirb.Edge.Type.Branch
                    and not edge.label.direct
                    and isinstance(edge.target, gtirb.CodeBlock)
                    for edge in block.outgoing_edges
                )
            ]
            targets = [edge.target.address for edge in jump.outgoing_edges]
            # "nop" is padding: the entry may lead to the instruction behind it.
            self.assertEqual(len(targets), 5, [hex(t) for t in targets])
            for address in narrow:
                self.assertIn(address, targets, hex(address))
            run(
                "gtirb-pprinter", "--ir", root / "lift.gtirb",
                "--asm", root / "out.S",
                "--policy", "complete", "--shared", "no",
            )
            run(*flags, root / "out.S", "-o", root / "rebuilt")
            run("qemu-aarch64", root / "rebuilt", timeout=10)


if __name__ == "__main__":
    unittest.main()
