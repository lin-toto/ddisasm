"""A byte jump table with signed entries must not get an unsigned reading, too.

The dispatch loads a zero-extended byte and adds it sign-extended. An entry in
front of the base is negative. Read as unsigned, it points up to 1 KB behind the
base, into another function, and that function was taken for a target.
"""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import gtirb

DDISASM = os.environ.get("DDISASM", "ddisasm")
CASES = 8
SOURCE = """.text
.globl _start
_start:
    ldr w0, [sp]
    adrp x3, table
    add x3, x3, :lo12:table
again:
    tbnz w0, #31, case2
    cmp w0, #{last}
    b.hi out
    ldrb w0, [x3, w0, uxtw]
    adr x1, base
    add x0, x1, w0, sxtb #2
    br x0
case0:
    mov w0, #1
    b again
case1:
    mov w0, #2
    b again
base:
{cases}
out:
    mov x0, #0
    mov x8, #93
    svc #0
.type _start, %function
.size _start, . - _start
.p2align 2
// The unsigned readings of case0 and case1 end up in here.
.globl other
.type other, %function
other:
{filler}
    ret
.size other, . - other
.section .rodata
table:
    .byte (case0 - base) / 4
    .byte (case1 - base) / 4
{entries}
"""


def source(value_used_behind_the_jump):
    # x0 is the address of the target here, or the index on the direct way. A
    # landing pad looks the same: it reads x0, which the unwinder writes.
    body = "    mov x2, x0\n" if value_used_behind_the_jump else ""
    cases = "".join(
        f"case{i}:\n{body}    mov w0, #{i + 1}\n    b again\n"
        for i in range(2, CASES)
    )
    entries = "".join(
        f"    .byte (case{i} - base) / 4\n" for i in range(2, CASES)
    )
    filler = "    add x4, x4, #1\n" * 256
    return SOURCE.format(
        last=CASES - 1, cases=cases, entries=entries, filler=filler
    )


class Arm64SignedTableTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        for tool in ("aarch64-linux-gnu-gcc", "aarch64-linux-gnu-nm", DDISASM):
            if shutil.which(tool) is None:
                raise unittest.SkipTest(tool + " is required")

    def targets(self, text):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "a.S").write_text(text)
            subprocess.run(
                [
                    "aarch64-linux-gnu-gcc", "-nostdlib", "-static",
                    str(root / "a.S"), "-o", str(root / "a"),
                ],
                check=True, capture_output=True, text=True,
            )
            nm = subprocess.run(
                ["aarch64-linux-gnu-nm", str(root / "a")],
                check=True, capture_output=True, text=True,
            ).stdout
            symbols = {
                name: int(address, 16)
                for address, _, name in map(str.split, nm.splitlines())
            }
            result = subprocess.run(
                [DDISASM, str(root / "a"), "--ir", str(root / "a.gtirb")],
                capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            module = gtirb.IR.load_protobuf(str(root / "a.gtirb")).modules[0]
            [jump] = [
                block
                for block in module.code_blocks
                if any(
                    edge.label.type == gtirb.Edge.Type.Branch
                    and not edge.label.direct
                    for edge in block.outgoing_edges
                )
            ]
            found = {
                edge.target.address
                for edge in jump.outgoing_edges
                if isinstance(edge.target, gtirb.CodeBlock)
            }
            return found, {symbols[f"case{i}"] for i in range(CASES)}

    def test_targets_of_a_signed_table(self):
        for used in (False, True):
            with self.subTest(value_used_behind_the_jump=used):
                found, expected = self.targets(source(used))
                self.assertEqual(found, expected)


if __name__ == "__main__":
    unittest.main()
