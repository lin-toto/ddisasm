"""Symbols and references inside a RISC-V jump table, with and without the two
options that keep them from ending the table."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import gtirb

import riscv_jump_table_bound_test as bound

CUT = 5  # the entry that the symbol names


@unittest.skipUnless(
    all(shutil.which(t) for t in ("ddisasm", bound.CC)),
    "RISC-V frontend and toolchain required",
)
class RiscvTableSymbolOptionsTests(unittest.TestCase):
    def entries(self, label, *options, reference=False):
        text = bound.source(bound.OUTER).replace(
            f".word .Lcase{CUT}-table\n",
            f"{label}:\n.word .Lcase{CUT}-table\n",
        )
        if reference:  # another function reads the entry as data
            text += (
                ".text\n.globl reader\n.type reader,@function\n"
                "reader:\n.cfi_startproc\n"
                f"lla a0,{label}\nlw a0,0(a0)\nret\n"
                ".cfi_endproc\n.size reader,.-reader\n"
            )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "t.S").write_text(text)
            subprocess.run(
                [
                    bound.CC, "-nostdlib", "-static", "-no-pie",
                    "-Wl,--no-relax", str(root / "t.S"),
                    "-o", str(root / "t"),
                ],
                check=True, capture_output=True,
            )
            names = subprocess.run(
                ["riscv64-linux-gnu-nm", str(root / "t")],
                check=True, capture_output=True, text=True,
            ).stdout
            table = next(
                int(line.split()[0], 16)
                for line in names.splitlines()
                if line.endswith(" table")
            )
            lift = subprocess.run(
                [
                    "ddisasm", str(root / "t"),
                    "--ir", str(root / "t.gtirb"), *options,
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(lift.returncode, 0, lift.stderr)
            module = gtirb.IR.load_protobuf(root / "t.gtirb").modules[0]
            [interval] = module.byte_intervals_on(table)
            offset = table - interval.address
            return [
                offset + 4 * i in interval.symbolic_expressions
                for i in range(bound.CASES)
            ]

    WHOLE = [True] * bound.CASES
    SHORT = [True] * CUT + [False] * (bound.CASES - CUT)

    def test_mapping_symbol(self):
        self.assertEqual(self.entries("$d"), self.SHORT)
        for option in (
            "--riscv-tables-ignore-stray-symbols",
            "--riscv-tables-trust-bounds",
        ):
            with self.subTest(option=option):
                self.assertEqual(self.entries("$d", option), self.WHOLE)

    def test_named_symbol(self):
        self.assertEqual(self.entries("inside"), self.SHORT)
        self.assertEqual(
            self.entries("inside", "--riscv-tables-ignore-stray-symbols"),
            self.SHORT,
        )
        self.assertEqual(
            self.entries("inside", "--riscv-tables-trust-bounds"), self.WHOLE
        )

    def test_data_reference(self):
        self.assertEqual(self.entries(".Linside", reference=True), self.SHORT)
        self.assertEqual(
            self.entries(
                ".Linside", "--riscv-tables-trust-bounds", reference=True
            ),
            self.WHOLE,
        )


if __name__ == "__main__":
    unittest.main()
