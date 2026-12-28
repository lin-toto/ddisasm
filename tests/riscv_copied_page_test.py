"""A low half that adds to a register copy of an AUIPC page.

DDisasm pairs an AUIPC with the low halves that use its own register. If the
page is copied first, the low half behind the copy stayed a number while the
AUIPC got a symbol: the moved program read the wrong word, without a message.
"""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

DDISASM = os.environ.get("DDISASM", "ddisasm")
LAYOUT = """ENTRY(_start)
SECTIONS {
  .text 0x10000 : { *(.text) }
  .data 0x203f0 : { *(.data) }
  .bss 0x40000 (NOLOAD) : { *(.bss) }
  /DISCARD/ : { *(.riscv.attributes) *(.comment) *(.note*) }
}
"""
# The large .bss keeps the page away from the end of the program.
SOURCE = """.option norelax
.text
.globl _start
_start:
.cfi_startproc
.Lhi: auipc a0,%pcrel_hi(target)
COPY
ld s1,%pcrel_lo(.Lhi)(a0)
li a0,0
ld s2,%pcrel_lo(.Lhi)(s2)
sub a0,s1,s2
li a7,93
ecall
.cfi_endproc
.data
.p2align 3
pad: .zero 72
target: .dword 0x1122334455667788
.bss
far: .zero 65536
"""


class RiscvCopiedPageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        for tool in ("riscv64-linux-gnu-gcc", DDISASM):
            if shutil.which(tool) is None:
                raise unittest.SkipTest(tool + " is required")

    def lift(self, copy):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "a.ld").write_text(LAYOUT)
            (root / "a.S").write_text(SOURCE.replace("COPY", copy))
            subprocess.run(
                [
                    "riscv64-linux-gnu-gcc", "-march=rv64gc", "-mabi=lp64d",
                    "-nostdlib", "-static", "-Wl,--no-relax",
                    "-Wl,-T," + str(root / "a.ld"), str(root / "a.S"),
                    "-o", str(root / "a"),
                ],
                check=True, capture_output=True, text=True,
            )
            return subprocess.run(
                [DDISASM, str(root / "a"), "--ir", str(root / "a.gtirb")],
                capture_output=True, text=True,
            )

    def test_low_half_behind_a_copy_is_refused(self):
        for copy in ("c.mv s2,a0", "mv s2,a0", "addi s2,a0,0"):
            with self.subTest(copy=copy):
                result = self.lift(copy)
                self.assertNotEqual(result.returncode, 0, result.stderr)
                self.assertIn("copied AUIPC page", result.stderr)

    def test_second_page_is_paired(self):
        # The same program without a copy: the register gets a page of its own.
        result = self.lift(".Lhi2: auipc s2,%pcrel_hi(target)")
        self.assertNotIn("copied AUIPC page", result.stderr)


if __name__ == "__main__":
    unittest.main()
