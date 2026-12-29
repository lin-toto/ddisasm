"""The label of an empty section belongs to the data that begin at its address, not to the end of the section before it."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import gtirb

SOURCE = """
.text
.globl _start
_start:
    lui a0,%hi(list_start)
    addi a0,a0,%lo(list_start)
    lui a1,%hi(value)
    addi a1,a1,%lo(value)
    sub a0,a0,a1
    li a7,93
    ecall
.section .first,"aw",@progbits
.globl first
first: .dword 1
.section .list,"aw",@progbits
.globl list_start
list_start:
.section .second,"aw",@progbits
.globl value
value: .dword 2
"""
TOOLS = ("ddisasm", "gtirb-pprinter", "riscv64-linux-gnu-gcc", "qemu-riscv64")


def run(*command, status=0):
    result = subprocess.run([str(word) for word in command], capture_output=True, text=True, timeout=60)
    assert result.returncode == status, (command, result.returncode, result.stderr)


@unittest.skipUnless(all(map(shutil.which, TOOLS)), "RISC-V toolchain required")
class RiscvEmptySectionTest(unittest.TestCase):
    def test_label_moves_with_the_data_behind_it(self):
        compiler = ["riscv64-linux-gnu-gcc", "-nostdlib", "-static", "-no-pie", "-Wl,--no-relax"]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, original, lift = root / "source.S", root / "original", root / "lift.gtirb"
            source.write_text(SOURCE)
            run(*compiler, "-Wl,--emit-relocs", source, "-o", original)
            run("qemu-riscv64", original)
            run("ddisasm", original, "--ir", lift)
            module = gtirb.IR.load_protobuf(lift).modules[0]
            label, = module.symbols_named("list_start")
            value, = module.symbols_named("value")
            self.assertFalse(label.at_end)
            self.assertIs(label.referent, value.referent)
            assembly, moved = root / "out.S", root / "moved"
            run("gtirb-pprinter", "--ir", lift, "--asm", assembly, "--policy", "complete", "--shared", "no")
            run(*compiler, "-Wl,--section-start=.second=0x40000", assembly, "-o", moved)
            run("qemu-riscv64", moved)


if __name__ == "__main__":
    unittest.main()
