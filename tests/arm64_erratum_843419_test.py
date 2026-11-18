"""GNU ld leaves a moved load's retained relocation on its replacement B."""
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

import gtirb


@unittest.skipUnless(shutil.which("aarch64-linux-gnu-gcc"), "GNU AArch64 tools required")
class Arm64Erratum843419Test(unittest.TestCase):
    def test_retained_low_relocation_moves_with_load(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "input.S"
            source.write_text("""
                .text
                .globl _start
                .type _start, %function
            _start:
                adrp x2, .rodata+32
                str xzr, [sp, #-16]!
                mov w1, #1
                ldr q3, [x2, :lo12:.rodata+32]
                add sp, sp, #16
                umov x0, v3.d[0]
                mov x8, #93
                svc #0
                .size _start, .-_start
                .section .rodata
                .balign 16
                .zero 32
                .xword 37, 5
                .section .note.GNU-stack,"",%progbits
            """)
            cc = ["aarch64-linux-gnu-gcc", "-nostdlib", "-static", "-no-pie",
                  "-Wa,--fatal-warnings", "-Wl,--build-id=none"]
            original = root / "original"
            subprocess.run(cc + ["-Wl,--emit-relocs,--fix-cortex-a53-843419",
                                 "-Wl,-Ttext=0x410ffc,--section-start=.rodata=0x680500",
                                 source, "-o", original], check=True)
            symbols = subprocess.check_output(["nm", "-n", original], text=True)
            stub = int(re.search(r"^(\w+) t e843419@", symbols, re.M)[1], 16)
            ir = root / "lift.gtirb"
            subprocess.run(["ddisasm", original, "--ir", ir, "-j", "1",
                            "--relocation-complete-data"], check=True, timeout=60)
            module, = gtirb.IR.load_protobuf(ir).modules
            expressions = {
                interval.address + offset: expr
                for interval in module.byte_intervals if interval.address is not None
                for offset, expr in interval.symbolic_expressions.items()
            }
            for address, target, attrs in [(0x410ffc, 0x680520, set()),
                                           (0x411008, stub, set()),
                                           (stub, 0x680520, {"LO12"}),
                                           (stub + 4, 0x41100c, set())]:
                expr = expressions[address]
                self.assertIsInstance(expr, gtirb.SymAddrConst)
                self.assertEqual(expr.symbol.referent.address + expr.offset, target)
                self.assertEqual({a.name for a in expr.attributes}, attrs)
            printed = root / "printed.S"
            subprocess.run(["gtirb-pprinter", "--ir", ir, "--asm", printed], check=True)
            rewritten = root / "rewritten"
            subprocess.run(cc + ["-Wl,--section-start=.rodata=0x690710",
                                 printed, "-o", rewritten], check=True)
            if shutil.which("qemu-aarch64"):
                self.assertEqual(subprocess.run(["qemu-aarch64", rewritten],
                                                timeout=10).returncode, 37)


if __name__ == "__main__":
    unittest.main()
