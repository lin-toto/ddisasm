"""The end pointer of an array stays with the array if it lies inside the next object."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import gtirb

TOOLS = ("ddisasm", "gtirb-pprinter", "riscv64-linux-gnu-gcc", "qemu-riscv64")
Attribute = gtirb.SymbolicExpression.Attribute


def run(*command):
    return subprocess.run([str(word) for word in command], check=True, capture_output=True, text=True, timeout=60)


@unittest.skipUnless(all(map(shutil.which, TOOLS)), "RISC-V toolchain required")
class RiscvEndPointerTests(unittest.TestCase):
    def test_array_terminator_inside_following_pointer(self):
        data = Path(__file__).parent / "data/rv_pair_classes"
        compiler = ["riscv64-linux-gnu-gcc", "-nostdlib", "-static", "-no-pie",
                    "-Wl,--no-relax,--build-id=none,-Ttext=0x10000"]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            original, lift = root / "original", root / "lift.gtirb"
            run(*compiler, "-Wl,--emit-relocs,--section-start=.data=0x20000", data / "interior_end.S",
                data / "interior_end_duplicate.S", "-o", original)
            run("qemu-riscv64", original)
            result = run("ddisasm", original, "--ir", lift, "-j", "1", "--relocation-complete-data")
            self.assertNotIn("integral symbol", result.stderr)

            module = gtirb.IR.load_protobuf(lift).modules[0]
            block = next(symbol.referent for symbol in module.symbols if symbol.name == "end_hi")
            expressions = block.byte_interval.symbolic_expressions
            high, low = expressions[block.offset], expressions[block.offset + 4]
            self.assertIsInstance(high, gtirb.SymAddrConst)
            self.assertIsNotNone(high.symbol.referent, "the end pointer needs a referent that can move")
            self.assertEqual(high.symbol.referent.address, 0x20000)
            self.assertEqual(high.offset, 468)
            self.assertEqual(low.symbol.referent.address, block.address)
            self.assertEqual(low.offset, 0)
            self.assertLessEqual({Attribute.HI, Attribute.PCREL}, set(high.attributes))
            self.assertIn(Attribute.LO, low.attributes)

            assembly, rebuilt = root / "out.S", root / "rebuilt"
            run("gtirb-pprinter", "--ir", lift, "--asm", assembly, "--policy", "complete", "--shared", "no")
            run(*compiler, "-Wl,--section-start=.data=0x30000", assembly, "-o", rebuilt)
            run("qemu-riscv64", rebuilt)


if __name__ == "__main__":
    unittest.main()
