"""A bound on one path into a switch must not cut off the retained PC32 fields of its table."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import gtirb
from gtirb_functions import Function
from gtirb_rewriting import Patch, RewritingContext, patch_constraints


def run(*command, **options):
    subprocess.run([str(word) for word in command], check=True, timeout=60, **options)


@patch_constraints()
def grow(context):
    return "nop\nnop\nnop"


@unittest.skipUnless(shutil.which("gcc"), "x64 compiler required")
class PartialBoundTableTest(unittest.TestCase):
    def test_retained_entries_survive_code_growth(self):
        source = Path(__file__).parent / "data/partial_bound_relative_table.S"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            original, lift, moved = root / "original", root / "lift.gtirb", root / "moved.gtirb"
            run("gcc", "-nostdlib", "-no-pie", "-Wl,--emit-relocs", source, "-o", original)
            run(original)
            run("ddisasm", original, "--ir", lift, "-j", "1")  # its messages show a division by zero

            ir = gtirb.IR.load_protobuf(lift)
            module = ir.modules[0]
            rodata = next(section for section in module.sections if section.name == ".rodata")
            fields = next(iter(rodata.byte_intervals)).symbolic_expressions
            self.assertEqual([type(fields[offset]) for offset in range(0, 32, 4)], [gtirb.SymAddrAddr] * 8)

            context = RewritingContext(module, Function.build_functions(module))
            for block in list(module.code_blocks):
                context.insert_at(block, 0, Patch.from_function(grow))
            context.apply()
            ir.save_protobuf(moved)
            assembly, rebuilt = root / "out.S", root / "rebuilt"
            run("gtirb-pprinter", "--ir", moved, "--asm", assembly, "--policy", "complete", "--shared", "no",
                "--skip-section", ".interp", ".dynamic", capture_output=True)
            run("gcc", "-nostdlib", "-no-pie", assembly, "-Wl,--section-start=.text=0x600000",
                "-Wl,--section-start=.rodata=0x800000", "-o", rebuilt)
            run(rebuilt)


if __name__ == "__main__":
    unittest.main()
