"""A spilled AUIPC page is symbolized only with a complete spill certificate."""

from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import gtirb

# Near-frontier layout: the target is the last loaded byte range, so the
# raw-upper escape rules apply (the "spilled AUIPC" refusal class).
NEAR = """
ENTRY(_start)
SECTIONS {
  .text 0x10000 : { *(.text) }
  .bss 0x20000 (NOLOAD) : { *(.bss) }
  /DISCARD/ : { *(.riscv.attributes) *(.comment) *(.note*) }
}
"""
# Far layout: a large .bss follows the target, so no raw-upper check applies
# (the "multiple completed addresses" class from a recoloured slot).
FAR = """
ENTRY(_start)
SECTIONS {
  .text 0x10000 : { *(.text) }
  .data 0x20000 : { *(.data) }
  .bss 0x30000 (NOLOAD) : { *(.bss) }
  /DISCARD/ : { *(.riscv.attributes) *(.comment) *(.note*) }
}
"""

PROLOGUE = "addi sp,sp,-48\nsd ra,40(sp)\nsd s0,32(sp)\nsd s1,24(sp)\nmv s0,a0\n"
EPILOGUE = "li a0,0\nld ra,40(sp)\nld s0,32(sp)\nld s1,24(sp)\naddi sp,sp,48\nret\n"
HI = ".Lhi: auipc a0,%pcrel_hi(target)\n"
SPILL = "sd a0,8(sp)\nld s1,%pcrel_lo(.Lhi)(a0)\n"
RELOAD = "ld a0,8(sp)\nsd s1,%pcrel_lo(.Lhi)(a0)\n"

# (layout, body, certified). Every body starts with PROLOGUE and ends with EPILOGUE.
CASES = {
    # Positive: page spilled across a call and reloaded for its second low half.
    "spill_across_call": (NEAR, HI + SPILL + "mv a0,s0\ncall helper\n" + RELOAD, True),
    # Positive: a reloaded copy and a loop back edge.
    "reload_copy_loop": (NEAR, HI + SPILL + ".Lloop: mv a0,s0\ncall helper\nld t1,8(sp)\nmv t2,t1\n"
                         "sd s1,%pcrel_lo(.Lhi)(t2)\naddi s0,s0,-1\nbnez s0,.Lloop\n", True),
    # Positive (far): the slot is recoloured for an unrelated pointer that is
    # dereferenced after its reload; only the real low halves are paired.
    "recoloured_slot": (FAR, HI + SPILL + "mv a0,s0\ncall helper\n" + RELOAD + "sd s0,8(sp)\nmv a0,s0\ncall helper\n"
                        "ld a3,8(sp)\nld a4,16(a3)\n", True),
    # Negative: a frame address that may cover the slot reaches a callee.
    "frame_address": (NEAR, HI + SPILL + "mv a0,sp\ncall helper\n" + RELOAD, False),
    # Negative: a partial store may change the slot before the reload.
    "partial_store": (NEAR, HI + SPILL + "sw zero,12(sp)\n" + RELOAD + "li a0,0\n", False),
    # Negative: on one path the slot holds another value at the reload.
    "mixed_reaching_store": (NEAR, HI + SPILL + "beqz s0,1f\nsd s0,8(sp)\n1:\n" + RELOAD, False),
    # Negative: the reloaded page is passed as an argument.
    "page_argument": (NEAR, HI + SPILL + "mv a0,s0\ncall helper\nld a0,8(sp)\ncall helper\n"
                      "ld a0,8(sp)\nsd s1,%pcrel_lo(.Lhi)(a0)\n", False),
    # Negative: the reloaded page is combined with a scalar.
    "page_arithmetic": (NEAR, HI + SPILL + "mv a0,s0\ncall helper\nld a0,8(sp)\nadd a0,a0,s0\n"
                        "sd s1,%pcrel_lo(.Lhi)(a0)\n", False),
}


def source(layout, body):
    data = ".bss\n.p2align 3\ntarget: .zero 8\n" if layout is NEAR else \
        ".data\n.p2align 3\ntarget: .dword 1\n.zero 120\n.bss\npad: .zero 65536\n"
    return (".option norelax\n.text\n.globl _start\n_start:\n.cfi_startproc\n" + PROLOGUE + body + EPILOGUE +
            ".cfi_endproc\nhelper:\n.cfi_startproc\nli a0,1\nret\n.cfi_endproc\n" + data)


class RiscvSpillCertificateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        for tool in ("riscv64-linux-gnu-gcc", "ddisasm"):
            if shutil.which(tool) is None:
                raise unittest.SkipTest(tool + " is required")

    def build(self, root, name, layout, body):
        (root / "s.S").write_text(source(layout, body))
        (root / "link.ld").write_text(layout)
        binary = root / name
        subprocess.run(["riscv64-linux-gnu-gcc", "-march=rv64gc", "-nostdlib", "-static", "-Wl,--no-relax",
                        "-Wl,-T," + str(root / "link.ld"), str(root / "s.S"), "-o", str(binary)],
                       check=True, capture_output=True, text=True)
        return binary

    def test_cases(self):
        for name, (layout, body, certified) in CASES.items():
            with self.subTest(case=name), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                binary = self.build(root, name, layout, body)
                symbols = {l.split()[2]: int(l.split()[0], 16) for l in subprocess.run(
                    ["riscv64-linux-gnu-nm", str(binary)], check=True, capture_output=True,
                    text=True).stdout.splitlines() if len(l.split()) == 3}
                start, target = symbols["_start"], symbols["target"]
                dis = subprocess.run(["riscv64-linux-gnu-objdump", "-d", "--no-show-raw-insn", "-M", "no-aliases",
                                      str(binary)], check=True, capture_output=True, text=True).stdout
                hi = next(int(l.split(":")[0], 16) for l in dis.splitlines() if "auipc" in l)
                lows = [int(l.split(":")[0], 16) for l in dis.splitlines()
                        if ("(a0)" in l or "(t2)" in l) and ("ld\ts1" in l or "sd\ts1" in l)]
                deref = [int(l.split(":")[0], 16) for l in dis.splitlines() if "ld\ta4,16(a3)" in l]
                result = subprocess.run(["ddisasm", str(binary), "--ir", str(root / "out.gtirb"), "-j", "1"],
                                        capture_output=True, text=True)
                log = result.stdout + result.stderr
                if layout is NEAR and not certified:
                    self.assertNotEqual(result.returncode, 0, log)
                    # Refused by the spill fail-safe or by the legacy numeric-pair refusal.
                    self.assertTrue("through a stack spill" in log or "refusing numeric relocation fallback" in log, log)
                    continue
                self.assertEqual(result.returncode, 0, log)
                self.assertNotIn("unresolved RISC-V AUIPC pair", log)
                module = gtirb.IR.load_protobuf(str(root / "out.gtirb")).modules[0]
                exprs = {bi.address + off: e for bi in module.byte_intervals
                         for off, e in bi.symbolic_expressions.items()}
                A = gtirb.SymbolicExpression.Attribute
                high = exprs.get(hi)
                self.assertIsInstance(high, gtirb.SymAddrConst)
                self.assertEqual(high.symbol.referent.address + high.offset, target)
                self.assertTrue({A.PCREL, A.HI} <= set(high.attributes))
                for low in lows:
                    expr = exprs.get(low)
                    self.assertIsInstance(expr, gtirb.SymAddrConst, hex(low))
                    self.assertTrue({A.PCREL, A.LO} <= set(expr.attributes))
                    self.assertEqual(expr.symbol.referent.address, hi)
                for ea in deref:
                    self.assertNotIn(ea, exprs, "an ordinary dereference must stay numeric")
                self.assertGreater(start, 0)


if __name__ == "__main__":
    unittest.main()
