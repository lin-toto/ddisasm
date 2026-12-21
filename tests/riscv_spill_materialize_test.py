"""Opt-in page materialization: each spilled AUIPC the certificate and the guess
refuse gets %pcrel_hi(original page) and numeric low halves; the consumer
appends "addi rd,rd,%pcrel_lo". Positive cases are checked by execution: the
lifted assembly, with that ADDI inserted, is relinked with data and code moved
and run under qemu-riscv64 (exit 0 iff every low half reads the right word).
"""
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

import gtirb

DDISASM = os.environ.get("DDISASM", "ddisasm")
PPRINTER = os.environ.get("PPRINTER", "gtirb-pprinter")
QEMU = os.environ.get("QEMU", "qemu-riscv64-static")
LAYOUT = """ENTRY(_start)
SECTIONS {
  .text 0x10000 : { *(.text) }
  .rodata 0x18000 : { *(.rodata) }
  .data DATA : { *(.data) }
  .sdata : { *(.sdata) }
  .tdata : { *(.tdata) }
  .bss 0x40000 (NOLOAD) : { *(.bss) }
  /DISCARD/ : { *(.riscv.attributes) *(.comment) *(.note*) }
}
"""
MAGIC = "0x1122334455667788"
HEAD = """.option norvc
.option norelax
.text
.globl _start
_start:
.cfi_startproc
call check
li a7,93
ecall
.cfi_endproc
check:
.cfi_startproc
addi sp,sp,-64
.cfi_def_cfa_offset 64
sd ra,56(sp)
.cfi_offset ra,-8
sd s1,48(sp)
.cfi_offset s1,-16
sd s2,40(sp)
.cfi_offset s2,-24
.Lhi: auipc a0,%pcrel_hi(target)
sd a0,24(sp)
lo_first: ld s1,%pcrel_lo(.Lhi)(a0)
"""
# s1 and s2 must both hold MAGIC.
TAIL = f"""li t0,{MAGIC}
xor s1,s1,t0
xor s2,s2,t0
or a0,s1,s2
ld ra,56(sp)
ld s1,48(sp)
ld s2,40(sp)
addi sp,sp,64
.cfi_def_cfa_offset 0
ret
.cfi_endproc
"""
DATA = f""".data
.p2align 3
pad: .zero 72
target: .dword {MAGIC}
other: .zero 16
"""
SHAPES_READER = "reader:\n.cfi_startproc\nld t1,0(a0)\ncallee_low: ld a0,%pcrel_lo(.Lhi)(t1)\nret\n.cfi_endproc\n"
SHAPES = {
    # The callee reads the page through an escaped frame address.
    "frame_alias": ("addi a0,sp,24\ncall reader\nmv s2,a0\n",
                    "reader:\n.cfi_startproc\nld t1,0(a0)\ncallee_low: ld a0,%pcrel_lo(.Lhi)(t1)\nret\n.cfi_endproc\n"),
    # The page is passed to a callee in a register.
    "call_argument": ("ld a0,24(sp)\ncall user\nmv s2,a0\n",
                      "user:\n.cfi_startproc\ncallee_low: ld a0,%pcrel_lo(.Lhi)(a0)\nret\n.cfi_endproc\n"),
    # The page is an outgoing stack argument read by the callee from its incoming area.
    "stack_argument": ("ld t0,24(sp)\nsd t0,0(sp)\ncall stackuser\nmv s2,a0\n",
                       "stackuser:\n.cfi_startproc\nld t1,0(sp)\ncallee_low: ld a0,%pcrel_lo(.Lhi)(t1)\nret\n.cfi_endproc\n"),
    # Stack-guard shape: a GOT page stays live and reaches a callee.
    "got_slot": ("ld a0,24(sp)\ncall gotuser\nmv s2,a0\n",
                 "gotuser:\n.cfi_startproc\nld t1,%pcrel_lo(.Lhi)(a0)\nld a0,0(t1)\nret\n.cfi_endproc\n"),
    # lz4 shape: the slot is recoloured to an unrelated pointer later (plus a frame escape).
    "recoloured_slot": ("addi a0,sp,24\ncall reader\nmv s2,a0\nla t5,other\nsd t5,24(sp)\n"
                        "ld t5,24(sp)\nsb zero,0(t5)\n", SHAPES_READER),
}


SOURCE_COPY = HEAD.replace("sd a0,24(sp)\n", ".option push\n.option rvc\nc.mv s2,a0\n.option pop\n") + \
    "li a0,0\ncall helper\nld s2,%pcrel_lo(.Lhi)(s2)\n" + TAIL + "helper:\n.cfi_startproc\nli a0,7\nret\n.cfi_endproc\n" + DATA + \
    ".bss\n.p2align 3\nfar: .zero 65536\n"  # keep the page away from the image end (no legacy raw-HI veto)


def source(shape, change=lambda s: s):
    body, extra = SHAPES[shape]
    return change(HEAD + body + TAIL + extra + DATA)


class SpillMaterializeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        for tool in ("riscv64-linux-gnu-gcc", DDISASM, PPRINTER, QEMU):
            if shutil.which(tool) is None:
                raise unittest.SkipTest(tool + " is required")

    def link(self, root, name, text, data="0x20000"):
        (root / (name + ".S")).write_text(text)
        (root / (name + ".ld")).write_text(LAYOUT.replace("DATA", data))
        subprocess.run(["riscv64-linux-gnu-gcc", "-march=rv64gc", "-mabi=lp64d", "-nostdlib", "-static",
                        "-Wl,--no-relax", "-Wl,-T," + str(root / (name + ".ld")), str(root / (name + ".S")),
                        "-o", str(root / name)], check=True, capture_output=True, text=True)
        return root / name

    def run_binary(self, binary):
        return subprocess.run([QEMU, str(binary)], capture_output=True, timeout=60).returncode

    def lift(self, root, binary, flag="--riscv-spill-materialize-sha256", key=None):
        args = [DDISASM, str(binary), "--ir", str(root / "out.gtirb"), "-j", "1"]
        if flag:
            args += [flag, key or hashlib.sha256(binary.read_bytes()).hexdigest()]
        return subprocess.run(args, capture_output=True, text=True)

    def relinked(self, root, insert_addi):
        """Print the lift, append the consumer's ADDI, and relink with moved data."""
        subprocess.run([PPRINTER, "--ir", str(root / "out.gtirb"), "--asm", str(root / "lift.S")],
                       check=True, capture_output=True, text=True)
        text = (root / "lift.S").read_text()
        if insert_addi:
            count = [0]

            def addi(match):
                count[0] += 1
                label = f".Lmat{count[0]}"
                return (f"{label}:\n{match[1]}auipc {match[2]},{match[3]}\n"
                        f"{match[1]}addi {match[2]},{match[2]},%pcrel_lo({label})\n")
            module = gtirb.IR.load_protobuf(str(root / "out.gtirb")).modules[0]
            A = gtirb.SymbolicExpression.Attribute
            pages = module.aux_data["riscvMaterializedPcrelPages"].data
            expressions = {b.address + o: e for b in module.byte_intervals if b.address is not None
                           for o, e in b.symbolic_expressions.items()}
            operands = {}
            for high, target in pages.items():
                e = expressions[high]
                if A.GOT in e.attributes:  # the consumer restores the page offset from the slot
                    word = int.from_bytes(next(module.code_blocks_on(high)).byte_interval.contents[
                        high - next(module.code_blocks_on(high)).byte_interval.address:][:4], "little")
                    page = high + (word & 0xfffff000) - ((word & 0x80000000) << 1)
                    operands[f"%got_pcrel_hi({e.symbol.name})"] = page - target
                else:
                    operands[f"%pcrel_hi({e.symbol.name}{'' if not e.offset else f'{e.offset:+d}'})"] = 0
            text, n = re.subn(r"^(\s*)auipc (\w+),\s*(%(?:got_)?pcrel_hi\([^)]*\))\s*$",
                              lambda m: addi(m) + (f"{m[1]}addi {m[2]},{m[2]},{operands[m[3]]}\n"
                                                   if operands[m[3]] else "") if m[3] in operands else m[0],
                              text, flags=re.M)
            n = sum(text.count(f"addi {r},{r},%pcrel_lo(.Lmat") for r in ("a0", "a1", "a2", "t0", "t1"))
            self.assertEqual(n, len(pages), text)
        return self.link(root, "moved", text.replace(".option norelax", ""), data="0x23458")

    def check_materialized(self, shape, change=lambda s: s, got=False):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = self.link(root, "bin", source(shape, change))
            self.assertEqual(self.run_binary(binary), 0)
            strict = self.lift(root, binary, flag=None)
            self.assertNotEqual(strict.returncode, 0, strict.stderr)
            p = self.lift(root, binary)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual(p.stderr.count("materialized RISC-V AUIPC page"), 1, p.stderr)
            module = gtirb.IR.load_protobuf(str(root / "out.gtirb")).modules[0]
            [(high, target)] = module.aux_data["riscvMaterializedPcrelPages"].data.items()
            self.assertIn((high, high, "materialized page"),
                          [tuple(r) for r in module.aux_data["riscvUnresolvedPcrelReferences"].data])
            A = gtirb.SymbolicExpression.Attribute
            expressions = {b.address + o: e for b in module.byte_intervals if b.address is not None
                           for o, e in b.symbolic_expressions.items()}
            hi = expressions[high]
            word = int.from_bytes(next(b for b in module.code_blocks_on(high)).byte_interval.contents[
                high - next(module.code_blocks_on(high)).byte_interval.address:][:4], "little")
            page = high + (word & 0xfffff000) - ((word & 0x80000000) << 1)
            self.assertEqual(A.GOT in hi.attributes, got)
            if got:
                self.assertEqual(hi.attributes, {A.GOT})
            else:
                self.assertEqual(hi.attributes, {A.PCREL, A.HI})
                self.assertEqual(hi.symbol.referent.address + hi.offset, page)
            self.assertFalse([e for e in expressions.values() if A.LO in e.attributes
                              and e.symbol.referent is not None and e.symbol.referent.address == high])
            # Without the consumer's ADDI the moved program reads the wrong word.
            self.assertNotEqual(self.run_binary(self.relinked(root, insert_addi=False)), 0)
            self.assertEqual(self.run_binary(self.relinked(root, insert_addi=True)), 0)

    def test_frame_alias(self):
        self.check_materialized("frame_alias")

    def test_call_argument(self):
        self.check_materialized("call_argument")

    def test_stack_argument(self):
        self.check_materialized("stack_argument")

    def test_got_slot(self):
        self.check_materialized("got_slot", lambda s: s.replace(
            "%pcrel_hi(target)", "%got_pcrel_hi(target)").replace(
            "lo_first: ld s1,%pcrel_lo(.Lhi)(a0)", "lo_first: ld s1,%pcrel_lo(.Lhi)(a0)\nld s1,0(s1)"), got=True)

    def test_recoloured_slot(self):
        self.check_materialized("recoloured_slot")

    def refused(self, text, reason):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            p = self.lift(root, self.link(root, "bin", text))
            self.assertNotEqual(p.returncode, 0, p.stderr)
            self.assertIn(reason, p.stderr)

    def test_different_displacements(self):
        self.refused(source("call_argument", lambda s: s.replace(
            "lo_first: ld s1,%pcrel_lo(.Lhi)(a0)\n", "lo_first: ld s1,%pcrel_lo(.Lhi)(a0)\nld t2,0(a0)\n")),
            "low halves complete different addresses")

    def test_memory_low_in_code(self):
        self.refused(source("call_argument", lambda s: s.replace("%pcrel_hi(target)", "%pcrel_hi(user)")),
                     "memory low half accesses code")

    def test_tls_target(self):
        self.refused(source("call_argument", lambda s: s.replace(".data\n.p2align 3\npad:", ".section .tdata,\"awT\",@progbits\n.p2align 3\npad:")),
                     "target is neither in a regular data section, a GOT slot nor a code block start")

    def test_one_past_end_address(self):
        # An ADDI naming the end of .data, which is also the start of .sdata.
        self.refused(source("call_argument", lambda s: s.replace("%pcrel_hi(target)", "%pcrel_hi(data_end)")
                            .replace("lo_first: ld s1,%pcrel_lo(.Lhi)(a0)", "lo_first: addi s1,a0,%pcrel_lo(.Lhi)\nld s1,-24(s1)")
                            .replace("callee_low: ld a0,%pcrel_lo(.Lhi)(a0)", "callee_low: addi a0,a0,%pcrel_lo(.Lhi)\nld a0,-24(a0)")
                            + "data_end:\n.section .sdata,\"aw\",@progbits\n.dword 7\n"),
                     "address low half at a section boundary")

    def test_tls_initial_exec_slot(self):
        # The IE GOT slot holds a TP offset; a plain GOT name would load an address instead.
        self.refused(source("got_slot", lambda s: s.replace("%pcrel_hi(target)", "%tls_ie_pcrel_hi(tvar)")
                            .replace("lo_first: ld s1,%pcrel_lo(.Lhi)(a0)", "lo_first: ld s1,%pcrel_lo(.Lhi)(a0)\nadd s1,s1,tp")
                            + ".section .tbss,\"awT\",@nobits\n.p2align 3\ntvar: .zero 8\n"),
                     "GOT slot holds TLS data")

    def test_register_copy(self):
        # yyjson write_f64_raw: the page is copied with c.mv and a later low half uses the copy.
        # Pairing leaves that low numeric against a %pcrel_hi page; the opt-in materializes.
        copy = SOURCE_COPY
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = self.link(root, "bin", copy)
            self.assertEqual(self.run_binary(binary), 0)
            p = self.lift(root, binary)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual(p.stderr.count("materialized RISC-V AUIPC page"), 1, p.stderr)
            self.assertEqual(self.run_binary(self.relinked(root, insert_addi=True)), 0)

    def test_register_copy_default_path_refuses(self):
        for copy in ("c.mv s2,a0", "mv s2,a0", "addi s2,a0,0"):
            with self.subTest(copy=copy), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                binary = self.link(root, "bin", SOURCE_COPY.replace("c.mv s2,a0", copy)
                                   .replace(".option rvc", ".option rvc" if copy.startswith("c.") else ".option norvc"),
                                   data="0x203f0")
                for flag in (None, "--riscv-spill-guess-sha256"):
                    p = self.lift(root, binary, flag=flag)
                    self.assertNotEqual(p.returncode, 0, p.stderr)
                    self.assertIn("copied AUIPC page", p.stderr)

    def test_cross_section_ignored_low_refuses(self):
        self.refused(source("recoloured_slot").replace(
            "sb zero,0(t5)", "sb zero,-8(t5)").replace(
            "pad: .zero 72", "pad: .zero 0"),
            "ignored low completes an address outside the target section")

    def test_wrong_digest(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            p = self.lift(root, self.link(root, "bin", source("call_argument")), key="0" * 64)
            self.assertNotEqual(p.returncode, 0)
            self.assertIn("--riscv-spill-materialize-sha256 does not match input", p.stderr)


if __name__ == "__main__":
    unittest.main()
