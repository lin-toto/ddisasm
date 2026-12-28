"""A spilled AUIPC page is symbolized only with a complete spill certificate.

Each case is a small RV64 program with one spilled AUIPC. Labels name the
instructions whose symbolization is asserted exactly: `lo_*` must carry
%pcrel_lo of the AUIPC (and no other instruction may), `deref` must stay
numeric. NEAR places the target at the end of the loaded image (the raw-upper
veto applies, so a certificate changes the outcome); FAR places it below a
large .bss (no veto: the certificate result is read from the relation dump).
"""

from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

import gtirb

NEAR = """ENTRY(_start)
SECTIONS {
  .text 0x10000 : { *(.text) }
  .rodata 0x18000 : { *(.rodata) }
  .bss 0x20000 (NOLOAD) : { *(.bss) }
  /DISCARD/ : { *(.riscv.attributes) *(.comment) *(.note*) }
}
"""
FAR = """ENTRY(_start)
SECTIONS {
  .text 0x10000 : { *(.text) }
  .rodata 0x18000 : { *(.rodata) }
  .data 0x20000 : { *(.data) }
  .bss 0x30000 (NOLOAD) : { *(.bss) }
  /DISCARD/ : { *(.riscv.attributes) *(.comment) *(.note*) }
}
"""
# Reviewer's partial-pop probe: the second low half follows an SP increment.
POP_LAYOUT = """ENTRY(_start)
SECTIONS {
  .text 0x10000 : { *(.text) }
  .eh_frame 0x12000 : { *(.eh_frame) }
  .data 0x20180 : { *(.data) }
  .bss 0x30000 (NOLOAD) : { *(.bss) }
}
"""
POP_SOURCE = """.option norvc
.option norelax
.text
.global _start
.type _start,@function
_start:
    .cfi_startproc
    jal ra,check_pair
    li a7,93
    ecall
    .cfi_endproc
.size _start,.-_start
.type check_pair,@function
check_pair:
    .cfi_startproc
    addi sp,sp,-64
    .cfi_def_cfa_offset 64
.Lhi:
    auipc t0,%pcrel_hi(target)
    sd t0,32(sp)
lo_first:
    ld a2,%pcrel_lo(.Lhi)(t0)
    li t0,0
    addi sp,sp,16
    .cfi_def_cfa_offset 48
    ld t1,16(sp)
lo_reload:
    ld a3,%pcrel_lo(.Lhi)(t1)
    xor a0,a2,a3
    addi sp,sp,48
    .cfi_def_cfa_offset 0
    ret
    .cfi_endproc
.size check_pair,.-check_pair
.data
.balign 8
.type target,@object
target:
    .quad 0x1234
.size target,.-target
.bss
    .space 65536
"""

PRO = "addi sp,sp,-48\nsd ra,40(sp)\nsd s0,32(sp)\nsd s1,24(sp)\nmv s0,a0\n"
EPI = "li a0,0\nld ra,40(sp)\nld s0,32(sp)\nld s1,24(sp)\naddi sp,sp,48\nret\n"
HI = ".Lhi: auipc a0,%pcrel_hi(target)\n"
SPILL = "sd a0,8(sp)\nlo_first: ld s1,%pcrel_lo(.Lhi)(a0)\n"
RELOAD = "ld a0,8(sp)\nlo_reload: sd s1,%pcrel_lo(.Lhi)(a0)\n"
CALL = "mv a0,s0\ncall helper\n"


def program(layout, check, extra=""):
    data = (".bss\n.p2align 3\ntarget: .zero 8\n" if layout is NEAR else
            ".data\n.p2align 3\ntarget: .dword 1\n.zero 120\n.bss\npad: .zero 65536\n")
    return (".option norvc\n.option norelax\n.text\n.globl _start\n_start:\n.cfi_startproc\nli a0,3\n"
            "call check\nli a7,93\necall\n1: j 1b\n.cfi_endproc\ncheck:\n.cfi_startproc\n" + check +
            ".cfi_endproc\nhelper:\n.cfi_startproc\nli a0,1\nret\n.cfi_endproc\n" + extra +
            ".section .rodata\nbadtarget: .dword 0\n" + data)


LIFT, REFUSE, PAIR_OR_REFUSE = "lift", "refuse", "pair-or-refuse"
# name: (layout, source, opt-in, outcome, certified, low labels, numeric labels, waived sites)
CASES = {}


def case(name, layout, check, extra="", optin=False, outcome=LIFT, certified=None, lows=None,
         numeric=(), sites=None):
    # lows=None: the case only asserts the certificate result (an uncertified
    # far case keeps the base behaviour, which is not under test here).
    CASES[name] = (layout, program(layout, check, extra) if check is not None else extra, optin,
                   outcome, certified, None if lows is None else tuple(lows), tuple(numeric), sites)


BOTH = ("lo_first", "lo_reload")
# Positives.
for lay, tag in ((NEAR, "near"), (FAR, "far")):
    case("spill_across_call_" + tag, lay, PRO + HI + SPILL + CALL + RELOAD + EPI, certified=True, lows=BOTH)
case("reload_copy_loop_near", NEAR, PRO + HI + SPILL + ".Lloop: mv a0,s0\ncall helper\nld t1,8(sp)\nmv t2,t1\n"
     "lo_reload: sd s1,%pcrel_lo(.Lhi)(t2)\naddi s0,s0,-1\nbnez s0,.Lloop\n" + EPI, certified=True, lows=BOTH)
# Class (a): the slot is recoloured for an unrelated pointer.
case("recoloured_slot_far", FAR, PRO + HI + SPILL + CALL + RELOAD + "sd s0,8(sp)\n" + CALL +
     "ld a3,8(sp)\nderef: ld a4,16(a3)\n" + EPI, certified=True, lows=BOTH, numeric=("deref",))
# F1: a partial SP pop must not drop the low half after it.
case("f1_partial_pop", POP_LAYOUT, None, POP_SOURCE, certified=True, lows=BOTH)
# Negatives: never certified; NEAR refuses (the raw-upper veto stays).
NEGATIVE = {
    "frame_address": (PRO + HI + SPILL + "mv a0,sp\ncall helper\n" + RELOAD + EPI, ""),
    "partial_store": (PRO + HI + SPILL + "sw zero,12(sp)\n" + RELOAD + EPI, ""),
    "mixed_reaching_store": (PRO + HI + SPILL + "beqz s0,1f\nsd s0,8(sp)\n1:\n" + RELOAD + EPI, ""),
    "page_argument": (PRO + HI + SPILL + CALL + "ld a0,8(sp)\ncall helper\n" + RELOAD + EPI, ""),
    "page_arithmetic": (PRO + HI + SPILL + CALL + "ld a0,8(sp)\nadd a0,a0,s0\n"
                        "sd s1,%pcrel_lo(.Lhi)(a0)\n" + EPI, ""),
    # F2: on one path the page goes to the incoming-argument slot, on the other
    # that slot still holds the caller's value.
    "f2_incoming_slot": (PRO + HI + "lo_first: ld s1,%pcrel_lo(.Lhi)(a0)\nbeqz s0,1f\nsd a0,48(sp)\n1:\n"
                         "li a0,0\nld a0,48(sp)\nlo_reload: sd s1,%pcrel_lo(.Lhi)(a0)\n" + EPI, ""),
    # F3: the callee reads the page as its first stack argument.
    "f3_stack_argument": (PRO + HI + "sd a0,0(sp)\nlo_first: ld s1,%pcrel_lo(.Lhi)(a0)\nli a0,0\ncall nine\n" + EPI,
                          "nine:\n.cfi_startproc\nld t1,0(sp)\nld a0,%pcrel_lo(.Lhi)(t1)\nret\n.cfi_endproc\n"),
    # F4: a tail jump into a cold fragment that uses the reloaded page.
    "f4_cold_fragment": (PRO + HI + SPILL + CALL + "ld t1,8(sp)\nsd zero,8(sp)\nj cold\n" + EPI,
                         "cold:\n.cfi_startproc\nsd s1,%pcrel_lo(.Lhi)(t1)\n" + EPI + ".cfi_endproc\n"),
    # F4: a branch to a non-code target while the page slot is live.
    "f4_bad_successor": (PRO + HI + SPILL + "bnez s0,badtarget\n" + CALL + RELOAD + EPI, ""),
    # F4: an exported entry between the spill and the reload.
    "f4_alt_entry": (PRO + HI + SPILL + CALL + ".globl altentry\naltentry:\n" + RELOAD + EPI, ""),
    # F4: a setjmp-family call while the page slot is live.
    "f4_setjmp": (PRO + HI + SPILL + "mv a0,s0\ncall setjmp\n" + RELOAD + EPI,
                  "setjmp:\n.cfi_startproc\nli a0,0\nret\n.cfi_endproc\n"),
}
for name, (check, extra) in NEGATIVE.items():
    case(name + "_near", NEAR, check, extra, outcome=REFUSE, certified=False)
    case(name + "_far", FAR, check, extra, outcome=REFUSE, certified=False)
# F5: a reload through s0 = sp+16-16 that stack def-use misses refuses the lift
# (it is never left numeric next to a relocated HI).
F5_ALIAS = ("addi sp,sp,-48\nsd ra,40(sp)\nsd s0,32(sp)\nsd s1,24(sp)\n" + HI + SPILL + "li a0,1\ncall helper\n"
            "addi s0,sp,16\naddi s0,s0,-16\nld a0,8(s0)\nsd s1,%pcrel_lo(.Lhi)(a0)\n" + EPI)
case("f5_frame_alias_reload_far", FAR, F5_ALIAS, outcome=REFUSE, certified=False)
case("f5_frame_alias_reload_near", NEAR, F5_ALIAS, outcome=REFUSE, certified=False)
# F5: a recoloured slot re-spilled elsewhere gives no false pair.
case("f5_respill_false_pair_far", FAR, PRO + HI + SPILL + CALL + RELOAD + "sd s0,8(sp)\nld t2,8(sp)\nsd t2,16(sp)\n"
     + CALL + "ld t3,16(sp)\nderef: ld a4,%pcrel_lo(.Lhi)(t3)\n" + EPI, certified=True, lows=BOTH,
     numeric=("deref",))
# F7: under the opt-in, a reload through a derived frame pointer (s1 = sp+64,
# -56(s1)) is a local frame access: no certificate, and the lift refuses.
F7_NEG = PRO + HI + SPILL + "addi s1,sp,64\n" + CALL + "ld a0,-56(s1)\nsd s0,%pcrel_lo(.Lhi)(a0)\n" + EPI
case("f7_frame_negative_disp_far", FAR, F7_NEG, optin=True, outcome=REFUSE, certified=False)
case("f7_frame_negative_disp_near", NEAR, F7_NEG, optin=True, outcome=REFUSE, certified=False)
# F7: every waived site is reported (two escaped frame addresses above the slot).
F7_TWO = PRO + HI + SPILL + "addi a0,sp,16\ncall helper\naddi a0,sp,20\ncall helper\n" + RELOAD + EPI
case("f7_two_escapes_near_optin", NEAR, F7_TWO, optin=True, certified=True, lows=BOTH, sites=2)
case("f7_two_escapes_near_strict", NEAR, F7_TWO, outcome=REFUSE, certified=False)

# Second review (v2): a lift must refuse or emit both real low halves.
# B1: a store through a frame alias (t2 = sp) overwrites the ninth argument
# word after the call; it is not a slot preserved across the call.
B1_SOURCE = '.option norvc\n.option norelax\n.text\n.globl _start\n.type _start,@function\n_start:\n    .cfi_startproc\n    jal ra,check_argument\n    li a7,93\n    ecall\n    .cfi_endproc\n.size _start,.-_start\n\n.type check_argument,@function\ncheck_argument:\n    .cfi_startproc\n    addi sp,sp,-48\n    .cfi_def_cfa_offset 48\n    sd ra,40(sp)\n    .cfi_offset ra,-8\n    sd s1,32(sp)\n    .cfi_offset s1,-16\n.Lhi:\n    auipc t0,%pcrel_hi(target)\ncaller_low:\n    ld s1,%pcrel_lo(.Lhi)(t0)\n    li t4,9\n    sd t4,0(sp)\n    sd t0,8(sp)\n    li t0,0\n    jal ra,ten\n    addi t2,sp,0\noverwrite_ninth:\n.ifdef DIRECT_OVERWRITE\n    sd zero,0(sp)\n.else\n    sd zero,0(t2)\n.endif\n    ld t3,0(sp)\n    xor a0,a0,s1\n    or a0,a0,t3\n    snez a0,a0\n    ld s1,32(sp)\n    .cfi_restore s1\n    ld ra,40(sp)\n    .cfi_restore ra\n    addi sp,sp,48\n    .cfi_def_cfa_offset 0\n    ret\n    .cfi_endproc\n.size check_argument,.-check_argument\n\n.type ten,@function\nten:\n    .cfi_startproc\n    ld t1,8(sp)\ncallee_low:\n    ld a0,%pcrel_lo(.Lhi)(t1)\n    li t4,99\n    sd t4,0(sp)\n    sd zero,8(sp)\n    ret\n    .cfi_endproc\n.size ten,.-ten\n\n.data\n.balign 8\n    .quad 0x1122334455667788\n.type target,@object\ntarget:\n    .quad 0x1234\n.size target,.-target\n'
B1_LAYOUT = 'ENTRY(_start)\nSECTIONS {\n  .text 0x10000 : { *(.text) }\n  .eh_frame 0x12000 : { *(.eh_frame) }\n  .data (0x20180 + (DEFINED(move_data) ? 8 : 0)) : { *(.data) }\n}\n'
case("b1_alias_overwrite_not_preserved", B1_LAYOUT, None, B1_SOURCE, outcome=PAIR_OR_REFUSE,
     lows=("caller_low", "callee_low"))
# B2: a local callee that itself calls a reader of the incoming stack.
B2_SOURCE = '.option norvc\n.option norelax\n.text\n.globl _start\n_start:\n.cfi_startproc\nli a0,3\ncall check\nli a7,93\necall\n1: j 1b\n.cfi_endproc\ncheck:\n.cfi_startproc\naddi sp,sp,-48\nsd ra,40(sp)\nsd s0,32(sp)\nsd s1,24(sp)\nmv s0,a0\n.Lhi: auipc a0,%pcrel_hi(target)\nsd a0,0(sp)\nlo_first: ld s1,%pcrel_lo(.Lhi)(a0)\nli a0,0\njal ra,forward\nli a0,0\nld ra,40(sp)\nld s0,32(sp)\nld s1,24(sp)\naddi sp,sp,48\nret\n.cfi_endproc\nhelper:\n.cfi_startproc\nli a0,1\nret\n.cfi_endproc\nforward:\n.cfi_startproc\nmv t5,ra\njal ra,nine\nmv ra,t5\nret\n.cfi_endproc\nnine:\n.cfi_startproc\nld t1,0(sp)\ncallee_low: ld a0,%pcrel_lo(.Lhi)(t1)\nret\n.cfi_endproc\n.section .rodata\nbadtarget: .dword 0\n.bss\n.p2align 3\ntarget: .zero 8\n'
B2_LAYOUT = 'ENTRY(_start)\nSECTIONS {\n  .text 0x10000 : { *(.text) }\n  .rodata 0x18000 : { *(.rodata) }\n  .bss 0x20000 (NOLOAD) : { *(.bss) }\n  /DISCARD/ : { *(.riscv.attributes) *(.comment) *(.note*) }\n}\n'
case("b2_nested_call_reads_incoming_stack", B2_LAYOUT, None, B2_SOURCE, outcome=PAIR_OR_REFUSE,
     lows=("lo_first", "callee_low"))
# B3: a failed certificate (far layout, no veto) must not leave the callee's
# real low half numeric next to a relocated HI.
case("b3_failed_certificate_far", FAR, PRO + HI + "sd a0,0(sp)\nlo_first: ld s1,%pcrel_lo(.Lhi)(a0)\nli a0,0\n"
     "call nine\n" + EPI, "nine:\n.cfi_startproc\nld t1,0(sp)\ncallee_low: ld a0,%pcrel_lo(.Lhi)(t1)\nret\n"
     ".cfi_endproc\n", outcome=PAIR_OR_REFUSE, lows=("lo_first", "callee_low"))

WAIVED = re.compile(r"(0x[0-9a-f]+) \((?:frame address escapes above spilled AUIPC slot|"
                    r"unproved jump table in spilled AUIPC function)\)")


class RiscvSpillCertificateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        for tool in ("riscv64-linux-gnu-gcc", "riscv64-linux-gnu-nm", "ddisasm"):
            if shutil.which(tool) is None:
                raise unittest.SkipTest(tool + " is required")

    def build(self, root, layout, source):
        (root / "s.S").write_text(source)
        (root / "link.ld").write_text(layout)
        binary = root / "bin"
        subprocess.run(["riscv64-linux-gnu-gcc", "-march=rv64gc", "-mabi=lp64d", "-nostdlib", "-static",
                        "-Wl,--no-relax", "-Wl,-T," + str(root / "link.ld"), str(root / "s.S"), "-o",
                        str(binary)], check=True, capture_output=True, text=True)
        return binary

    def test_cases(self):
        self.assertEqual(len(CASES), 37)
        for name, (layout, source, optin, outcome, certified, lows, numeric, sites) in CASES.items():
            with self.subTest(case=name), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                binary = self.build(root, layout, source)
                symbols = {}
                for line in subprocess.run(["riscv64-linux-gnu-nm", str(binary)], check=True,
                                           capture_output=True, text=True).stdout.splitlines():
                    fields = line.split()
                    if len(fields) == 3:
                        symbols[fields[2]] = int(fields[0], 16)
                dis = subprocess.run(["riscv64-linux-gnu-objdump", "-d", str(binary)], check=True,
                                     capture_output=True, text=True).stdout
                his = [int(l.split(":")[0], 16) for l in dis.splitlines()
                       if re.search(r"\tauipc\s+(a0|t0),", l)]
                self.assertEqual(len(his), 1, dis)
                hi = his[0]
                args = ["ddisasm", str(binary), "--ir", str(root / "out.gtirb"), "--debug-dir",
                        str(root / "rel"), "-j", "1"]
                if optin:
                    args.append("--allow-ambiguous-data-pointers")
                result = subprocess.run(args, capture_output=True, text=True)
                log = result.stdout + result.stderr
                cert_file = root / "rel" / "disassembly" / "riscv_spill_certified.csv"
                cert = {int(v, 0) for v in cert_file.read_text().split()} if cert_file.exists() else set()
                if certified is not None:
                    self.assertEqual(hi in cert, certified, log)
                if outcome == PAIR_OR_REFUSE and result.returncode != 0:
                    self.assertIn("ERROR", log)
                    continue
                if outcome == REFUSE and result.returncode == 0:
                    # The base pairing leaves the group numeric and reports it; the
                    # pipeline converter refuses on this diagnostic. Nothing may be
                    # relocated.
                    self.assertIn("unresolved RISC-V AUIPC pair", log)
                    module = gtirb.IR.load_protobuf(str(root / "out.gtirb")).modules[0]
                    anchored = [bi.address + off for bi in module.byte_intervals
                                for off, e in bi.symbolic_expressions.items()
                                if isinstance(e, gtirb.SymAddrConst) and e.symbol.referent is not None
                                and e.symbol.referent.address == hi]
                    self.assertEqual(anchored, [], log)
                    continue
                if outcome == REFUSE:
                    self.assertNotEqual(result.returncode, 0, log)
                    # Refused by a spill rule or by the legacy numeric-pair refusal.
                    self.assertTrue("through a stack spill" in log or
                                    "refusing numeric relocation fallback" in log, log)
                    continue
                self.assertEqual(result.returncode, 0, log)
                if lows is None:
                    continue
                self.assertNotIn("unresolved RISC-V AUIPC pair", log)
                module = gtirb.IR.load_protobuf(str(root / "out.gtirb")).modules[0]
                exprs = {bi.address + off: e for bi in module.byte_intervals
                         for off, e in bi.symbolic_expressions.items()}

                def at(ea):
                    found = [exprs[ea + k] for k in range(4) if ea + k in exprs]
                    self.assertLessEqual(len(found), 1, hex(ea))
                    return found[0] if found else None

                A = gtirb.SymbolicExpression.Attribute
                target = symbols["target"]
                high = at(hi)
                self.assertIsInstance(high, gtirb.SymAddrConst)
                self.assertEqual(high.symbol.referent.address + high.offset, target)
                self.assertTrue({A.PCREL, A.HI} <= set(high.attributes))
                anchored = sorted(ea for ea, e in exprs.items() if isinstance(e, gtirb.SymAddrConst)
                                  and A.LO in e.attributes and e.symbol.referent is not None
                                  and e.symbol.referent.address == hi)
                # Exactly the labelled low halves carry %pcrel_lo of this AUIPC.
                self.assertEqual(len(anchored), len(lows), [hex(a) for a in anchored])
                for label in lows:
                    low = at(symbols[label])
                    self.assertIsInstance(low, gtirb.SymAddrConst, label)
                    self.assertTrue({A.PCREL, A.LO} <= set(low.attributes), label)
                    self.assertEqual(low.symbol.referent.address, hi, label)
                    self.assertEqual(low.offset, 0, label)
                for label in numeric:
                    self.assertIsNone(at(symbols[label]), label + " must stay numeric")
                if sites is not None:
                    self.assertEqual(len(set(WAIVED.findall(log))), sites, log)


if __name__ == "__main__":
    unittest.main()
