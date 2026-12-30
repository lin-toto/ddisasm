"""A page reaching a pointer dereference on a false path is not a page offset."""
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from disassemble_reassemble_check import asm_print, disassemble

START = """
    .text
    .globl _start
    .type _start,%function
    _start:
        ldr x0,[sp]
        bl pick
        cmp w0,#37
        cset w0,ne
        mov x8,#93
        svc #0
    .size _start,.-_start
    .type pointer,%function
    pointer:
        adrp x0,object
        add x0,x0,:lo12:object
        ret
    .size pointer,.-pointer
"""

DATA = """
    .data
    .balign 4096
    .type first,%object
    first: .zero 64
    .size first,64
    .type target,%object
    target: .word 37
    .size target,4
    .type object,%object
    object: .word 37
    .size object,4
    .section .note.GNU-stack,"",%progbits
"""

# x27 is a pointer at `use`; the path that puts a page in x27 ends in {END}.
POINTER_USE = START + """
    .type pick,%function
    pick:
        stp x27,x30,[sp,#-16]!
        mov x9,x0
        bl pointer
        mov x27,x0
        cmp x9,#1
        b.eq use
        adrp x27,target
        add x1,x27,:lo12:target
        ldr w0,[x1]
        cbnz x1,done
        {END}
    use:
        ldr w0,[x27]
    done:
        ldp x27,x30,[sp],#16
        ret
    .size pick,.-pick
""" + DATA

# The slot at [sp,#16] first holds a spilled page, then a pointer. {STORE}
# overwrites it on every path.
SPILLED_PAGE = START + """
    .type pick,%function
    pick:
        stp x27,x30,[sp,#-48]!
        mov x27,x0
        adrp x0,target
        str x0,[sp,#16]
        cmp x27,#1
        b.eq reuse
        ldr x1,[sp,#16]
        add x1,x1,:lo12:target
        ldr w0,[x1]
        cbnz w0,done
    reuse:
        bl pointer
        {STORE}
        cbz x0,done
        ldr x0,[sp,#16]
        ldr w0,[x0]
    done:
        ldp x27,x30,[sp],#48
        ret
    .size pick,.-pick
""" + DATA

# A page is spilled and reloaded for its low part; then the slot is
# overwritten with a pointer, whose use has no low part.
SPILL_FORMS = START + """
    .type pick,%function
    pick:
        stp x29,x30,[sp,#-64]!
        add x29,sp,#48
        adrp x0,target
        {SAVE}
        cbz x30,1f
        mov x0,xzr
    1:
        {LOAD}
        add x1,x1,:lo12:target
        ldr w2,[x1]
        adrp x0,object
        add x0,x0,:lo12:object
        {SAVE}
        cbz x30,2f
        mov x0,xzr
    2:
        {LOAD}
        ldr w0,[x1]
        cmp w0,w2
        csel w0,w0,wzr,eq
        ldp x29,x30,[sp],#64
        ret
    .size pick,.-pick
""" + DATA

# The call can unwind to the landing pad with a pointer in x27. The branch and
# the stack-protector call, with a page in x27, cannot.
LANDING_PAD = START + """
    .type __stack_chk_fail,%function
    __stack_chk_fail:
        brk #1000
    .size __stack_chk_fail,.-__stack_chk_fail
    .type pick,%function
    pick:
        .cfi_startproc
        .cfi_personality 0x1b,pointer
        .cfi_lsda 0x1b,lsda
        stp x27,x30,[sp,#-16]!
        .cfi_def_cfa_offset 16
        .cfi_offset 30,-8
    try:
        cmp x0,#1
        b.eq call
        adrp x27,target
        add x1,x27,:lo12:target
        ldr w0,[x1]
        cbz x1,fail
        b done
    fail:
        bl __stack_chk_fail
    call:
        bl pointer
        mov x27,x0
        bl pointer
    end_try:
        b landing
        brk #1
    landing:
        ldr w0,[x27]
    done:
        ldp x27,x30,[sp],#16
        ret
        .cfi_endproc
    .size pick,.-pick
    .section .gcc_except_table,"a",%progbits
    lsda:
        .byte 0xff,0xff,1
        .uleb128 end_sites-sites
    sites:
        .uleb128 try-pick
        .uleb128 end_try-try
        .uleb128 landing-pick
        .uleb128 0
    end_sites:
""" + DATA

# The page is live over a call that throws, into the landing pad, and its low half is there. At the call of
# __stack_chk_fail in the same range the register has a pointer. {THROWER} stands for the unwinder, too.
THROW = START + """
    .type __stack_chk_fail,%function
    __stack_chk_fail:
        brk #1000
    .size __stack_chk_fail,.-__stack_chk_fail
    .type {THROWER},%function
    {THROWER}:
        cbz x0,1f
        adr x9,landing
        br x9
    1:
        ret
    .size {THROWER},.-{THROWER}
    .type pick,%function
    pick:
        .cfi_startproc
        .cfi_personality 0x1b,pointer
        .cfi_lsda 0x1b,lsda
        stp x27,x30,[sp,#-16]!
        .cfi_def_cfa_offset 16
        .cfi_offset 30,-8
    try:
        cmp x0,#1
        b.eq other
        adrp x27,target
        bl {THROWER}
        {RETURNED}
    other:
        bl pointer
        mov x27,x0
        cbz x27,fail
        ldr w0,[x27]
        b done
    fail:
        bl __stack_chk_fail
    end_try:
    landing:
        add x1,x27,:lo12:target
        ldr w0,[x1]
    done:
        ldp x27,x30,[sp],#16
        ret
        .cfi_endproc
    .size pick,.-pick
    .section .gcc_except_table,"a",%progbits
    lsda:
        .byte 0xff,0xff,1
        .uleb128 end_sites-sites
    sites:
        .uleb128 try-pick
        .uleb128 end_try-try
        .uleb128 landing-pick
        .uleb128 0
    end_sites:
""" + DATA

# Entry 1 is negative. Read without its sign it denotes `other_use`.
SIGNED_TABLE = START + """
    .type pick,%function
    pick:
        stp x27,x30,[sp,#-16]!
        sub w0,w0,#1
        cmp w0,#2
        b.hi other_call
        b dispatch
    case1:
        b case0
        nop
    dispatch:
        adrp x27,target
        adrp x1,table
        add x1,x1,:lo12:table
        ldrh w0,[x1,w0,uxtw #1]
        adr x1,base
        add x0,x1,w0,sxth #2
        br x0
    base:
    case0:
        mov x2,x0
        add x1,x27,:lo12:target
        ldr w0,[x1]
    done:
        ldp x27,x30,[sp],#16
        ret
    case2:
        bl other
        b done
    other_call:
        bl other
        b done
    .size pick,.-pick
    .org base+4*65536-(base-case1)-28
    .type other,%function
    other:
        mov x9,x30
        bl pointer
        mov x30,x9
        mov x27,x0
        cbnz x27,other_use
        mov w0,#1
        ret
    other_use:
        ldr w0,[x27]
        ret
    .size other,.-other
    .section .rodata,"a",%progbits
    .balign 2
    .type table,%object
    table: .hword (case0-base)/4,(case1-base)/4,(case2-base)/4
    .size table,.-table
""" + DATA


@unittest.skipUnless(shutil.which("aarch64-linux-gnu-gcc") and shutil.which("qemu-aarch64"),
                     "AArch64 compiler and QEMU required")
class Arm64PageOffsetPathsTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.binary = self.root / "program"

    def link(self, source, *flags):
        assembly = self.root / "source.S"
        assembly.write_text(source)
        subprocess.run(["aarch64-linux-gnu-gcc", "-nostdlib", "-static", "-no-pie", *flags,
                        str(assembly), "-o", str(self.binary)], check=True, capture_output=True)
        for arguments in ([], ["1"], ["1", "2"], ["1", "2", "3"]):
            run = subprocess.run(["qemu-aarch64", str(self.binary), *arguments], timeout=10)
            self.assertEqual(run.returncode, 0, arguments)

    def check_moved(self, source, *flags, extra_args=()):
        """Lift, move the data within its page, and run every path again."""
        self.link(source, *flags)
        lifted = self.root / "lifted.gtirb"
        disassemble(self.binary, output=lifted, extra_args=extra_args)
        printed = self.root / "moved.S"
        self.assertEqual(asm_print(lifted, printed).returncode, 0)
        text = printed.read_text()
        self.assertEqual(text.count("\nfirst:"), 1)
        self.link(text.replace("\nfirst:", "\n.zero 16\nfirst:"))

    def test_trap_does_not_fall_through(self):
        self.check_moved(POINTER_USE.replace("{END}", "brk #1000"))

    def test_zero_register_pair_overwrites_a_spilled_page(self):
        self.check_moved(SPILLED_PAGE.replace("{STORE}", "stp x0,xzr,[sp,#16]"))

    def test_every_spill_form_keeps_the_low_part(self):
        for save, load in (
            ("stur x0,[x29,#-8]", "ldur x1,[x29,#-8]"),
            ("stur x0,[x29,#4]", "ldur x1,[x29,#4]"),
            ("str x0,[x29,#8]", "ldr x1,[x29,#8]"),
            ("stp x0,x3,[x29,#-16]", "ldur x1,[x29,#-16]"),
            ("stp x3,x0,[x29,#-16]", "ldur x1,[x29,#-8]"),
            ("stur x0,[x29,#-16]", "ldp x1,x3,[x29,#-16]"),
            ("stur x0,[sp,#20]", "ldur x1,[sp,#20]"),
            ("stur x0,[sp,#-16]", "ldur x1,[sp,#-16]"),
            ("stp x0,x3,[sp,#16]", "ldur x1,[sp,#16]"),
        ):
            with self.subTest(save=save, load=load):
                self.check_moved(SPILL_FORMS.replace("{SAVE}", save).replace("{LOAD}", load))

    def test_only_unwinding_calls_reach_a_landing_pad(self):
        self.check_moved(LANDING_PAD)

    def test_a_throw_reaches_its_landing_pad(self):
        for thrower, returned in (("__cxa_throw", ""), ("__cxa_rethrow", ""), ("_ZSt20__throw_length_errorPKc", ""),
                                  ("may_throw", "mov w0,#37\n b done")):
            with self.subTest(thrower):
                self.check_moved(THROW.replace("{THROWER}", thrower).replace("{RETURNED}", returned))

    def test_negative_jump_table_entry_has_one_target(self):
        self.check_moved(SIGNED_TABLE)

    def test_retained_relocations_decide_between_definitions(self):
        self.check_moved(POINTER_USE.replace("{END}", "nop"), "-Wl,--emit-relocs")

    def check_refused(self, source):
        self.link(source)
        command = ["ddisasm", str(self.binary), "--ir", str(self.root / "lifted.gtirb"), "-j", "1"]
        refused = subprocess.run(command, capture_output=True, text=True)
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("Refusing ambiguous AArch64 page offsets", refused.stderr)
        allowed = subprocess.run([*command, "--allow-ambiguous-data-pointers"],
                                 capture_output=True, text=True)
        self.assertEqual(allowed.returncode, 0, allowed.stderr)
        self.assertIn("Allowing ambiguous AArch64 page offsets", allowed.stderr)

    def test_undecided_register_is_refused(self):
        self.check_refused(POINTER_USE.replace("{END}", "nop"))

    def test_undecided_frame_slot_is_refused(self):
        source = SPILL_FORMS.replace("{SAVE}", "stur x0,[x29,#-8]", 1)
        source = source.replace("{SAVE}", "cbz x0,3f\n stur x0,[x29,#-8]\n 3:")
        self.check_refused(source.replace("{LOAD}", "ldur x1,[x29,#-8]"))

    def test_undecided_stack_slot_is_refused(self):
        self.check_refused(SPILLED_PAGE.replace("{STORE}", "cbz x0,1f\n str x0,[sp,#16]\n 1:"))


if __name__ == "__main__":
    unittest.main()
