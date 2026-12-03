.option norvc
.option norelax
.text
.globl _start
.type _start,@function
_start:
.cfi_startproc
hi_end:
 auipc a1,%pcrel_hi(rodata_end)
 addi a1,a1,%pcrel_lo(hi_end)
hi_biased:
 auipc a2,%pcrel_hi(biased_anchor)
 addi a2,a2,%pcrel_lo(hi_biased)
 li a0,0
 li a7,93
 ecall
.cfi_endproc
.size _start,.-_start
.section .rodata
.balign 8
rodata_begin: .zero 32
.set rodata_end,rodata_begin+32
.set biased_anchor,rodata_begin+64
.section .note.GNU-stack,"",@progbits
