.option norelax
.option norvc
.text
.globl _start
_start:
.Lobject:
 auipc t0,%pcrel_hi(object)
 addi t0,t0,%pcrel_lo(.Lobject)
 li t1,42
 sd t1,0(t0)
.globl bias64
bias64:
 auipc t0,%pcrel_hi(biased_anchor-64)
 addi t0,t0,%pcrel_lo(bias64)
 li t2,8
.Ladvance64:
 addi t0,t0,8
 addi t2,t2,-1
 bnez t2,.Ladvance64
 ld a0,0(t0)
 bne a0,t1,fail
.globl bias16
bias16:
 auipc t0,%pcrel_hi(biased_anchor-16)
 addi t0,t0,%pcrel_lo(bias16)
 li t2,2
.Ladvance16:
 addi t0,t0,8
 addi t2,t2,-1
 bnez t2,.Ladvance16
 ld a0,0(t0)
 bne a0,t1,fail
 li a0,0
 j exit
fail:
 li a0,1
exit:
 li a7,93
 ecall
.data
 .fill 256,1,0
.bss
 .space 8
biased_anchor:
.globl object
.type object,@object
object:
 .space 8
.size object,8
.section .note.GNU-stack,"",@progbits
