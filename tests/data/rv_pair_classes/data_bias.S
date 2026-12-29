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
.globl bias256
bias256:
 auipc t0,%pcrel_hi(biased_anchor+256)
 addi t0,t0,%pcrel_lo(bias256)
 li t2,32
.Ladvance64:
 addi t0,t0,-8
 addi t2,t2,-1
 bnez t2,.Ladvance64
 ld a0,0(t0)
 bne a0,t1,fail
.globl bias264
bias264:
 auipc t0,%pcrel_hi(biased_anchor+264)
 addi t0,t0,%pcrel_lo(bias264)
 li t2,33
.Ladvance16:
 addi t0,t0,-8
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
 .space 8
biased_anchor:
.globl object
.type object,@object
object:
 .quad 0
.size object,8
 .space 240
.bss
 .space 16
.section .note.GNU-stack,"",@progbits
