.option norelax
.text
.globl _start
.type _start,@function
_start:
start_hi:
 auipc a5,%pcrel_hi(.LANCHOR0+68)
 addi a5,a5,%pcrel_lo(start_hi)
end_hi:
 auipc a4,%pcrel_hi(.LANCHOR0+468)
 addi a4,a4,%pcrel_lo(end_hi)
 li a2,0
loop:
 lw a3,0(a5)
 add a2,a2,a3
 addi a5,a5,40
 bne a5,a4,loop
 li a0,0
 li t0,10
 beq a2,t0,exit
 li a0,1
exit:
 li a7,93
 ecall
.size _start,.-_start
.data
.balign 8
.globl records
records:
.LANCHOR0:
.rept 11
 .zero 28
 .word 1
 .zero 8
.endr
.type next_object,@object
next_object:
 .zero 24
 .quad _start
 .zero 48
.size next_object,.-next_object
.section .note.GNU-stack,"",@progbits
