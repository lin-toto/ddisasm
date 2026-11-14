.option norvc
.option norelax
.text
.globl _start
.type _start,@function
_start:
carried_hi:
 auipc s0,%pcrel_hi(value)
 addi a5,s0,%pcrel_lo(carried_hi)
 li a0,0
 j dispatch
.org 0x100
dispatch:
table_hi:
 auipc t0,%pcrel_hi(table)
 addi t0,t0,%pcrel_lo(table_hi)
 slli t1,a0,2
 add t1,t1,t0
 lw t1,0(t1)
 add t1,t1,t0
 jr t1
.org 0x300
case0:
 li a0,0
 li a7,93
 ecall
.org 0x340
case1:
 li a0,0
 li a7,93
 ecall
.size _start,.-_start
.org 0x3e0
.type neighbor,@function
neighbor:
 lla s0,other
 j ordinary_load
.org 0x400
ordinary_load:
 lw a1,0(s0)
 li a0,0
 li a7,93
 ecall
.org 0x440
ordinary_load2:
 lw a2,4(s0)
 ret
.size neighbor,.-neighbor
.section .rodata
.org 0x200
table:
 .word case0-table
 .word case1-table
.data
value: .word 11
other: .word 22,33
.section .note.GNU-stack,"",@progbits
