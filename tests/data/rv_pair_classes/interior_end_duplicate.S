.option norelax
.text
.type other_reference,@function
other_reference:
other_hi:
 auipc t0,%pcrel_hi(.LANCHOR0)
 addi t0,t0,%pcrel_lo(other_hi)
 ret
.size other_reference,.-other_reference
.data
.balign 8
.LANCHOR0:
 .quad 0
.section .note.GNU-stack,"",@progbits
