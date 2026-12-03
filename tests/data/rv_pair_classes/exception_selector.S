.option norvc
.option norelax
.text
.globl producer
.type producer,@function
producer:
.cfi_startproc
producer_hi:
 auipc a1,%pcrel_hi(value)
 addi s0,a1,%pcrel_lo(producer_hi)
 ret
.cfi_endproc
.size producer,.-producer
.balign 256
.globl _start
.type _start,@function
_start:
.cfi_startproc
.cfi_lsda 0x1b,.Llsda
call_begin:
 call producer
call_end:
 li a0,0
 li a7,93
 ecall
landing:
 sext.w a1,a1
 li a2,1
 bne a1,a2,done
 li a0,1
done:
 li a7,93
 ecall
.cfi_endproc
.size _start,.-_start
.data
value: .word 37
.section .gcc_except_table,"a",@progbits
.Llsda:
 .byte 0xff
 .byte 0xff
 .byte 1
 .uleb128 .Lcst_end-.Lcst_begin
.Lcst_begin:
 .uleb128 call_begin-_start
 .uleb128 call_end-call_begin
 .uleb128 landing-_start
 .uleb128 0
.Lcst_end:
.section .note.GNU-stack,"",@progbits
