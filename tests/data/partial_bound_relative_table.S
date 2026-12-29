.text
.globl _start
_start:
mov $8,%edi
call choose
cmp $44,%eax
setne %dil
movzbl %dil,%edi
mov $60,%eax
syscall
.type choose,@function
choose:
cmp $4,%edi
jbe dispatch
nop
jmp dispatch
dispatch:
lea -1(%rdi),%eax
lea .Ltable(%rip),%rcx
movslq (%rcx,%rax,4),%rax
add %rcx,%rax
jmp *%rax
.Lcase0:
mov $37,%eax
ret
.Lcase1:
mov $38,%eax
ret
.Lcase2:
mov $39,%eax
ret
.Lcase3:
mov $40,%eax
ret
.Lcase4:
mov $41,%eax
ret
.Lcase5:
mov $42,%eax
ret
.Lcase6:
mov $43,%eax
ret
.Lcase7:
mov $44,%eax
ret
.size choose,.-choose
.section .rodata
.balign 4
.Ltable:
.long .Lcase0-.Ltable
.long .Lcase1-.Ltable
.long .Lcase2-.Ltable
.long .Lcase3-.Ltable
.long .Lcase4-.Ltable
.long .Lcase5-.Ltable
.long .Lcase6-.Ltable
.long .Lcase7-.Ltable
.section .note.GNU-stack,"",@progbits
