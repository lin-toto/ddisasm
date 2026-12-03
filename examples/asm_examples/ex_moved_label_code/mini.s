# Both branches to .Lloop target the first instruction after alignment padding.
# ALIAS_SIZE gives the local NOTYPE alias the same size as the function.
	.text
	.globl	count_loop
	.type	count_loop,@function
	.align	16
count_loop:
__count_loop:
	xorl	%eax,%eax
	testl	%edi,%edi
	jz	.Lret
	jmp	.Lloop
	.align	16
.Lloop:
	addl	$3,%eax
	decl	%edi
	jnz	.Lloop
.Lret:
	ret
	.size	count_loop,.-count_loop
.ifdef ALIAS_SIZE
	.size	__count_loop,.-__count_loop
.endif

	.globl	main
	.type	main,@function
main:
	subq	$8,%rsp
	movl	$5,%edi
	call	count_loop
	addq	$8,%rsp
	subl	$15,%eax        # exit status 0 iff count_loop(5) == 15
	ret
	.size	main,.-main
	.section	.note.GNU-stack,"",@progbits
