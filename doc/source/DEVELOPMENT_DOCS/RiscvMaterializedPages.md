# RISC-V: relocated pages instead of pairs

`auipc rd, hi` writes a *page*, the upper part of an address. A *low half* is an instruction that adds the page's
*displacement*, the lower part, to it. Normally DDisasm pairs both (`%pcrel_hi` and `%pcrel_lo`), so each gets a new
number when the program is laid out anew. That is right only if DDisasm sees every low half. A page can be spilled,
copied, passed to a callee, or be used behind a jump that DDisasm does not follow.

With `--riscv-materialize-pages`, an AUIPC is paired only if the whole life of its page is in sight:

- all readers are low halves on the straight line behind the AUIPC (no jump, branch or call in between), and
- the register is written there again.

Every other page is *materialized*: the register gets the relocated value of the original page, and all low halves keep
their numbers. They are right wherever the page went.

## For the consumer

The AUIPC at `P` writes the page `H`. Its low halves complete `T = H + D`. DDisasm gives the AUIPC the expression
`%pcrel_hi(B + (H - B))`, where `B` starts the block that holds `T`. The consumer must append
`addi rd, rd, %pcrel_lo(.)` to the AUIPC. If `T` is a GOT slot, the AUIPC gets `%got_pcrel_hi(symbol)`, and the consumer
adds `H - T` with a second ADDI. Teapot does this in its pass `RISCV64MaterializePagesPass`.

The AuxData table [`riscvMaterializedPcrelPages`](AuxData.md#riscvmaterializedpcrelpages) maps each such AUIPC to `T`.
Each one also has a row `(P, P, "materialized page")` in `riscvUnresolvedPcrelReferences`, so a consumer that does not
know the table refuses the program. A consumer that appends the ADDI removes the row. The printed assembly of a lift is
not usable without the ADDI.

## What is assumed

All low halves of one AUIPC add the same displacement. The linker makes it so: a `%pcrel_lo` resolves to the low twelve
bits of its `%pcrel_hi`'s target. In 519 RISC-V libraries and programs with kept relocations (GCC and Clang) this holds
for 593,482 of 593,482 AUIPCs.

`T` is *certain* if a low half uses the page on the straight line behind the AUIPC before anything writes the register.
An access with another displacement reads another value then, for example from a stack slot that is used again. DDisasm
ignores it and names it in the message. It refuses the program if that access may be a second use of the page after all:

- the analysis finds the page in the base register and no other value, or
- the address that it would complete starts or ends a data section, has a symbol, or is the target of another pair.

Not covered: hand-written code that reaches a second object from the same page with a number as displacement, through a
flow that DDisasm does not follow, if nothing in the file names that object. The access is listed as ignored and is
wrong after relayout.

## Refusals

- The low halves complete different addresses, or no low half names a target.
- An ignored access completes an address outside of the target's section, and `T` is not certain.
- `T` is not in an ordinary data section, a GOT slot that only 8-byte loads read, or the start of a code block. An access
  to code or across the end of the section is refused, too.
- An address (no access) at the end of a section: it can be a pointer one past the last object.
- A GOT slot that names more than one symbol, a symbol with an addend, or thread-local data.
- A low half that keeps an expression of another AUIPC.
