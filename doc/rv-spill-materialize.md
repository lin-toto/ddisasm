# RISC-V page materialization (opt-in)

`--riscv-spill-materialize-sha256=<input digest>` gives an AUIPC the relocated
value of its original page instead of pairing it with its low halves. Under this
option an AUIPC is paired only if the whole life of its page is in sight:

- all readers are low halves on the straight line behind the AUIPC (no jump, branch
  or call in between), and
- the register is written there again.

Every other page is materialized: a page that is still in its register where the
straight line ends, that is spilled, copied or read by anything else than a low
half, or that the default pairing refuses or leaves unresolved. Neither the spill
certificate nor the pairing guess pairs a page then.

Reason: pairing makes only the low halves right that the walks saw. A use behind a
jump that DDisasm does not follow (a switch it does not recognize), or after a second
return of `setjmp`, kept its old number, and no message named it. Of the AUIPCs in
the 519 inputs below, 5 % are still in their register where the straight line ends.
Without the option nothing changes.

## Rule

An AUIPC at `P` writes the page `H = P + U`. Its low halves complete
`T = H + D`. Instead of pairing, the frontend gives the AUIPC
`%pcrel_hi(B + (H - B))`, where `B` starts the block that holds `T`, and leaves
every low half numeric. The consumer (Teapot `RISCV64MaterializePagesPass`)
appends `addi rd,rd,%pcrel_lo(.)`, so `rd` holds the relocated original page in
every copy. Every low half still adds `D` and reaches the relocated `T`,
wherever the page went in between: spill slots, frame aliases, callees,
outgoing stack arguments, code that DDisasm does not connect to the AUIPC.

For a GOT slot target (the stack-guard page kept live) the AUIPC gets
`%got_pcrel_hi(symbol)`; the consumer adds `H - slot` with one more ADDI.

If the default pairing names `T` already and only uses out of sight speak against
the pair, the page keeps the symbol of that pair (`symbol + (H - T)`). Its low
halves then reach what the pair would reach, also at a section boundary.

## What is assumed

All consumers of one AUIPC add the same displacement `D`. The linker resolves a
`%pcrel_lo` to the low twelve bits of its HI's target, so all low halves of one
AUIPC share one immediate. Measured on the 519 distinct RISC-V library inputs with
kept relocations (compiled by GCC and Clang): 593,482 AUIPCs, 606,904 low parts,
0 AUIPCs with two displacements, 0 low parts with an addend.

`T` comes from the most direct evidence: the AUIPC as the unique reaching register
definition, then register/stack def-use links, then the certificate walk (then a
zero-offset copy). `T` is **certain** if a low half uses the page on the straight
line behind the AUIPC (no jump, branch or call in between) before anything writes
the register: every run of the AUIPC then runs that access. In the same inputs
594,183 of 594,183 such accesses are low parts of that AUIPC.

An access that adds another displacement (a recoloured slot, another AUIPC merging
at a reload) is no use of this page. Inside the target section the relocated page
would serve it as well, so it is only listed as ignored. Outside that section it
is ignored only if `T` is certain and nothing speaks for a second use of the page.
A second use is assumed, and the lift refused, if

- the walks find the page in the base register and no other value, or
- the completed address starts or ends a data section, has a symbol, or is the
  target of another AUIPC pair.

Not covered: hand-written code that reaches a second object from the same page with
a numeric displacement, through a flow that the walks do not follow, where nothing
in the file names that object. Such a use is listed as ignored and is wrong after
relayout. The linker cannot produce it.

## Refusals

- low halves at the chosen tier complete different addresses;
- no low half names a target;
- an ignored low completes an address outside the target section, and the target is
  not certain or the access may be a second use (above); a reload that a complete
  certificate proves to read another value does not count;
- the target is not in a regular, non-TLS, non-executable data section (across
  each memory low's width), a GOT slot loaded by 8-byte loads only, or a code
  block start named only by address-producing lows;
- an address-producing low at a section end (possible one-past-end pointer);
- a low half that keeps an expression of an AUIPC that is not materialized;
- a GOT slot that names more than one symbol or a symbol with an addend;
- a GOT slot that holds TLS data (TLS relocation or proved Initial-Exec use).

## Fail-closed contract

Each page logs one `WARNING: materialized RISC-V AUIPC page at ...` line (target,
tier, page expression, lows, ignored candidates, replaced reasons, and the low half
that makes the target certain), is exported
in `riscvMaterializedPcrelPages` (AUIPC -> target), and keeps a
`(hi, hi, "materialized page")` row in `riscvUnresolvedPcrelReferences`. A
consumer that does not append the ADDI therefore still refuses; an old
converter rejects the unknown warning. Teapot's converter looks for the certain low
half again, in the lifted bytes, before it admits an ignored access outside the
target section.

Tests: `tests/riscv_spill_materialize_test.py` relinks the printed lift with code
and data moved and runs it under qemu-riscv64.

Without materialization, register def-use follows page copies (`c.mv`, `mv`,
`addi rd,rs,0`) and chains of those copies. After emission, a PC-relative HI
whose copy feeds a numeric memory, arithmetic or JALR low refuses, even with
`--allow-ambiguous-data-pointers`. Symbolized lows and materialized pages remain
valid. Moves that already have a symbolic LO produce an address rather than
copying the raw page and are not followed as raw-page copies.
