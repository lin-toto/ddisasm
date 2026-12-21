# RISC-V page materialization (opt-in)

`--riscv-spill-materialize-sha256=<input digest>` handles the AUIPCs that the
v3 spill certificate, the pairing guess (implied by this flag) and the legacy
pairing still refuse: spill escapes, "multiple completed addresses" and blocked
legacy pairs whose raw page escapes. It also takes AUIPCs whose page is copied
into another register (`c.mv`): DDisasm links low halves through the AUIPC's own
register only, so the default pairing leaves a low through the copy numeric (a
silent miscompile that now refuses in the default path). Otherwise precedence is
certified > guessed pair > materialized; the 29 lifts the guess accepts in the
census produce identical assembly with this flag.

## Rule

An AUIPC at `P` writes the page `H = P + U`. Its low halves complete
`T = H + D`. Instead of pairing, the frontend gives the AUIPC
`%pcrel_hi(B + (H - B))`, where `B` starts the block that holds `T`, and leaves
every low half numeric. The consumer (Teapot `RISCV64MaterializePagesPass`)
appends `addi rd,rd,%pcrel_lo(.)`, so `rd` holds the relocated original page in
every copy. Every low half still adds `D` and reaches the relocated `T`,
wherever the page went in between: spill slots, frame aliases, callees,
outgoing stack arguments.

For a GOT slot target (the stack-guard page kept live) the AUIPC gets
`%got_pcrel_hi(symbol)`; the consumer adds `H - slot` with one more ADDI.

## What is guessed

All consumers of one AUIPC add the same displacement `D`. Compiled code
satisfies this: `%pcrel_lo` resolves to the low twelve bits of its HI's target,
so all low halves of one AUIPC share one immediate. `T` comes from the most
direct evidence: the AUIPC as the unique reaching register definition, then
register/stack def-use links, then the certificate walk (then a zero-offset
copy). Candidates from equal-offset (recoloured) slot reloads and other merged
AUIPCs that complete other addresses are listed as ignored only if those addresses
remain inside the target section. A candidate outside that section, including
one outside all loaded sections, refuses the lift. This applies to offset-only
spill uses as well as candidates in lower-priority tiers.

## Refusals

- low halves at the chosen tier complete different addresses;
- no low half names a target;
- an ignored low completes an address outside the target section;
- the target is not in a regular, non-TLS, non-executable data section (across
  each memory low's width), a GOT slot loaded by 8-byte loads only, or a code
  block start named only by address-producing lows;
- an address-producing low at a section end (possible one-past-end pointer);
- a low half that keeps an expression of an AUIPC that is not materialized;
- a GOT slot that names more than one symbol or a symbol with an addend;
- a GOT slot that holds TLS data (TLS relocation or proved Initial-Exec use).

## Fail-closed contract

Each page logs one `WARNING: materialized RISC-V AUIPC page at ...` line (target,
tier, page expression, lows, ignored candidates, replaced reasons), is exported
in `riscvMaterializedPcrelPages` (AUIPC -> target), and keeps a
`(hi, hi, "materialized page")` row in `riscvUnresolvedPcrelReferences`. A
consumer that does not append the ADDI therefore still refuses; an old
converter rejects the unknown warning.

Tests: `tests/riscv_spill_materialize_test.py` relinks the printed lift with code
and data moved and runs it under qemu-riscv64.

Without materialization, register def-use follows page copies (`c.mv`, `mv`,
`addi rd,rs,0`) and chains of those copies. After emission, a PC-relative HI
whose copy feeds a numeric memory, arithmetic or JALR low refuses, even with
`--allow-ambiguous-data-pointers`. Symbolized lows and materialized pages remain
valid. Moves that already have a symbolic LO produce an address rather than
copying the raw page and are not followed as raw-page copies.
