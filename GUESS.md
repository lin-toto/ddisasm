# Round 2: section-bounded RISC-V spill guesses

Implementation: `92aaaafebe0481090e48bfe61fa3be4ee41f9983`, branch `proto/rv-auipc-guess-20261221`.
Base remains v3 `12b07c83`; round-one results are preserved in commit `a53ac379`
and `doc/rv-spill-guess/`. Round 2 adds commits `afe02462` and `92aaaafe`.
Final binary SHA-256: `c5140efb7b9fb0038f044023ad2fb1c27e71391df843c63d1b1830641749413b`.

## Result

All 79 lifts completed: **29 accepted, 50 refused**.
Recovered **1/38** prior refusals and **6/19** B3 lifts.
There are no process failures. Opt-in regressions: 0
against v3's 22 accepts, and 0 against round one's 26.
Default-mode canonical assembly matches on **22/22** inputs.

The three prepared instrumented cells passed on Jupiter2: YAML A 12/12, YAML B
12/12, WebP vanilla 25/25. A supplemental zstd reassembly/relink check passed
24/24 compression/decompression cases. No evaluation cells or images were
changed and nothing was pushed. Independent review remains outstanding.

## Rule

The same `--riscv-spill-guess-sha256 HEX` flag requires the exact input ELF digest.
Ordinary invocation keeps v3's strict path. Guess evidence remains separate
from strict certificates, and every accepted guessed HI emits one WARNING
with its site, CFA slots, low halves, targets, and overridden reasons.

A memory low's entire access must lie in one loaded, ordinary data section,
with no executable or TLS flag and no crossing of the section end. Sized
OBJECT symbols are no longer required. An ADDI low materializes a pointer
strictly inside such a section; its later uses are ordinary pointer uses and
need no further page proof. All lows in a group must name the same section.
The added spill-to-ADDI pairing path is itself opt-in. Its old missing-pair
failure is retained and waived only on the guess path, preventing recognition
of that new pair from bypassing section bounds or the warning.

The CFA reaching-store walk is unchanged: every relevant reload must see the
AUIPC page and no other reaching value; known overlapping SP/frame-alias stores
block. Equal-slot candidates remain checked even after page provenance is
killed. The actual lz4 reload at `0xa988` feeding `0xa9d4` still refuses.
The frame-waiver list is unchanged: outgoing arguments, frame escape, indexed
or unmodelled frame arithmetic, and escaped frame addresses reaching the slot.
Unknown writes/calls are deliberately not proved harmless. Discovered switch
edges can complete the guess walk only when all targets remain inside the FDE.

Page-based register jumps/indirect calls, page returns, setjmp-family calls,
competing values at reloads or lows, and different-section targets remain hard
failures. Other v3 completeness and emission checks are retained, including
the one-target HI/LO representation: different addresses in one section can
still fail `low halves complete different addresses`. Zero-offset copies keep
the existing copy treatment. These retained checks limit coverage.

## Tests and default mode

All 20 revised fixtures pass, as do the 37 existing certificate cases and the
reviewer's three original counterexamples, each explicitly required to refuse
in strict mode. The 20-case suite has five failures on round one: four positive
acceptance/warning expectations and the new cross-section diagnostic.
The provisional ADDI implementation fails two additional regressions: it
omits the guess warning without a frame escape and can bypass the data-section
rule. Both pass after `92aaaafe`. Logs are under `evidence/round2/`.

Raw assembly and GTIRB hashes for all 22 default comparisons are retained in
`evidence/strict-parity-round2.json`. Unchanged v3 has varying raw output itself;
`evidence/v3-repeat-hashes.json` preserves that control. Canonical comparison
only removes comments/blanks and reorders same-address labels across
non-emitting symbol declarations. Instructions, data, alignment, CFI and
section order remain intact. Literal raw byte identity is not claimed.

## Recovery attribution

Counts below are lifts, including separate strict/ambiguous-data variants of
one ELF. The supplied 19-row B3 group includes 13 explicit base accepts and six
targeted rows with null `base_refused`, as in round one. Incremental attribution
uses the required relaxations at the HIs that blocked the round-one lift;
`riscv_spill_guess_requires` is observational and does not change acceptance.
ADDI-only means its target would satisfy the old sized-object bound; joint
means section bounds and ADDI support are both needed. Full per-HI evidence is
in `evidence/round2/attribution.json`.

| Recovery category | Prior 38 | B3 19 |
| --- | ---: | ---: |
| already recovered in round 1 | 0 | 4 |
| section bounds only | 1 | 2 |
| ADDI lows only | 0 | 0 |
| both relaxations | 0 | 0 |
| unattributed: inspect full diagnostics | 0 | 0 |

A missing-object reason on 32 round-one lifts did not imply 32 recoveries:
several reasons can block the same lift. The remaining diagnostic counts below
are nonexclusive and include retained v3 reasons alongside hard failures.
Every full result is in `evidence/census-round2.json`.

| Remaining reason | Lifts |
| --- | ---: |
| page slot may be an outgoing stack argument | 21 |
| page may be a call argument | 18 |
| ERROR: unproved RISC-V legacy relocation at ADDR -> ADDR (numeric operand ADDR); refusing numeric relocation fallback. --allow-ambiguous-data-pointers can override raw-upper escapes only. | 13 |
| frame address indexed by a register | 11 |
| frame address escapes the function | 11 |
| escaped frame address may reach the spill slot | 8 |
| offset-only reload of a spilled AUIPC slot not proven | 8 |
| frame address used in arithmetic or an unmodelled way | 7 |
| page slot read through a frame alias | 7 |
| candidate reload has no unique CFA slot | 6 |
| page register has an unclassified use | 6 |
| candidate reload has another reaching value | 5 |
| spilled AUIPC pair remained numeric | 5 |
| register jump without certified targets | 4 |
| ERROR: Refusing ambiguous data pointers without relocation evidence. These words may be integer data; relayout can corrupt them. | 4 |
| split-load row is not a certified low half | 3 |
| page may be returned | 2 |
| function calls a setjmp-family routine | 2 |
| reload has another reaching value | 2 |
| low half not recognised as a split pair | 2 |
| low halves complete different addresses | 2 |
| low half may see another value | 2 |
| low halves complete different sections | 2 |

Warning inventory: 385 records across all lifts, including
95 in accepted lifts; 0
missing/duplicate inventories. Full records: `evidence/round2/guess-warnings.json`.

## Jupiter2 validation

Endpoint `10.2.8.12` was used with the specified SSH identity and a bash command
wrapper. Both staging operations and executions borrow existing free
`/home/lin/spec-eval-20261108/lane-<N>.lock` files using nonblocking flock; busy
SPEC lanes are skipped. Native executions are pinned to the acquired core.
The borrowed external board was not contacted in round 2.

YAML's supplied recipe deliberately parses argv[0]. The initial generic argv0
made both native executables abort opening `run-parser`; those attempts remain
in `evidence/round2/board-attempt-1/` and do not count as parity. Both variants
now receive the same existing native-ELF path as argv0, so their inputs match.

Teapot emits a header and typed gadget records to stderr. We preserve every
raw stream and separate only that exact documented format, checking the numeric
gadget type against its name. Unexpected lines, warnings, errors and all
application text remain in the stderr comparison. Exit codes, stdout and
produced-file hashes are compared without normalization. Thus the three
instrumented results establish application-output parity, not raw combined
application-plus-telemetry stderr identity. See `board-round2/compare.py` and
the per-case `parity.json`, receipts, and `stderr-split/` artifacts.

The prepared instrumented binaries were built with round-one commit `7489a431`.
Their library lifts match the final round-two lifts in canonical assembly and
all program IR structure/aux data after normalizing node/function UUIDs and SCC
component numbers; only diagnostic comments differ. Symbolic expressions,
bytes, blocks, CFG edges, function membership and other aux data were compared
(`evidence/round2/board-ir-parity.json`). This supports using those already-linked
artifacts without pretending that they were rebuilt with the new frontend.

The newly recovered zstd input was separately reassembled/relinked directly
from the final census IR. Its rodata moved from `0xbd910` to `0xc0ea8` and its
data moved from `0xd07d0` to `0xd37d0`, exercising relocation. Twenty-four cases
cover six input sizes and compression levels 1, 3, 9 and 19. Native and
reassembled versions match return codes, stdout, raw stderr and both compressed
and decoded bytes. This supplements the three instrumented cells; it does not
establish full instrumented archive-tar closure parity.

All four staging directories were removed and verified absent in
`evidence/round2/jupiter-cleanup-verification.log`. The full board summary is
`evidence/round2/board-summary.json`.

## Code size, risks and constraints

Round-two implementation/test diff:

```text
src/datalog/arch/riscv_spill_guess.dl   | 63 ++++++++++++++++++++++------
 src/datalog/arch/riscv_symbolization.dl |  4 ++
 tests/riscv_spill_guess_test.py         | 73 +++++++++++++++++++++++++++++++--
 3 files changed, 124 insertions(+), 16 deletions(-)
```

Unknown writes/calls and undiscovered CFG behavior can invalidate the guesses;
fixed-input native parity does not prove correctness for all executions.
Keep digest scoping and the converter's warning-expression cross-checks. No
retained-relocation rebuilds were used. Builds and heavy validation used the
shared Furina pool, excluded CPUs 0–7 and 96–103, and checked a 15% RAM reserve.
Existing pinned images were reused. No image build, evaluation-cell change, or
push occurred.
