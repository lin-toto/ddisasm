# Final guessed spill mode: memory lows only

Source commit: `35cdd5bf15f99f0e8ba715da40701dc2fc68194d`.
Branch: `proto/rv-auipc-guess-20261221` (base v3 `12b07c83`).
Local image tag: `teapot-frontend:rv-spill-guess` (linux/amd64 host image).
Image ID: `sha256:f3ee829541b3cbb36278aac68d7628a86dc806d20a0b084968dbac100f6d5f01`.
DDisasm SHA-256: `7a8f85e7dba533be80431cd27a5d18eb28cf2587579e33827688c3f3a1ab7618`.
Image entry point for the runner: `/opt/teapot-frontend/bin/ddisasm-riscv64`.
The documentation commit after the source commit changes no frontend code.

## Rule and review condition

`--riscv-spill-guess-sha256=<input digest>` explicitly enables the guess for one
ELF. Default invocation keeps the strict v3 path. A guessed spilled AUIPC must
have uniquely reaching page stores at all relevant CFA-slot reloads; competing
values, known overlapping stores, incomplete lows and the lz4 recolouring case
still refuse. All memory lows must fit across their full access width inside
one allocated, non-executable, non-TLS regular data section. Sized objects are
not required. Different sections and the existing different-target-address
constraint still refuse.

**ADDI low acceptance is removed**, including its spill-pairing disjunct, extent
rule and missing-pair waiver. An ADDI can form an end sentinel anchored to an
adjacent section, then access backwards into its intended section. Section
membership alone does not establish that pointer's correct anchor. The review's
one-past-end example now refuses. Ordinary strict handling of ADDI is unchanged;
this restriction is on the guessed spill mode.

The existing waiver list remains: outgoing-argument slots, frame escape,
indexed/unmodelled frame arithmetic, and escaped frame addresses reaching a
slot. Discovered switch edges may complete the guess walk only when all targets
stay inside the FDE. Page jumps/calls, page return, setjmp-family calls, competing
values and other unwaived failures remain hard blockers. Unknown writes/calls
are deliberately not proved harmless; native parity is a backstop only for code
the tests execute. The review found no compiler-realistic wrong memory-low case;
this is still a heuristic, not a proof. No accepted target is in regenerated
EH-frame sections; that untested caveat remains in the independent review.

Every guessed HI produces one WARNING with site, CFA slots, low/target inventory
and waived reasons. Digest admission and the converter expression/inventory
cross-checks remain required. Keep cells only on native application-output parity.

## Results

The fresh census completes all 79 lifts: **29 accepted, 50 refused**, unchanged
from round two. It recovers **1/38** prior refusals and **6/19** B3 lifts. Section
bounds added one prior-refusal lift and two B3 lifts over round one; the other
four B3 recoveries predate round two. ADDI added no census recovery and is now
excluded. All 385 warnings, including 95 accepted-lift warnings, match round two.
Remaining refusal reasons and per-lift diagnostics are retained in the census;
the round-two reason inventory is unchanged in coverage.

21 guess tests, 37 certificate cases and the three strict reviewer regressions
pass. Four ADDI-refusal tests fail on round two and pass now. The 22 normalized
default comparisons from round two are retained and independently corroborated;
the removal is opt-in-only and default comparisons were not rerun this round.

## Board coverage correction

YAML A/B passed 24 parser cases, but both sets of guessed sites are in
`yaml_emitter_emit`, which `run-parser` never reaches. These runs are real parity
for parser code, **not evidence that the guesses work**. The YAML cells may be
kept for their tested parser workload; emitter coverage is not established.

WebP passed 25 cases. Its 13 lossy inputs (9 VP8 and 4 VP8X containing VP8 chunks)
exercise the guess in `VP8DecodeMB` through the `GetCoeffs` load. This coverage is
based on the review's static reachability/input-format analysis, not a runtime
trace. The other 12 cases are not claimed as guess coverage.

The separate zstd reassembly/relink roundtrip passed 24 cases. Levels 3 and 9
are inferred from strategy tables to reach guessed loads; execution was not
traced. This is neither an instrumented library nor a full archive-tar cell.
No full cell parity is established for zstd vanilla or the libarchive closure.

All raw board streams remain preserved. Instrumented application-output parity
compares exit codes, stdout, produced-file bytes and stderr after separating
only exact, typed Teapot telemetry records. It is not raw combined-stderr
identity. The board binaries came from round one; round-two IR comparisons
matched all program content after UUID/SCC normalization except comments.
Round three removes an ADDI path absent from all census candidates, changes no
accepted warnings, and requires no new parity run under the independent review.
The Jupiter2 staging directories were removed in round two.

## Local adoption image and evidence

## Build and validation

The source was built using the stage-v3b CMake recipe in pinned build image
`sha256:bb907813c7b8f72d86d57bd24c8dcce0d2f363c8986b9002018757738fcab9e7`.
The original stage-v3b work supplied a binary-in-image recipe, not a standalone
frontend Dockerfile. The reviewed overlay recipe packages the final RV binary
on runtime image
`sha256:3e495c863cf125baf701303771577dc711a04d8868b1accb4552afed142748bc`.

```sh
CPUS=16 PEAK=24 scripts/run.sh -c 'bash scripts/build-round3.sh'
bash adoption/build-image.sh
```

The image was actually built locally. Its binary hash and source labels were
verified, all other existing frontend binaries remain unchanged, and four image
smoke tests pass: memory-low acceptance, strict refusal, digest mismatch and
one-past-end ADDI refusal. The inherited `--version` build label follows the
stage-v3b recipe; use the exact source commit and SHA-256 above for identity.

All 21 revised guess tests, 37 certificate cases and the reviewer's three strict
refusals pass. Four revised tests fail on round two and pass on the final binary.
The fresh full census is unchanged: 29/79 accepted, 50 refused; 1/38 prior
refusals and 6/19 B3 lifts recovered. All 385 warning records are unchanged,
including the 95 in accepted lifts. No process failures or acceptance regressions.
The 22 round-two default-mode canonical comparisons and independent default-path
review remain applicable: removal only affects opt-in rules. They were not
rerun in this round, and raw byte identity is not claimed.

Builds, census, image build and image tests used the shared Furina pool, excluded
CPUs 0–7 and 96–103 and reserved at least 15% RAM. No new board runs, evaluation
cell changes, registry pushes or git pushes were performed.

Round-three source/test change:

```text
src/datalog/arch/riscv_spill_guess.dl   | 26 +++-----------------------
 src/datalog/arch/riscv_symbolization.dl |  4 ----
 tests/riscv_spill_guess_test.py         | 27 +++++++++++++++++++--------
 3 files changed, 22 insertions(+), 35 deletions(-)
```

The review is preserved in `evidence/round3/independent-review.md`. Round-three
receipts live under `evidence/round3/`; small files are archived in
`ddisasm/doc/rv-spill-guess-round3/`. Round-one and round-two snapshots remain
historical, including their superseded board-coverage claims. This report and
ADOPTION-READY.md supersede those claims. Exact runner wiring, six opt-in keys
and cell mappings are in ADOPT.md and ADOPTION-READY.md.
