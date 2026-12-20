# Opt-in guessed RISC-V spill pairing

Implementation: `f5e4e5e6456f2f1c00637722cf8fb2ce78502e60`, on
`proto/rv-auipc-guess-20261221`, based on v3 `12b07c83` in the private
`ddisasm/` checkout. This is a review candidate, not an adopted frontend.
Native board parity and the literal byte-identity gate remain unresolved.
The complete census and preparation results are recorded below.

## Rule and implementation

`--riscv-spill-guess-sha256 HEX` enables the mode for one matching ELF.
The CLI requires a lowercase 64-digit digest, checks ELF magic, and invokes
`/usr/bin/sha256sum` directly through Boost.Process without a shell. A mismatched
key exits before lifting. Ordinary invocation retains the strict certificate
path. The guess relation is separate from `riscv_spill_certified`.

The guess reuses v3's intraprocedural page/register/slot walks, including CFA
coordinates for SP and known frame aliases. It requires an actual reload in
the same FDE/function. Entry/other values and known overlapping stores produce
NS evidence and block the guess. All live-page reloads are checked, even unused
ones. Equal-slot candidate reloads are also checked after SV has been killed;
they require an exact known CFA slot, SV, and no NS. This specifically catches
the lz4 reload at `0xa988` feeding the unrelated byte store at `0xa9d4`.

Only a finite list of v3 failure reasons can be waived: an outgoing stack
argument, frame escape, register-indexed or unmodelled frame arithmetic, and an
escaped frame address reaching the slot. Calls and unknown-address writes are
not proved harmless. For an indirect switch, the guess walk follows every
discovered table target if all targets are code inside the FDE; the strict
uncertified-table failure remains in the warning. Missing and out-of-function
targets remain blockers. A register jump or indirect call using the page or a
derived page value remains a blocker.

Every low half must be a memory access whose entire width fits a sized OBJECT
symbol in ordinary non-executable, non-TLS data. All lows must share one object
and, conservatively, one exact target. All existing use-completeness and final
HI/LO symbolic-expression checks remain mandatory. ADDI low consumers, missing
object symbols, unsupported uses, and other graph failures are deliberately
refused. This covers a narrower set than every guess envisioned in the brief.
The 19 B3 lifts use the same conditions; there is no legacy bypass for them.

Every accepted guessed HI emits one WARNING containing its site, CFA slots,
all low addresses and targets, and the overridden v3 reasons. Failed guesses
produce hard errors, including cases where legacy behavior would only warn
about an unresolved numeric pair. A companion private converter patch checks
an input-key allowlist and verifies the warned HI/LO expressions before it
allows rewriting. Its acceptance record still identifies the pairing as a
guess; it does not certify unknown writes or calls.

## Code size and commits

Relative to v3, the implementation and new fixture tests change seven files:
240 insertions and 15 deletions. The new Datalog file is 95 lines. Documentation,
experiment scripts, and the private converter integration are outside this
implementation count.

1. `05e2cfaf`: digest-scoped conservative spill guesses and eight tests.
2. `7489a431`: walk discovered switch-table edges only in opted-in guesses.
3. `f5e4e5e6`: reject recoloured candidate reloads from reaching-slot evidence.

Final binary SHA-256:
`976ad7170f3123f7dc2c223b5f916a149b555f0a7e0c73f8fa8d55597f79de33`.

## Tests and evidence

- Before: the positive fixture fails on v3 due to the frame escape
  (`evidence/before/lift.log`). The new eight-test suite has two failures on v3:
  positive acceptance and the new digest-mismatch diagnostic. The old frontend
  does not recognize the new CLI flag (`evidence/tests-before.log`).
- After: all eight compiled tests pass (`evidence/tests-after-final.log`):
  positive two-reload group, default strict refusal, competing reaching store,
  code target, register jump, lz4 recolouring, known overlapping alias store,
  and digest mismatch.
- All 37 existing certificate cases pass
  (`evidence/strict-regressions-final.log`). The reviewer's alias overwrite,
  nested call, and failed-certificate examples each still hard-refuse in strict
  mode (`evidence/review-strict-final.log`). The exact original reviewer test
  module was also copied privately and run with an additional assertion that
  each frontend call hard-refuses; all three pass
  (`evidence/review-original-final.log`).
- The old guess candidate fails the new lz4 reaching-value diagnostic assertion
  (`evidence/recolour-before.log`); the final candidate passes. The actual lz4
  census diagnostics also name the competing reaching value at `0xa988`.
- The private converter warning gate accepts a valid matching key and rejects
  a missing key and an incorrect target (`evidence/gate-test.log`).

## Default-mode comparison

The full raw assembly and GTIRB hashes are retained in
`evidence/strict-parity-final.json`. Raw equality is not achieved: unchanged
v3 also emits different raw hashes on repeated runs, including random GTIRB
UUIDs and assembly label ordering (`evidence/v3-repeat-hashes.json`). The repeated
v3 control and candidate have the same canonical hash
(`evidence/v3-repeat-canonical-hashes.json`).

`evidence/canonical-assembly-hashes-final.json` compares assembly after removing
comments/blank lines and sorting same-address labels across non-emitting symbol
declarations. It preserves declaration order, instructions, data, alignment,
CFI, and section directives. Numeric `.size` declarations can commute with
labels; expressions involving the location counter are not normalized.
This is supporting equivalence evidence, not a claim of literal byte identity.
No permission to replace the brief's literal gate has been assumed.

## Board preparation and limitations

Three representative recovered inputs are libyaml Clang alignment A and B
(`run-parser`) and libwebp Clang vanilla (`dwebp`). Their private requests,
cache artifacts, and linker logs are under `cells/guess-*`; none is an evaluation
cell. The fixed input sets contain 12 YAML cases per variant and 25 WebP cases.
The parity runner compares return codes, stdout, stderr, and hashes of generated
files; crashes, timeouts, or differences fail the comparison.

Preparation started with commit `7489a431`. The final commit adds only the
candidate-reload refusal. All three inputs have an empty candidate-reload
relation, and their prepared lifts and final-candidate lifts have equal
canonical assembly (`evidence/board-lift-parity.json`). This does not substitute
for running the rewritten program on a board. Future full preparation reruns
use the final frontend; the saved preparation provenance remains recorded.

The prototype's K3 endpoint `sakura.net.cyyself.name:2225` times out before the
SSH banner on IPv6 and IPv4. Board coordination was requested.
`board/WAIT_FOR_COORDINATION` prevents further automatic connection attempts.
No native parity result exists. Do not remove that guard until a working
endpoint and lane have been coordinated; the original remote lane lock is
still used by the staging script.

The first WebP rewrite attempted to select versioned JPEG/PNG/zlib dependencies
and encountered the existing `.gnu.version_d` converter refusal. The prepared
retry selects WebP, WebP demux, and sharpyuv; it keeps the original versioned
JPEG/PNG/zlib libraries external on both sides of the comparison. This is a
specific component configuration, not proof that a larger selected closure
works. A second preparation attempt reached `dwebp` and refused its two
ambiguous data-pointer tables. The final private retry enables the existing
`--allow-ambiguous-data-pointers` only for executable digest
`530a378efa858611354b5f46673322defdbeb7ddd1be25777d1b98b0abf13994`.
It does not enable spill guesses for the executable. This additional setting
also needs native validation before evaluation use.

## Risks and operating constraints

Unknown writes/calls may change a slot despite the guess's known-store check.
Discovered CFG completeness, object metadata, and execution coverage are also
assumptions. Native parity on fixed inputs cannot prove correctness for all
inputs. Use is scoped to exact input digests and requires the independent
review and the native parity gate in the brief.

All builds and heavy validation use the shared Furina pool, with excluded CPUs
0–7 and 96–103 respected and a 15% memory reserve checked before and after
admission. The build uses existing pinned images. No image builds, evaluation
cell changes, or pushes have occurred. Long libxml2 cases have a two-hour limit;
the initial ten-minute limit was insufficient for v3 itself and is not counted
as a semantic refusal.

## Final census and preparation results

All 79 lifts completed on the final candidate: **26 accepted, 53 refused**. There were no process failures.

- Recovered from the 38 prior refusals: **0/38**.
- Recovered from the 19 B3 lifts: **4/19**.
- Previously accepted v3 lifts that now refuse with the opt-in: **0/22**.
- Default-mode canonical assembly matches: **22/22**. Raw byte identity remains unmet.
- Warning inventory: 100 guessed-HI records across all lifts, 15 in accepted lifts; 0 missing or duplicate inventories.

The 19-row B3 group follows the supplied census summary: 13 rows explicitly
marked base-accepted plus six targeted rows whose `base_refused` field is null.
The census retains those original fields rather than relabeling null as false.

Every per-lift result and full refusal diagnostic is in `evidence/census-final.json`.
The warning records themselves are in `evidence/guess-warnings.json`.
Reason counts below are nonexclusive and include retained v3 diagnostics; a
waivable v3 reason can remain alongside a separate hard failure and is not,
by itself, a blocker:

| Remaining reason | Lifts |
| --- | ---: |
| no containing data object for full access | 32 |
| page slot may be an outgoing stack argument | 32 |
| frame address used in arithmetic or an unmodelled way | 29 |
| page may be a call argument | 18 |
| frame address indexed by a register | 17 |
| frame address escapes the function | 17 |
| ERROR: unproved RISC-V legacy relocation at ADDR -> ADDR (numeric operand ADDR); refusing numeric relocation fallback. --allow-ambiguous-data-pointers can override raw-upper escapes only. | 13 |
| offset-only reload of a spilled AUIPC slot not proven | 8 |
| escaped frame address may reach the spill slot | 8 |
| page slot read through a frame alias | 7 |
| candidate reload has no unique CFA slot | 6 |
| page register has an unclassified use | 6 |
| spilled AUIPC pair remained numeric | 5 |
| candidate reload has another reaching value | 5 |
| ERROR: Refusing ambiguous data pointers without relocation evidence. These words may be integer data; relayout can corrupt them. | 4 |
| register jump without certified targets | 4 |
| split-load row is not a certified low half | 3 |
| function calls a setjmp-family routine | 2 |
| page may be returned | 2 |
| low half may see another value | 2 |
| reload has another reaching value | 2 |
| low halves do not share one object | 2 |
| low halves complete different addresses | 2 |
| low half not recognised as a split pair | 2 |

| Private cell | Link | Linked-ELF validator | Native parity |
| --- | --- | --- | --- |
| guess-yamlA (12 cases prepared) | pass | pass | not run |
| guess-yamlB (12 cases prepared) | pass | pass | not run |
| guess-webpV (25 cases prepared) | pass | pass | not run |

Prepared binary hashes are in `evidence/board-preparation.json`. No input has
completed the adoption gates. See ADOPT.md for candidate keys and continuation.
