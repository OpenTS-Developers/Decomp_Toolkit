# Native VC6 diagnostics

Use 64-bit Windows Python and the checked VC6 tools. Start with a synthetic control and then select a C++ module.
Install `pefile` for PE and tuple inspection, `capstone` for instruction analysis and `psutil` for resource measurements
in the Python environment that runs `ws`.

~~~powershell
.\ws.cmd doctor
.\ws.cmd toolchain check ra2
.\ws.cmd capture ra2 code/fly --probe --worker example
.\ws.cmd capture ra2 code/fly --worker example
.\ws.cmd capture ra2 code/fly --worker example --verify-only
.\ws.cmd inline ra2 code/fly Nearing_Target --worker example
~~~

Both commands accept `--source PATH` for a private code directory. They write only diagnostic results under
`local/workers/GAME/NAME/{probe,capture,inline}` and use the workspace compiler slots and private TEMP directories.
Do not run two jobs of one kind under the same name. The next run replaces that kind's evidence.
Never substitute these objects into an ordinary build, comparison gate or reference export.

`capture` checks the ordinary unit build, two direct compiles, two independent front-end captures and two feeds.
In probe mode, changing the source must change an ordinary compile while replay must still produce the earlier result.
The front end's redirect deliberately leaves the driver's own input missing. Only the expected C1083 for that temporary
seed is allowed, and all five streams must be present. The command accepts the native /Zi stream format only.
It compares normalized COFF, section alignment and flags, relocations and available auxiliary function sizes.
A short capture prefix can change RTTI order even when all text sections agree. Keep the full temporary path.

A successful `verified.json` records compiler arguments, pins, input hashes, streams and object identities.
`--verify-only` rechecks current inputs, PDB stream 1 signatures and saved controls. It still uses CL for dependency discovery.
A replay object's `type_server` points to its capture PDB. The `pdb` hash separately identifies the PDB generated at feed time.
This does not certify debug line mappings. A stale input or failed control invalidates the run. Recapture before interpreting it.

`inline` accepts a unique outer-function substring or a complete decorated name starting with `?`.
It checks two complementary hardware-breakpoint observations against ordinary compiles. The first records candidates,
fetches and completed expansions. The second checks each terminal budget and the caller's final running estimate.
The index, parent index and occurrence distinguish repeated candidates. `trace.json` is published only on success.
Raw events are retained for diagnosis. Missing candidates, incomplete observations and unsupported veto paths
do not establish a compiler decision. See the workspace vc6-inline skill for interpretation.

## Front-end tuples and candidate locations

Use a fresh worker after the capture preflight. Run `ws tuples ra2 code/fly Nearing_Target --sites --worker NAME` on 64-bit Windows.
The optional `--source PATH` selects a private code directory. Use `--probe PATH` to replace the translation unit with a standalone
C++ file of up to 64 KiB under the module flags. The copy is named probe.cpp. Use absolute includes for companion headers.
Omit `--sites` for a front-end record only. Omit the function as well for summary coverage of every body.
The function selects a unique GL name by substring, or exact linkage beginning with `?`. A C fastcall search should omit the leading @.

Use `local/workers/GAME/NAME/tuples/tuples.json` only after successful publication. An attempt file alone is incomplete.
Compare EX counts excluding information tuples against GL definitions observed independently in the pinned C2 reader.
Counts saturate at 65535 before signed 16-bit interpretation. Unrecorded definitions have structural coverage only.
Inspect the selected body's tuple offsets, file IDs, line hints, cost buckets and unassigned operations. A coordinate names the latest
logical marker within recorded input bounds. Macros, generated code and line directives can reuse or obscure that marker.
A recorded name or cost conflict invalidates the run. Unknown layouts or missing boundaries stop decoding.

The pinned GL reader walks supported records from header to trailer. `framing` reports record counts by tag and
function-like byte sequences inside fields, with the enclosing offset and owner. Only record boundaries identify definitions.
Every function definition must agree with the independent observation in stream order. An EX body without a record may
not borrow another record's handle. See `gl_failure` in a failed attempt for the offending offset when available.
The parser stops at an unknown record shape. A successful GL check alone does not establish call-expression alignment.

With `--sites`, check the two additional observations against the ordinary object. An empty trace requires independent enumeration
and completion. A plain 13-update probe had no candidates despite a retained call. This alone gives no reason for ineligibility.
`association.local` counts unique sibling positions under ordered handle alignment. `aligned` also requires the parent path.
`located` counts those with a bounded coordinate. Null placements are unresolved. Positions remain conditional on the inferred
call expressions. Review indirect calls, address operands and cleanup order. A rebuilt position alone cannot identify a retail transfer.

## Inline decision experiments

Use `ws tuples ra2 code/fly Nearing_Target --unit-sites --worker NAME` to collect every observed root in three complementary runs.
Read `index.roots`, `index.counts` and `index.without_root`. An unplaced call can have several explanations. The third trace
checks list presence, including empty lists, for every observed expansion. The first-depth remaining count comes from the sites.
Use `--sites` instead for single-caller inference. Keep every input worker intact.

Run `ws infer MATRIX --worker NAME` on a fresh output worker. The JSON matrix has schema `vc6-infer.v1`, one to eight `cases`
and one or two `axes`. A case supplies game, worker of a successful single-caller tuple run, SHA-256 digest of tuples.json,
exact native root and targets. Each target has a zero-based index, path of [native name, one-based sibling occurrence] pairs
from the first child through that visit, and expect set to expand, retain, hidden, removed or skipped. The last three mean
a definition unavailable for expansion, a removed source call and a descendant unreachable through its parent respectively.
Require matching costs, complete ordered associations, stable objects, current input hashes and matching private controls.
A case can include diagnosis with a worker and SHA-256 digest of its evidence.json. This adds an independent inventory of
direct transfers and unsupported references for the same ordinary object shape. Review raw report statuses and mapping warnings.
Repeated names, folded targets and missing calls need manual receiver, block and argument checks. No aggregate implies an occurrence.

Each axis supplies kind, name and a list of distinct integer values. Use the root linkage with root or root_delta to set its estimate
or change it by a signed amount. Use cost for an absolute shared helper estimate. Hidden uses kind hidden and values [1].
With remove, insert or wrap use the owner's name and zero-based sibling positions. Insert before a slot or at the end.
Insert and wrap also require leaf, the exact name of a measured expanded leaf supplying a cost and gate template.
A new wrapper's descendants are unknown. Search two distinct costs together or combine one root change and a second axis.
The search checks up to 4096 combinations and 250000 modelled sites. See [examples](../tests/test_vc6_inverse.py).

Read `local/workers/FIRST_GAME/NAME/infer/inference.json`. Check the first conflicting occurrence, changed unconstrained
visits, unresolved descendants and per-axis intervals. An observed contradiction rules out an edit even when a later acceptance
stops evaluation. Missing evidence alone yields incomplete. All fits assume the specified changes and fixed remaining gates.
On the RA2 Fly control, visit 46 was predicted to expand at cost 58 and was predicted to stay out of line at 59 given a budget of 58.
An ordinary source pair is needed to test emission, placement and collateral effects.

## Experimental inverse call review

Start with ordinary `ws diagnose` and `ws tuples --sites` in fresh workers for the same caller. Keep the two
inputs immutable. Example for an existing Fly pair using PowerShell

~~~powershell
.\ws.cmd callfit ra2 --tuples flycalls --diagnosis flydiag --worker inspectfly
~~~

Read local/workers/ra2/inspectfly/callfit/report.json. Check complete, evidence.issues and unresolved
transfers. An error is a stop. `complete` means the inventory ran successfully. Check `placed` and `unknown`
for source coverage. A successful inventory can still have no eligible review.
Under `evidence.by_name`, every helper has retail and rebuilt transfer lists and compiler visits with cost,
budget, decision and placement (null for unknown). This includes balanced counts and visits without direct calls.
The narrower `groups` list keeps the differing or disputed cases for review.

Callfit accepts partial associations automatically. When the complete sibling sequence does not fit, a pair
must occur in every longest order-preserving match of equal compiler handles. An ambiguous or missing parent
makes the entire descendant path unknown. Source coordinates remain hints. A helper with any unknown path
gets no review template or cost range. Other unique helpers can still be reviewed in callfit.
`ws infer` (including replay of an exported matrix) and `ws measured` still require complete associations.
Each differing group retains transfer blocks and adjacent instructions, exact visit paths and nested source hints.
For repeated visits the sets list possible retained indices under the stated assumptions, up to 64 sets of at most
64 visits. No order pairing or cost matrix follows from them. Compare each branch and operand independently.
Compilers can merge two retained calls into one instruction. Check for dead paths, cloning and different source operations.

For helpers visited more than once with different direct call counts, read `repeated`. Each entry lists the source
and line, parent path, decision, cost, remaining budget and signed margin (budget minus cost) for each visit.
`leads` lists indices by increasing margin when the evidence leaves alternatives. The nearest threshold need not
be the changed visit. Costs up to 40 bypass the ordinary budget test.

`bindings` uses the ordinary object's VC6 COFF line table. A rebuilt call needs a unique retained visit at the
outermost source coordinate and matching counts at every coordinate for that helper. Duplicate lines stay ambiguous.
`aligned` records a retail call on the same diagnosis row with the same two preceding instructions, including
offsets. The rebuilt target can be the helper itself or a retained child of its expansion. Check the recorded
setup, receiver, arguments and branch in the caller. Missing line evidence never triggers pairing by order.

`forced` lists changes conditional on those bindings, one call per retention and otherwise stable candidate paths.
For example, if the sole retail call is tied to one of two retained visits, the other would have to expand.
A child displaced by an aligned call to its parent appears in `skipped_by_parent`. When an ancestor has extra
retail calls, `possible_parent_skips` flags disappearances that could also follow from retaining that ancestor.
A signed `budget_delta` is the smallest change to the incoming budget that crosses this gate with cost
fixed. Other gates and earlier decisions can prevent that outcome. These entries never authorize a review or matrix.

For a unique candidate, copy the corresponding review-INDEX.json into local/scratch and document receiver, arguments,
branch and alternatives using independent evidence. Keep the other fields intact. The tool checks the binding to
the saved evidence and presence of these notes. It cannot verify their meaning. Decline an unsupported premise.
For example, after review of a candidate saved as fly-review.json

~~~powershell
.\ws.cmd callfit ra2 --tuples flycalls --diagnosis flydiag --worker fitfly --review local/scratch/fly-review.json --low 1 --high 600
.\ws.cmd infer local/workers/ra2/fitfly/callfit/matrix.json --worker checkfly
~~~

A retained retail call or a missing retail transfer is a conditional question. The latter requires a positive
rebuilt transfer and independent evidence of the corresponding operation in retail. Inspect fit.intervals,
including changes outside the selected visit and unknown descendants. The constraint protects only its named
occurrence. Check other callers and exact neighbors separately. Never steer source to achieve a cost.

## Forward decisions for measured call lists

For one reviewed source change use the [measured workflow](measured.md). Start with `ws measured baseline`,
then collect a verified trace. Use `ws measured predict GAME PACKET --digest HASH --worker NAME` offline.
Preserve the original prediction through optional C1 refinement. Only verify the edited object after sealing.
The following grid is a separate conditional test with explicit assumptions.

Run `ws infer MATRIX --predict --worker NAME` with schema `vc6-predict.v1`. Reuse the cases above and omit every expect.
Request original targets by index and original path. With a joint edit, request the additional visit by the original
expanded parent index, path to that parent, original insertion slot, leaf and one-based occurrence after insertion.
For example, given the toy wrapper in [the tests](../tests/test_vc6_predict.py), use these fields inside the matrix.

~~~json
{"axes":[{"kind":"insert","name":"owner","values":[1],"leaf":"leaf"},{"kind":"cost","name":"owner","values":[820,821]}],
 "targets":[{"parent":0,"path":[["owner",1]],"slot":1,"leaf":"leaf","occurrence":2}]}
~~~

Put axes at the top level and targets inside its case. Substitute the exact names and receipt digest from your own measured
input. Both modes support the wrapper cost plus one repeated direct leaf at a fixed slot. Inverse fitting addresses old
visits only. Forecasts accept cost and root estimates and this joint edit. Keep incompatible profiles in separate matrices.

Read inference.json. A trial records the original target identity and the new visit ordinal, cost, budget, running size,
direct charge, charge for children and slack (budget minus cost if charged). A skipped target never ran. Unknown means
the measured prefix ended. Check first_change, stop and finish per case. The first newly accepted subtree stops the model.
A mixed summary depends on the tested value. Inspect each result. A robust local decision can precede an unknown suffix.
The prefix digest covers ordered name, cost, depth, remaining, budget, running size and decision. Check eligibility,
context flags, operands and actual emitted transfers separately. Manually entered changes are conditional arithmetic only.

## Single-visit retention on replay

Use this only after verifying ordinary artifacts and a uniquely located, fully observed expansion. Run `ws tuples` with `--sites`.
For a selected zero-based visit i, save the object at `retention_requests[i]` as a JSON file. A null element has no supported request.
The record pins the source inputs, profile, stream identities, ordinal, offsets and ancestor chain. Keep the original and request private.
Repeat the same command with a **fresh** worker and `--retain FILE`. Check command success before reading `intervention` in tuples.json.

The command makes six independent feeds from unchanged capture copies. One complementary pair selects the same gate without changing
the depth allowance. Two pairs set the allowance to zero at that one visit. All use the compiler child created by this command.
Check the recorded inert equality, prefix, terminal decisions, normalized objects, type servers, affected siblings and final spend.
For example, forcing the first of 60 eligible identical paid calls to remain can enable expansion at visit 12.
The retained count can stay at 48 even when the changed occurrence moves. An over-budget fetch is outside this procedure.
These outputs are diagnostic observations only. Never feed an intervention object to the matching gate.

## Reviewed source alternatives

Use `ws hypotheses MATRIX --worker NAME` on a fresh worker. The data-only matrix must contain the following fields.
It accepts trusted, human-reviewed source only. Inspect the entire input closure and each alternative before compiling.
Never use a manifest or compiler as a sandbox for untrusted source.

- Set schema to `vc6-hypotheses.v1` and kind to `fixture` for a closed standalone fixture or `sample` for a bounded game measurement.
- Supply limits with integer passes, seconds and disk_mib. Count each CL or single-target NMAKE launch including preprocessing.
  Time covers the active batch and verification. Disk is checked between launches and after each trial. Allow headroom for one invocation.
- Key profiles by game. Each contains the absolute private scratch source ending in code, a files map of relative POSIX paths to SHA-256,
  the profile fingerprint, SHA-256 description of the canonical build.vc6.toml, project hash from vc6_diagnose.project_hash
  (null for fixtures), excluded caller reasons and units. Include all needed files and original import library definitions.
  Each unit needs module, file, function and a protected list of exact native names. Use module code/fly for file fly.cpp.
- Key alternatives by short labels. Each has a review of side effects, lifetime and signedness, requires and excludes lists of labels
  and edits keyed by every game. Each edit has file, find and replace. Use exact Latin-1 text with LF in the matrix.
  The renderer restores line endings, requires unique anchors in the original input and refuses overlapping ranges.
  A new include must point to a directive-free header in the frozen tree. Avoid option changes and macro-generated includes.
- Supply trials as an ordered list of objects with name, choose (one to three labels), prediction and disproof.
  Include a register or flow alternative only when it tests a specific observation. Freeze single changes before combinations.

Use `--stop-after 1` to check the baseline first, then repeat with `--resume` and the same matrix. Resume rechecks prior results and
leaves incomplete directories intact. Replaced evidence, changed options and unsupported directives invalidate the experiment.
The primary record is `local/workers/FIRST_GAME/NAME/hypotheses/batch.json`. An attempt file alone is incomplete.
Inspect every per-case result.json, ordinary and repeat objects, logs and comparison reports before interpreting a change.
A failed compile is a recorded outcome. Equal complete outputs retain all labels in equivalent_outputs.
A protected change can be a changed binding even when opcodes and scores stay identical. Check the dependency union, unknown extents,
non-code digest, position changes and every exact loss. Samples remain inconclusive about other callers.
No result applies an edit to a game checkout. See the [portable examples](../tests/test_vc6_hypotheses.py).

For a small fixture, choose two existing native module keys such as code/fly and code/wonline solely for profile selection.
Place independent, self-contained files fly.cpp and wonline.cpp and their private headers in the frozen code directory.
Include each unchanged import_libraries definition listed by the actual game build description. Profile identifiers can be read from
`ws toolchain check GAME` or the preflight fingerprint of a current same-game native receipt. For example, these fields can be
assembled in Python from the workspace with the toolkit directory on the import path.

~~~python
from pathlib import Path
import ws_paths, ws_toolchain
from vc6_lab import sha

def profile(game, code, units):
    return dict(source=str(code.resolve()), project=None, excluded=[], units=units,
                description=sha(ws_paths.source(game).parent / 'build.vc6.toml'),
                profile=ws_toolchain.preflight(game, tool='cl')['fingerprint'],
                files={p.relative_to(code).as_posix(): sha(p) for p in code.rglob('*') if p.is_file()})
~~~

Use this only on a small, reviewed, link-free private tree. A unit entry has the shape
`{"module":"code/fly","file":"fly.cpp","function":"@Example@4","protected":["@Guard@4"]}`.
An alternative can be `{"edits":{"ra2":[{"file":"shared.h","find":"left(x)","replace":"right(x)"}]},"review":"Deliberate wrong target","requires":[],"excludes":[]}`.
A trial identifies named choices, for example
`{"name":"operand","choose":["changed"],"prediction":"Protected call target moves","disproof":"Original binding preserved"}`.
Keep all files, hashes and failed runs outside the game repository.

## Stack coordinates and checked debug records

Use `ws frames GAME MODULE FUNCTION --diagnosis PRIOR --worker NAME` with the original successful diagnosis worker
and exact native caller linkage. Require a current image, project, inputs, ordinary object, PDB, row and relocation identities.
Use a fresh worker and read `local/workers/GAME/NAME/frames/frames.json` only after success.
For a standalone function, replace `--diagnosis PRIOR` with `--probe PATH`. Add `--z7` only to check a separate repeated embedded-type
profile for additional information. Stale type servers, divergent debug records and code-changing sidecars invalidate attribution.

Physical COFF indices include auxiliary records. The comparison ordinal excludes them. The type-server reader binds the former
to a CodeView procedure and the latter to the comparison. A virtual base of zero refers to entry ESP. A verified EBP prologue
can give a base of −4. Alignment can still obscure later ESP offsets. Treat null offsets and types as unknown.
Read cleanup only for verified paired direct calls under normal ABI returns. For a conditional call returning via two paths,
both exits must have the same cleanup. Indirect jumps and relocated branches cannot establish that fact here.

Review collisions and possible escapes before assigning any home. The ranges list contains direct reads up to a barrier, join,
overlap or unresolved access. Possible reads in the wider graph can cross aliases. They do not prove a lifetime.
An address passed to an unseen callee remains ambiguous. The names come from this compilation only.

## Stack slot order and reference counts

`ws slots GAME MODULE [FUNCTION] --worker NAME` observes how C2 packs optimized locals and replays it. The object must equal the
ordinary build and the replay must equal the observed order, membership, sizes and weights. Without FUNCTION it checks every packed
function of the unit. The rules, for the pinned C2:

1. Each optimized operand which names a local adds one reference. Loop depth does not count. Candidates are ordered by size ascending,
   then references descending. The first to reach an equal count stays ahead.
2. A local first tries the home of a parameter which is large enough and has no conflict. Aligned frames skip this. Then it tries the
   existing slots from the last to the first, if its size is at most twice the slot size and no occupant conflicts. Then it opens a slot.
3. If parameter homes were reused in a frame without EBP and the rest takes 0x70 bytes or more, packing starts again without them.
4. Above 0x80 raw bytes an unstable quicksort orders the slots by 1000 * references / size, descending.

Declaration order has no part in this. A conflict means overlapping lifetimes.

With `--diagnosis PRIOR` (a `ws diagnose` worker of the same source) it also reports where retail keeps each local.

| Report | Usual question |
|---|---|
| Shared here, separate in retail | Do the two live longer in retail, or is a value reused which was separate? |
| Separate here, shared in retail | Is a local declared or initialized too early, or in too wide a scope? |
| Only the order differs | Which local has more or fewer references in retail? The search lists counts which give that order |

The replay is exact. The retail positions are inferred. They come from aligned instructions which differ only in the displacement and the
general registers, and from the stack depth which explains most of them. Fix calls and inlining first. A difference in frame size is
subtracted. Mixed votes for a local usually mean two swapped instructions, not another slot. `one access` marks a position with a single
vote. It can be a misaligned row, so check it in the listing before you change source for it.
When the retail frame is smaller by the size of temporaries, look for a returned structure whose temporary ends inside an inline call. A reference count or a lifetime is a lead: look for the natural source which has it and compare the whole unit.
`--before A B` searches the counts for one pair by name.

Dune 2000 uses the same command with other hooks in the pinned VC5 C2.EXE. It needs `local/scratch/vc5il/c2wrap.exe`
(`python -I toolkit/vc5il/mkwrap.py`), captures the IL of the ordinary build and traces C2 on it. The rules above hold. Differences:

- FUNCTION alone is enough for the retail positions. `--diagnosis` and `--before` do not exist. `--source DIR` reads another checkout
  of the game repository, for example a private copy with an experiment.
- A local with mixed votes is listed with the source lines behind each position.
- The replay also checks the direction of the offsets. With EBP the first slot has the highest address.
- Retail positions are refused when fewer than half of the rows correspond, the listing starts at another line, or the function has no
  retail counterpart. Functions whose references C2 never counts, such as naked or unoptimized ones, are listed as refused.

## Compiler order and a bounded forecast

Use `ws tuples GAME MODULE --unit-sites --timeline --worker NAME` to join two additional observations of optimizer entry,
return and the candidate gates. Check the per-function handle, pass order, gate arguments and occurrence path.
In `timeline.visits`, optimized_before records a completed optimizer pass for that callee at this point in the same compile.
The phase observation is separate. An optimized unrelated predecessor can set the phase before a caller sees a new callee.
This reader rejects orders outside its measured profile, including repeated passes, detached entries and disagreements with the gate bit.

Use `ws variants ra2 code/fly --axis phase --worker phases` to measure the bundled standalone controls. Test a new private
self-contained input with `ws forecast ra2 code/fly --training phases --probe PATH --worker prediction`.
For a small discriminator, start with the source in variants-phase/later/probe.cpp and review one changed integer literal
in the predecessor. Use a fresh output worker. The forecast worker writes prediction.json after C1 capture, before the first
edited back end. Compare its digest to assessment.json. An attempt or prediction alone has no verified outcome.

The limited model requires identical GL, SY and IN and the same EX sequence except for numeric literal payloads.
It abstains on changed bodies, potential dependent callers and conflicting or missing contexts. It projects individual code and
bound operand fingerprints relative to the first measured case. Inspect errors in both direction and exact output, unsupported
functions and the separate non-code flag. It can miss indirect dependencies. A prediction never establishes program equivalence
or a jointly attainable result for a different source tree. Scope is self-contained phase probes only.

## Register choices and local binding

Use `ws registers ra2 code/fly --probe toolkit/vc6/handles.cpp --worker NAME`. Use a fresh worker, a small standalone probe
and the native preflight. Read registers/registers.json in the worker after success. The two ordinary compilations bracket
two observations for each event pair. Each pair repeats the optimizer entries and global choices as common anchors.
The color0/allocation.json file contains the measured signed costs. Check the first minimum in the observed candidate order.
An empty candidate set is unknown. A tied result is sensitive to order, with no evidence of equal source plausibility.

Read scratch requests separately. Compare the next eligible volatile register against the corresponding rotating store.
No available volatile register leaves the fallback policy unmodelled. Fixed or bypass choices have separate evidence.
With `--ranges`, inspect creation order, numeric key generations and member rewrites. A group can be recycled.
The same key can denote a different member across builds, and coalescing can move more than one member through a group.
Compare compiled instruction spans and all data and relocation effects separately. Register evidence alone cannot rule out
a changed immediate, branch polarity or earlier helper boundary. No generated object is executed.

## Stack reload order

`ws reloads GAME MODULE FUNCTION --worker NAME` explains the order of the reloads that C2 12.00.8447 puts on one flow edge. FUNCTION is the full
decorated name, and `--source DIR` reads a private code directory. One pass records every record number taken and freed, the other the
instruction order before and after the scheduler. Both must give the ordinary object. The numbers are then replayed from the frees alone,
and the command stops at the first one it did not predict. reloads.json in the worker holds every record, edge and event.

It does not model which ranges are split or freed, reloads of constants are counted but not followed, and it says nothing about retail.
The rule was first described for other C2 builds by c2scope and confirmed here with the pinned compiler.

## Instruction order

`ws schedule GAME MODULE FUNCTION --worker NAME` explains the order that the scheduler of C2 12.00.8447 gave the instructions of a function.
One pass records each region's dependencies, priorities and picks and must give the ordinary object. Every pick is then replayed from the
dependencies and priorities alone, and the command stops at the first one it did not predict. schedule.txt in the worker lists all regions
in final order and schedule.json holds the data. `--find TEXT` prints the regions with an instruction that contains the text, and
`--why REGION A B` explains one pair by the numbers in the listing.

| Column | Meaning |
|---|---|
| `12U` | Cycle and pipe |
| `#20` | Place before scheduling |
| `52` | Source line, counted from the start of the function |
| `16+8` | Height, the longest chain of work that still depends on it. A memory read counts eight steps more |
| Last | Why it overtook an earlier instruction, or that the choice was a tie |

The model covers the default target and `/G5`, not `/G6`. It was checked on 209,064 picks in 27,835 regions of 13 modules. The number of
dependents breaks a tie only beyond 32. The scheduler's input order comes from earlier passes and is not explained, temporaries have no
names, and nothing here says what retail's compiler saw. The rules were first described for other C2 builds by c2scope.

## Source candidates

Use `ws helpers GAME MODULE NAME --file HEADER --file SOURCE --worker NAME_OF_WORKER`.
Choose one to eight source-relative files actually read by the profile. For a standalone self-contained C++ probe use
`--probe PATH` instead of file options. Use an unqualified source spelling with no whitespace. The tool runs the pinned
preprocessor on the named module and retains selected logical lines. It verifies the measured inputs and stores the invocation,
profile, preprocessed digest and selected-file hashes under helpers in the worker.

Read index.json after a successful run. Check failed and missing files, unresolved sites and per-definition limitations.
The declarations and calls are token-based leads. An infix operator use is not an explicit function invocation in that index.
The expression comparison is restricted to simple global signed or unsigned integer functions with one return, named scalar parameters
and no side effects. It normalizes parameter names and grouping while retaining literal spelling, operator and operand order.
The repeated list covers identical multi-statement token sequences. No overload, macro origin, linkage, trust in line directives or
complete C++ interpretation follows. In particular these positions are not edit anchors. Validate any candidate in the original input
and use exact raw source spans for a separate experiment.

## Synthetic witnesses

Use `ws diagnose` to triage ordinary comparisons. Its evidence.json adds routing with the observed fields, a next command
and a falsifier. Use a fresh name and verify the same input paths. Ambiguous transfers cannot identify an absent call.
A frame or order candidate may be downstream of a changed call. In site.immediates count aligned hits, equal effective values,
identical raw pairs skipped, excluded roles and unknowns separately. A gap may represent an insertion. An aligned pair
can be spurious. Check actual bindings, producer and branch before inferring a shared cause.

For a **synthetic** input, save this as local/scratch/witness.json. Choose a fresh worker.

~~~json
{"schema":"vc6-synthetic.v1","left":{"hex":"89c883c005c3","bindings":[]},"right":{"hex":"89c883c006c3","bindings":[]},
 "cases":[{"x":1,"y":2,"cf":0,"p":4096,"q":8192,"memory":{},"volatile":[]}],"flags":[]}
~~~

~~~powershell
.\ws.cmd behavior ra2 local/scratch/witness.json --worker witness
~~~

The game selects only the worker namespace. See behavior/comparison.json. ECX=1 gives EAX=6 versus 7.
The input hash binds the entire finite experiment. Check the first differing trace or the number of states and paths.
No native execution. The same read-only functions can run in memory from the workspace root with Capstone installed.

~~~powershell
@'
import sys
sys.path.insert(0, 'toolkit')
from vc6_routing import immediate
from vc6_behavior import evaluate
def side(code):
    return dict(hex=code, bindings=[])
print(immediate(side('83c005'), side('83c006')))
case = dict(x=1, y=2, cf=0, p=4096, q=8192, memory={}, volatile=[])
print(evaluate(side('89c883c005c3'), side('89c883c006c3'), [case], []))
'@ | python -I -B -
~~~

* immediate takes one complete i386 instruction on each side. Supply bindings=[] only for verified unrelocated bytes,
  a nonempty list for relocated fields and None for incomplete coverage. It checks matching cmp/test/add/sub/and/or/xor/mov
  on the same 32-bit general register except ESP, without prefixes. It compares the effective operand including sign extension.
  A hit is syntactic. A no_hit has the same value. Excluded and unknown contribute no evidence for agreement.
* evaluate takes two synthetic programs and 1–256 explicit states. EAX, EBX, ESI, EDI and EBP start at zero,
  ECX=x, EDX=y, ESP=0x80000000. Only CF is initialized. Inputs and addresses are unsigned 32-bit.
  Use up to 256 bytes per program, 64 reached instructions, no loops. MOV supports general registers, AL and aligned word
  memory (four bytes). ADD, ADC, SUB, XOR and CMP take a 32-bit register and register or immediate. Use SETcc on AL,
  direct jumps, equality, unsigned below or signed less and their inverses. A bare RET requires restored ESP.
  A visited unsupported instruction, invalid field, missing state or unknown cleanup stops the check.
* The external memory map uses string addresses and integer values. Aliases share a word. Volatile addresses are numeric,
  with stable values between stores. First access to an absent word faults. No other exceptions or external agents.
  ESP-relative slots must be allocated, initialized before use and within the private 256 bytes below entry. No external
  stack aliases. All external stores, volatile reads, calls and first fault address and direction are observed in order.
  A return observes EAX, EBX, ESI, EDI, EBP, ESP and any requested cf, zf, sf or of. Fault-time flags are unsupported.
* Bindings specify field (byte offset), kind, name and addend (signed raw dword). Absolute MOV uses dir32 and p or q
  plus the addend. E8 requires rel32 to f or g with zero addend. These synthetic leaf contracts consume ECX and EDX,
  preserve stack and memory and return ECX + 2*EDX or ECX + 3*EDX modulo 2^32 in EAX. They then set ECX to 0xdeadbeef,
  EDX to 0x55555555 and invalidate flags. No exceptions. The private return slot must fit.
* Compare only declared observations along the reached paths. Unvisited paths and unlisted states are outside the result.
  For example, an overwritten temporary may still affect a live carry flag. Inspect [the cases](../tests/test_vc6_behavior.py)
  for alias, reorder, stack and unknown controls. Never infer real caller equivalence or byte identity.

## VC6 mismatch evidence

Use `ws diagnose GAME MODULE FUNCTION --worker NAME` after preflight. It builds with NMAKE under an exclusive worker lock and compares
the ordinary object against the original image with a private project. See the workspace skill `vc6-diagnosis`.
Use a unique substring or full linkage. Repeat `--sibling GAME` to measure the same name elsewhere. A private `--source DIR` must have a
matching project beside it. Siblings use their own workspace checkouts. Each run replaces current evidence and keeps a local history.
An optional `--trial FILE` records predictions. The versioned JSON, raw reports and both command receipts live under
`local/workers/GAME/NAME/diagnose`. Only a successful invocation publishes a new evidence record.

The unit may be incomplete while individual bindings are verifiable. The object side verifies COFF fields. Retail checks include PE bytes,
accepted project relocations and observed destinations. Neither check identifies a runtime dispatch target. A raw byte offset includes relocation
placeholders. Instruction changes include independent operand checks and diffzilla alignment. Source lines are hints. Type information can be unavailable.
An exact row can coexist with differing relocated bytes, child data or a partial unit. No diagnostic command publishes a comparison baseline.

For an independent before/after comparison, pass `--against NAME` with a different diagnosis worker for the same game and unit.
Read `unit_delta.changes` for selected field changes across all rows and both lists of counted exact gains and losses.
Discarded duplicates can change row IDs. Equal fields do not guarantee equal code. Partial units cannot certify a regression-free build.
Read `site.flow` for direct CFG edges, stack origins, possible reads of an observed write and adjacent instruction swaps.
Unknown call cleanup restarts ESP tracking. The analysis does not identify source locals or prove scheduling or alias safety.

For inliner sensitivity use `ws inline GAME MODULE FUNCTION --worker NAME --cost-window HELPER`. The default integer range is 1 through 600.
A newly accepted candidate stops the prediction because the original run cannot reveal its subtree. Keep these predictions separate from emitted code.

### Is a mismatch only symbol numbering?

`ws shift` adds K unused typedefs on one line of a header, in private copies of the source, builds the unit and compares the function's
instructions and relocations at each K. K=0 is always built as the control. The module also runs directly, with the same arguments:
`python -B toolkit/vc6_shift.py GAME MODULE FUNCTION ...`.

~~~powershell
.\ws.cmd shift ra2 code/house AI_Plan_Defense@HouseClass --commit GOOD --reference-commit BAD --file abstract.h --before "virtual Coord Center_Coord(" --worker planshift
~~~

- Source: `--commit REV`, `--source DIR` (a code directory) or the game's checkout. It is only read. All builds use the current diffzilla project.
- Insertion: `--file` with `--before TEXT` (text from exactly one line) or `--line N`. Use the place where the suspected change added its declaration.
- `--counts` defaults to 1,2,4,8. `--jobs` is 4 at most.
- `--sweep` tries K=0 through 63 instead, then builds K+64 for the control and for up to three other results. Address operands go into 64 buckets
  by symbol number, and in eight measured pairs on three functions K and K+64 gave the same code. Each sweep checks this again on its own function.
  It needs 65 to 68 builds (17 minutes for tibsun code/vein), so use it only when the answer matters.
- Small counts can miss drift. The vein destructor stays exact at K=0 through 26 and shows its known loss at K=27 through 33 only. Before a sweep,
  try spread counts such as `--counts 1,7,14,21,28,35,42,49,56`.
- `--reference-commit REV` also builds the version whose mismatch is to be explained. `--reference-worker NAME` takes it from a `ws diagnose` worker.
- A run takes about 40 to 75 seconds for each group of parallel builds on a busy machine: two to four minutes for six builds. The worker name must be new, and one failed build ends the run without a verdict.

| Verdict | Meaning |
| --- | --- |
| drift shown | Typedefs alone give the same instructions and relocations as the reference build |
| sensitive to numbering | The function is exact at some K and not exact at another. Drift is possible, and is not shown for a given mismatch |
| not shown | No tested K did either. This is not evidence against drift |
| excluded at this insertion point | Only from `--sweep` with a confirmed repeat: no number of typedefs on this line does it. Other lines and other kinds of declaration stay open |

Equal scores never count as the same change. Names that only carry a compiler-chosen number (`$S`, `$L`, `$T`, `$E`, `$SG`) compare by order of
first use, and `$SG` strings also by content. Results are in `local/workers/GAME/NAME/shift/report.json`; the copies are deleted.

### Experimental caller sensitivity

After preflight collect the three inputs in a quiescent workspace with short fresh names. A failed
calibration may still leave both ordinary cases. Preserve the exit code and inspect handles.json.
Calibration fails on most units with classes. Use `ws shift` there.

~~~powershell
.\ws.cmd diagnose ra2 code/wdtsel Init_Target --worker statein
.\ws.cmd handles ra2 code/wdtsel --offset 33 --worker statein
.\ws.cmd sensitivity ra2 --diagnosis statein --handles statein --worker stateout
~~~

Read local/workers/ra2/stateout/sensitivity/report.json. Check complete and attribution separately.
Only complete uniform replay with a matching ordinary baseline permits numbering analysis. The ordinary
diagnosis uses NMAKE. The handles controls use direct compiles with an extra forced include. Check the
command differences and compare baseline_to_empty before empty_to_variant. A changed baseline blocks
transfer of conclusions. Offset 13 is calibration only. A decoder mismatch can leave no closing run.

Review the first changed instruction, entry sequence, signed COFF fields and complete delta for each pair.
Partial units, incomplete extents, ambiguous names, data movement and changes outside the root require review.
An unchanged sample does not rule out sensitivity elsewhere. Never use a diagnostic declaration in game source.
Only the private ordinary objects are compared to retail. No publication or source edits.

### Explicit ordinary source pairs

Run `ws pairs MATRIX --worker NAME` with a fresh worker and a JSON object containing `schema` equal to `vc6-pairs.v1` and a list
`cases` with 1 through 12 entries. The command consumes existing private source copies. It does not edit either side.
Each entry pins the following fields.

| Fields | Meaning |
|---|---|
| game, module, name, va | Game ID, unit, exact native linkage and integer retail VA |
| profile, project | Toolchain preflight fingerprint and `vc6_diagnose.project_hash` from the measured baseline |
| baseline, trial | Separate absolute code directories under local/scratch, each with a matching project and build.vc6.toml beside it |
| baseline_inputs | `vc6_diagnose.fingerprint` of baseline path to SHA-256 dictionary, code-relative POSIX paths and absolute external paths |
| changes | Changed input paths with [before, after] SHA-256 pairs and JSON null for an absent side. Use an empty object for a repeat |
| protected | List of exact linkage names of protected code definitions with verifiable COFF extents |
| path, occurrence, prediction | Descriptive caller path, one-based occurrence and forecast. These are investigator claims for later verification |

Each source list can be reduced to the measured closure with the original profile settings preserved. Dependencies outside the private code
tree must come from the SDK or shared VQA code. Use explicit rows for siblings. Each game builds under its own private worker and keeps
the raw reports. Read `local/workers/FIRST_GAME/NAME/pairs/pairs.json` only after successful publication. An attempt file alone is incomplete.
Review selected row changes, coverage, protected byte and relocation changes, placement shifts and the conservative non-code digest separately.
A changed data digest can reflect unrelated storage. Partial units cannot demonstrate complete caller safety.

For in-process probe tests use `vc6_expect.evaluate(spec, facts)` with schema `vc6-expect.v1`. Its checks compare named body identities,
count exact operation tokens on a complete trace, compare a keyed statement cost or require a specific abstention reason.
See [portable fixtures](../tests/test_vc6_pairs.py). A missing observation cannot support an absence claim.

### Compiler context experiments

Use `ws variants GAME MODULE --worker NAME --axis phase` to test optimizer position, or `--axis declarations` to test four declaration offsets.
The module supplies flags for a standalone probe. The [bundled probe](context.cpp) checks the first optimized function against a later one.
The command requires psutil for driver memory measurements. It uses fresh compiles and only replays unmodified streams.
Read `variants.json` in the worker's axis directory. Require complete controls. Compare all states of a single unit together.
The `vc6-state` skill explains the limits on custom probes, interpretation of handles and resource measurements.

### VC6 handle remapping

`ws handles GAME MODULE --worker NAME` tests whether a shift of compiler symbol IDs reproduces an ordinary source context.
Use 64-bit Windows Python, the checked VC6 tools and the same preflight as capture. Start with the small [probe](handles.cpp).
The probe uses the selected module's flags. With no probe, the command supplies a private extra include to an ordinary compile of that unit.
No game checkout, installed tool, reference selector or ordinary build output is edited.

~~~powershell
.\ws.cmd handles ra2 code/fly --probe toolkit/vc6/handles.cpp --worker uniform --offset 33 --allocator
.\ws.cmd handles ra2 code/fly --probe toolkit/vc6/handles.cpp --worker positional --at 10 --offset 33
.\ws.cmd handles ra2 code/fly --probe toolkit/vc6/handles.cpp --worker addresses --select addresses
.\ws.cmd handles ra2 code/fly --probe toolkit/vc6/handles.cpp --worker other --select complement
.\ws.cmd handles ra2 code/fly --probe toolkit/vc6/handles.cpp --worker single --only 223
.\ws.cmd handles ra2 code/fly --probe toolkit/vc6/handles.cpp --worker swap --remap 223=224 --remap 224=223
.\ws.cmd handles ra2 code/crc --worker gamecheck --offset 33
~~~

Each experiment writes `local/workers/GAME/NAME/handles/handles.json` and private case folders. Require a zero exit and `complete`.
The base, calibration and witness records include captured streams, inputs, ordinary controls and passive observations. The decoder log
is a sequence of little-endian pairs of unsigned 32-bit values giving the caller return RVA and original decoded value.
`shift/trace.obj` is the predicted output. `witness/ordinary/unit.obj` is the independent ordinary build. Equality covers the normalized
object, section flags, available auxiliary extents, data and relocations. Debug line fidelity and program behavior are separate questions.

`--at N` inserts before line N of a small standalone probe. The default is line 1. `--offset K` accepts 1 through 63. The tool measures
the moving suffix with 13 temporary typedefs, or 7 if K is 13. It checks ordered decoder observations and GL table capacity before
trying the requested shift. A changed order, extra event, unexpected value, alternate decoder or failed control ends the experiment.
On a unit with class RTTI or adjustor thunks the front end numbers those generated symbols in an order that depends on the numbering itself, so
one added declaration also permutes hundreds of later IDs and the command refuses. handles.json then records `reason`, `explanation` and
`divergence` (the first event that is not a uniform shift and the first changed call). Use `ws shift` on such units.

`--allocator` observes address and integer buckets, release and reuse keys, and an allocator traversal on both ordinary sources.
`--select addresses` tests moving only observed address handles. `complement` tests the remaining movable IDs. Repeat `--only ID`
to move a chosen set into a fresh range preserving the requested residue modulo 64. Repeat `--remap OLD=NEW` for an explicit map.
Use decimal or 0x-prefixed integers. A destination must itself be moved or be fresh above the old GL limit within the bounded experiment range.
Duplicate destinations, unknown sources and occupied unmoved IDs fail. Selective outputs are forced trials, even when they reproduce an ordinary object.
The capacity-only control must preserve the baseline. A repeat must agree with the first selective trial.

Add `--samples 4` on a standalone probe to test offsets zero through three, then at most `--samples 64` after measuring cost.
This needs psutil. The sweep reuses the saved base streams and checks each replay against a fresh ordinary compile. Its soft limits
are 300 seconds, 256 MiB of sweep files and 512 MiB peak Python driver working set, checked between cases.
Read `sweep.unit_groups` for jointly observed results and `sweep.groups` for per-function output classes, including non-code storage.
Never combine different offsets into an alleged single assembly result. Diagnostic objects cannot enter ordinary comparisons or builds.
