# vc5il: capture, edit and replay VC5 intermediate language

Diagnostic tools for [VC5 internals](https://github.com/OpenTS-Developers/Decomp_Rules/blob/main/compilers/vc5/research/internals.md). They answer one question cheaply:
*would this function match if the translation unit gave its symbols different front-end IDs?*
Module experiments use `local/scratch/vc5il/`. Run `cc.py` and `il.py` on scratch copies only. Both write objects and listings beside the input.
`il.py` also replaces the input's sibling `.il` directory. Choose scratch output paths for traces.

Install `capstone` in the Python environment used by these scripts. If setup skipped the reference export, run
`.\ws.cmd ref dune2000 --keep-selector` before scoring.

Function scoring (`score()`, `variant.py`, `census.py`) uses `objscore.py`: a built object against the reference export object. 100 means equal
instructions and relocation targets. Lower values only rank variants and differ from the diffzilla score. Measure source changes with
`ws unit <game> <module> --worker NAME --compare`. Run `objscore.py` alone to check its agreement with the last `ws compare`.
Compiler flags come from the game's `build.vc5.toml`.

Everything runs through the checked VC5 environment (`toolkit/vc5_environment.run_tool`). Run `toolkit/vc5.ps1 -Check` first.
`CL /B2` points C2 at `c2wrap.exe`, a small diagnostic front built from `c2wrap.c` by `mkwrap.py`. It copies the IL named by
`MSC_CMD_FLAGS` and then runs the real, pinned `C2.EXE` with unchanged arguments. Replay runs that C2 directly on saved or edited
IL. These are research builds only; never use them for a gate, publication or acceptance measurement.

```powershell
python -I toolkit/vc5il/mkwrap.py                                     # once: builds local/scratch/vc5il/c2wrap.exe
python -I toolkit/vc5il/landscape.py code/main --top 256 --kb 24      # ID landscape for a module
python -I toolkit/vc5il/analyze.py local/scratch/vc5il/dune/code_main/landscape.json
python -I toolkit/vc5il/idsens.py code/main HandleGameLoopEvents 1,2,3   # which IDs of one function matter
python -I toolkit/vc5il/slotsearch.py code/ai GetEnemyBaseWaypoint 32    # insertions before every ID the function uses
```

| File | Purpose |
| --- | --- |
| `dune_il.py` | `Mod(module).capture()` builds the module twice in private mirrors (base, and +3000 leading typedefs), infers ID fields, offsets and lengths from the capture pair; `replay(remap)`; `score(obj)` against the selected reference objects; `functions()`, `id_names()`, `insert_at(t, k)` |
| `objscore.py` | function scores and aligned listings of a built object against the reference export |
| `landscape.py` | top-of-TU shifts (k = 1..top) and insertions at each function boundary (k = 1..kb), all functions scored, in parallel |
| `analyze.py`, `topnet.py` | summaries: ID-sensitive functions, fixing shifts, best TU-net insertions; cross-module top-shift table |
| `idsens.py` | shift each ID used by one function alone |
| `slotsearch.py` | insert k IDs before each ID used by one function (relative shifts between header symbols) |
| `volsens.py` | build a variant without a `volatile`, then flip each bit of every ID the function uses |
| `variant.py` | compile real source variants (edits to the module or headers) in a mirror and score TU-net |
| `fdis.py` | side-by-side diff of one function, reference object versus a built object |
| `includeclimb.py` | hill-climb a module's `#include` order by TU-net (`--swaps` adds pairwise swaps) |
| `headerclimb.py` | hill-climb the include order inside one header, scored over all modules |
| `multiflag.py` | build every module with and without a flag (`-DNAME`, use `-D` from Git Bash) or header edits; sum TU-nets |
| `deepprobe.py` | large insertions (64..2048) before each residual function's own IDs: high-bit sensitivity |
| `afterheaders.py` | insert k IDs before the first IL function body; that body is usually a `winnt.h` inline, so the point lies inside the headers |
| `localdecl.py` | insert k IDs after the last `#include` (or before `--anchor TEXT`); the threshold is measured with one extra typedef |
| `schedule.py` | greedy per-boundary insertion schedule (diagnostic) |
| `litorder.py` | first-reference order of string literals in one function, reference versus built |
| `tracealloc.py` | hardware-breakpoint ranges, binding walks and lowered frame records; requires unchanged-output controls |
| `traceweights.py` | frame-candidate weight requests (tuple, opcode, line), replayed list order and density sort of one function; `--control` required, `--focus a,b`, `--reanalyse` |
| `traceir.py` | bounded IR-stage/effect/deletion observations with exact symbol watch and mandatory unchanged-output control |
| `tracegraph.py` | late outer tuple-graph counts; no operand traversal, fresh output and unchanged-output control required |
| `allocatorprobe.py` | checked small-source allocation and constant-argument fixtures, hashes, repeated-control comparison |
| `qualifierprobe.py` | fresh-output ID-count controls separating scalar qualifiers from pointer-cast accesses; repeated plain control |
| `il.py`, `replay.py`, `cc.py`, `idcost.py` | small-file lab: capture, replay, listing, front-end ID cost of a snippet |
| `census.py` | build every module, classify each function below 100% (frame size, instruction-count delta, register substitution map) |
| `idreach.py` | per function: best score over k = 1..256 IDs at the TU top and after the includes; separates ID-sensitive from shape residuals |
| `rotphase.py` | scratch-register rotation phase (EAX→ECX→EDX) along one function, by source line; a phase change marks an extra/missing pick |
| `firstdiv.py`, `frameslots.py` | first divergence per residual with its kind; local slots, parameter-home reuse and slot correspondence of one function |
| `initperm.py` | permute runs of independent local initializers in residual functions (scheduler ties go to IL order) |
| `knobclimb.py` | greedy climb over cross-TU knobs (prototypes only one `.cpp` uses, moved after its includes), scored over all modules |

`VC5IL_DUNE=<checkout>` points every tool at another source tree (for example a git worktree); its IL captures get their own
`<module>@<checkout>` directories, and `variant.py` builds too. `multiflag.py --edits-json` takes edit sets longer than a Windows command line allows.

Edits that change an ID's encoded width (crossing 0x8000) also rewrite observed GL EX/SY procedure offsets and EX record lengths.
Tagged SY partners are recovered even when training leaves their values unchanged. Unexplained capture differences refuse width changes.
Mod.width_safe means the training pair has no unmodeled differences; it is not proof that the complete IL format is covered.
Same-width changes still require valid identities and unchanged-output controls. Keep malformed or failed replays out of scores.

Mod.replay(keep_failed=True) retains streams, hashes, flags, stdout and stderr in the replay directory on a nonzero C2 exit.
The default still cleans failed replay directories; timeout cleanup is unchanged.

An improving remap is a measurement, not a fix. Translate it into an evidenced source change (include order, headers, discarded
bodies, member declarations, literal order), compile that source with the normal module builder and accept it by TU-net, checking
other TUs when a header changes. Do not add padding declarations to reproduce a residue.

`python -B toolkit/vc5il/tracealloc.py CAPTURE local/scratch/vc5il/FRESH --function '?UpdateBullet@@'` traces an existing IL capture with 64-bit Windows Python.
It launches only the checked C2 child and never patches its instructions. `--tuples` records the backward operand-binding walk.
Choose a fresh output directory. Before interpreting a trace, compare its non-debug sections and relocation operands with an untraced
control from the same IL. A trace object is diagnostic, not an acceptance provider.

`python -B toolkit/vc5il/qualifierprobe.py local/scratch/vc5il/FRESH-QUALIFIER` measures frontend ID costs for ordinary/volatile scalars
and ordinary/const/volatile pointer-cast accesses. It requires a fresh directory and records checked tool hashes and a repeated control.

`python -B toolkit/vc5il/tracealloc.py CAPTURE local/scratch/vc5il/FRESH-FRAMES --frames --function '?SetupMapStuff@@'` records locals at frame placement.
The size, weight and frame index are read from offsets +20h/+34h/+38h. Source sizeof need not equal that lowered size.
`--frames` and `--tuples` use different hardware hooks and are mutually exclusive.
Validate against an untraced object from the same capture.

`python -B toolkit/vc5il/tracealloc.py CAPTURE local/scratch/vc5il/FRESH-INCOMING --incoming-frames --function NAME --control CAPTURE/base.obj`
records bounded candidate/slot/conflict state and actual scan/reject/accept outcomes. It requires a same-input untraced control
and verifies all nondebug sections and complete relocation tuples. A computed skipped-slot compatibility is not an observed attempt.
Acceptance precedes possible later rollback/final placement. This mode is mutually exclusive with the older trace modes.

`python -B toolkit/vc5il/tracealloc.py CAPTURE local/scratch/vc5il/FRESH-ASSIGNMENTS --assignments --function '?LoadMission@@'`
captures initial costs and surviving range/register assignments before tuple finalization.
`--assignments`, `--frames` and `--tuples` are mutually exclusive. A final register need not cover the whole function.

`python -B toolkit/vc5il/traceir.py CAPTURE local/scratch/vc5il/FRESH-IR --control CAPTURE/base.obj --function '?ProcessOrder@@' --watch _templateOffset --mode effects`
records early IR and the actual effect-test return for one direct destination.
Other presets are `early`, `lower` and `unlink`. Ambiguous destinations and unsupported operand kinds fail explicitly.
Each successful run must preserve all non-debug sections and full relocation tuples against the supplied untraced control.

Formal parameters can appear in watch_refs without a local-pool match (kind5 versus local kind4).
Either positive identification satisfies the guard; a missing name still fails.

`python -B toolkit/vc5il/tracegraph.py CAPTURE FRESH --control CAPTURE/base.obj --function "?UpdateRepeat@CValueBar@@"`
records branch-cleanup and later outer tuple graphs. It handles label-rich lowered graphs without guessing unsupported operand layouts.
The four entry points belong to pinned C2 6d1406af. Counts alone establish neither variable absence nor semantic equivalence.

`python -B toolkit/vc5il/tracebranch.py CAPTURE FRESH --control CAPTURE/base.obj --function "?UpdateRepeat@CValueBar@@" --helper prejump`
observes one late branch-sharing helper at validated entry and return. Use --helper incoming for the incoming-branch coordinator.
Only the selected function's post-lowering pass36 enables helper probes. The caller and return stack must agree; no instructions are patched.
All nondebug sections/relocations must match the same-input untraced control. Counts do not establish the original source spelling.

`tracebranch.py --helper compare` observes comparison deletion at 433C6F (return 42D4A9) without traversing operand trees.
Research comparisons use the selected project profile.

Generated-ID controls: Mod.replay(generated_seed=N) changes only GL's next-free header after any requested remap.
N must be an integer at least the transformed stream's declared bound and below2**30; lower/invalid values fail before replay allocation.
Compare source-ID remaps at one valid common seed when isolating components. These are diagnostic objects, never acceptance builds.
traceinlineids.py CAPTURE OUTPUT --control OBJECT --function '?RefreshValueS1@' observes pass05 inline imports at4506EB/4111EF.
It validates source-table drainage, destination membership, allocation count, helper caller/return stack and unchanged nondebug output.

## Canonical operand-sort key observations

tracesortkeys.py uses hardware breakpoints on pinned C2's canonical merge-sort entry/return and selected-function boundaries.
It requires a same-input ordinary control and rejects any nondebug section or full relocation difference in the traced output.
It checks comparator, parent/list, return stack, operand identities, descending keys and stable equal-key order.

    python -B toolkit/vc5il/tracesortkeys.py CAPTURE OUTPUT --control CONTROL.obj --function '?FindNearestBuildingOfBehavior@@' --symbol-id 33341 --symbol-id 33342

Repeated symbol IDs select lists containing all requested frontend IDs. All lists remain in sort-key-control.json.

The default `--caller recursive` observes saved return407F54h with parent EBX. Use `--caller nonrecursive` for the independently validated
409F33h call/409F38h return with parent EBP. Both check the same merge-sort ABI, comparator, list, return stack and operand identities.
A trace describes only the selected caller. Child-list return409F23h is unsupported; an empty selection does not establish absence there.
Do not raise hit limits to replace scope selection.
The decoder is partial; zero selected lists do not establish absence. Address constants differ from raw memory displacements.
Operator hashes use cached child keys, so a new recursive metadata walk is not the literal computation.
Compare source controls only after both preserve their ordinary outputs. Inspect the selected lists for changes in operand identity.
Remaps are never acceptance objects.

## Generated-ID consumption and COFF section history

`tracegeneratedids.py CAPTURE FRESH_OUTPUT --control SAME_INPUT.obj --function '?RefreshValueS1@'`
observes the pinned generated-ID allocator, associated-section clone arguments and pass05/pass08 boundaries.
It rejects counter gaps/resets, unpaired clone requests, ambiguous targets and changed ordinary output/full relocation tuples.
No instructions or compiler data are patched. The 50000-hit bound and layouts apply only to pinned C2 6d1406af.
Run the VC5 environment preflight first. A nearest pass05 interval is not proof of parser ownership.
With /Zi, section allocations can change later inline IDs and code.

## Bounded local-register picks

`python -B toolkit/vc5il/tracepicks.py CAPTURE FRESH_OUTPUT '?SetValueBFAtEnd@'` observes local-register choices.
It requires 64-bit Windows and enforces 192 MiB per process, 384 MiB for the process tree, and a 150-second watchdog.
It refuses an unbounded run.
Run `python -B toolkit/vc5il/test_tracepicks.py` for constructor, storage-bound and actual OS-limit regression tests.
