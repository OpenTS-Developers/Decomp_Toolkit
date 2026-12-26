# Measure a VC6 inlining prediction

Experimental. Ask about a single ordinary source change. For native collection, use a fresh private worker, the checked VC6 tools
and 64-bit Windows Python with `psutil`, `pefile` and `capstone`. Keep source review, compiler decisions and actual instructions separate.
This does not open a shared build or grant permission to integrate a change.

## Read a released packet

First check the custodian's manifest against the files you received. Require a signed-off ordinary control,
the exact change, the correct protected set and a verified B export. The producer must check repeated ordinary
objects against observed objects, raw events against the repeat, source and stream identities, definition order
and ordered candidate association including ancestors. Require the previous result hash, implementation hashes
and each root's tuples.json hash. For a redacted export require an audited derivation and a digest over the
released bytes. A new hash of an untrusted file establishes none of this. Stop on missing evidence.

Use the supplied lowercase SHA-256, game and local path. For example, from the workspace root run

~~~powershell
.\ws.cmd measured predict ra2 $B --digest $BHash --worker answerb
~~~

Check the exit status. Preserve stdout and the bytes and SHA-256 of
`local/workers/ra2/answerb/offline/prediction.json` before interpreting them. A zero exit can include refusals. Use separate worker names for each run.
The baseline field hashes the parsed packet serialized as sorted compact JSON. The packet field hashes the file bytes.
The prior field on B points to the ordinary stage. No compiler runs during prediction. A separate C packet, if authorized, requires another worker.

~~~powershell
.\ws.cmd measured predict ra2 $B --digest $BHash --worker answerc --refinement $C --refinement-digest $CHash
~~~

Read each root's forecast. If status is unsupported, record reason and stop on that root.
Otherwise record the exact native root, original zero-based index and full path, or the original
parent, insertion slot and new leaf occurrence. Count occurrences from one under each parent. Read
`roots[0].forecast.result.summaries[0]` for the first root across the whole domain. Inspect each trial's values in axis order and its first case's
changes, first_change, prefix, stop and finish. Detailed trial targets are limited to owners and insertions.
For others use the summaries and, if necessary, a conditional grid. Do not select one favorable trial.
An expanded call can still leave an emitted branch. Zero measured candidates means there is no decision to forecast.

## A separate conditional grid

For a verified single-root `tuples --sites` worker use the following complete matrix shape. Substitute the actual
worker, digest, native names, path, indices and a justified domain. Keep every input and control file available.
The grid asks about the second direct visit to the same helper and protects the first.

~~~json
{"schema":"vc6-predict.v1",
 "cases":[{"game":"ra2","worker":"original","digest":"SHA256_OF_TUPLES_JSON","root":"@Entry@4",
           "targets":[{"index":1,"path":[["@Helper@4",2]]},{"index":0,"path":[["@Helper@4",1]]}]}],
 "axes":[{"kind":"cost","name":"@Helper@4","values":[57,58,59]}]}
~~~

~~~powershell
.\ws.cmd infer $Matrix --predict --worker answergrid
~~~

Read `local/workers/ra2/answergrid/infer/inference.json`. Check the matrix digest, trials and summary for
each occurrence, including the first affected ancestor. Trial targets follow matrix order. An unknown suffix may
contain only decisions. The visits total includes unresolved work. An empty change list describes the verified prefix only.
Inspect new visit ordinal, cost, budget and direct versus
child charges. At budget 58 a charged cost of 58 fits and 59 fails if other gates pass. Costs up to 40 spend
no budget but can increase running size. A skipped descendant has no visit under that parent in this root.
Its code may still run out of line. An unknown suffix after a new
expansion has no justified finish or charges. A robust prefix may survive. Mixed results call for a measurement.
See the [joint insertion example](diagnostics.md#forward-decisions-for-measured-call-lists).
This tests supplied hypotheses. Keep the automatic prediction and any manual override with its reason separately.

## Collect a new question

Run doctor and the game's toolchain check first. Review the exact LF-delimited anchor, local source bytes, receiver,
types, conversions, macros, aliases, defaults, side effects, ordinary input closures and all callers. Stop if uncertain.
Name the primary occurrence and competing outcomes, protected sites, stable neighbors, expected emitted transfer,
frame and storage, and the evidence that would falsify each. Allocate launches, wall time including authorization,
process tree and storage in advance. Measured stages charge cumulative launches and stage time, sampled RSS and
private output at checkpoints. Account separately for setup, other workers, external temporary storage and reviews.

Example using [a standalone probe](measured.cpp) with deliberately repeated volatile accesses. It is a compiler
experiment with changed observable behavior. Keep unrelated source files out of the probe. Use PowerShell 7.

~~~powershell
.\ws.cmd doctor
.\ws.cmd toolchain check ra2
function Get-ReceiptDigest($Path) { (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }
$dir = New-Item -ItemType Directory -Path local/scratch/readcost -ErrorAction Stop
$probe = Copy-Item toolkit/vc6/measured.cpp $dir -PassThru
$q = Join-Path $dir question.json
@{
  schema='vc6-measure.v1'; game='ra2'; probe=$probe.FullName; scope='Only the standalone root and control'
  units=@(@{module='code/fly'; roots=@('@outer@8'); protected=@('@stable@4'); va=$null})
  edit=@{file='probe.cpp'; find='return leaf(v,p);'; replace='return leaf(v,p) + leaf(v,p);'
         source_sha256=(Get-ReceiptDigest $probe.FullName); review='Same unsigned operands, no macros or defaults. Extra volatile reads intended.'}
  limits=@{passes=60; seconds=1800; memory_mib=4096; disk_mib=4096}
} | ConvertTo-Json -Depth 8 | Out-File $q -Encoding utf8NoBOM -NoClobber
$h = Get-ReceiptDigest $q
$run = 'local/workers/ra2/readcost/measured'
.\ws.cmd measured baseline ra2 $q --digest $h --worker readcost
~~~

Stop on a nonzero exit or failure.json. Collection requires result.json. Offline prediction requires prediction.json. Preserve every failed worker.
For game units set probe to null. Use the first root's integer VA, exact linkage names, code/module paths without
extension and an edit file relative to code. List all affected units, up to four with one to five roots each.
Unmeasured consumers stay unknown. A named protection does not assert independent caller coverage.
A full game run typically needs 26 launches per root plus 19 per unit. Allow for failed observations.

Check the A ordinary packet under baseline/packet. Freeze the unaided answer. Use the stage digest printed
by the trusted producer and verify it against the saved result before continuing.

~~~powershell
$a = Get-ReceiptDigest "$run/baseline/result.json"
.\ws.cmd measured trace ra2 $q --digest $h --worker readcost --previous $a
$B = "$run/trace/packet.json"
$BHash = Get-ReceiptDigest $B
~~~

Audit the stage chain and run the first prediction above. The model recognizes a direct repeated return value,
a guarded loop duplicating its test, and selected integer expression edits. Simple identifiers and integer arguments
only for repeated calls. Treat the bounds as hypotheses. Include the surrounding expression for a decimal substitution.
The model predicts zero cost change for two supported decimal values, but changing an array extent can generate
extra initialization. A bare numeral has insufficient context. Exclude declarations, conversions and implicit work.
An inserted expression predicts a positive increment bounded by its token count rule.
Check rule, domain, axes and targets in the receipt. Changes to support, visibility, eligibility, or evaluation
order can defeat it. A changed helper cost may flip a distant sibling. Never extrapolate an unseen child list.

## Separate front end and verification

Freeze answers before each transition. Use one or two independently recorded forecast strings including the
decision, emitted effect, protections and falsifier. Keep the exact prediction object. With a trusted answer file
use the following sequence. Set $AnswerB and later $AnswerC to your saved forecast strings. The example creates a seal from each.
For a paired trial a custodian must verify both answers and the separate unaided record before proceeding.
The command checks the machine answer and file chain. It cannot certify independent review or isolation.

~~~powershell
function Save-ForecastSeal($Previous, $Prediction, $Forecasts, $File) {
  @{previous=$Previous; prediction=(Get-Content -Raw $Prediction | ConvertFrom-Json -AsHashtable)
    forecasts=@($Forecasts)} | ConvertTo-Json -Depth 100 | Out-File $File -Encoding utf8NoBOM -NoClobber
}
$bStage = Get-ReceiptDigest "$run/trace/result.json"
$ab = Join-Path $dir answersB.json
Save-ForecastSeal $bStage local/workers/ra2/answerb/offline/prediction.json $AnswerB $ab
.\ws.cmd measured capture ra2 $q --digest $h --worker readcost --previous $bStage --answers $ab --answers-digest (Get-ReceiptDigest $ab)
$C = "$run/capture/packet.json"
$CHash = Get-ReceiptDigest $C
~~~

Only release C after checking two consistent captures per unit, guarded missing IN seed open and failed return,
expected C1083 and exit 2, no edited program read, emitted object, optimizer observation or foreign file.
C2 can start. Absence of an object alone is insufficient. Supply only capture/packet.json for refinement.
Run the second prediction above. Record whether the measured cost is in the B domain. A miss remains a miss.
A changed association or unverified definition requires abstention. Preserve B even if C fails.
Both tiers require a recognized edit. Even exact front-end costs cannot clear this restriction. For example,
additional indexed stores, conditional field updates and new guards can all give an unsupported forecast.
Report manual arithmetic separately. Never credit an override to the automatic predictor.

~~~powershell
$cStage = Get-ReceiptDigest "$run/capture/result.json"
$ac = Join-Path $dir answersC.json
Save-ForecastSeal $cStage local/workers/ra2/answerc/offline/prediction.json $AnswerC $ac
.\ws.cmd measured verify ra2 $q --digest $h --worker readcost --previous $cStage --answers $ac --answers-digest (Get-ReceiptDigest $ac)
~~~

Only verify after every assigned answer is sealed. Read verify/result.json and compare result.sites, changes and
units against both forecasts. Verify all corresponding paths on repeated ordinary objects. Check jumps and calls,
arguments, aliases and signed addends, code, frame, bindings, data and RTTI, new and lost definitions, exact losses
and the union of input closures. Separate file placement and debug changes. Unknown extents remain unresolved.
Return to the normal worker comparison and matching gate. Never use an observer object to clear the gate.

For portable checks run `python -I -B -m unittest discover -s toolkit/tests -p "test_vc6_measured*.py"`
and [the small arithmetic fixture](../tests/test_vc6_predict.py) with the same command and pattern `test_vc6_predict.py`.
