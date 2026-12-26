"""Locate an ordinary Dune VC5 game mismatch and inspect its nearest confirmed exact code neighbor."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import subprocess
import time

import dune_build as dune
from vc6_diagnose import project_hash, select_row, validate_detail, validate_unit
from vc6_lab import check, child, publish, sha
from vc6_manifest import label
from vc6_pairs import private
from vc6_sites import csv_rows, coff_body, inspect_site, retail_body
from vc6_sensitivity import field_identity
import ws
import ws_paths
import ws_toolchain


# CC0-1.0, sushi-shi/homm3-decomp 176327068afb99e28518c7359ac73e1c2a0c226d
# scripts/homm3/analysis/patterns.py, _capstone through _successors. Secondary reachability hints only.
def _capstone():
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = True
    return md


def decode(body: bytes) -> dict[int, object]:
    """{offset: instruction} reached from offset 0 (recursive descent: jump
    tables and data embedded after the code are never decoded)."""
    md = _capstone()
    out, work = {}, [0]
    while work:
        at = work.pop()
        while 0 <= at < len(body) and at not in out:
            insn = next(md.disasm(body[at:at + 16], at), None)
            if insn is None:
                break
            out[at] = insn
            target = _branch_target(insn)
            mnem = insn.mnemonic
            if mnem == "jmp":
                if target is not None:
                    work.append(target)
                break
            if mnem.startswith("j") or mnem.startswith("loop"):
                if target is not None:
                    work.append(target)
            if mnem.startswith("ret") or mnem in ("int3", "hlt"):
                break
            at += insn.size
    return out


def _branch_target(insn) -> int | None:
    if not (insn.mnemonic.startswith("j") or insn.mnemonic.startswith("loop")):
        return None
    op = insn.op_str
    return int(op, 0) if re.fullmatch(r"0x[0-9a-f]+|[0-9]+", op) else None


def _successors(insns: dict, at: int) -> list[int]:
    insn = insns[at]
    mnem = insn.mnemonic
    nxt = at + insn.size
    target = _branch_target(insn)
    if mnem.startswith("ret") or mnem in ("int3", "hlt"):
        return []
    if mnem == "jmp":
        return [target] if target in insns else []
    succ = [nxt] if nxt in insns else []
    if target is not None and target in insns:
        succ.append(target)
    return succ


def nearby(rows, caller):
    choices = [x for x in rows if x['kind']=='code' and x['count_symbol'] and x['disposition']=='included'
               and x['state']=='exact' and x.get('extent_confirmed') and x.get('target_va')
               and x['target_va']!=caller['target_va'] and x['pairing_rule']=='exact linkage name'
               and x['name']==x['base_name']]
    check(choices,'No eligible exact control')
    return min(choices,key=lambda x:(abs(x['target_va']-caller['target_va']),x['target_va'],x['name']))


def comparison_id(project, module):
    links = [x for x in csv_rows(project,'comparison-units') if x['module']==module['id']]
    if not links:
        return module['id']
    match, = [x for x in links if x['name']==module['name'] and x['object_path']==module['object_path']]
    return match['id']


def confirm(row, module, unit):
    check(row['unit_id']==unit and row['source_module_id']==module['id'] and not row.get('member_id')
          and row['name']==row['base_name'] and row['pairing_rule']=='exact linkage name'
          and row['extent_confirmed'] and row.get('target_va') and not row['mapping_causes'],'Unconfirmed caller')
    check(0<row['base_bytes']<=65536 and 0<row['target_bytes']<=65536,'Unsupported body size')


def context(raw, changes, key):
    # A branch through an unresolved table may hide reachable instructions.
    insns = decode(raw)
    return [dict(offset=i,mnemonic=insns[i].mnemonic,successors=_successors(insns,i)) if i in insns
            else dict(offset=i,unknown=True) for i in [x[key+'_offset'] for x in changes]]


def listing(root, name, project, cmd, row, snap, obj, coverage, scores):
    """The checked instruction rows of one function, unmasked."""
    path = child(root,name+'.json')
    args = [cmd[0],'diff',str(project),'--image',snap['image'],'--unit',row['unit_id'],'--symbol',row['symbol_id'],
            '--rebuilt-object',str(obj),'--format','json']
    with path.open('xb') as f:
        p = subprocess.run(args,cwd=ws.ROOT,stdout=f,stderr=subprocess.PIPE)
    check(p.returncode in (0,1,3),'Detail comparison failed: '+p.stderr.decode('mbcs','replace')[-350:])
    data = json.loads(path.read_bytes())
    validate_detail(data,row,sha(obj),snap,coverage)
    check(data['complete'] and data['criteria']==scores['settings']['criteria'] and data['padding_policy']==scores['settings']['effective_padding']
          and data['mask_binding']['enabled']==scores['settings']['masks_enabled']
          and not any(data['mask_binding'][k]['masked_bytes'] for k in ('base','target')),'Masked or incompatible detail')
    return data,args,path,p.returncode


def detail(root, name, project, cmd, row, snap, obj, coverage, scores, aliases):
    data,args,path,status = listing(root,name,project,cmd,row,snap,obj,coverage,scores)
    # Raw PE contributions belong to the source module. Validate the original comparison unit above.
    raw = dict(data,unit_id=row['source_module_id'])
    site = inspect_site(project,Path(snap['image']),obj,raw,row.get('executable_measures') or {})
    a,left,_ = retail_body(project,Path(snap['image']),raw)
    b,right,head = coff_body(obj.read_bytes(),row['name'],row['base_bytes'],data['base_section_offset'])
    fields,issues = field_identity(obj.read_bytes(),right,head['section'],data['base_section_offset'],len(b))
    folded = {x['body'] for x in csv_rows(project,'fold-groups')}
    if row['symbol_id'] in folded or aliases[row['target_rva']]!=1:
        issues.append('ambiguous caller')
    for pos,r in left.items():
        if r['verified'] and (r['symbol_id'] in folded or aliases[r['destination']-snap['image_base']-r['addend']]!=1):
            issues.append(f'ambiguous reference +{pos:x}')
    changes = [r for r in data['rows'] if r['change']]
    omitted = max(0,len(changes)-64)
    changes = changes[:64]
    gaps = site['issues']+issues
    windows = [data['rows'][max(0,i-2):i+5] for i,r in enumerate(data['rows']) if r['change']][:8]
    return dict(row=row,windows=windows,status=status,command=args,digest=sha(path),issues=gaps,site=site,object_fields=fields,
                changed_rows=changes,omitted=omitted,retail_context=context(a,changes,'target'),
                object_context=context(b,changes,'base'))


def hashes(inputs):
    return {str(p):sha(Path(p)) for p in inputs}


def build(root, a, spec, module):
    game = spec['source']
    native = child(root,'native')
    _,steps,_ = dune.prepare(game,native)
    # Some project rows name an object without its leading folder.
    key, = [k for k in steps if k.endswith('\\'+dune.win(module['object_path']))]
    step = steps[key]
    check(step['tool']=='cl' and step['argument'].lower().endswith('.cpp'),'Only VC5 game C++ units')
    source = Path(step['source'])
    recipe = game/'build.vc5.toml'
    before = hashes([source,recipe])
    deps = dune.inputs(game,native,step)
    inputs = hashes(deps)
    check(str(source) in inputs and before==hashes(before),'Source drift before build')
    dune.unit_main([a.module,'--worker',a.worker,'--source',str(game)])
    record = json.loads(child(native,'deps.json').read_bytes())[key]
    check(record['command']==step['digest'] and set(record['inputs'])==set(deps) and
          step['command'] in child(native,'nmake.log').read_text(encoding='mbcs'),'Unexpected compile or inputs')
    check(inputs==hashes(inputs) and before==hashes(before),'Source drift during build')
    obj = child(native,key)
    return obj,dict(command=step['command'],inputs={**inputs,**before},object=sha(obj),pdb=sha(obj.with_suffix('.pdb')))


def compare_unit(root, spec, project, module, obj, image, pin):
    """Score the private object against retail. Returns the checked report and what a function listing needs."""
    path = child(root,'scores.json')
    code,log,cmd = ws.run_diff(spec,project,root/'native/objects',path,('--unit',module['id']),raw=True)
    check(code in (0,1,3),'Unit comparison failed')
    scores = json.loads(path.read_bytes())
    # One live comparison. Never borrow reference objects or a digest from an earlier export.
    snap = dict(reference=dict(mapping_digest=scores['project']['mapping_digest'],image_sha256=pin),image=str(image),image_base=0x400000)
    unit = comparison_id(project,module)
    # The report can name the same object without the leading folder of its project row. The digest still identifies it.
    path_seen = scores['units'][0]['object_path']
    if ('/'+module['object_path']).endswith('/'+path_seen):
        module = dict(module,object_path=path_seen)
    coverage = validate_unit(scores,module,snap,sha(obj),comparison_id=unit)
    return scores,snap,unit,coverage,(path,code,log,cmd)


def finish(result):
    issues = [key+': '+issue for key in ('caller','control') for issue in result[key]['issues']]
    control = result['control']
    site = control['site']
    def bindings(refs):
        return {k:(v['name'],v['kind'],v['addend']) for k,v in refs.items()}
    if site['changes'] or bindings(site['target_refs'])!=bindings(site['base_refs']):
        issues.append('independent control mismatch')
    if control['changed_rows'] or control['row']['state']!='exact':
        issues.append('control mismatch')
    return issues


def measure(a, root, result):
    game = 'dune2000'
    spec = ws_paths.game(game)
    module = ws_paths.project_module(a.module,game)
    check(module and module['name']==a.module and a.module.startswith('code/'),'Expected one game code module')
    preflight = ws_toolchain.preflight(game,tool='cl')
    image = ws.image_path(spec)
    pin, = [b for b in spec['binaries'] if b['name']==spec['image']]
    cli = ws.diffzilla_exe()
    selector = spec['config']['reference_selector']
    identity = hashes([image,cli,selector,spec['path'],spec['source']/'build.vc5.toml'])
    check(identity[str(image)]==pin['sha256'],'Wrong retail image')
    project = ws.project_copy(spec,child(root,'compare-project'))
    source_hash = project_hash(spec['project'])
    check(source_hash==project_hash(project),'Changed project copy')
    obj,receipt = build(root,a,spec,module)
    result.update(build=receipt,identity=identity,project=source_hash,profile=preflight['fingerprint'])
    scores,snap,unit,coverage,(path,code,log,cmd) = compare_unit(root,spec,project,module,obj,image,pin['sha256'])
    mapping = snap['reference']['mapping_digest']
    saved = json.loads(selector.read_bytes())
    aligned = saved['native_cli_sha256']==identity[str(cli)] and saved['mapping_digest']==mapping
    result.update(mapping=mapping,selector_agrees=aligned,coverage=coverage,status=code,command=cmd,log=log,scores=sha(path))
    if not aligned:
        print('Current project and CLI only. Stored selector differs.')
    caller = select_row(scores['symbols'],a.function)
    control = nearby(scores['symbols'],caller)
    aliases = Counter(int(x['rva'],0) for x in csv_rows(project,'symbols') if x['rva'])
    for key,row in [('caller',caller),('control',control)]:
        confirm(row,module,unit)
        result[key] = detail(root,key,project,cmd,row,snap,obj,coverage,scores,aliases)
        print(key,ascii(row['name']),row['state'],row['base_bytes'],row['target_bytes'])
    check(hashes(identity)==identity and hashes(receipt['inputs'])==receipt['inputs'] and
          sha(obj)==receipt['object'] and sha(obj.with_suffix('.pdb'))==receipt['pdb'] and
          source_hash==project_hash(project)==project_hash(spec['project']) and sha(path)==result['scores'] and
          all(sha(root/(k+'.json'))==result[k]['digest'] for k in ('caller','control')), 'Inputs changed during diagnosis')
    gaps = result['gaps'] = finish(result)
    if gaps:
        raise ValueError('Unresolved evidence: '+', '.join(gaps[:4]))
    for row in result['caller']['changed_rows'][:5]:
        print(ascii(row['target']),'vs',ascii(row['base']))


def main(argv):
    p = argparse.ArgumentParser(prog='ws vc5-site',description=__doc__)
    p.add_argument('module')
    p.add_argument('function')
    p.add_argument('--worker',type=label,required=True)
    a = p.parse_args(argv)
    try:
        root = private(ws_paths.LOCAL/'workers',ws_paths.worker_root(a.worker,'dune2000'))
        root.mkdir(parents=True,exist_ok=False)
        start = time.monotonic()
        result = dict(schema='vc5-site.v1',complete=False,request=vars(a),implementation=sha(Path(__file__)),
                      scope='Raw game-unit evidence only. No reference export, behavior, runtime dispatch or source attribution. '
                            'Recursive decoding is a hint only. Check tables, indirect flow and relocation placeholders.')
        try:
            measure(a,root,result)
            result['complete'] = True
        except (Exception,SystemExit) as exc:
            result['failure'] = str(exc)
            raise
        finally:
            result['seconds'] = round(time.monotonic()-start,3)
            publish(root/'site.json',result)
            print('Diagnostic only.',root/'site.json')
    except (OSError,ValueError,TypeError,KeyError,IndexError) as exc:
        p.error(str(exc))
    return 0
