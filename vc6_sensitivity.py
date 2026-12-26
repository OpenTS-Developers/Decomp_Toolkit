"""Verify one VC6 state experiment and compare only ordinary objects to retail."""
import argparse
from collections import Counter
import json
from pathlib import Path
import shutil
import struct
import subprocess
import time

import vc6_diagnose as diag
import vc6_handles as H
from vc6_capture import inventory, obj_identity, pdb_identity, same_capture, validate_invocation
from vc6_lab import check, check_pins, child, control, PINS, publish, sha, worker
from vc6_manifest import label
from vc6_pairs import private
from vc6_sites import coff_body, inspect_site
import ws
import ws_paths


def read(root, name):
    return json.loads(child(root,name).read_bytes())


def observation(folder):
    meta = read(folder,'trace.json')
    obj = child(folder,'trace.obj')
    raw = child(folder,'decoder.bin')
    check(sha(obj)==meta['object'] and sha(raw)==meta['events']['sha256'], 'Changed decoder observation')
    rows = list(struct.iter_unpack('<II',raw.read_bytes()))
    shape = control(obj)
    check(len(rows)==meta['events']['count'] and shape[0]==meta['normalized'], 'Wrong trace shape')
    return rows,shape,meta


def intervention(profile, expected, header, folder, count):
    text = ''.join(f'typedef int DiagnosticHandle{i}; ' for i in range(count)).encode('ascii')
    check(header.read_bytes()==text, 'Unexpected archived intervention')
    volatile = str(child(folder,'prefix.h'))
    flags = list(expected['args'])
    flags.insert(-2,'/FI'+volatile)
    check(profile['args']==flags and profile['inputs']==dict(expected['inputs'],**{volatile:sha(header)}),
          'Intervention changed options or dependencies')
    check(all(profile[k]==expected[k] for k in ('game','module','module_id','source','preflight','pins')),
          'Incompatible handle profile')


def ordinary(folder, name, count, profile):
    work = child(folder,name)
    meta = read(work,'case.json')
    prefix = child(work,'prefix.h')
    check(meta['count']==count and meta['line']==1 and sha(prefix)==meta['source'],'Wrong intervention')
    intervention(meta['profile'],profile,prefix,folder,count)
    args = meta['profile']['args']
    unit = argparse.Namespace(profile=profile['preflight'],args=args,temp=Path(meta['profile']['temp']))
    for kind,mode in [('ordinary',None),('capture','/d1il'),('feed','/d2il')]:
        validate_invocation(meta[kind],unit,mode)
    for kind in ('ordinary','feed'):
        run = meta[kind]
        obj = child(work,kind+'/unit.obj')
        pdb = child(work,kind+'/compiler.pdb')
        check(run['exit']==0 and sha(obj)==run['object'] and sha(pdb)==run['pdb'],'Stale compiler output')
    capture = child(work,'capture')
    check(inventory(capture)==meta['capture']['streams'], 'Changed streams')
    high = H.highwater(child(capture,'gl').read_bytes())
    check(high==meta['high'] and obj_identity(obj.read_bytes())==pdb_identity(child(capture,'compiler.pdb').read_bytes()),
          'Capture or type server differs')
    rows,shape,trace = observation(work)
    plain = child(work,'ordinary/unit.obj')
    check(plain.is_file() and shape==control(plain)==control(obj) and shape[0]==meta['normalized'],
          'Ordinary, trace or feed differs')
    check(trace['command']==args and meta['ordinary']['command'][-len(args):]==args,'Wrong compiler command')
    return plain,rows,shape,high


def verified(folder, profile):
    info = read(folder,'handles.json')
    check(info['schema']=='vc6-handles.v1' and info['probe'] is None and info['offset']==33 and info['line']==1,
          'Expected game unit default offset')
    _,rows,base,high = ordinary(folder,'base',0,profile)
    check(high==info['high'] and base[0]==info['original'],'Wrong empty include receipt')
    capture = child(folder,'base/capture')
    repeat = child(folder,'repeat')
    same_capture(capture,repeat)
    check(inventory(repeat)==info['repeated_streams'],'Repeat changed')
    inert,shape,meta = observation(child(folder,'inert'))
    check(inert==rows and shape==base and not meta['changes'],'Inert replay drift')
    cal,events,_,upper = ordinary(folder,'calibration',13,profile)
    if not info['complete']:
        try:
            check(upper==high+13,'Insertion did not advance GL by the predicted amount')
            H.calibrate(rows,events,high,13)
        except ValueError as exc:
            check(str(exc)==info.get('reason') and not info.get('ordinary_verified'),'Failure reason changed')
        else:
            raise ValueError('Unreproduced calibration failure')
        return base,cal,dict(offset=13,replay=False,closing=False,reason=info['reason'])
    check(upper==high+13 and info['ordinary_verified'],'Incomplete ordinary witness')
    calibration = H.calibrate(rows,events,high,13)
    plan = H.plan(calibration,high,33)
    check(calibration==info['calibration'] and json.loads(json.dumps(plan))==info['translation'],'Changed shift')
    shifted,after,m = observation(child(folder,'shift'))
    counts = Counter(v for k,v in rows if k in plan['sites'] and v in plan['ids'])
    check(shifted==rows and set(counts)==set(plan['ids']) and sum(counts.values())==m['changes']==info['changes']
          and {str(k):v for k,v in counts.items()}==read(folder,'shift/replacements.json'),'Replacement mismatch')
    witness,actual,shape,limit = ordinary(folder,'witness',33,profile)
    check(actual==H.translated(rows,plan) and shape==after and limit==plan['high'] and after[0]==info['translated'],
          'Ordinary witness differs')
    check(control(child(folder,'closing/unit.obj'))==base,'Missing closing control')
    check(obj_identity(child(folder,'shift/trace.obj').read_bytes())==pdb_identity(child(capture,'compiler.pdb').read_bytes()),
          'Shift type server mismatch')
    return base,witness,dict(offset=33,replay=True,closing=True,changes=info['changes'])

def evidence(game, source):
    spec = ws_paths.game(game)
    r = read(source,'evidence.json')
    unit = r['unit']
    check(r['schema']=='vc6-diagnosis-v1' and unit['game']==game and unit['pins']==PINS and
          Path(unit['source'])==spec['source'],'Wrong source profile')
    check_pins(Path(unit['preflight']['sdk'])/'VC98/Bin')
    check(unit['inputs'] and all(sha(Path(k))==v for k,v in unit['inputs'].items()),'Changed source inputs')
    snap = diag.snapshot(spec,spec['source'])
    for k,v in snap.items():
        if k!='implementation':
            check(r['snapshot'][k]==v,'Comparison snapshot changed: '+k)
    module = ws_paths.project_module(unit['module'],game)
    obj = child(source,'ordinary/unit.obj')
    digest = sha(obj)
    check(digest==r['ordinary']['object'] and sha(child(source,'ordinary/compiler.pdb'))==r['ordinary']['pdb'],
          'Changed ordinary input')
    check(len(r['runs'])==2 and all(run['status'] in (0,1,3) and run['report']==sha(child(source,n))
          for run,n in zip(r['runs'],('scores.json','detail.json'))),'Changed comparison')
    scores = read(source,'scores.json')
    coverage = diag.validate_unit(scores,module,snap,digest)
    row = diag.select_row(scores['symbols'],r['row']['name'])
    check(row==r['row'] and row['base_name']==row['name'] and row['pairing_rule']=='exact linkage name','Wrong caller pairing')
    return spec,snap,module,unit,obj,scores,coverage,row


def field_identity(data, refs, section, offset, size):
    """Preserve signed relocation fields and compare local labels by destination within the caller."""
    table, count = struct.unpack_from('<II',data,8)
    fields = []
    issues = []
    for pos,r in sorted(refs.items()):
        index = r['symbol_index']
        check(0<=index<count,'Missing symbol')
        value,sec,typ,storage = struct.unpack_from('<IhHB',data,table+18*index+8)
        target = r['name']
        if storage==6 and sec==section and offset<=value<offset+size:
            target = ['local',value-offset]
        elif storage not in (2,3) or sec<0 or target.startswith('$L'):
            issues.append(f'unknown field identity at {pos}')
        fields.append([pos,target,r['kind'],r['addend'],storage,typ])
    return fields,issues


def describe(spec, snap, obj, coverage, row, detail):
    diag.validate_detail(detail,row,sha(obj),snap,coverage)
    check(not any(detail['mask_binding'][key]['masked_bytes'] for key in ('base','target')), 'Masked inputs')
    site = inspect_site(spec['project'],Path(snap['image']),obj,detail,row.get('executable_measures') or {})
    body,refs,head = coff_body(obj.read_bytes(),row['name'],row['base_bytes'],detail['base_section_offset'])
    fields = [[k,v['name'],v['kind'],v['addend']] for k,v in sorted(refs.items())]
    identities,issues = field_identity(obj.read_bytes(),refs,head['section'],detail['base_section_offset'],len(body))
    if any(v.get('shared_address') for v in site['target_refs'].values()):
        issues.append('shared retail address')
    changes = [r for r in detail['rows'] if r['change']]
    return body,dict(state=row['state'],score=row['strict_percent'],size=len(body),identities=identities,issues=site['issues']+issues,
                     confirmed=row['extent_confirmed'] and head['auxiliary_size']==len(body) and not row['mapping_causes'],
                     fields=fields,first=changes[:1],entry=[r['base'] for r in detail['rows'] if r['base']][:12])


def compare(code, other, before, after):
    differences = [i for i,(a,b) in enumerate(zip(code,other)) if a!=b]
    same_fields = before.get('identities',before['fields'])==after.get('identities',after['fields'])
    unchanged = code==other and same_fields
    supported = all(x['confirmed'] and not x['issues'] for x in (before,after))
    if not supported:
        status = 'unresolved boundary or binding'
    elif unchanged:
        status = 'unchanged at sampled offset'
    elif after['state']=='exact' and before['state']!='exact' and not after['first']:
        status = 'ordinary witness reaches exact row'
    else:
        status = 'changed without verified recovery'
    return dict(status=status,changed=not unchanged,fields_changed=not same_fields,raw_fields_changed=before['fields']!=after['fields'],
                first_offsets=differences[:32],different_bytes=len(differences)+abs(len(code)-len(other)))


def variant_report(spec,snap,module,variant,out,row,coverage,old_detail):
    out.mkdir()
    project = ws.project_copy(spec,child(out,'comparison'))
    check(diag.project_hash(project)==snap['project'],'Comparison copy differs')
    rebuild = child(out,'objects')
    obj = child(rebuild,module['object_path'])
    obj.parent.mkdir(parents=True,exist_ok=True)
    shutil.copyfile(variant,obj)
    scores = child(out,'scores.json')
    status,log,command = ws.run_diff(spec,project,rebuild,scores,('--unit',module['id']),raw=True)
    check(status in (0,1,3),'Variant comparison failed')
    report = read(out,'scores.json')
    current = diag.validate_unit(report,module,snap,sha(obj))
    check(all(coverage[k]==current[k] for k in ('settings','project_digest','score_basis')),'Changed policy')
    new = diag.select_row(report['symbols'],row['name'])
    check(all(new[k]==row[k] for k in ('base_name','target_va','symbol_id','pairing_rule','target_bytes')),'Caller changed')
    path = child(out,'detail.json')
    cmd = [snap['cli'],'diff',str(project),'--image',snap['image'],'--unit',row['unit_id'],'--symbol',row['symbol_id'],
           '--rebuilt-object',str(obj),'--format','json']
    with path.open('xb') as f:
        proc = subprocess.run(cmd,cwd=ws.ROOT,stdout=f,stderr=subprocess.PIPE)
    check(proc.returncode in (0,1,3),'Variant detail failed')
    new_detail = read(out,'detail.json')
    check(all(old_detail[k]==new_detail[k] for k in ('criteria','padding_policy','target_va')),'Detail policy or target changed')
    check(sha(obj)==sha(variant),'Changed variant')
    body,summary = describe(spec,snap,obj,current,new,new_detail)
    return report,body,dict(summary=summary,coverage=current,object=sha(obj),status=[status,proc.returncode],
                            reports=[sha(scores),sha(path)],commands=[command,cmd])


def assess(mode, same):
    if not same:
        return 'stop: empty include changes baseline. '+H.SHIFT
    if not mode['replay']:
        return 'stop: decoder calibration failed. '+H.SHIFT
    return 'verified uniform replay with ordinary witness'


def measure(game, source, folder, out):
    spec,snap,module,profile,base,old,coverage,row = evidence(game,source)
    original = control(base)
    empty,variant,mode = verified(folder,profile)
    same = original==empty
    detail = read(source,'detail.json')
    a,left = describe(spec,snap,base,coverage,row,detail)
    middle,b,center = variant_report(spec,snap,module,child(folder,'base/ordinary/unit.obj'),child(out,'empty'),row,coverage,detail)
    new,c,right = variant_report(spec,snap,module,variant,child(out,'variant'),row,coverage,detail)
    check(diag.snapshot(spec,spec['source'])==snap and control(base)==original and
          all(sha(Path(k))==v for k,v in profile['inputs'].items()),'Changed during comparison')
    mode['ordinary_commands'] = [read(folder,name+'/case.json')['ordinary']['command'] for name in
                                 ('base','witness' if mode['replay'] else 'calibration')]
    mode['diagnosis_args'] = profile['args']
    return dict(intervention=mode,caller=row['name'],va=row['target_va'],baseline=sha(base),
                diagnosis=sha(child(source,'evidence.json')),handles=sha(child(folder,'handles.json')),
                baseline_equal=same,attribution=assess(mode,same),
                ordinary=dict(summary=left,coverage=coverage),empty=center,variant=right,
                baseline_to_empty=dict(outcome=compare(a,b,left,center['summary']),delta=diag.delta(old['symbols'],middle['symbols'])),
                empty_to_variant=dict(outcome=compare(b,c,center['summary'],right['summary']),delta=diag.delta(middle['symbols'],new['symbols'])))


def main(argv):
    p = argparse.ArgumentParser(prog='ws sensitivity',description=__doc__)
    p.add_argument('game',choices=('tibsun','ra2','yr'))
    for key in ('diagnosis','handles','worker'):
        p.add_argument('--'+key,type=label,required=True)
    a = p.parse_args(argv)
    try:
        def folder(name,kind):
            return private(ws_paths.LOCAL/'workers',ws_paths.worker_root(name,a.game)/kind)
        src = folder(a.diagnosis,'diagnose')
        lab = folder(a.handles,'handles')
        folder(a.worker,'sensitivity')
        with worker(a,'sensitivity') as out:
            path = child(out,'report.json')
            check(not path.exists() and not child(out,'attempt.json').exists(),'Choose a fresh worker')
            start = time.monotonic()
            publish(out/'attempt.json',vars(a))
            result = dict(schema='vc6-sensitivity.v1',complete=False,implementation=sha(Path(__file__)),
                          scope='Ordinary context comparisons only. No causal inference from a changed baseline, '
                                'no source verdict from an unchanged sample. Inspect partial coverage and consumers.')
            try:
                result.update(measure(a.game,src,lab,out))
                result['complete'] = True
                print(result['attribution'])
                for k in ('baseline_to_empty','empty_to_variant'):
                    v = result[k]
                    print(k,v['outcome']['status'],'exact rows lost',len(v['delta']['exact_lost']))
            except Exception as exc:
                result['failure'] = str(exc)
                raise
            finally:
                result['seconds'] = round(time.monotonic()-start,3)
                publish(path,result)
                print('Diagnostic only.',path)
    except (OSError,ValueError,TypeError,KeyError,IndexError,struct.error) as exc:
        p.error(str(exc))
    return 0
