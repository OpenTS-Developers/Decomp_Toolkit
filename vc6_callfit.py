"""Join measured VC6 occurrences to direct transfers and prepare reviewed inverse constraints."""
import argparse
from bisect import bisect_right
from collections import defaultdict
import hashlib
from itertools import combinations
import json
from math import comb
from pathlib import Path
import struct
import time

from vc6_codeview import symbol
from vc6_infer import read_tree
from vc6_inverse import search, status
from vc6_lab import check, child, publish, sha, worker
from vc6_manifest import label
from vc6_pairs import private
import vc6_targets
import ws_paths


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def occurrence(tree, placements, index):
    ancestry = []
    i = index
    while i is not None:
        site = tree.sites[i]
        p = placements[i]
        if p is None:
            ancestry = None
            break
        call = p['call']
        ancestry.append(dict(index=i, ordinal=p['ordinal'], source=call['source'], line=call['line'], ex=call['call']))
        i = site['parent']
    s = tree.sites[index]
    return dict(index=index, path=tree.paths[index], ancestry=ancestry and ancestry[::-1],
                gate=s['decision'], budget=s['budget'], cost=s['cost'], running=s['running'])


def assess(visits, group, unresolved):
    """Enumerate sets, never permutations of machine sites. No rank or presumed execution order."""
    nr = len(group['retail'])
    nb = len(group['rebuilt'])
    count = len(visits)
    retained = [v['index'] for v in visits if status(v['gate']) == 'retain']
    reasons = []
    if not count:
        reasons.append('no compiler visit')
    if group['review'] == 'conflicting symbol identities':
        reasons.append(group['review'])
    if unresolved:
        reasons.append('unresolved transfer to this name')
    if nr > count:
        reasons.append('more retail calls than visited sites')
    if len(retained) != nb:
        reasons.append('rebuilt calls disagree with retained visits')
    if not nr and not nb:
        reasons.append('no direct call evidence')
    if any(v['ancestry'] is None for v in visits):
        reasons.append('unknown source placement')
    elif any(not x['line'] or not x['source'] for v in visits for x in v['ancestry']):
        reasons.append('unlocated source path')
    if not reasons and count > 1:
        reasons.append('repeated visits require independent pairing')
    alternatives = []
    total = comb(count, nr) if count and nr <= count else 0
    if 0 < total <= 64 and (nr or nb) and count <= 64 and (not reasons or reasons == ['repeated visits require independent pairing']):
        alternatives = list(map(list, combinations([v['index'] for v in visits], nr)))
    return dict(retained=retained, stops=reasons, possible_sets=total,
                hypothetical_retained=alternatives, omitted=total-len(alternatives))


def evidence(tree, placements):
    """Include even balanced transfers and helpers with no surviving direct calls."""
    by_name = {}
    for name, group in tree.transfers['by_name'].items():
        visits = []
        for visit in group['visits']:
            i = visit['index']
            site = tree.sites[i]
            visits.append(dict(visit, cost=site['cost'], budget=site['budget'], placement=placements[i]))
        by_name[name] = dict(group, visits=visits)
    return dict(tree.transfers, by_name=by_name)


def inventory(tree, placements):
    transfers = tree.transfers
    unresolved = {(t['transfer']['target'] or {}).get('name') for t in transfers['unresolved']}
    groups = []
    for name,g in sorted(transfers['by_name'].items()):
        if not (g['retail'] or g['rebuilt']):
            continue
        visits = [occurrence(tree, placements, i) for i in tree.names.get(name, [])]
        result = assess(visits,g,name in unresolved)
        if len(g['retail']) == len(g['rebuilt']) and (not visits or not result['stops']):
            continue
        groups.append(dict(name=name, visits=visits, retail=g['retail'], rebuilt=g['rebuilt'], **result))
    return groups


def source_lines(obj, root, unit):
    """Read only a single VC6 .bf/.lf/.ef range owned by the primary source."""
    try:
        proc = symbol(obj, root)
        table, count = struct.unpack_from('<II', obj, 8)
        index = proc['index']
        bf, size, ptr = struct.unpack_from('<III', obj, table+18*(index+1))
        if not (index < bf < count-3 and ptr and size == proc['extent']):
            return {}
        source = None
        i = 0
        while i < index:
            pos = table+18*i
            aux = obj[pos+17]
            if obj[pos:pos+8] == b'.file\0\0\0':
                source = obj[pos+18:pos+18*(aux+1)].rstrip(b'\0').decode('ascii')
            i += 1+aux
        if not source or Path(source) != Path(unit['args'][-1]):
            return {}
        pos = table+18*bf
        if [obj[pos+j*18:pos+j*18+8].rstrip(b'\0') for j in (0,2,3)] != [b'.bf', b'.lf', b'.ef']:
            return {}
        base, = struct.unpack_from('<H', obj, pos+22)
        length, = struct.unpack_from('<I', obj, pos+44)
        start, total = struct.unpack_from('<I2xH', obj, 20+40*(proc['section']-1)+28)
        if not (base and start <= ptr < ptr+6*length <= start+6*total <= table
                and struct.unpack_from('<IH', obj, ptr) == (index,0)):
            return {}
        path = str(Path(unit['source']) / (unit['module']+'.cpp'))
        lines = {}
        last = -1
        for j in range(1, length):
            address, delta = struct.unpack_from('<IH', obj, ptr+6*j)
            offset = address-proc['offset']
            if not delta or not last < offset < size:
                return {}
            lines[offset] = (path, base+delta)
            last = offset
        return lines
    except (ValueError, IndexError, struct.error):
        return {}


def transfer_sites(groups, lines):
    """Require a consistent file/line inventory. Never split ties on the same line."""
    result = {}
    starts = sorted(lines)
    for g in groups:
        if g['stops'] not in ([], ['repeated visits require independent pairing']) or not g['rebuilt']:
            continue
        candidates = defaultdict(list)
        for v in g['visits']:
            if v['index'] in g['retained']:
                root = v['ancestry'][0]
                candidates[Path(root['source']),root['line']].append(v['index'])
        observed = defaultdict(list)
        for call in g['rebuilt']:
            k = bisect_right(starts, call['offset'])
            if k:
                source, line = lines[starts[k-1]]
                observed[Path(source),line].append(call)
        if candidates.keys() != observed.keys() or any(len(candidates[k]) != len(observed[k]) for k in candidates):
            continue
        for key, visits in candidates.items():
            if len(visits) == 1:
                call, = observed[key]
                result[call['row']] = dict(index=visits[0], name=g['name'], rebuilt=call['offset'], block=call['block'],
                                           row=call['row'], source=str(key[0]), line=key[1], before=call['before'])
    return result


def repeated(groups, lines):
    """Conditional on stable source paths, one call per retention and unchanged aligned argument setup."""
    bindings = transfer_sites(groups, lines)
    extra_parents = {g['name'] for g in groups if len(g['retail']) > len(g['rebuilt'])}
    parents = {v['index']: v['ancestry'][-2]['index'] for g in groups for v in g['visits']
               if v['ancestry'] and len(v['ancestry']) > 1}
    answers = []
    skipped = set()
    for g in groups:
        nr, nb = len(g['retail']), len(g['rebuilt'])
        if len(g['visits']) < 2 or nr == nb:
            continue
        visits = []
        for v in g['visits']:
            leaf = v['ancestry'][-1] if v['ancestry'] else {}
            visits.append(dict(index=v['index'], source=leaf.get('source'), line=leaf.get('line'), parent_path=v['path'][:-1],
                               cost=v['cost'], budget=v['budget'], margin=v['budget']-v['cost'], decision=v['gate']))
        visits.sort(key=lambda v: v['margin'])
        ties = [bindings[x['row']] for x in g['rebuilt'] if x['row'] in bindings]
        matches = []
        eligible = g['stops'] == ['repeated visits require independent pairing']
        if eligible:
            indices = {v['index'] for v in visits}
            for call in g['retail']:
                link = bindings.get(call['row'])
                if not link or len(link['before']) < 2 or link['before'][-2:] != call['before'][-2:]:
                    continue
                child = link['index']
                index = child if child in indices else parents.get(child)
                if index in indices:
                    matches.append(dict(index=index, retail=call['offset'], block=call['block'], rebuilt=link,
                                        setup=call['before'][-2:]))
                    if child != index:
                        skipped.add(child)
        answers.append(dict(name=g['name'], retail=nr, rebuilt=nb, visits=visits, bindings=ties, aligned=matches,
                            stops=[] if eligible else g['stops'], forced=[], leads=[]))

    for answer in answers:
        visits = answer['visits']
        nr = answer['retail']
        known = {m['index'] for m in answer['aligned']}
        if len(known) != len(answer['aligned']):
            answer['stops'].append('conflicting aligned calls')
        absent = [v['index'] for v in visits if v['index'] in skipped]
        answer['skipped_by_parent'] = absent
        uncertain = []
        if not answer['stops'] and nr <= len(visits)-len(absent):
            for v in visits:
                i = v['index']
                if i in absent:
                    continue
                if i in known or nr == len(visits)-len(absent):
                    expect = 'retain'
                elif len(known) == nr:
                    expect = 'expand'
                else:
                    continue
                if status(v['decision']) == expect:
                    continue
                if expect == 'expand' and any(name in extra_parents for name, _ in v['parent_path']):
                    # The child may disappear with its enclosing expansion.
                    uncertain.append(i)
                    continue
                change = dict(index=i, expect=expect, reason='aligned transfer' if i in known else 'remaining count')
                if expect == 'retain' and v['cost'] > 40:
                    change['budget_delta'] = -v['margin']-1
                elif expect == 'expand' and v['decision'] == 'budget':
                    change['budget_delta'] = -v['margin']
                answer['forced'].append(change)
        answer['possible_parent_skips'] = uncertain
        if not answer['forced'] and (answer['stops'] or uncertain or len(known) < nr < len(visits)-len(absent)):
            answer['leads'] = [v['index'] for v in visits if v['index'] not in absent]
    return answers


def template(case, group):
    if group['stops']:
        return None
    v, = group['visits']
    # Either one positive retail call or one positive rebuilt call. Absence is an assumption to challenge.
    expect = 'retain' if group['retail'] else 'expand'
    return dict(anchor=digest([case,group]), index=v['index'], path=v['path'], expect=expect,
                retail=[s['offset'] for s in group['retail']], rebuilt=[s['offset'] for s in group['rebuilt']],
                receiver='', arguments='', branch='', alternatives='')


def matrix(case, groups, review, low, high):
    check(type(review) is dict and type(review.get('anchor')) is str, 'Expected one reviewed occurrence')
    matches = [(g,t) for g in groups if (t := template(case,g)) and review['anchor']==t['anchor']]
    check(len(matches)==1, 'Stale or ambiguous review')
    group, expected = matches[0]
    for key in ('receiver','arguments','branch','alternatives'):
        value = review.get(key)
        check(isinstance(value,str) and 0 < len(value.strip()) <= 1024, 'Document '+key)
        expected[key] = value
    check(digest(review)==digest(expected), 'Review changed path, decision or transfer')
    check(1 <= low <= high <= 32767 and high-low < 4096, 'Invalid cost range')
    target = {key:expected[key] for key in ('index','path','expect')}
    return dict(schema='vc6-infer.v1', cases=[dict(case,targets=[target])],
                axes=[dict(kind='cost',name=group['name'],values=list(range(low,high+1)))])


def load(game, tuples, diagnosis):
    base = ws_paths.LOCAL/'workers'
    folder = private(base,ws_paths.worker_root(tuples,game)/'tuples')
    path = child(folder,'tuples.json')
    diag = child(private(base,ws_paths.worker_root(diagnosis,game)/'diagnose'),'evidence.json')
    raw = path.read_bytes()
    record = json.loads(raw)
    case = dict(game=game, worker=tuples, digest=hashlib.sha256(raw).hexdigest(),
                root=record['inline']['root'], targets=[])
    tree,_ = read_tree(case,forward=True,partial=True)
    case['diagnosis'] = dict(worker=diagnosis,digest=sha(diag))
    tree.transfers = vc6_targets.join(case,record,folder)
    check(sha(path)==case['digest'] and sha(diag)==case['diagnosis']['digest'],'Evidence changed')
    obj = child(folder,'before/unit.obj').read_bytes()
    check(hashlib.sha256(obj).hexdigest() == record['runs']['before']['object'], 'Changed line evidence')
    return case,tree,record['association']['placements'],source_lines(obj,case['root'],record['unit'])

def run(a, root):
    report = child(root,'report.json')
    check(not report.exists() and not child(root,'attempt.json').exists(),'Choose a fresh worker')
    start = time.monotonic()
    publish(root/'attempt.json',dict(tuples=a.tuples,diagnosis=a.diagnosis,game=a.game))
    result = dict(schema='vc6-callfit.v1', complete=False, implementation=sha(Path(__file__)),
                  scope='Conditional only. Check receiver, arguments, guards, tails, dead code, cloning and folding. '
                        'A missing call is not a decision. A cost interval cannot determine original source.')
    try:
        case,tree,placements,lines = load(a.game,a.tuples,a.diagnosis)
        groups = inventory(tree,placements)
        placed = len(placements) - placements.count(None)
        print('Placed', placed, 'unknown', len(placements)-placed)
        result.update(case=case, groups=groups, repeated=repeated(groups,lines), evidence=evidence(tree,placements),
                      placed=placed, unknown=len(placements)-placed,
                      assumptions='One direct transfer per retained occurrence, unchanged candidate tree and eligibility. '
                                  'Repeated results assume accurate outer COFF lines and preserved aligned call setup. '
                                  'A retained parent skips its children. Budget deltas are local thresholds only.')
        for g in groups:
            key = template(case,g)
            print(g['name'], 'retail',len(g['retail']), 'rebuilt',len(g['rebuilt']),
                  'visits',[v['index'] for v in g['visits']], ', '.join(g['stops']) or 'requires review')
            if key:
                publish(child(root,'review-'+str(key['index'])+'.json'),key)
        if a.review:
            review = json.loads(a.review.read_bytes())
            spec = matrix(case,groups,review,a.low,a.high)
            # Recheck the full diagnosis join. Only the reviewed helper may vary.
            current,targets = read_tree(spec['cases'][0],forward=True,partial=True)
            check(current.transfers==tree.transfers,'Changed transfer evidence')
            fit = search([(current,targets)],spec['axes'])
            result.update(review=review,matrix=spec,fit=fit)
            print(fit['verdict'],fit['counts'],'conditional on manual review')
            publish(child(root,'matrix.json'),spec)
        result['complete'] = True
    except Exception as exc:
        result['failure'] = str(exc)
        raise
    finally:
        result['seconds'] = round(time.monotonic()-start,3)
        publish(report,result)
        print('Diagnostic only.',report)


def main(argv):
    p = argparse.ArgumentParser(prog='ws callfit',description=__doc__)
    p.add_argument('game',choices=('tibsun','ra2','yr'))
    for key in ('tuples','diagnosis','worker'):
        p.add_argument('--'+key,type=label,required=True)
    p.add_argument('--review',type=Path)
    p.add_argument('--low',type=int,default=1)
    p.add_argument('--high',type=int,default=600)
    a = p.parse_args(argv)
    try:
        private(ws_paths.LOCAL/'workers',ws_paths.worker_root(a.worker,a.game)/'callfit')
        with worker(a,'callfit') as root:
            run(a,root)
    except (OSError,ValueError,TypeError,KeyError,IndexError) as exc:
        p.error(str(exc))
    return 0
