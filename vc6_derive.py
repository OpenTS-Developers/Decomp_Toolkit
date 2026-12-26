"""Conditional predictions for a single reviewed edit. The offline side never starts a compiler."""
import json
import re
from collections import Counter

from vc6_helpers import terms
from vc6_inverse import Tree
from vc6_lab import check
from vc6_predict import predict


ID = r'[A-Za-z_]\w*'
ARG = rf'(?:{ID}|[0-9]+[uU]?)'
CALL = rf'({ID})\s*\(\s*({ARG}(?:\s*,\s*{ARG})*)?\s*\)'


def spelling(name):
    if name.startswith('?'):
        return name.split('@')[0][1:]
    return name.lstrip('@_').split('@')[0]


def classify(old, new):
    """Recognize syntax, never infer semantic equivalence from it."""
    for fragment in (old, new):
        check(0 < len(fragment) <= 4096 and not any(s in fragment for s in ('#','/*','//','\\','"',"'")),
              'Unreviewable directives, comments, strings or escape')
        check(not re.search(r'\b(?:volatile|asm|__asm|throw|new|delete|reinterpret_cast|static_cast)\b|\+\+|--', fragment),
              'Review side effects and conversions separately')
    compact = lambda s: ''.join(terms(s))
    match = re.fullmatch(r'\s*return\s+'+CALL+r'\s*;\s*', old)
    if match:
        expr = compact(old)[6:-1]
        if terms(new) == ['return', *terms(expr), '+', *terms(expr), ';']:
            return dict(form='repeated result', leaf=match[1], extra=2+len(terms(expr))*2)
    loop = re.fullmatch(r'\s*while\s*\(\s*!\s*'+CALL+r'\s*\)\s*\{\s*'+CALL+r'\s*;\s*\}\s*', old)
    if loop:
        fn, args, body, data = loop.groups()
        test = '(!'+fn+'('+compact(args or '')+'))'
        inside = '{'+body+'('+compact(data or '')+');}'
        if terms(new) == terms('if'+test+'{do'+inside+'while'+test+';}'):
            return dict(form='guarded loop', leaf=fn, extra=2*len(terms(test))+10)
    # A model class for small integer expression changes. A novel operator or call shape needs new calibration.
    a,b = terms(old),terms(new)
    check(a and b and max(len(a),len(b)) <= 128 and a != b, 'Unchanged or overlong expressions')
    bad = {'?',':','::','->','.','[',']','{','}','&&','||'}
    check(not bad.intersection(a+b) and a.count(';') == b.count(';') <= 1, 'Unsupported control or access change')
    for tokens in (a,b):
        for i,k in enumerate(tokens):
            check(re.fullmatch(r'[A-Za-z_]\w*|0[xX][\dA-Fa-f]+[uUlL]*|\d+[uUlL]*|[()<>!+&^|~=%;,*/-]|<=|>=|==|!=|<<|>>',k),
                  'Unsupported token')
            check(not (i and k=='(' and re.fullmatch(ID,tokens[i-1]) and tokens[i-1]!='return'), 'Call or macro change')
    check([k for k in a if k=='=' or re.fullmatch(ID,k)] == [k for k in b if k=='=' or re.fullmatch(ID,k)],
          'Changed identifier, store or type')
    # A bare digit can be an array extent. Implicit initialization then changes the operation count.
    check(any(re.fullmatch(ID, token) for token in a), 'Include the surrounding integer expression')
    # A decimal substitution inside a reviewed expression is a cost hypothesis.
    literals = [i for i,(l,r) in enumerate(zip(a,b)) if l!=r]
    if len(a)==len(b) and len(literals)==1:
        l,r=a[literals[0]],b[literals[0]]
        if all(re.fullmatch('[1-9][0-9]{0,8}',k) and int(k)>=2 for k in (l,r)):
            return dict(form='decimal substitution', delta=0)
    # Fixed conservative envelope per inserted/removed operand, operator or conversion. Mixed answers stay mixed.
    diff = sum((Counter(a)-Counter(b)).values()) + sum((Counter(b)-Counter(a)).values())
    check(0 < diff <= 16, 'Uncalibrated expression change')
    return dict(form='integer expression', radius=4*diff)


def _costs(rule, old):
    if 'extra' in rule:
        lo,hi = old+1,old+rule['extra']
    elif 'delta' in rule:
        lo = hi = old+rule['delta']
    else:
        lo,hi = max(1,old-rule['radius']),old+rule['radius']
    check(0 < lo <= hi <= 32767, 'Unsupported cost interval')
    return list(range(lo,hi+1))


def locate(front, edit):
    """The reviewed anchor must overlap a unique definition in this file."""
    found = [b for b in front['bodies'] if any(f==edit['file'] and edit['first'] <= n <= edit['last'] for f,n in b['lines'])]
    check(len(found)==1 and found[0]['unique'], 'Source anchor is absent or ambiguous in EX')
    owner, = found
    check(owner['count']==owner['cost'] and owner['cost']>0, 'Nonpositive or saturated owner cost')
    return owner


def call_key(call):
    return [call[k] for k in ('name','signature','nested')]


def refinement(tree, prior, after, owner, rule):
    """Identify ordered C1 call evidence without consulting edited C2 events."""
    check(prior['total']==after['total'] and prior['unobserved']==after['unobserved'], 'Changed body coverage')
    check([v['name'] for v in prior['bodies']] == [v['name'] for v in after['bodies']], 'Definition order changed')
    handles = {s['handle'] for s in tree.sites} | {tree.trace['root_handle']}
    moved = []
    actual = None
    for a,b in zip(prior['bodies'],after['bodies'],strict=True):
        if a['handle'] not in handles:
            continue
        handles.remove(a['handle'])
        check(a['unique'] and b['unique'] and a['name']==b['name'] and a['flags']==b['flags'] and a['formals']==b['formals'],
              'Ambiguous definition or attributes changed')
        check(a['calls'] is not None and b['calls'] is not None, 'Unverified C1 call expressions')
        original, revised = [[call_key(c) for c in row['calls']] for row in (a,b)]
        if a['handle'] == owner['handle']:
            if 'leaf' in rule:
                check(original and len(revised)==len(original)+1 and revised==original+[original[0]],
                      'Repeated C1 call or insertion order not confirmed')
            else:
                check(original==revised, 'C1 call structure changed')
            actual=b
        else:
            if 'leaf' in rule and spelling(a['name'])==rule['leaf']:
                check(a['ops']==b['ops'] and a['sy_hash']==b['sy_hash'], 'Unverified repeated leaf inputs')
            check(a['cost']==b['cost'] and original==revised and a['opcodes']==b['opcodes'], 'Another measured body changed')
        if a['handle']!=b['handle'] or a['ops']!=b['ops'] or a['sy_hash']!=b['sy_hash']:
            moved.append(a['name'])
    check(not handles and actual and 0 < actual['cost']==actual['count']<=32767, 'Missing C1 cost or owner')
    return dict(cost=actual['cost'], ex=actual['ex'], sy=actual['sy'], handle=actual['handle'],
                different_operands_or_symbols=moved, inputs_identical=prior['streams']['in']==after['streams']['in'],
                scope='Ordered named C1 costs only. Operand or SY differences do not certify type, eligibility or object stability.')


def derive(packet, refined=None, *, reuse=False):
    edit=packet['edit']
    trace=packet['trace']
    association=packet['association']
    check(association['aligned']==association['total']==len(trace['sites']), 'Incomplete ordered associations')
    check(trace['sites'], 'No measured inline candidates')
    tree=Tree(trace)
    front=packet['front']
    rule=classify(edit['find'],edit['replace'])
    owner=locate(front, edit)
    handle=owner['handle']
    name=owner['name']
    owners=[i for i,s in enumerate(tree.sites) if s['handle']==handle]
    if handle==trace['root_handle']:
        check(not owners and 'leaf' not in rule and owner['cost']==trace['cost'], 'Unsupported root edit')
        axis='root'
        name=tree.root
    else:
        check(owners and all(tree.sites[i]['cost']==owner['cost'] for i in owners),'No measured visits for the proposed edit')
        axis='cost'
        name=tree.sites[owners[0]]['name']
    costs=_costs(rule,owner['cost'])
    improvement=refinement(tree,front,refined,owner,rule) if refined else None
    if improvement:
        improvement['in_baseline_domain']=improvement['cost'] in costs
    axes=[dict(kind=axis,name=name,values=[improvement['cost']] if improvement else costs)]
    targets=[dict(index=i,path=p) for i,p in enumerate(tree.paths)]
    if 'leaf' in rule:
        children=owner['calls']
        check(children and len(children)==(2 if rule['form']=='guarded loop' else 1)
              and children[0]['name'] and spelling(children[0]['name'])==rule['leaf']
              and not children[0]['nested'], 'No matching direct leaf expression')
        check(children[0]['file']==edit['file'] and children[0]['line'] is not None
              and edit['first'] <= children[0]['line'] <= edit['last'], 'Unknown leaf source location')
        leaf_defs=[b for b in front['bodies'] if b['name']==children[0]['name']]
        check(len(leaf_defs)==1 and leaf_defs[0]['unique'], 'Leaf identity is ambiguous')
        args=re.search(CALL,edit['find'][edit['find'].index(rule['leaf']):])
        check(args and args[1]==rule['leaf'], 'No direct argument list')
        arity=len(args[2].split(',')) if args[2] else 0
        # A non-static member adds an implicit receiver to the explicit argument count.
        check(leaf_defs[0]['formals']==arity+int(bool(re.search(r'@@[AEIMQU][AE]',children[0]['name']))),
              'Argument or implicit receiver count changed')
        slots=[]
        for i in owners:
            if tree.sites[i]['decision']!='expanded':
                continue
            check(len(tree.groups[i])==1, 'Expected exactly one visited child')
            j, = tree.groups[i]
            leaf=tree.sites[j]['name']
            entry=association['placements'][j]
            check(entry and entry['ordinal']==0 and entry['gl']==children[0]['name'] and entry['call']['address']==children[0]['address'],
                  'Child call or owner identity differs')
            slots.append((leaf,1))
            targets.append(dict(parent=i,path=tree.paths[i],slot=1,leaf=leaf,occurrence=2))
        check(len(set(slots))==1, 'Unseen or inconsistent inserted leaf')
        axes.append(dict(kind='insert',name=name,leaf=slots[0][0],values=[1]))
    check(not reuse, 'Unvalidated donor mode')
    result=predict([(tree,targets)],axes)
    # Retain exact per-site summaries and bounded changed/stop reports, without exporting a Cartesian copy of the input.
    for t in result['trials']:
        for c in t['cases']:
            c['targets']=[v for v in c['targets'] if v.get('edit') or v.get('index') in owners]
    return dict(schema='vc6-derived.v1', owner=name, original=owner['cost'], rule=rule, domain=[costs[0],costs[-1]],
                refinement=improvement, axes=axes, targets=targets, result=result,
                scope='Eligibility, type and call correspondence assumed as reviewed. Verify emission, callers and storage independently.')


def forecast(packet, edited=None, *, reuse=False):
    try:
        return derive(packet,edited,reuse=reuse)
    except ValueError as exc:
        return dict(schema='vc6-derived.v1', status='unsupported', reason=str(exc))
