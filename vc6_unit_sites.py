"""Cross-check complete inliner root traversals and keep unobserved expressions separate."""
from collections import Counter

from vc6_callmap import associate
from vc6_inline import combine
from vc6_lab import check


def identity(root):
    return root['root_handle'], root['root'], root['cost']


def combine_unit(runs):
    primary, audit, lists = runs
    identities = [identity(x) for x in primary['roots']]
    check(identities and all(identities == [identity(x) for x in r['roots']] for r in runs[1:]), 'Unstable unit roots')
    check(len({h for h, _, _ in identities}) == len(identities), 'Repeated compiler root handle')
    roots, visits, expansions = len(identities), 0, 0
    for a, b, c in zip(*(r['roots'] for r in runs), strict=True):
        check(b['sites'] == c['sites'] and b['finish'] == c['finish'] and b['finish'] is not None, 'Unstable terminal or gate')
        check(c['lists'] and bool(c['lists'][0]) == any(s['depth'] == 1 for s in a['sites']), 'Root enumeration differs')
        a.update(events=primary['events'])
        b.update(events=audit['events'], lists=c['lists'])
        combine(a, b)
        parents = {s['parent'] for s in a['sites']}
        owners = [None] + [i for i, site in enumerate(a['sites']) if site['decision'] == 'expanded']
        check([bool(x) for x in c['lists']] == [owner in parents for owner in owners], 'Missing or inconsistent nested list')
        expansions += len(owners)-1
        visits += len(a['sites'])
        a.update(lists=c['lists'])
    totals = [roots+visits+2*expansions, 2*roots+2*visits, 3*roots+visits+expansions]
    check(totals == [r['events'] for r in runs], 'Incomplete or extra compiler events')
    return dict(roots=primary['roots'], controls=[{k: v for k, v in run.items() if k != 'roots'} for run in runs])


def index_unit(analysis, combined):
    """Match only the same observed body. Same-name multiplicity and missing parents stay unresolved."""
    bodies = {b['handle']: b for b in analysis['bodies'] if b['record']}
    roots = combined['roots']
    seen = set()
    counts = Counter()
    for trace in roots:
        h = trace['root_handle']
        seen.add(h)
        counts['visits'] += len(trace['sites'])
        counts.update(x['decision'] for x in trace['sites'])
        if not trace['sites']:
            counts['empty'] += 1
        if h not in bodies:
            trace['issue'] = 'No recorded body'
            counts['unrecorded_roots'] += 1
            continue
        placement = associate(analysis, trace, detail=False)
        trace['association'] = placement
        counts['aligned'] += placement['aligned']
        counts['located'] += placement['located']
        # A separate row per dynamic expansion, including the owner root and observed empty children.
        owners = [(None, h)] + [(i, s['handle']) for i, s in enumerate(trace['sites']) if s['decision'] == 'expanded']
        visited = {(x['parent'], x['ordinal']) for x in placement['placements'] if x is not None}
        trace['unplaced'] = []
        for parent, owner in owners:
            calls = bodies.get(owner, {}).get('calls')
            if calls is None:
                counts['unsupported_lists'] += 1
                continue
            counts['expressions'] += len(calls)
            for i, call in enumerate(calls):
                if (parent, i) in visited:
                    continue
                handle = call['handle']
                reason = 'no observed association' if handle else 'unresolved or indirect target'
                trace['unplaced'].append(dict(parent=parent, owner=owner, ordinal=i, handle=handle, reason=reason))
                counts[reason] += 1
    combined.update(counts=dict(counts), without_root=sorted(bodies.keys()-seen),
                    scope='Enumerated visits and proposed expressions only. Unplaced calls can be ineligible, indirect, ambiguous or absent.')
    return combined
