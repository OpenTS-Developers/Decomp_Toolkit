"""Forward VC6 call predictions under explicit, bounded assumptions."""
from collections import Counter
import hashlib
from itertools import product
import json

from vc6_inverse import validate_grid
from vc6_lab import check


def _check_path(expected, path):
    check(type(path) is list and all(type(pair) is list and len(pair) == 2 and type(pair[1]) is int for pair in path)
          and path == expected, 'Candidate path or occurrence changed')


def resolve(tree, request, insertion):
    """A retained old visit keeps its identity when a same-name insertion shifts its occurrence."""
    if set(request) == {'index', 'path'}:
        i = request['index']
        check(type(i) is int and 0 <= i < len(tree.paths), 'Unknown original index')
        _check_path(tree.paths[i], request['path'])
        return ('original', i)
    check(set(request) == {'parent', 'path', 'slot', 'leaf', 'occurrence'} and insertion, 'Expected a named prediction target')
    parent = request['parent']
    check(type(parent) is int and 0 <= parent < len(tree.paths), 'Unknown insertion owner')
    _check_path(tree.paths[parent], request['path'])
    site = tree.sites[parent]
    slot, leaf = request['slot'], request['leaf']
    check(type(slot) is int and insertion['values'] == [slot] and leaf == insertion['leaf']
          and insertion['name'] == site['name'] and site['decision'] == 'expanded', 'Wrong inserted target')
    occurrence = 1 + sum(tree.sites[i]['name'] == leaf for i in tree.groups[parent][:slot])
    check(type(request['occurrence']) is int and request['occurrence'] == occurrence, 'Wrong inserted occurrence')
    return ('inserted', parent)


def _path(tree, key):
    return tree.paths[key] if key is not None else []


def _impact(tree, result, targets):
    visits = {}
    for visit in result['visits']:
        key = ('original', visit['index']) if visit['index'] is not None else ('inserted', visit['parent'])
        check(key not in visits, 'Duplicate forecast identity')
        visits[key] = visit
    readings = []
    for kind, i in targets:
        visit = visits.get((kind, i))
        if visit is None:
            decision = result['decisions'][i]
            if kind == 'inserted':
                decision = 'unknown' if decision in ('expanded', 'unknown') else 'skipped'
            check(decision in ('skipped', 'unknown'), 'Unexpected missing forecast target')
            readings.append(dict(decision=decision))
        else:
            readings.append(visit)
    stop = result['stop']
    changes = result['changed']
    first = next((v for v in visits.values() if v['index'] is not None and v['decision'] != 'unknown'
                  and v['decision'] != tree.sites[v['index']]['decision']), None)
    return dict(targets=readings, changes=changes, first_change=first,
                stop=None if stop is None else dict(index=stop, path=_path(tree, stop), reason='new expansion lacks verified children'),
                finish=result['finish'], prefix=sum(v['decision'] != 'unknown' for v in visits.values()),
                prefix_sha256=prefix_digest(result['visits']))


def prefix_digest(visits):
    rows = []
    for v in visits:
        if v['decision'] == 'unknown':
            break
        rows.append([v[k] for k in ('name', 'cost', 'depth', 'remaining', 'budget', 'running', 'decision')])
    return hashlib.sha256(json.dumps(rows, separators=(',', ':')).encode()).hexdigest()


def predict(inputs, axes, *, limit=250000):
    """No expected answers. Summaries require every grid point to agree on the named decision."""
    check(all(axis['kind'] in ('insert', 'cost', 'root', 'root_delta') for axis in axes), 'Unsupported prediction axis')
    axes = sorted(axes, key=lambda a: (a['kind'], a['name']))
    grid = validate_grid(inputs, axes)
    insertion = next((a for a in axes if a['kind'] == 'insert'), None)
    if insertion:
        check(len(axes) == 2 and any(a['kind'] == 'cost' for a in axes), 'Predict an insertion with its wrapper cost')
    identities = []
    for tree, targets in inputs:
        check(type(targets) is list and 1 <= len(targets) <= min(1024, len(tree.sites)*2), 'Expected explicit forecast targets')
        keys = [resolve(tree, r, insertion) for r in targets]
        check(len(keys) == len(set(keys)), 'Duplicate target')
        identities.append(keys)
    check(grid * sum(len(tree.sites) for tree, _ in inputs) <= limit, 'Visit budget exceeded, reduce the explicit domain')
    trials = []
    spent = 0
    complete = 0
    for values in product(*(axis['values'] for axis in axes)):
        edits = [dict(kind=a['kind'], name=a['name'], value=v, **({'leaf': a['leaf']} if 'leaf' in a else {})) for a, v in zip(axes, values)]
        effects = []
        for (tree, _), keys in zip(inputs, identities):
            result = tree.replay(edits)
            spent += max(len(result['visits']), len(result['decisions']))
            check(spent <= limit, 'Visit budget exceeded, reduce the explicit domain')
            effects.append(_impact(tree, result, keys))
        complete += all(row['stop'] is None for row in effects)
        trials.append(dict(values=values, cases=effects))
    summaries = []
    counts = Counter()
    for c, (tree, targets) in enumerate(inputs):
        summaries.append([])
        for j, target in enumerate(targets):
            records = [t['cases'][c]['targets'][j] for t in trials]
            states = [r['decision'] for r in records]
            costs = [r['slack'] for r in records if r.get('slack') is not None]
            label = states[0] if len(set(states)) == 1 else 'mixed'
            key, i = identities[c][j]
            baseline = tree.sites[i]['decision'] if key == 'original' else None
            counts[label] += 1
            summaries[c].append(dict(target=target, baseline=baseline, decision=label, distribution=dict(Counter(states)),
                                     slack=[min(costs),max(costs)] if costs else None))
    return dict(verdict='conditional' if complete == grid else 'incomplete', axes=axes, grid=grid, complete=complete, counts=dict(counts),
                visits=spent, summaries=summaries, trials=trials,
                scope='Ordered eligibility and template gates assumed fixed. A local prediction cannot certify an unknown suffix or emitted code.')
