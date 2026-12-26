"""Cross-checked global register choices and local temporary bindings for ordinary VC6 probes."""
import argparse
from collections import Counter
from pathlib import Path
import struct
import time

from vc6_alloc_trace import observe, PAIRS, DETAIL, COLOR, REMOVE, REWRITE, ROTATE, BIND
from vc6_capture import configure_probe, invoke
from vc6_lab import Unit, check, child, control, publish, sha, worker
from vc6_variants import inventory


def choose(row):
    order = row['order']
    costs = row['costs']
    bits = row['mask']
    check(len(costs) == 9 and all(0 < reg < 9 and reg != 5 for reg in order) and len(set(order)) == len(order),
          'Unknown cost array or register order')
    candidates = [i for i in order if bits & 1 << i]
    if not candidates:
        return dict(candidates=[], predicted=None, tied=[])
    best = min(candidates, key=lambda x: costs[x])
    tied = [i for i in candidates if costs[i] == costs[best]]
    return dict(candidates=candidates, predicted=best, tied=tied)


def rotating(row):
    order = row['order']
    check(len(order) == 3 and set(order) == {1, 2, 3} and row['cursor'] in order, 'Unknown scratch ring')
    k = order.index(row['cursor'])
    return [reg for reg in order[k:] + order[:k] if reg not in row['occupied'] and reg not in row['conflicts']]


def check_pair(pair, axis):
    a, b = pair
    for event in pair:
        check(event['axis'] == axis and event['events'] == sum(len(f['events'])+1 for f in event['functions']), 'Event count or axis drift')
    check(a['functions'] and a['functions'] == b['functions'], 'Unstable register trace')
    return a['functions']


def generations(axes):
    """Match live instances by creation and color order. A recycled numeric key alone is ambiguous."""
    from vc6_alloc_trace import NEW, REUSE, READY
    create = axes['create']
    ready = axes['ready']
    def ordered(seq, start):
        return [(e['site'] == COLOR, e['group']) for e in seq if e['site'] in (start, COLOR)]
    check(ordered(create, NEW) == ordered(ready, READY), 'Creation and readiness order differs')
    counts = Counter()
    live = {}
    seen = set()
    colored = []
    masks = iter(e['mask'] for e in ready if e['site'] == READY)
    for i, e in enumerate(create):
        key = e['group']
        if e['site'] == REUSE:
            check(i+1 < len(create) and create[i+1]['site'] == NEW and create[i+1]['group'] == key, 'Unmatched reuse')
        if e['site'] == NEW:
            check(key not in seen, 'Unverified post-color reuse')
            check((key in live) == (i > 0 and create[i-1]['site'] == REUSE), 'Missing reuse or unknown previous generation')
            counts[key] += 1
            live[key] = dict(group=key, generation=counts[key], source=e['source'], kind=e['kind'],
                             initial_mask=next(masks), created_after=len(colored))
        if e['site'] == COLOR:
            check(key in live and key not in seen, 'Ambiguous coloring generation')
            seen.add(key)
            colored.append(live[key])
    return colored


def analyze(pairs):
    points = PAIRS | DETAIL if set(pairs) != set(PAIRS) else PAIRS
    check(set(points) == set(pairs), 'Incomplete observation axes')
    streams = {axis: check_pair(pairs[axis], axis) for axis in points}
    keys = [(f['handle'], f['name']) for f in streams['color']]
    check(len({h for h, _ in keys}) == len(keys) == len({n for _, n in keys}), 'Ambiguous function pass')
    check(all([(f['handle'], f['name']) for f in group] == keys for group in streams.values()), 'Function order changed')
    results = []
    for index, (handle, name) in enumerate(keys):
        axes = {axis: records[index]['events'] for axis, records in streams.items()}
        color = [s for s in axes['color'] if s['site'] == COLOR]
        for axis, events in axes.items():
            check(all(s['site'] in (*points[axis], COLOR) for s in events), 'Unexpected stop')
            check([s for s in events if s['site'] == COLOR] == color, 'Inconsistent shared coloring sequence')
        additional = {k: [r for r in v if r['site'] != COLOR] for k, v in axes.items() if k in DETAIL}
        for axis, sites in [('color', (REWRITE,)), ('scratch', (ROTATE, BIND))]:
            last = max((i for i, event in enumerate(axes[axis]) if event['site'] == COLOR), default=-1)
            check(not any(e['site'] in sites for e in axes[axis][:last+1]), 'Early rewrite or scratch event')
        history = generations(axes) if additional else []
        outcomes = []
        counts = Counter()
        for i, decision in enumerate(color):
            group = decision['group']
            counts[group] += 1
            model = choose(decision)
            outcomes.append(dict(index=i, group=group, occurrence=counts[group], **model,
                                 observed=decision['chosen'], agrees=None if not model['predicted'] else model['predicted'] == decision['chosen']))
        for result, source in zip(outcomes, history):
            result.update(creation=source)
        groups = {r['group']: r for r in outcomes if counts[r['group']] == 1}
        removed = []
        rewrites = []
        current = None
        index_in_pass = 0
        for event in axes['color']:
            if event['site'] == COLOR:
                current = index_in_pass
                index_in_pass += 1
            elif event['site'] == REMOVE:
                check(current is not None and color[current]['chosen'] == event['removed'], 'Unpaired register exclusion')
                removed.append(dict(after=current, **event))
            else:
                g = groups.get(event['group'])
                rewrites.append(dict(event, decision=g['index'] if g else None,
                                     agrees=event['assigned'] == g['observed'] if g else None))
        bindings = []
        pending = None
        for event in axes['scratch']:
            if event['site'] == ROTATE:
                if pending is not None:
                    bindings.append(dict(request=pending, reason='no paired binding'))
                pending = event
            elif event['site'] == BIND:
                if not pending or pending['pseudo'] != event['pseudo']:
                    bindings.append(dict(store=event, reason='outside measured ring or unpaired'))
                    continue
                choices = rotating(pending)
                if event['caller'] != 0x33340 and choices:
                    bindings.append(dict(request=pending, store=event, reason='store outside observed rotation path'))
                    pending = None
                    continue
                bindings.append(dict(request=pending, store=event, choices=choices, agrees=event['assigned'] == choices[0] if choices else None,
                                     reason='volatile candidates' if choices else 'no eligible volatile register'))
                pending = None
        if pending:
            bindings.append(dict(request=pending, reason='no paired binding'))
        mismatch = next((i for i, r in enumerate(outcomes) if r['agrees'] is False), None)
        results.append(dict(name=name, handle=handle, ranges=additional, choices=outcomes, first_mismatch=mismatch, exclusions=removed, rewrites=rewrites,
                            scratch=bindings, priority_events=[r for r in axes['priority'] if r['site'] != COLOR]))
    return results


def run(options, root):
    start = time.monotonic()
    report = child(root, 'registers.json')
    attempt = child(root, 'attempt.json')
    check(not report.exists() and not attempt.exists(), 'Choose a fresh register worker')
    publish(attempt, dict(status='started'))
    try:
        unit = Unit(options.game, options.module, None, root)
        data = options.probe.read_bytes()
        check(0 < len(data) <= 65536, 'Small standalone probe required')
        child(root, 'probe.cpp').write_bytes(data)
        configure_probe(unit)
        before = invoke(unit, child(root, 'before'))
        obj = child(root, 'before/unit.obj')
        expected = control(obj)
        axes = PAIRS | DETAIL if options.ranges else PAIRS
        pairs = {axis: [observe(unit, child(root, axis+str(i)), expected, axis) for i in range(2)] for axis in axes}
        functions = analyze(pairs)
        after = invoke(unit, child(root, 'after'))
        check(control(child(root, 'after/unit.obj')) == expected, 'Closing ordinary compile changed')
        unit.verify()
        check(data == options.probe.read_bytes(), 'Source changed')
        definitions, storage = inventory(obj, expected[2])
        check(all(r['name'] in definitions for r in functions), 'Missing emitted function')
        result = dict(schema='vc6-registers.v1', unit=unit.metadata(), before=before, after=after, normalized=expected[0], definitions=definitions,
                      storage=storage, functions=functions, seconds=round(time.monotonic()-start, 3),
                      receipts={k: [sha(root/(k+str(i))/'allocation.json') for i in range(2)] for k in axes},
                      implementation={k: sha(Path(__file__).with_name(k)) for k in ('vc6_registers.py', 'vc6_alloc_trace.py')},
                      scope='Compiler groups and rewrite sites only. Local temporary bindings and emitted machine instructions are distinct.')
        publish(report, result)
    except BaseException as exc:
        publish(attempt, dict(status='failed', reason=str(exc), seconds=round(time.monotonic()-start, 3)))
        raise
    for f in functions:
        print(f['name'], len(f['choices']), 'colors,', len(f['rewrites']), 'rewrites,', len(f['scratch']), 'local records, first mismatch', f['first_mismatch'])
    print('Private ordinary controls and passive observations.', report)


def main(argv):
    parser = argparse.ArgumentParser(prog='ws registers', description=__doc__)
    parser.add_argument('game')
    parser.add_argument('module')
    parser.add_argument('--probe', required=True, type=Path)
    parser.add_argument('--worker', required=True)
    parser.add_argument('--ranges', action='store_true', help='include group creation, reuse and substitution passes')
    opts = parser.parse_args(argv)
    try:
        with worker(opts, 'registers') as root:
            run(opts, root)
    except (ValueError, KeyError, TypeError, OSError, struct.error) as error:
        parser.error(str(error))
