"""Bounded diagnostic retention of one measured expansion, on private replay only."""
from pathlib import Path

from vc6_capture import STREAMS, inventory, obj_identity, pdb_identity
from vc6_inline import collect, combine, gate
from vc6_inverse import Tree
from vc6_lab import check, check_pins, child, control, publish, sha


def at_site(retain, roots, handle, prior, current, audit, terminals):
    trace, index, _ = retain
    check(roots == [(trace['root'], trace['cost'])] and handle == trace['root_handle'], 'Root changed before intervention')
    i = len(prior)
    check(i <= index, 'Missed intervention')
    reference = trace['sites'][i]
    derived = {'parent', 'decision', 'occurrence', 'after_charge', 'after_children'}
    check(current == {k: v for k, v in reference.items() if k not in derived}, f'Candidate drift at {i}')
    if i != index:
        return False
    # Active ancestors have a charge but no return yet. Audit sees neither and checks each completed terminal.
    parents = set()
    j = reference['parent']
    while j is not None:
        parents.add(j)
        j = trace['sites'][j]['parent']
    for j, earlier in enumerate(prior):
        for key in ('after_charge', 'after_children'):
            expected = not audit and key in trace['sites'][j] and (key != 'after_children' or j not in parents)
            check((key in earlier) == expected and (not expected or earlier[key] == trace['sites'][j][key]), 'Prefix expansion drift')
    if audit:
        n = len(prior)-len(parents)
        check(len(terminals) == n and terminals == trace['terminals'][:n], 'Different terminal prefix')
    check(reference['decision'] == 'expanded' and gate(current) is None and not current['context_path']
          and not current['flags'] & 0x2000 and current['depth'] > 0, 'Unverified or unsupported expansion')
    return True


def observe(unit, directory, streams, query, audit, retain):
    check_pins(Path(unit.profile['sdk'])/'VC98/Bin')
    capture = child(unit.root, 'capture')
    check(inventory(capture) == streams, 'Stale replay capture')
    unit.reset_outputs()
    directory.mkdir()
    prefix = next((unit.temp/f'z{i:05d}' for i in range(1000) if not any(unit.temp.glob(f'z{i:05d}*'))), None)
    check(prefix, 'No private replay prefix available')
    copies = []
    for name in STREAMS:
        path = Path(str(prefix)+name)
        with path.open('xb') as f:
            f.write(child(capture, name).read_bytes())
        check(sha(path) == streams[name], 'Replay copy differs')
        copies.append(path)
    args = unit.args[:-1]+['/d2il'+str(prefix), unit.args[-1]]
    data = collect(unit.game, unit.directory, unit.env, args, query, directory/'trace.log', audit, retain=retain)
    obj = directory/'trace.obj'
    unit.target.replace(obj)
    unit.pdb.replace(directory/'trace.pdb')
    check(obj_identity(obj.read_bytes()) == pdb_identity((capture/'compiler.pdb').read_bytes()), 'Wrong replay type server')
    check(inventory(capture) == streams, 'Capture changed')
    for path in copies:
        path.unlink(missing_ok=True)
    identity = dict(object=sha(obj), pdb=sha(directory/'trace.pdb'), args=args, selector_matches=1, intervention_count=int(not retain[2]))
    publish(directory/'raw.json', dict(trace=data, **identity))
    return data, identity, control(obj)

def selections(result):
    from vc6_diagnose import fingerprint
    unit, trace = result['unit'], result['inline']
    streams = result['runs']['capture']['streams']
    inputs = []
    for path, digest in unit['inputs'].items():
        key = Path(path)
        if unit['args'][-1] == 'probe.cpp' and key.name == 'probe.cpp' and key.parent.name == 'tuples':
            path = 'probe.cpp'
        inputs.append((path, digest))
    profile = fingerprint([unit['game'], unit['module_id'], unit['args'], unit['pins'], unit['preflight']['fingerprint'],
                           sorted(inputs), [streams[k] for k in ('in', 'gl', 'ex', 'sy')], trace['root_handle'], trace['cost']])
    requests = []
    paths = []
    chains = []
    for i, (site, place) in enumerate(zip(trace['sites'], result['association']['placements'], strict=True)):
        parent = site['parent']
        path = [] if parent is None else paths[parent]
        chain = [] if parent is None else chains[parent]
        check(type(site['occurrence']) is int and site['occurrence'] > 0, 'Invalid occurrence')
        paths.append(path+[[site['name'], site['occurrence']]])
        chains.append(chain+[None if not place else [site['handle'], place['owner'], place['ordinal'], place['call']['call']]])
        if (not place or not place['call']['source'] or site['decision'] != 'expanded'
                or site['context_path'] or site['flags'] & 0x2000):
            requests.append(None)
            continue
        requests.append(dict(root=trace['root'], baseline=result['normalized'], index=i, path=paths[-1],
                             site=fingerprint([profile, chains[-1], site])))
    return requests


def validate_request(request, choices):
    from vc6_diagnose import fingerprint
    index = request['index']
    check(type(index) is int and 0 <= index < len(choices) and choices[index]
          and fingerprint(choices[index]) == fingerprint(request), 'Stale or unsupported candidate selection')
    return index


def experiment(unit, result, request, expected):
    trace = result['inline']
    Tree(trace)
    index = validate_request(request, selections(result))
    check(request['baseline'] == expected[0], 'Wrong ordinary baseline')
    placement = result['association']['placements'][index]
    check(placement and placement['decision'] == 'expanded' and placement['call']['source'], 'Need an assigned expanded site')
    streams = result['runs']['capture']['streams']
    check(inventory(child(unit.root, 'capture')) == streams, 'Stale analysis input')
    runs = {}
    changed = None
    for label in ('inert', 'retain', 'repeat-retain'):
        trials = []
        intervention = (trace, index, label == 'inert')
        for audit in (False, True):
            folder = child(unit.root, label+('-audit' if audit else '-events'))
            data, receipt, output = observe(unit, folder, streams, result['query'], audit, intervention)
            if label == 'inert':
                check(output == expected, 'Inert replay differs from ordinary')
            else:
                if changed is None:
                    changed = output
                check(changed == output, 'Repeated forced replay differs')
            trials.append(data)
            runs[folder.name] = receipt
        primary, secondary = trials
        combine(primary, secondary)
        if label == 'inert':
            check(all(trace[k] == v for k, v in primary.items()), 'Inert replay changed compiler decisions')
        else:
            check(primary['sites'][:index] == trace['sites'][:index] or prefix_matches(trace, primary, index),
                  'Forced replay changed earlier decisions')
            check(primary['sites'][index]['decision'] == 'depth' and 'natural_limit' in primary['sites'][index],
                  'Missing terminal refusal')
            if label == 'retain':
                first = primary
            else:
                check(primary == first, 'Repeated forced decision or downstream effects differ')
    return dict(kind='forced retention on replay', request=request, placement=placement, controls=runs,
                forced=first, normalized=changed[0], same_as_ordinary=changed == expected,
                scope='One depth-limit override per changed replay. No source reachability or historical inference.')


def prefix_matches(before, after, index):
    # Ancestors can have different downstream spend after the intervention.
    active = set()
    j = before['sites'][index]['parent']
    while j is not None:
        active.add(j)
        j = before['sites'][j]['parent']
    def strip(t):
        return [{k: v for k, v in s.items() if k != 'after_children' or i not in active}
                for i, s in enumerate(t['sites'][:index])]
    return strip(before) == strip(after)
