"""Bounded front-end-only forecasts from measured VC6 standalone phase controls."""
import argparse
import hashlib
from types import SimpleNamespace
import json
from pathlib import Path
import time

from vc6_capture import configure_probe, inventory, invoke, obj_identity, pdb_identity, validate_invocation
from vc6_lab import Unit, check, child, control, publish, sha, worker
from vc6_pairs import private
from vc6_tuples import tables, split, inspect_body, symbol_bytes, read_function
import vc6_variants as variants
import ws_paths


def load_samples(directory, unit):
    report = child(directory, 'variants.json')
    encoded = report.read_bytes()
    result = json.loads(encoded)
    digest = hashlib.sha256(encoded).hexdigest()
    check(result['schema'] == 'vc6-variants.v1' and result['axis'] == 'phase' and result['complete'], 'Expected complete phase controls')
    rows = result['cases']
    check([x['state'] for x in rows] == ['first', 'later', 'disabled', 'repeat'], 'Incomplete phase matrix')
    check(rows[0]['normalized'] == rows[-1]['normalized'], 'No stable reference')
    signatures = []
    for row in rows:
        folder = child(directory, row['state'])
        original = json.loads(child(folder, 'case.json').read_bytes())
        check(original == {k: v for k, v in row.items() if k not in ('handles', 'changed')}, 'Changed sample receipt')
        profile = row['profile']
        driver = SimpleNamespace(profile=profile['preflight'], temp=Path(profile['temp']), args=profile['args'])
        for label, mode in [('before', None), ('capture', '/d1il'), ('feed', '/d2il'), ('after', None)]:
            validate_invocation(row['runs'][label], driver, mode)
        check(obj_identity(child(folder, 'feed/unit.obj').read_bytes()) ==
              pdb_identity(child(folder, 'capture/compiler.pdb').read_bytes()), 'Training type server mismatch')
        order = row['events']
        check(order and len({x['handle'] for x in order}) == len(order)
              and all(x['entry'] == int(i > 0) and x['exit'] == 1 and x['name'] in row['functions'] for i, x in enumerate(order)),
              'Unsupported training phase history')
        check(all(profile[k] == unit.metadata()[k] for k in ('game', 'module_id', 'source', 'args', 'pins', 'preflight')), 'Incompatible profile')
        check(sha(child(folder, 'probe.cpp')) == row['source'] and list(profile['inputs'].values()) == [row['source']],
              'Expected a self-contained training source')
        expected = control(child(folder, 'before/unit.obj'))
        check(inventory(child(folder, 'capture')) == row['runs']['capture']['streams'], 'Training streams changed')
        check(expected[0] == row['normalized'] and sha(child(folder, 'trace.obj')) == row['trace_object']
              and control(child(folder, 'trace.obj')) == expected, 'Changed calibration')
        for label in ('before', 'after', 'feed'):
            obj = child(folder, label+'/unit.obj')
            check(sha(obj) == row['runs'][label]['object'] and sha(child(folder, label+'/compiler.pdb')) == row['runs'][label]['pdb']
                  and control(obj) == expected, 'Stale training unit')
        bodies, storage = variants.inventory(child(folder, 'before/unit.obj'), expected[2])
        check(json.loads(json.dumps(bodies)) == row['functions'] and storage == row['noncode'], 'Training outcomes changed')
        signatures.append(dict(state=row['state'], functions=bodies, order=row['events'], normalized=expected[0], noncode=storage))
    check(sha(report) == digest, 'Training changed while reading')
    return signatures, digest


def bodies(folder, formats):
    ex, gl = (child(folder, name).read_bytes() for name in ('ex', 'gl'))
    bounds = int.from_bytes(gl[7:11], 'little')
    result = {}
    prelude = []
    for ops in split(ex, formats, prelude, bounds):
        body = inspect_body(ops, None, {}, False)
        handle = body['handle']
        prefix = b'\x0e'+symbol_bytes(handle)+b'\0'
        check(gl.count(prefix) == 1, 'Expected exactly one observed definition per probe body')
        record, _, _ = read_function(gl, gl.index(prefix))
        inspect_body(ops, record, {}, False)
        check(handle not in result, 'Duplicate probe handle')
        result[handle] = dict(name=record['name'], ops=ops)
    return result, prelude


def compatible(before, candidate):
    """Match one measured context. Allow only numeric literal changes in an otherwise identical tuple sequence."""
    a, first = before
    b, second = candidate
    if first != second or list(a) != list(b):
        return None
    changed = set()
    for handle, ref in a.items():
        other = b[handle]
        if ref['name'] != other['name'] or len(ref['ops']) != len(other['ops']):
            return None
        for x, y in zip(ref['ops'], other['ops']):
            if x == y:
                continue
            if (x[:4] != y[:4] or x[3] is not None or x[2] != 0x33 or len(x[4]) != 1
                    or x[4][0][0] != y[4][0][0] or x[4][0][0] & 15 not in (1, 2)):
                return None
            changed.add(handle)
    affected = set(changed)
    while True:
        old = len(affected)
        for h, row in b.items():
            if any(op == 0x26 and args[0] in affected for _, _, op, sub, args in row['ops']):
                affected.add(h)
        if old == len(affected):
            return dict(changed=sorted(changed), affected=sorted(affected))


def predict(samples, hits):
    baseline = samples[0]['functions']
    possible = set(baseline)
    for sample, _ in hits:
        possible.update(sample['functions'])
    labels = {}
    for name in sorted(possible):
        values = set()
        for sample, unknown in hits:
            if name in unknown:
                values.add(None)
            else:
                values.add(sample['functions'].get(name, {}).get('code', 'absent'))
        code = next(iter(values)) if len(values) == 1 else None
        reference = baseline.get(name, {}).get('code', 'absent')
        labels[name] = dict(expected=code, baseline=reference,
                            effect='unknown' if not code else 'stable' if reference == code else 'changed')
    return labels


def assess(predictions, actual):
    total = dict(true_positive=[], true_negative=[], false_positive=[], false_negative=[], unsupported=[], wrong_output=[])
    for name in sorted(set(predictions) | set(actual)):
        p = predictions.get(name)
        if not p or not p['expected']:
            total['unsupported'].append(name)
            continue
        result = actual.get(name, {}).get('code', 'absent')
        sign = 'positive' if p['effect'] == 'changed' else 'negative'
        same = (result != p['baseline']) == (sign == 'positive')
        total[('true_' if same else 'false_')+sign].append(name)
        if result != p['expected']:
            total['wrong_output'].append(name)
    return total

def forecast(directory, samples, candidate, formats):
    parsed = bodies(candidate, formats)
    matches = []
    hits = []
    for row in samples:
        folder = child(directory, row['state']+'/capture')
        if any(sha(folder/s) != sha(candidate/s) for s in ('gl', 'in', 'sy')):
            continue
        diff = compatible(bodies(folder, formats), parsed)
        if diff is None:
            continue
        unknown = []
        for handle in diff['affected']:
            label = parsed[0][handle]['name']
            names = [name for name in row['functions'] if name == label or name == '@'+label]
            check(len(names) <= 1, 'Ambiguous phase identity')
            unknown.extend(names)
            if not names:
                # A non-emitted helper might have callers not captured by a direct operand.
                unknown.extend(row['functions'])
        matches.append(dict(state=row['state'], unknown=sorted(set(unknown)), **diff))
        hits.append((row, unknown))
    return dict(matches=matches, functions=predict(samples, hits),
                scope='One observed prefix per match. Literal edits to self-contained probes only. Unmeasured state effects remain possible.')


def experiment(options, root, training):
    started = time.monotonic()
    report = child(root, 'assessment.json')
    frozen = child(root, 'prediction.json')
    attempt = child(root, 'attempt.json')
    check(not any(p.exists() for p in (report, frozen, attempt)), 'Need a fresh forecast worker')
    publish(attempt, dict(status='started'))
    try:
        unit = Unit(options.game, options.module, None, root)
        data = options.probe.read_bytes()
        check(0 < len(data) <= 65536, 'Expected a standalone source up to 64 KiB')
        child(root, 'probe.cpp').write_bytes(data)
        configure_probe(unit)
        check(len(unit.inputs) == 1, 'Only self-contained probes supported')
        learned, digest = load_samples(training, unit)
        capture = child(root, 'candidate')
        front = invoke(unit, capture, capture=True)
        check(not unit.target.exists(), 'Back-end output before forecast')
        fmt = tables(Path(unit.profile['sdk'])/'VC98/Bin/C1XX.DLL')
        proposal = forecast(training, learned, capture, fmt)
        proposal.update(schema='vc6-prediction.v1', training=digest, origin=str(training), unit=unit.metadata(),
                        source=sha(options.probe), capture=front, implementation=sha(Path(__file__)))
        publish(frozen, proposal)
        seal = sha(frozen)
        print('Frozen before first back end', seal, flush=True)
        runs = {}
        for label in ('before', 'feed', 'after'):
            if label == 'feed':
                runs[label] = invoke(unit, child(root, label), source=capture, hashes=front['streams'])
            else:
                runs[label] = invoke(unit, child(root, label))
        obj = child(root, 'before/unit.obj')
        expected = control(obj)
        check(expected == control(root/'after/unit.obj') == control(root/'feed/unit.obj'), 'Control mismatch')
        check(obj_identity((root/'feed/unit.obj').read_bytes()) == pdb_identity((capture/'compiler.pdb').read_bytes()),
              'Wrong replay type server')
        functions, storage = variants.inventory(obj, expected[2])
        scores = assess(proposal['functions'], functions)
        unit.verify()
        check(inventory(capture) == front['streams'] and sha(frozen) == seal and options.probe.read_bytes() == data,
              'Input or forecast changed')
        check(load_samples(training, unit)[1] == digest, 'Training changed')
        result = dict(schema='vc6-assessment.v1', forecast=seal, runs=runs, normalized=expected[0], observed=functions, assessment=scores,
                      noncode=storage, noncode_changed=storage != learned[0]['noncode'], seconds=round(time.monotonic()-started, 3))
        publish(report, result)
    except BaseException as exc:
        publish(attempt, dict(status='failed', reason=str(exc), seconds=round(time.monotonic()-started, 3)))
        raise
    print('Sampled contexts', [m['state'] for m in proposal['matches']])
    print('Conditional per-function forecasts', scores, report)


def main(argv):
    parser = argparse.ArgumentParser(prog='ws forecast', description=__doc__)
    parser.add_argument('game')
    parser.add_argument('module')
    parser.add_argument('--probe', required=True, type=Path)
    parser.add_argument('--training', required=True, help='completed variants --axis phase worker')
    parser.add_argument('--worker', required=True)
    options = parser.parse_args(argv)
    options.source = None
    try:
        parent = ws_paths.LOCAL/'workers'/options.game
        private(ws_paths.LOCAL/'workers', parent/options.worker/'forecast')
        expected = private(ws_paths.LOCAL/'workers', parent/options.training/'variants-phase')
        prior = argparse.Namespace(game=options.game, worker=options.training)
        with worker(prior, 'variants-phase') as training, worker(options, 'forecast') as root:
            check(training == expected, 'Unexpected training directory')
            experiment(options, root, training)
    except (ValueError, KeyError, TypeError, IndexError, OSError) as exc:
        parser.error(str(exc))
