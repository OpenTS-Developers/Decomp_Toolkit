"""Evaluate a bounded, explicit grid against observed VC6 occurrences."""
import argparse
import json
from pathlib import Path
import time

from vc6_capture import inventory
from vc6_inverse import Tree, search
from vc6_lab import check, check_pins, child, control, PINS, publish, sha, worker
from vc6_pairs import private
import ws_paths


def recheck_calls(record, directory):
    """Bind the saved site order to raw traces. Re-decode the call table when its producer changed."""
    from vc6_inline import combine
    from vc6_tuples import analyze, tables

    def load(name):
        return json.loads(child(directory, name).read_bytes())

    raw = load('events.json')
    combine(raw, load('audit.json'))
    trace = record['inline']
    check(all(trace[k] == v for k, v in raw.items()), 'Raw site evidence changed')
    check(sha(child(directory, 'observed.json')) == record['observation'], 'GL observations changed')
    current = {name: sha(Path(__file__).with_name(name)) for name in
               ('vc6_frontend.py', 'vc6_tuples.py', 'vc6_inline.py', 'vc6_callmap.py', 'vc6_unit_sites.py')}
    if any(record['implementation'].get(k) != v for k, v in current.items()):
        profile = record['unit']
        fmt = tables(Path(profile['preflight']['sdk'])/'VC98/Bin/C1XX.DLL')
        directory_gl = child(directory, 'capture')
        rebuilt = analyze(child(directory_gl, 'ex').read_bytes(), child(directory_gl, 'gl').read_bytes(),
                          child(directory_gl, 'sy').stat().st_size, fmt, load('observed.json'), profile, record['query'])
        check(json.loads(json.dumps(rebuilt)) == {k: record.get(k) for k in rebuilt}, 'Producer change affects tuple evidence, recapture')


def check_association(record, *, partial=False):
    from vc6_callmap import associate
    linked = associate(record, record['inline'])
    check((partial or linked['aligned'] == linked['total']) and linked['placements'] == record['association']['placements'],
          'Incomplete or inconsistent candidate associations')


def read_tree(case, *, forward=False, partial=False):
    check(set(case)-{'diagnosis'} == {'game', 'worker', 'digest', 'root', 'targets'}, 'Unexpected trace fields')
    name, game = case['worker'], case['game']
    check(name and Path(name).name == name and ':' not in name and game in ('ra2', 'yr', 'tibsun'), 'Invalid source worker')
    directory = private(ws_paths.LOCAL/'workers', ws_paths.LOCAL/'workers'/game/name/'tuples')
    path = child(directory, 'tuples.json')
    check(sha(path) == case['digest'], 'Changed tuple evidence')
    record = json.loads(path.read_bytes())
    unit = record['unit']
    check(record['schema'] == 'vc6-tuples.v1' and unit['game'] == game and unit['pins'] == PINS, 'Unexpected tuple profile')
    check_pins(Path(unit['preflight']['sdk'])/'VC98/Bin')
    check(unit['inputs'] and all(sha(Path(k)) == v for k, v in unit['inputs'].items()), 'Stale compiler inputs')
    trace = record['inline']
    check(trace['root'] == case['root'], 'Wrong trace root')
    # Only callfit can inventory a partial receipt. Inference requires every path.
    check_association(record, partial=partial)
    expected = control(child(directory, 'before/unit.obj'))
    check(expected[0] == record['normalized'], 'Wrong normalized object')
    for label in ('capture', 'repeat'):
        check(inventory(child(directory, label)) == record['runs'][label]['streams'], 'Changed capture')
    controls = ['before', 'after', 'capture-feed', 'repeat-feed']
    if unit['args'][-1] != 'probe.cpp':
        controls.append('nmake')
    for label in controls:
        obj = child(directory, label+'/unit.obj')
        run = record['runs'][label]
        check(sha(obj) == run['object'] and sha(child(directory, label+'/compiler.pdb')) == run['pdb']
              and control(obj) == expected, 'Changed control or PDB')
    for label, digest, pdb in [('observed', record['observed_object'], record.get('observed_pdb')),
                               ('events', trace['object'], trace.get('pdb')), ('audit', trace['audit_object'], trace.get('audit_pdb'))]:
        obj = child(directory, label+'.obj')
        check(sha(obj) == digest and control(obj) == expected, 'Changed observation')
        if pdb:
            check(sha(child(directory, label+'.pdb')) == pdb, 'Changed observation PDB')
    check(sha(path) == case['digest'], 'Tuple receipt changed during verification')
    if forward:
        recheck_calls(record, directory)
    tree = Tree(trace)
    tree.transfers = None
    if 'diagnosis' in case:
        from vc6_targets import join
        tree.transfers = join(case, record, directory)
    return tree, case['targets']


def run(spec, root, *, matrix=None, digest=None):
    report = child(root, 'inference.json')
    attempt = child(root, 'attempt.json')
    check(not report.exists() and not attempt.exists(), 'Choose a fresh inference worker')
    start = time.monotonic()
    publish(attempt, dict(status='started', spec=spec))
    try:
        cases = spec['cases']
        forward = spec['schema'] == 'vc6-predict.v1'
        inputs = [read_tree(c, forward=forward) for c in cases]
        if forward:
            from vc6_predict import predict
            result = predict(inputs, spec['axes'])
        else:
            result = search(inputs, spec['axes'])
        result['transfers'] = [t.transfers for t, _ in inputs]
        for c, transfers in zip(cases, result['transfers']):
            check(read_tree(c, forward=forward)[0].transfers == transfers, 'Transfer evidence changed')
        result.update(schema='vc6-prediction-grid.v1' if forward else 'vc6-inference.v1', spec=spec, seconds=round(time.monotonic()-start, 3),
                      implementation={n: sha(Path(__file__).with_name(n)) for n in ('vc6_infer.py', 'vc6_inverse.py', 'vc6_inline.py',
                                                                                     'vc6_targets.py', 'vc6_callmap.py', 'vc6_sites.py')})
        if forward:
            for name in ('vc6_predict.py', 'vc6_frontend.py', 'vc6_tuples.py', 'vc6_capture.py'):
                result['implementation'][name] = sha(Path(__file__).with_name(name))
        if matrix is not None:
            check(sha(matrix) == digest, 'Matrix changed during run')
            result['matrix'] = digest
        publish(report, result)
    except BaseException as exc:
        publish(attempt, dict(status='failed', reason=str(exc), spec=spec, seconds=round(time.monotonic()-start, 3)))
        raise
    print(result['verdict'], result['counts'], 'visits', result['visits'])
    for group in result.get('summaries', []):
        for row in group:
            print(row['target'], row['decision'], 'slack', row['slack'])
    for c, group in enumerate(result.get('summaries', [])):
        cases = [v['cases'][c] for v in result['trials']]
        change = next((v['first_change'] for v in cases if v['first_change']), None)
        stop = next((v['stop'] for v in cases if v['stop']), None)
        print('Case', c, 'first change in grid order', change, 'first stop in grid order', stop)
        print('Changed old indices across grid', sorted({i for v in cases for i in v['changes']}))
    print('Conditional on these occurrences, gates and candidate lists.', report)


def main(argv):
    parser = argparse.ArgumentParser(prog='ws infer', description=__doc__)
    parser.add_argument('matrix', type=Path)
    parser.add_argument('--worker', required=True)
    parser.add_argument('--predict', action='store_true', help='predict without an expected answer from a vc6-predict.v1 matrix')
    args = parser.parse_args(argv)
    try:
        digest = sha(args.matrix)
        spec = json.loads(args.matrix.read_bytes())
        expected = 'vc6-predict.v1' if args.predict else 'vc6-infer.v1'
        check(set(spec) == {'schema', 'axes', 'cases'} and spec['schema'] == expected
              and 1 <= len(spec['cases']) <= 8, 'Expected one to eight traces')
        args.game = spec['cases'][0]['game']
        private(ws_paths.LOCAL/'workers', ws_paths.LOCAL/'workers'/args.game/args.worker/'infer')
        with worker(args, 'infer') as root:
            run(spec, root, matrix=args.matrix, digest=digest)
    except (ValueError, KeyError, TypeError, OSError, IndexError) as exc:
        parser.error(str(exc))
