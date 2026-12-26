"""Run an explicit matrix of isolated VC6 ordinary source pairs. Never select an implicit sibling."""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import struct
import time
import tomllib

import vc6_diagnose as diagnosis
from vc6_lab import check, child, control, publish, sha, worker
from vc6_sites import coff_body
import ws_paths


def private(root, value):
    """Reject alternate roots, traversal and junctions before using a private path."""
    path = Path(value)
    check(path.is_absolute() and '..' not in path.parts and path.is_relative_to(root) and path != root, 'Expected a private path')
    return child(root, path.relative_to(root))


def source_inputs(record):
    source = Path(record['unit']['source'])
    allowed = [source.resolve(), Path(record['unit']['preflight']['sdk']).resolve(), (ws_paths.ROOT/'libs/vqalib/code').resolve()]
    facts = {}
    for raw, digest in record['unit']['inputs'].items():
        path = Path(raw)
        check(any(path.resolve().is_relative_to(base) for base in allowed), f'Foreign compiler input {path}')
        key = path.relative_to(source).as_posix() if path.is_relative_to(source) else str(path)
        check(key not in facts, 'Ambiguous compiler input')
        check(path.is_file() and sha(path) == digest, f'Changed compiler input {path}')
        facts[key] = digest
    check(any(not Path(key).is_absolute() for key in facts), 'No private game inputs')
    return facts


def verify_changes(before, after, declared):
    diff = {k: [before.get(k), after.get(k)] for k in sorted(before.keys() | after.keys()) if before.get(k) != after.get(k)}
    check(diff == declared, f'Unpredicted dependency delta: {list(diff)}')
    return diff


def protected_body(data, row):
    """Report a bounded definition. Preserve label, field kind and signed addend even for identical instruction bytes."""
    check(row['kind'] == 'code' and row['name'] == row.get('base_name') and row.get('extent_confirmed')
          and row.get('analysis_complete') and not row.get('diagnostics') and not row.get('mapping_causes')
          and row.get('pairing_rule') == 'exact linkage name', 'Uncertain protected definition')
    body, refs, info = coff_body(data, row['name'], row['base_bytes'], None, bindings=True)
    check(info['auxiliary_size'] == len(body), 'Unconfirmed protected COFF extent')
    flags = struct.unpack_from('<I', data, 56+40*(info['section']-1))[0]
    shape = [(x, ref['kind'], ref['name'], ref['addend'], ref['binding']) for x, ref in sorted(refs.items())]
    return dict(name=row['name'], size=len(body), flags=flags, storage=info['storage'], bytes=diagnosis.fingerprint(body.hex()), fields=shape,
                placements=[(x, ref['location']) for x, ref in sorted(refs.items())])


def inspect(root, record, case):
    obj = child(root, 'ordinary/unit.obj')
    scores = child(root, 'scores.json')
    check(sha(obj) == record['ordinary']['object'] and sha(scores) == record['runs'][0]['report'], 'Stale pair artifacts')
    data = obj.read_bytes()
    report = json.loads(scores.read_bytes())
    module = ws_paths.project_module(record['unit']['module'], case['game'])
    diagnosis.validate_unit(report, module, record['snapshot'], sha(obj))
    actual = diagnosis.select_row(report['symbols'], case['name'])
    check(actual == record['row'] and actual['name'] == case['name'] and actual['target_va'] == case['va'], 'Wrong site identity')
    check(record['unit']['preflight']['fingerprint'] == case['profile'] and record['snapshot']['project'] == case['project'],
          'Unexpected profile or project')
    guards = {}
    for name in case['protected']:
        row = diagnosis.select_row(report['symbols'], name)
        check(row['name'] == name, 'Protected name needs full linkage')
        guards[name] = protected_body(data, row)
    normalized, extents, sections = control(obj)
    check(normalized == record['normalized_sha256'], 'Different normalized object')
    noncode = diagnosis.fingerprint([s for s in sections if not s[2] & 0x20])
    return dict(inputs=source_inputs(record), protected=guards, storage=noncode, normalized=normalized,
                shape=diagnosis.fingerprint([extents, sections]), issues=record['issues'], state=actual['state'],
                path=str(root), evidence=sha(root/'evidence.json')), report['symbols']


def verify_source(source, game):
    spec = ws_paths.game(game)
    private(ws_paths.LOCAL/'scratch', source)
    check(source.is_dir() and source.name == 'code', 'Expected a private code directory')
    for sibling in ('project', 'build.vc6.toml'):
        path = child(source.parent, sibling)
        check(path.exists(), 'Private checkout lacks '+sibling)
    description = tomllib.loads((source.parent/'build.vc6.toml').read_text(encoding='utf-8'))
    profile = tomllib.loads((spec['source'].parent/'build.vc6.toml').read_text(encoding='utf-8'))
    for key in ('game', 'assembly'):
        check(isinstance(description[key], list) and set(description[key]) <= set(profile[key]), 'Unexpected source list')
        profile[key] = description[key]
    check(profile == description, 'Unexpected private build flags')
    for entry in source.rglob('*'):
        check(not entry.is_symlink() and not entry.is_junction(), 'Linked path in private source tree')


def pair(case, root):
    check(type(case['occurrence']) is int and case['occurrence'] > 0 and case['path'] and case['prediction'], 'Missing case forecast')
    check(Path(case['baseline']).resolve() != Path(case['trial']).resolve() and isinstance(case['protected'], list),
          'Expected two explicit private sources and guards')
    results = {}
    records = {}
    rows = {}
    signatures = []
    for side in ('baseline', 'trial'):
        source = Path(case[side])
        verify_source(source, case['game'])
        options = argparse.Namespace(game=case['game'], module=case['module'], function=case['name'], source=source,
                                     trial=None, against=None)
        location = child(root, side)
        location.mkdir()
        record = diagnosis.diagnose(options, location)
        records[side] = record
        results[side], rows[side] = inspect(location, record, case)
        snap = dict(record['snapshot'])
        del snap['description']
        signatures.append([snap, record['unit']['args'], record['coverage']['project_digest'], record['coverage']['settings']])
    check(signatures[0] == signatures[1], 'Comparison inputs differ')
    a, b = results['baseline'], results['trial']
    for side, record in records.items():
        check(source_inputs(record) == results[side]['inputs'], 'Source changed during pair')
    changes = verify_changes(a['inputs'], b['inputs'], case['changes'])
    check(diagnosis.fingerprint(a['inputs']) == case['baseline_inputs'], 'Baseline inputs differ from the frozen case')
    delta = diagnosis.delta(rows['baseline'], rows['trial'])
    guards, locations = [], []
    for name, old in a['protected'].items():
        new = b['protected'][name]
        if old['placements'] != new['placements']:
            locations.append(name)
        if any(old[key] != new[key] for key in old if key != 'placements'):
            guards.append(name)
    print(case['game'], case['module'], 'changed inputs', sorted(changes), 'changed guarded code', guards,
          'non-code changed', a['storage'] != b['storage'])
    return dict(case=case, observations=results, changes=changes, changed_guards=guards, placement_changes=locations,
                storage_changed=a['storage'] != b['storage'],
                same_unit=a['normalized'] == b['normalized'] and a['shape'] == b['shape'], delta=delta)


def recheck(observation):
    """Check all saved join inputs again, including earlier siblings, before publishing."""
    root = Path(observation['path'])
    receipt = child(root, 'evidence.json')
    check(sha(receipt) == observation['evidence'], 'Receipt replaced')
    entry = json.loads(receipt.read_bytes())
    for name, key in [('unit.obj', 'object'), ('compiler.pdb', 'pdb')]:
        check(sha(child(root, 'ordinary/'+name)) == entry['ordinary'][key], 'Ordinary artifact replaced')
    check(json.loads(child(root, 'runs.json').read_bytes()) == entry['runs'], 'Invocation record replaced')
    for run, filename in zip(entry['runs'], ('scores.json', 'detail.json')):
        check(sha(child(root, filename)) == run['report'], 'Report replaced')
    check(source_inputs(entry) == observation['inputs'], 'Inputs changed before publication')
    game = entry['unit']['game']
    spec = ws_paths.game(game)
    check(diagnosis.snapshot(spec, Path(entry['unit']['source'])) == entry['snapshot'], 'Comparison snapshot changed before publication')
    check(diagnosis.project_hash(child(root, 'comparison/project')) == entry['snapshot']['project'], 'Project copy changed')


def publish_batch(root, manifest, run, validate=None):
    """One publication per worker. Never invalidate a complete run on failure or interruption."""
    result = child(root, 'pairs.json')
    check(not result.exists(), 'Completed worker, choose another name')
    attempt = child(root, 'attempt.json')
    check(not attempt.exists(), 'Prior interrupted or failed attempt, choose another name')
    start = time.monotonic()
    record = dict(schema='vc6-pairs-result.v1', manifest=manifest, implementation=sha(Path(__file__)), completed=[])
    publish(attempt, record)
    try:
        for i, case in enumerate(manifest['cases']):
            measured = run(i, case)
            record['completed'].append(measured)
            publish(attempt, record)
            if validate:
                check(measured['changes'] or measured['same_unit'], 'Identical inputs produced different controls')
        if validate:
            for measured in record['completed']:
                for observation in measured['observations'].values():
                    validate(observation)
        record['seconds'] = round(time.monotonic()-start, 3)
        publish(result, record)
    except BaseException as exc:
        record['failed'] = dict(reason=str(exc), kind=type(exc).__name__, seconds=round(time.monotonic()-start, 3))
        publish(attempt, record)
        raise
    print('Ordinary pair evidence', result)


def main(argv):
    parser = argparse.ArgumentParser(prog='ws pairs', description=__doc__)
    parser.add_argument('matrix', type=Path)
    parser.add_argument('--worker', required=True)
    args = parser.parse_args(argv)
    try:
        spec = json.loads(args.matrix.read_bytes())
        check(spec['schema'] == 'vc6-pairs.v1' and 1 <= len(spec['cases']) <= 12, 'Expected 1 to 12 explicit cases')
        with ExitStack() as locks:
            roots = {}
            for game in sorted({c['game'] for c in spec['cases']}):
                options = argparse.Namespace(game=game, worker=args.worker)
                expected = ws_paths.LOCAL/'workers'/game/args.worker/'pairs'
                root = private(ws_paths.LOCAL/'workers', expected)
                check(root.resolve() == ws_paths.worker_root(args.worker, game)/'pairs', 'Unexpected worker alias')
                roots[game] = locks.enter_context(worker(options, 'pairs'))

            def measure(i, case):
                location = child(roots[case['game']], str(i))
                location.mkdir()
                return pair(case, location)

            publish_batch(roots[spec['cases'][0]['game']], spec, measure, recheck)
    except (ValueError, KeyError, TypeError, OSError) as exc:
        parser.error(str(exc))
    return 0
