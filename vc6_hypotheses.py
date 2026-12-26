"""Run a fixed set of private VC6 source experiments with ordinary compiler controls."""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import struct
import shutil
import time
import tomllib
from unittest.mock import patch

import vc6_diagnose as diag
from vc6_capture import invoke
from vc6_lab import Unit, check, child, control, publish, sha, worker
from vc6_manifest import digest, materialize, read_inputs, render, validate
from vc6_pairs import private, source_inputs
from vc6_sites import coff_body
import ws_paths
import ws_toolchain


def description(spec, game, hashes):
    recipe = spec['profiles'][game]
    config = ws_paths.game(game)
    path = config['source'].parent/'build.vc6.toml'
    check(sha(path) == recipe['description'], 'Changed build description')
    settings = tomllib.loads(path.read_text(encoding='utf-8'))
    units = [u['file'] for u in recipe['units']]
    check(set(units) <= set(settings['game']), 'Unexpected unit names')
    settings.update(game=units, assembly=[])
    for name in settings.get('import_libraries', []):
        check(hashes.get(name) == sha(config['source']/name), 'Changed import library description')
    # Use the current project's flags and only the explicitly selected C++ units.
    desc = ''.join(f'{k} = {json.dumps(v)}\n' for k, v in settings.items())
    return desc.encode('ascii')


def checkout(spec, game, choice, source, root):
    recipe = spec['profiles'][game]
    config = ws_paths.game(game)
    code = child(root, 'code')
    hashes = materialize(spec, game, choice, source, code)
    with child(root, 'build.vc6.toml').open('xb') as out:
        out.write(description(spec, game, hashes))
    if spec['kind'] == 'sample':
        copy = child(root, 'project')
        shutil.copytree(config['project'], copy, ignore=shutil.ignore_patterns('.local', 'out', '*.xlsx', '~$*'))
        check(diag.project_hash(copy) == recipe['project'] == diag.project_hash(config['project']), 'Changed comparison project')
    return code, hashes


def bounded(data, name):
    # Locate by the COFF definition, including static/external class and operand bindings.
    _, _, head = coff_body(data, name, 1, None, bindings=True)
    size = head['auxiliary_size']
    check(size, 'No auxiliary extent')
    body, refs, head = coff_body(data, name, size, None, bindings=True)
    flags = struct.unpack_from('<I', data, 56+40*(head['section']-1))[0]
    fields = [[k, r['name'], r['kind'], r['addend'], list(r['binding'])] for k, r in sorted(refs.items())]
    return dict(extent=size, digest=digest(body), bindings=fields, flags=flags, storage=head['storage'],
                placement=[head['section'], head['file_offset']])


def observe(kind, game, profile, unit, source, location):
    location.mkdir()
    module = unit['module']
    measured = None
    if kind == 'sample':
        options = argparse.Namespace(game=game, module=module, function=unit['function'], source=source, trial=None, against=None)
        measured = diag.diagnose(options, location)
        check(measured['row']['name'] == unit['function'], 'Expected full target linkage')
        build = measured['ordinary']
        native = Unit(game, module, source, location)
        check(measured['unit'] == native.metadata(), 'Repeated dependency inventory changed')
    else:
        native = Unit(game, module, source, location)
        build = native.ordinary(child(location, 'ordinary'))
    repeat = invoke(native, child(location, 'repeat'))
    obj = child(location, 'ordinary/unit.obj')
    shape = control(obj)
    check(shape == control(child(location, 'repeat/unit.obj')), 'Repeat mismatch')
    native.verify()
    metadata = native.metadata()
    check(metadata['preflight']['fingerprint'] == profile['profile'], 'Profile drift')
    closure = source_inputs(dict(unit=metadata))
    by_name = {}
    unknown = {}
    data = obj.read_bytes()
    for name in [unit['function'], *unit['protected']]:
        try:
            by_name[name] = bounded(data, name)
        except ValueError as exc:
            unknown[name] = str(exc)
    return dict(game=game, module=module, unit=metadata, inputs=closure, ordinary=build, repeat=repeat,
                signatures=by_name, unknown=unknown, normalized=shape[0], shape=diag.fingerprint(shape),
                storage=diag.fingerprint([x for x in shape[2] if not x[2] & 0x20]),
                evidence=sha(location/'evidence.json') if measured else None,
                issues=measured['issues'] if measured else [], runs=measured['runs'] if measured else [])


def verify(location, record):
    check(source_inputs(record) == record['inputs'], 'Stale dependency')
    for section in ('ordinary', 'repeat'):
        folder = child(location, section)
        obj = child(folder, 'unit.obj')
        check(sha(obj) == record[section]['object'] and sha(child(folder, 'compiler.pdb')) == record[section]['pdb'], 'Stale binary')
        check(diag.fingerprint(control(obj)) == record['shape'], 'Stale object shape')
    if record['evidence']:
        path = child(location, 'evidence.json')
        check(sha(path) == record['evidence'], 'Stale receipt')
        evidence = json.loads(path.read_bytes())
        check(evidence['snapshot'] == diag.snapshot(ws_paths.game(record['game']), Path(record['unit']['source'])), 'Stale project')
        for run, filename in zip(record['runs'], ('scores.json', 'detail.json')):
            check(sha(child(location, filename)) == run['report'], 'Stale comparison')


def delta(a, b, unit, first, second):
    names = list(dict.fromkeys([unit['function'], *unit['protected']]))
    moved = []
    changed = {}
    unknown = []
    for name in names:
        if name not in a['signatures'] or name not in b['signatures']:
            unknown.append(name)
        else:
            before, after = a['signatures'][name], b['signatures'][name]
            if before['placement'] != after['placement']:
                moved.append(name)
            fields = [k for k in before if k != 'placement' and before[k] != after[k]]
            if fields:
                changed[name] = fields
    closure = sorted(a['inputs'].keys() | b['inputs'].keys())
    changed_inputs = {k: [a['inputs'].get(k), b['inputs'].get(k)] for k in closure if a['inputs'].get(k) != b['inputs'].get(k)}
    verdict = dict(changed=changed, placements=moved, unknown=unknown, changed_inputs=changed_inputs, closure=closure,
                   protected_changes=sorted(set(changed).intersection(unit['protected'])),
                   storage_changed=a['storage'] != b['storage'], same_output=a['shape'] == b['shape'])
    if a['evidence']:
        rows = [json.loads(child(r, 'scores.json').read_bytes())['symbols'] for r in (first, second)]
        verdict['report'] = diag.delta(*rows)
    return verdict

def usage(directory):
    total = 0
    for p in directory.iterdir():
        if p.is_symlink() or p.is_junction():
            continue
        total += usage(p) if p.is_dir() else p.stat().st_size
    return total


def trial(spec, name, choice, roots, sources):
    measurements = {}
    for game, profile in spec['profiles'].items():
        folder = roots[game]
        source, hashes = checkout(spec, game, choice, sources[game], folder)
        row = dict(files=hashes, units=[], excluded=profile['excluded'])
        measurements[game] = row
        for i, unit in enumerate(profile['units']):
            location = child(folder, 'unit'+str(i))
            try:
                observation = observe(spec['kind'], game, profile, unit, source, location)
            except SystemExit as exc:
                log = child(location, 'nmake.log')
                if name == 'baseline' or not log.exists() or type(exc.code) is not int:
                    raise
                observation = dict(failed=exc.code, log=sha(log), diagnostics=log.read_text(encoding='mbcs', errors='replace')[-2000:])
            row['units'].append(observation)
    return dict(name=name, choice=choice, measurements=measurements)


def tree_files(root):
    for p in root.iterdir():
        check(not p.is_symlink() and not p.is_junction(), 'Link in copied source')
        if p.is_dir():
            yield from tree_files(p)
        else:
            yield p


def check_copy(root, hashes, expected):
    check(child(root, 'build.vc6.toml').read_bytes() == expected, 'Changed build recipe')
    code = child(root, 'code')
    check({f.relative_to(code).as_posix(): sha(f) for f in tree_files(code)} == hashes, 'Changed source copy')


def recheck(spec, record, roots, sources):
    for game, profile in spec['profiles'].items():
        root = roots[game]
        files = sources[game]
        edits = [e for key in record['choice'] for e in spec['alternatives'][key]['edits'][game]]
        hashes = {k: digest(v) for k, v in render(files, edits).items()}
        data = record['measurements'][game]
        check(data['files'] == hashes, 'Source manifest changed')
        check_copy(root, hashes, description(spec, game, hashes))
        for i, (unit, item) in enumerate(zip(profile['units'], data['units'], strict=True)):
            location = child(root, 'unit'+str(i))
            if 'failed' in item:
                check(item['failed'] and sha(child(location, 'nmake.log')) == item['log'], 'Changed failure log')
                continue
            check(item['module'] == unit['module'] and item['game'] == game and Path(item['unit']['source']) == root/'code',
                  'Wrong measurement identity')
            verify(location, item)


def compile_batch(spec, roots, resume=False, stop_after=None):
    """Resume only sealed, reverified trials. Incomplete directories stay intact and are charged."""
    trials = [dict(name='baseline', choose=[]), *validate(spec)]
    sources = {}
    for game, profile in spec['profiles'].items():
        cfg = ws_paths.source(game).parent/'build.vc6.toml'
        check(profile['description'] == sha(cfg) and ws_toolchain.preflight(game, tool='cl')['fingerprint'] == profile['profile'],
              'Wrong native profile')
        sources[game] = read_inputs(profile)
        for t in trials:
            render(sources[game], [e for key in t['choose'] for e in spec['alternatives'][key]['edits'][game]])
    root = roots[next(iter(spec['profiles']))]
    output = child(root, 'batch.json')
    state = child(root, 'attempt.json')
    check(not output.exists() and state.exists() == resume, 'Use --resume only with an unfinished worker')
    implementation = {n: sha(Path(__file__).with_name(n)) for n in ('vc6_hypotheses.py', 'vc6_manifest.py', 'vc6_diagnose.py',
                                                                     'vc6_build.py', 'vc6_pairs.py', 'vc6_lab.py', 'vc6_sites.py',
                                                                     'vc6_capture.py', 'normalized_objects.py', 'native_nmake.py',
                                                                     'ws_toolchain.py', 'vc6_environment.py', 'ws.py')}
    implementation['vc5il/tracealloc.py'] = sha(Path(__file__).parent/'vc5il/tracealloc.py')
    log = dict(schema='vc6-batch.v1', spec=spec, implementation=implementation, history=[], passes=0, seconds=0)
    if resume:
        old = json.loads(state.read_bytes())
        check(all(old[k] == log[k] for k in ('schema', 'spec', 'implementation')), 'Changed experiment or tools')
        log = old
        log.pop('reason', None)
    log['status'] = 'running'
    start = time.monotonic()
    prior = log['seconds']
    limits = spec['limits']

    def save():
        log.update(seconds=round(prior+time.monotonic()-start, 3))
        publish(state, log)

    def guard():
        save()
        check(log['seconds'] <= limits['seconds'], 'Time budget exhausted')
        log['bytes'] = sum(usage(d) for d in roots.values())
        check(log['bytes'] <= limits['disk_mib']*1024**2, 'Storage budget exhausted')

    launch = ws_toolchain.run
    def counted(game, tool, args, **kwargs):
        check(tool in ('nmake', 'cl'), 'Unexpected trial tool')
        guard()
        check(log['passes'] < limits['passes'], 'Pass budget exhausted')
        log['passes'] += 1
        save()
        kwargs['timeout'] = min(kwargs.get('timeout', 120), max(1, limits['seconds']-log['seconds']))
        return launch(game, tool, args, **kwargs)

    def locations(index):
        return {g: child(p, f'case{index:03d}') for g, p in roots.items()}

    def completed():
        data = []
        for i, run in enumerate(log['history']):
            if 'receipt' not in run:
                continue
            where = locations(i)
            path = child(next(iter(where.values())), 'result.json')
            check(sha(path) == run['receipt'], 'Stale trial result')
            record = json.loads(path.read_bytes())
            expected = trials[len(data)]
            check(record['name'] == expected['name'] and record['choice'] == expected['choose'], 'Unexpected trial order')
            recheck(spec, record, where, sources)
            data.append((where, record))
        return data

    try:
        guard()
        saved = completed()
        for t in trials[len(saved):]:
            if stop_after is not None and len(saved) >= stop_after:
                log['status'] = 'paused'
                save()
                return
            where = locations(len(log['history']))
            run = dict(trial=t['name'], first_pass=log['passes'])
            log['history'].append(run)
            save()
            with patch.object(ws_toolchain, 'run', counted):
                record = trial(spec, t['name'], t['choose'], where, sources)
            recheck(spec, record, where, sources)
            dest = child(next(iter(where.values())), 'result.json')
            publish(dest, record)
            run.update(receipt=sha(dest), last_pass=log['passes'])
            saved.append((where, record))
            guard()
        for game, profile in spec['profiles'].items():
            check(read_inputs(profile) == sources[game], 'Frozen inputs changed')
        results = summarize(spec, completed())
        guard()
        publish(output, dict(log, status='complete', **results))
        log.update(status='published', report=sha(output))
        save()
        for row in results['outcomes']:
            print(row['name'], row['status'], 'protected changes', row['losses'])
        print('Reviewed trials only.', output)
    except BaseException as exc:
        if output.exists():
            raise
        log.update(status='interrupted', reason=str(exc))
        save()
        raise

def summarize(spec, saved):
    baseline, ref = saved[0]
    groups = {}
    outcomes = []
    for where, record in saved:
        identity = []
        losses = []
        changes = {}
        complete = spec['kind'] == 'fixture'
        failed = False
        for game, profile in spec['profiles'].items():
            data = record['measurements'][game]['units']
            initial = ref['measurements'][game]['units']
            changes[game] = {}
            for i, unit in enumerate(profile['units']):
                row = data[i]
                if 'failed' in row:
                    failed = True
                    changes[game][unit['module']] = dict(failed=row['failed'])
                    continue
                identity.append([game, unit['module'], row['shape']])
                part = 'unit'+str(i)
                d = delta(initial[i], row, unit, baseline[game]/part, where[game]/part)
                changes[game][unit['module']] = d
                complete &= not bool(d['unknown'] or row['issues'])
                losses.extend([game, unit['module'], k] for k in d['protected_changes'])
                losses.extend([game, unit['module'], k] for k in d.get('report', {}).get('exact_lost', []))
        key = None
        if not failed:
            key = diag.fingerprint(identity)
            groups.setdefault(key, []).append(record['name'])
        status = 'failed' if failed else 'inconclusive' if not complete else 'measured'
        outcomes.append(dict(name=record['name'], status=status, losses=losses, changes=changes, output=key))
    return dict(outcomes=outcomes, equivalent_outputs=groups,
                scope='Every output is one simultaneous experiment. Protected changes require review. Unsampled callers remain unknown.')


def main(argv):
    parser = argparse.ArgumentParser(prog='ws hypotheses', description=__doc__)
    parser.add_argument('matrix', type=Path)
    parser.add_argument('--worker', required=True)
    parser.add_argument('--resume', action='store_true')
    parser.add_argument('--stop-after', type=int, help='pause after this many complete trials including the baseline')
    args = parser.parse_args(argv)
    try:
        spec = json.loads(args.matrix.read_bytes())
        validate(spec)
        with ExitStack() as locks:
            roots = {}
            for game in sorted(spec['profiles']):
                path = private(ws_paths.LOCAL/'workers', ws_paths.LOCAL/'workers'/game/args.worker/'hypotheses')
                options = argparse.Namespace(game=game, worker=args.worker)
                roots[game] = locks.enter_context(worker(options, 'hypotheses'))
                check(path == roots[game], 'Worker identity changed')
            compile_batch(spec, roots, args.resume, args.stop_after)
    except (OSError, KeyError, ValueError, TypeError, IndexError, struct.error) as exc:
        parser.error(str(exc))
