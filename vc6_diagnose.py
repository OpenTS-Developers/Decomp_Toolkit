"""Fresh, private VC6 unit comparisons with bounded instruction evidence."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import time

import normalized_objects
import ws
import ws_paths
from vc6_lab import Unit, check, child, publish, sha, worker
from vc6_sites import inspect_site


def fingerprint(record):
    return hashlib.sha256(json.dumps(record, sort_keys=True, ensure_ascii=True).encode()).hexdigest()


def project_hash(path):
    files = {}
    check(path.is_dir(), f'Missing project at {path}')
    for entry in path.rglob('*'):
        rel = entry.relative_to(path)
        if set(rel.parts).intersection({'.local', 'out'}) or entry.match('*.xlsx') or entry.match('~$*'):
            continue
        if entry.is_file():
            files[rel.as_posix()] = sha(entry)
    check('project.toml' in files, 'Missing project.toml')
    return fingerprint(files)


def snapshot(spec, source):
    import pefile

    game = spec['id']
    reference = ws_paths.reference_manifest(game)
    selector = json.loads(spec['config']['reference_selector'].read_bytes())
    image = ws.image_path(spec)
    binary, = [b for b in spec['binaries'] if b['name'] == spec['image']]
    cli = ws.diffzilla_exe()
    check(reference and reference['game'] == game and reference['export_id'] == selector['export_id']
          and reference['mapping_digest'] == selector['mapping_digest'], 'Stale reference selector; run ws ref ' + game)
    check(sha(cli) == selector['native_cli_sha256'] == reference['diffzilla_cli_sha256'], 'Different diffzilla build')
    check(sha(image) == binary['sha256'] == reference['image_sha256'], 'Original image differs')
    with pefile.PE(str(image), fast_load=True) as pe:
        base = pe.OPTIONAL_HEADER.ImageBase
    check(spec.get('image_base', base) == base, 'Wrong image base')
    project = project_hash(spec['project'])
    if source.resolve() != spec['source'].resolve():
        check(project == project_hash(source.resolve().parent / spec['project'].name), 'Source checkout project differs')
    description = source.resolve().parent / 'build.vc6.toml'
    if not description.exists():
        description = spec['source'].parent / description.name
    implementation = {name: sha(Path(__file__).with_name(name)) for name in
                      ('vc6_diagnose.py', 'vc6_sites.py', 'vc6_routing.py', 'vc6_flow.py', 'vc6_lab.py', 'vc6_build.py', 'ws.py')}
    return dict(description=str(description), description_sha256=sha(description), implementation=implementation,
                selector=selector, reference=reference, project=project, config=sha(spec['path']), image=str(image),
                image_base=base, cli=str(cli))


def validate_unit(report, module, snapshot, digest, *, comparison_id=None):
    check(report['schema'] == 'diffzilla.diff-report' and report['schema_version'] == 5 and report['mode'] == 'unit'
          and report['score_basis'] in ('raw', 'padding') and len(report['units']) == 1, 'Expected one v5 unit with raw or padding policy')
    unit = report['units'][0]
    expected = module['id'] if comparison_id is None else comparison_id
    check(unit['id'] == expected and module['id'] == unit['module_id'] and unit['name'] == module['name']
          and unit['object_path'] == module['object_path'] and unit['object_sha256'] == digest == unit['comparison_input_identity'],
          'Incorrect unit or object identity')
    check(report['project']['mapping_digest'] == snapshot['reference']['mapping_digest']
          and report['image']['sha256'] == snapshot['reference']['image_sha256']
          and report['image']['base'] == snapshot['image_base'], 'Incorrect comparison reference')
    rows = report['symbols']
    check(rows and len({r['id'] for r in rows}) == len(rows) and all(r['unit_id'] == unit['id'] for r in rows),
          'Empty, duplicated or foreign rows')
    for section in [unit['summary'], report['summary']]:
        for key in ['disposition', 'state']:
            counts = Counter(r[key] for r in rows if key == 'disposition' or (r['disposition'] == 'included' and
                             (r['count_symbol'] or r['state'] == 'discarded-duplicate')))
            check(counts == Counter(section[key+'s']), f'Incomplete {key} coverage')
        check(section['logical_symbols'] == sum(r['count_symbol'] for r in rows if r['disposition'] == 'included'), 'Logical symbol coverage differs')
    return dict(states=unit['summary']['states'], physical_rows=len(rows), diagnostics=unit['diagnostics'], action=report['action_required'],
                complete=report['comparison_complete'], analysis_complete=unit['summary']['analysis_complete'],
                project_digest=report['project']['project_digest'], score_basis=report['score_basis'], settings=report['settings_sha256'], build=report['build_sha256'])


def select_row(rows, query):
    rows = [r for r in rows if r['count_symbol'] and r['kind'] == 'code' and r['disposition'] == 'included']
    exact = [r for r in rows if r['name'] == query]
    found = exact if exact or query.startswith('?') else [r for r in rows if query in r['name']]
    check(len(found) == 1, f'{len(found)} candidate definitions for {query!r}, use unique native linkage')
    return found[0]


def validate_detail(detail, row, digest, snapshot, coverage):
    check(detail['score_basis'] == ('padding' if row['padding_applied'] else 'raw')
          and detail['mask_binding']['base_input_sha256'] == digest, 'Detail basis or mask input differs')
    check(detail['schema_version'] == 1 and detail['byte_basis'] == 'raw-image'
          and detail['base_sha256'] == digest == detail['comparison_input_identity']
          and detail['image_sha256'] == snapshot['reference']['image_sha256']
          and detail['mapping_digest'] == snapshot['reference']['mapping_digest']
          and detail['project_digest'] == coverage['project_digest'], 'Stale detail inputs')
    check(detail['target_name'] == row['name'] and all(detail[k] == row[k] for k in (
        'symbol_id', 'unit_id', 'target_va', 'target_rva', 'base_name', 'base_symbol_index', 'target_bytes', 'base_bytes',
        'extent_confirmed', 'strict_percent', 'row_count', 'pairing_rule', 'mapping_causes')), 'Detail disagrees with unit report')
    check(detail['rows_complete'] and len(detail['rows']) == detail['row_count'], 'Incomplete instruction detail')


def coverage_check(project, module, rows):
    from vc6_sites import csv_rows
    owned = {c['id'] for c in csv_rows(project, 'contribs') if c['module'] == module}
    expected = {s['id'] for s in csv_rows(project, 'symbols') if s['kind'] == 'function' and s['rva'] and s['contribution'] in owned}
    observed = {r['symbol_id'] for r in rows if r['kind'] == 'code' and r.get('target_va')}
    return dict(expected=len(expected), measured=len(observed), absent=sorted(expected-observed), extra=sorted(observed-expected))


def read_trial(path):
    if not path:
        return None
    trial = json.loads(path.read_bytes())
    for key in ('hypothesis', 'evidence', 'prediction', 'disproof', 'protected', 'alternatives', 'next_test'):
        check(isinstance(trial.get(key), str) and trial[key].strip(), f'Missing trial field {key}')
    return trial


def history(root, record):
    path = child(root, 'history.json')
    entries = json.loads(path.read_bytes()) if path.exists() else []
    same = [entry for entry in entries if entry.get('experiment') == record['experiment']]
    row = record['row']
    current = dict(state=row['state'], strict_percent=row.get('strict_percent'))
    record['prior_observations'] = len(same)
    record['historical_best'] = max((x['ordinary']['strict_percent'] for x in same if x['ordinary']['strict_percent'] is not None), default=None)
    entries.append(dict(identity=record['identity'], experiment=record['experiment'], game=record['unit']['game'], module=record['unit']['module'],
                        name=row['name'], va=row.get('target_va'), ordinary=current, issues=record['issues'], trial=record['trial'],
                        runs=record['runs'], seconds=record['seconds'], snapshot=fingerprint(record['snapshot']),
                        normalized_sha256=record['normalized_sha256'], inputs=fingerprint(record['unit']['inputs']),
                        tested_state=None, forced=None, behavioral_verification=None))
    publish(path, entries)


def delta(old, new):
    """Report simultaneous changes. Names, including renamed locals, remain visible even with stable IDs."""
    fields = ('name', 'base_name', 'kind', 'state', 'target_va', 'count_symbol', 'disposition', 'extent_confirmed',
              'target_bytes', 'base_bytes', 'strict_percent', 'mapping_causes', 'diagnostics')

    def index(rows):
        result = {x['id']: {k: x.get(k) for k in fields} for x in rows}
        check(len(result) == len(rows), 'Duplicate comparison rows')
        return result

    a, b = index(old), index(new)
    changes, lost, gained = [], [], []
    for key in sorted(a.keys() | b.keys()):
        left, right = a.get(key), b.get(key)
        if left == right:
            continue
        changes.append(dict(id=key, before=left, after=right))
        def exact(row):
            return row and row['disposition'] == 'included' and row['count_symbol'] and row['state'] == 'exact'
        if exact(left) and not exact(right):
            lost.append(key)
        if exact(right) and not exact(left):
            gained.append(key)
    return dict(changes=changes, exact_lost=lost, exact_gained=gained, before=len(old), after=len(new))


def compare_saved(options, unit, current, report):
    prior = argparse.Namespace(game=options.game, worker=options.against)
    with worker(prior, 'diagnose') as root:
        path = child(root, 'evidence.json')
        evidence = json.loads(path.read_bytes())
        baseline = evidence['unit']
        check(baseline['preflight']['fingerprint'] == current['unit']['preflight']['fingerprint'], 'Baseline toolchain differs')
        check(evidence['schema'] == current['schema'] and baseline['game'] == unit.game and baseline['module_id'] == unit.module['id']
              and baseline['pins'] == current['unit']['pins'] and baseline['args'] == unit.args, 'Baseline profile differs')
        for field in ('reference', 'selector', 'project', 'image', 'image_base', 'description_sha256', 'config', 'implementation'):
            check(evidence['snapshot'][field] == current['snapshot'][field], 'Baseline differs in '+field)
        obj = child(root, 'ordinary/unit.obj')
        digest = sha(obj)
        scores = child(root, 'scores.json')
        check(digest == evidence['ordinary']['object'] and sha(scores) == evidence['runs'][0]['report'], 'Stale baseline object or report')
        previous = json.loads(scores.read_bytes())
        coverage = validate_unit(previous, unit.module, current['snapshot'], digest)
        check(coverage['settings'] == current['coverage']['settings'] and coverage['project_digest'] == current['coverage']['project_digest'],
              'Different baseline comparison settings')
        result = delta(previous['symbols'], report['symbols'])
        result.update(worker=options.against, identity=evidence['identity'], issues=evidence['issues'], report=sha(scores),
                      previous_inputs=baseline['inputs'], normalized_equal=current['normalized_sha256'] == normalized_objects.digest(obj))
        return result


def diagnose(options, root):
    start = time.monotonic()
    evidence = child(root, 'evidence.json')
    evidence.unlink(missing_ok=True)
    trial = read_trial(options.trial)
    spec = ws_paths.game(options.game)
    source = options.source or spec['source']
    snap = snapshot(spec, source)
    unit = Unit(options.game, options.module, source, root)
    checkout = source.resolve().parent / spec['project'].name if options.source else spec['project']
    project = ws.project_copy(dict(spec, project=checkout), child(root, 'comparison'))
    check(project_hash(project) == snap['project'], 'Project copy differs')
    ordinary = child(root, 'ordinary')
    build = unit.ordinary(ordinary)
    obj = child(ordinary, 'unit.obj')
    digest = build['object']
    unit.target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(obj, unit.target)
    scores = child(root, 'scores.json')
    status, stderr, command = ws.run_diff(spec, project, root / 'objects', scores, ('--unit', unit.module['id']), raw=True)
    runs = [dict(command=command, status=status, stderr=stderr, report=sha(scores))]
    log = child(root, 'runs.json')
    publish(log, runs)
    check(status in (0, 1, 3), 'diffzilla unit failed, see runs.json')
    report = json.loads(scores.read_bytes())
    coverage = validate_unit(report, unit.module, snap, digest)
    row = select_row(report['symbols'], options.function)
    coverage['functions'] = coverage_check(project, unit.module['id'], report['symbols'])
    issues = []
    if coverage['functions']['extra'] or coverage['functions']['absent']:
        issues.append('review function coverage')
    if status or not coverage['complete'] or not coverage['analysis_complete'] or coverage['diagnostics'] or coverage['action']:
        issues.append('partial unit')
    site = None
    if not row.get('base_name') or not row.get('target_va'):
        issues.append('missing body')
    elif row['name'] != row['base_name'] or row['pairing_rule'] != 'exact linkage name':
        issues.append('review linkage')
    else:
        path = child(root, 'detail.json')
        command = [snap['cli'], 'diff', str(project), '--image', snap['image'], '--unit', row['unit_id'], '--symbol', row['symbol_id'],
                   '--rebuilt-object', str(unit.target), '--format', 'json']
        with path.open('wb') as stream:
            result = subprocess.run(command, cwd=ws.ROOT, stdout=stream, stderr=subprocess.PIPE)
        runs.append(dict(command=command, status=result.returncode, stderr=result.stderr.decode('utf8', 'replace'), report=sha(path)))
        publish(log, runs)
        check(result.returncode in (0, 1, 3), 'diffzilla detail failed, see runs.json')
        detail = json.loads(path.read_bytes())
        validate_detail(detail, row, digest, snap, coverage)
        check(detail['criteria'] == report['settings']['criteria'] and detail['padding_policy'] == report['settings']['effective_padding']
              and detail['mask_binding']['enabled'] == report['settings']['masks_enabled']
              and not any(detail['mask_binding'][side]['masked_bytes'] for side in ('target', 'base')), 'Incompatible comparison policies')
        coverage['detail_complete'] = detail['complete']
        coverage['type_evidence'] = detail['base_type_evidence']
        coverage['type_server_selected'] = report['units'][0]['type_server_selected']
        if result.returncode == 1 or not detail['complete'] or detail['diagnostics'] or row['diagnostics'] or not row['analysis_complete'] or row['mapping_causes']:
            issues.append('review detail diagnostics')
        if not row['extent_confirmed']:
            issues.append('unconfirmed extent')
        site = inspect_site(project, Path(snap['image']), obj, detail, row.get('executable_measures') or {})
        issues.extend(site['issues'])
        missing = {r['name'] for r in report['symbols'] if r['state'] == 'target-only' and r['kind'] == 'code'}
        site['target_only_references'] = sorted(missing.intersection(ref['name'] for ref in site['target_refs'].values() if ref['verified']))
        if any(s != 'partial unit' for s in issues):
            site['next_test'] = 'Review flagged bindings, extents and coverage. Restrict conclusions to independently checked sites.'
    unit.verify()
    check(sha(obj) == digest == sha(unit.target) and sha(ordinary / 'compiler.pdb') == build['pdb'], 'Ordinary inputs changed')
    check(snapshot(spec, source) == snap and project_hash(project) == snap['project'], 'Comparison snapshot changed')
    check(sha(scores) == runs[0]['report'] and (len(runs) == 1 or sha(path) == runs[1]['report']), 'Report changed')
    record = dict(schema='vc6-diagnosis-v1', unit=unit.metadata(), snapshot=snap, ordinary=build, normalized_sha256=normalized_objects.digest(obj),
                  runs=runs, coverage=coverage, row=row, site=site, issues=issues, seconds=round(time.monotonic()-start, 3))
    record['identity'] = fingerprint([unit.metadata(), snap, row.get('target_va'), row['name'], record['normalized_sha256'], coverage['settings']])
    record['experiment'] = fingerprint([unit.game, unit.module, snap, row.get('target_va'), row['name'], unit.args,
                                        unit.profile['fingerprint'],
                                        coverage['settings'], coverage['project_digest'], row.get('extent_confirmed')])
    from vc6_routing import route
    record['routing'] = route(site, issues, unit.game, 'code/'+unit.name, row['name'], getattr(options, 'worker', None), options.source)
    record['trial'] = trial
    if options.against:
        diff = record['unit_delta'] = compare_saved(options, unit, record, report)
        print('Rows with selected field changes', len(diff['changes']), 'Counted exact losses', len(diff['exact_lost']),
              'Counted exact gains', len(diff['exact_gained']))
        print('Partial units, prior and current', 'partial unit' in diff['issues'], 'partial unit' in issues)
    history(root, record)
    publish(evidence, record)
    print(row['name'], row['state'], ', '.join(issues) or 'no report warnings')
    if site:
        print('First raw byte offset', site['first_byte'])
        if change := site['first_change']:
            print('First aligned change', (change['target'] or {}).get('text'), 'vs', (change['base'] or {}).get('text'))
        print('Transfers', len(site['transfers']), 'Target-only references', site['target_only_references'])
        print('Next test', site['next_test'])
    print('Route', record['routing']['kind'], record['routing']['confidence'], record['routing']['command'])
    print('Diagnostic only.', evidence)
    return record


def main(argv):
    parser = argparse.ArgumentParser(prog='ws diagnose', description=__doc__)
    parser.add_argument('game')
    parser.add_argument('module')
    parser.add_argument('function')
    parser.add_argument('--worker', required=True)
    parser.add_argument('--source', type=Path)
    parser.add_argument('--against', help='compare all rows to a separate diagnosis worker in the same game and unit')
    parser.add_argument('--trial', type=Path, help='JSON prediction recorded before compilation')
    parser.add_argument('--sibling', action='append', default=[], help='also measure the same native linkage in this game')
    options = parser.parse_args(argv)
    try:
        check(not options.against or options.against.casefold() != options.worker.casefold(), 'Use a distinct baseline worker')
        check(options.game not in options.sibling and len(options.sibling) == len(set(options.sibling)), 'Duplicate sibling game')
        with worker(options, 'diagnose') as root:
            main_record = diagnose(options, root)
        for game in options.sibling:
            sibling = argparse.Namespace(**vars(options))
            sibling.game, sibling.source, sibling.trial = game, None, None
            sibling.against = None
            sibling.function = main_record['row']['name']
            with worker(sibling, 'diagnose') as root:
                result = diagnose(sibling, root)
            check(result['row']['name'] == sibling.function, 'No matching native sibling')
            print(game, 'exact sibling candidate' if result['row']['state'] == 'exact' else 'no exact sibling')
    except (ValueError, KeyError, OSError) as exc:
        parser.error(str(exc))
    return 0
