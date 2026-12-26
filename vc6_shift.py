"""Test whether symbol numbering alone explains a mismatch. Adds unused typedefs to private source copies and compares the emitted code."""
import argparse
from concurrent.futures import ProcessPoolExecutor, as_completed
from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import time

import vc6_diagnose as diagnosis
from vc6_lab import check, child, publish, sha, worker
from vc6_sites import coff_body
import ws
import ws_paths
import ws_toolchain


JOBS = 4
COUNTS = '1,2,4,8'
# Every build in one run must share these parts of the comparison snapshot.
RULER = ('reference', 'selector', 'project', 'image', 'image_base', 'config')
# Compiler-numbered names: static guards ($S), labels ($L), EH data ($T), initializers ($E) and strings ($SG).
NUMBERED = re.compile(r'\$(SG|S|L|T|E)\d+')
NAMES_ONLY = ['relocation fields, targets or addends differ']
DRIFT, SENSITIVE, NOT_SHOWN = 'drift shown', 'sensitive to numbering', 'not shown'
EXCLUDED = 'excluded at this insertion point'
# VC6 puts address operands in 64 buckets by symbol number, so results are expected to repeat. Every sweep checks that again.
PERIOD = 64


def counts(text):
    values = [int(x) for x in text.split(',')]
    check(values and len(values) == len(set(values)) <= 12 and all(0 <= x <= 256 for x in values), 'Use up to 12 different counts from 0 through 256')
    values = sorted({0, *values})
    check(len(values) > 1, 'Give at least one count above 0')
    return values


def insertion_line(data, before=None, line=None):
    """Zero-based index of the line that receives the typedefs. The anchor text must select exactly one line."""
    lines = data.split(b'\n')
    if before is not None:
        found = [i for i, text in enumerate(lines) if before.encode('latin1') in text]
        check(len(found) == 1, f'{len(found)} lines contain {before!r}, use text from exactly one line or --line')
        index = found[0]
    else:
        check(1 <= line <= len(lines), 'Insertion line out of range')
        index = line-1
    check(not lines[index].lstrip().startswith(b'#'), 'Cannot insert on a preprocessor line')
    check(not index or not lines[index-1].rstrip(b'\r').endswith(b'\\'), 'Cannot insert on a continued line')
    return index


def shifted(data, index, count):
    """Same line, so line numbers in the rest of the file do not move."""
    lines = data.split(b'\n')
    lines[index] = b''.join(b'typedef int DiagnosticShift%d; ' % i for i in range(count)) + lines[index]
    return b'\n'.join(lines)


def steady(name, seen):
    """Replace a compiler-chosen number by its order of first use in the function."""
    def number(match):
        kind = match.group(1)
        order = seen.setdefault(kind, {})
        return f'${kind}#{order.setdefault(match.group(0), len(order)+1)}'
    return NUMBERED.sub(number, name)


def emitted(data, name, size, offset):
    """The function's bytes without relocation fields, and each field's position, kind, target and signed addend."""
    body, refs, head = coff_body(data, name, size, offset)
    table = struct.unpack_from('<I', data, 8)[0]
    code = bytearray(body)
    fields, seen = [], {}
    for pos, ref in sorted(refs.items()):
        code[pos:pos+4] = bytes(4)
        value, section, _, storage = struct.unpack_from('<IhHB', data, table+18*ref['symbol_index']+8)
        if storage == 6 and section == head['section'] and offset <= value < offset+size:
            target = f'local+{value-offset:#x}'
        else:
            target = steady(ref['name'], seen)
            if ref['name'].startswith('$SG') and section > 0:
                start = struct.unpack_from('<I', data, 20+40*(section-1)+20)[0]+value
                target += ' '+data[start:data.index(b'\0', start)].hex()
        fields.append([pos, ref['kind'], target, ref['addend']])
    return dict(code=code.hex(), fields=fields)


def differences(site):
    """Rows that differ from retail, without rows where only a compiler-chosen number differs."""
    seen = {}
    for side in ('target', 'base'):
        seen[side] = {}
        for _, ref in sorted(site[side+'_refs'].items(), key=lambda x: int(x[0])):
            steady(ref['name'] or '', seen[side])

    def instruction(ins, side):
        if ins is None:
            return None
        raw = bytearray.fromhex(ins['raw']) if ins.get('raw') else bytearray()
        refs = []
        for pos, ref in sorted(ins.get('refs', {}).items(), key=lambda x: int(x[0])):
            raw[int(pos):int(pos)+4] = bytes(4)
            refs.append([int(pos), ref['kind'], steady(ref['name'] or '', seen[side]), ref['addend']])
        return dict(offset=ins['offset'], text=steady(ins['text'], seen[side]), raw=raw.hex(), refs=refs)

    result = []
    for row in site['changes']:
        a, b = instruction(row['target'], 'target'), instruction(row['base'], 'base')
        if not row['change'] and row['reasons'] == NAMES_ONLY and a['refs'] == b['refs']:
            continue
        result.append(dict(retail=a, built=b))
    return result


def summary(record, root):
    """Reduce one checked diagnosis to the facts the verdict uses. Never accept a missing or uncertain body."""
    obj = child(root, 'ordinary/unit.obj')
    detail = json.loads(child(root, 'detail.json').read_bytes()) if record['site'] else None
    row, site = record['row'], record['site']
    check(site and detail, f'{row["name"]} has no measured body ({", ".join(record["issues"])})')
    check(sha(obj) == record['ordinary']['object'] == detail['base_sha256'] and sha(root/'detail.json') == record['runs'][1]['report'],
          'Stale object or comparison')
    # An unconfirmed retail extent stays a warning: the verdict compares built code with built code.
    check(site['base']['auxiliary_size'] == row['base_bytes'] and not row['mapping_causes'], 'Unconfirmed extent of the built function')
    source = Path(record['unit']['source']).resolve()
    inputs = {}
    for path, digest in record['unit']['inputs'].items():
        path = Path(path)
        inputs[path.relative_to(source).as_posix().lower() if path.is_relative_to(source) else str(path)] = digest
    return dict(name=row['name'], va=row['target_va'], state=row['state'], score=row['strict_percent'], exact=row['state'] == 'exact',
                size=row['base_bytes'], code=emitted(obj.read_bytes(), row['name'], row['base_bytes'], detail['base_section_offset']),
                differences=differences(site), issues=[x for x in record['issues'] if x != 'partial unit'], inputs=inputs,
                object=record['ordinary']['object'], ruler={k: record['snapshot'][k] for k in RULER},
                profile=[record['unit']['preflight']['fingerprint'], record['unit']['pins'], record['unit']['args']], seconds=record['seconds'])


def same(a, b):
    """The same instructions and relocations, and the same differing rows against retail. Equal scores prove neither."""
    return a['code'] == b['code'] and a['differences'] == b['differences']


def groups(cases):
    """Counts that emit the same code, in order of the smallest count."""
    result = []
    for count, case in sorted(cases.items()):
        for group in result:
            if same(cases[group[0]], case):
                group.append(count)
                break
        else:
            result.append([count])
    return result


def listed(values):
    return ', '.join(map(str, values))


def repeat_checks(cases):
    """One count per different code, moved up by a full period: the control always, and at most three others."""
    return [group[0]+PERIOD for group in groups({k: v for k, v in cases.items() if k < PERIOD})[:4]]


def repeats(cases):
    """Pairs K and K+64 that were both built, split by whether they emit the same code."""
    pairs = [k for k in sorted(cases) if k+PERIOD in cases]
    return dict(equal=[k for k in pairs if same(cases[k], cases[k+PERIOD])], different=[k for k in pairs if not same(cases[k], cases[k+PERIOD])])


def assess(cases, reference=None):
    base = cases[0]
    tested = sorted(cases)
    exact = [k for k in tested if cases[k]['exact']]
    other = [k for k in tested if not cases[k]['exact']]
    moved = [k for k in tested if not same(cases[k], base)]
    reproduced = []
    notes = []
    if reference:
        check(not reference['exact'], 'The reference build is exact there, so it has no mismatch to explain')
        if same(base, reference):
            notes.append('The K=0 control already has the mismatch of the reference build.')
        else:
            reproduced = [k for k in moved if same(cases[k], reference)]
            if not reproduced:
                notes.append('No tested count reproduces the mismatch of the reference build.')
    period = repeats(cases)
    swept = set(range(PERIOD)) <= cases.keys()
    full = swept and bool(period['equal']) and not period['different']
    if swept:
        notes.append(f'Results repeat after {PERIOD} at K={listed(period["equal"])}.' if full else
                     f'Results do not repeat after {PERIOD} (K={listed(period["different"]) or "not checked"}), so the sweep does not cover every count.')
    if reproduced:
        verdict = DRIFT
        reason = (f'K={listed(reproduced)} gives the same instructions and relocations as the reference build, '
                  f'including all {len(reference["differences"])} differing rows, with no other source change.')
    elif exact and other:
        verdict = SENSITIVE
        reason = f'Numbering alone moves this function between exact (K={listed(exact)}) and not exact (K={listed(other)}).'
        if full and reference and not same(base, reference):
            notes.append('No count of typedefs on this line gives the mismatch of the reference build.')
    elif full:
        verdict = EXCLUDED
        what = f'K=0 through {PERIOD-1} '+('changed the code but ' if moved else 'never moved the code and ')
        what += 'never gave the mismatch of the reference build' if reference and not same(base, reference) else 'never made it inexact' if exact else \
            'never made it exact'
        reason = what+'. This covers added typedefs on this line only: another line, or another kind of declaration, can still act differently.'
    else:
        verdict = NOT_SHOWN
        what = f'The code changed at K={listed(moved)}, but was {"always" if exact else "never"} exact.' if moved else 'The code never moved.'
        reason = what+' This is NOT evidence against drift: other counts or another insertion point can still move it.'
    return dict(verdict=verdict, reason=reason, notes=notes, tested=tested, exact=exact, moved=moved, reproduced=reproduced, groups=groups(cases),
                repeats=period)


def take_commit(spec, commit, folder):
    """Extract the source of one commit. No worktree is registered in the game's repository."""
    repo = spec['path'].parent
    found = subprocess.run(['git', '-C', str(repo), 'rev-parse', '--verify', '--quiet', commit+'^{commit}'], capture_output=True, text=True)
    check(not found.returncode, f'Unknown commit {commit!r} in {repo}')
    name = spec['source'].relative_to(repo).as_posix()
    done = subprocess.run(['git', '-C', str(repo), 'archive', '--format=tar', found.stdout.strip(), '--', name, 'build.vc6.toml'], capture_output=True)
    check(not done.returncode, 'git archive failed: '+done.stderr.decode('utf-8', 'replace').strip())
    with tarfile.open(fileobj=io.BytesIO(done.stdout)) as archive:
        archive.extractall(folder, filter='data')
    return child(folder, name), dict(commit=found.stdout.strip())


def take_folder(source, folder):
    from vc6_build import source_state

    source = source.resolve()
    check(source.is_dir(), f'Missing source {source}')
    check(not any(x.is_symlink() or x.is_junction() for x in source.rglob('*')), 'Linked path in the source tree')
    shutil.copytree(source, folder/source.name)
    description = source.parent/'build.vc6.toml'
    if description.is_file():
        shutil.copyfile(description, folder/description.name)
    commit, dirty = source_state(source)
    return folder/source.name, dict(folder=str(source), commit=commit, dirty=dirty)


def private_project(spec, folder):
    """All builds are measured with the workspace's current project, whatever the age of the source."""
    shutil.copytree(spec['project'], folder, ignore=shutil.ignore_patterns('.local', 'out', '*.xlsx', '~$*'))


def discard(folder):
    """Unlink junctions first. Never delete through one."""
    if folder.is_junction():
        folder.rmdir()
        return
    if not folder.exists():
        return
    for parent, names, _ in os.walk(folder):  # does not enter junctions
        for path in (Path(parent)/name for name in names):
            if path.is_junction():
                path.rmdir()
    shutil.rmtree(folder)


def release(game, case):
    """Drop what only the compiler needed: links, the object tree, the project copy and the numbered compiler path."""
    for name in ('source', 'comparison', 'objects'):
        discard(case/name)
    slots = ws_paths.LOCAL/'compiler-paths'/game
    for slot in slots.iterdir() if slots.is_dir() else ():
        if slot.is_junction() and slot.resolve() == case.resolve():
            slot.rmdir()


def insertion_visible(unit):
    """Comments and inactive conditionals survive in the header but never reach the compiler."""
    args = ['/nologo', '/E', *unit['args'][3:-2], unit['args'][-1]]
    done = ws_toolchain.run(unit['game'], 'cl', args, cwd=Path(unit['cwd']), capture_output=True, ambient=dict(os.environ, TEMP=unit['temp'], TMP=unit['temp']))
    check(not done.returncode, 'Preprocessing the shifted source failed')
    check(b'typedef int DiagnosticShift0;' in done.stdout, 'The compiler never sees the typedefs there (comment or inactive code), choose another line')


def measure(task):
    """One build in its own process, from its own copy of the source. Its printed output goes to log.txt."""
    from vc6_build import junction

    root = Path(task['root'])
    root.mkdir()
    original, tree = Path(task['original']), Path(task['tree'])
    options = argparse.Namespace(game=task['game'], module=task['module'], function=task['function'], source=tree/task['code'], worker=None,
                                 trial=None, against=None)
    with (root/'log.txt').open('w', encoding='utf-8') as log, redirect_stdout(log), redirect_stderr(log):
        try:
            shutil.copytree(original, tree)
            if task['count']:
                path = tree/task['code']/task['file']
                path.write_bytes(shifted(path.read_bytes(), task['index'], task['count']))
            junction(Path(task['project']), tree/Path(task['project']).name)
            record = diagnosis.diagnose(options, root)
            if task['visible']:
                insertion_visible(record['unit'])
            return summary(record, root)
        except SystemExit as exc:
            raise ValueError(f'build stopped ({exc}), see {root/"log.txt"} and nmake.log') from None
        finally:
            release(task['game'], root)
            discard(tree)


def saved(options, module):
    """The reference build from an existing ws diagnose worker. Read only."""
    root = ws_paths.worker_root(options.reference_worker, options.game)/'diagnose'
    check((root/'evidence.json').is_file(), f'No completed diagnosis in {root}')
    with worker(argparse.Namespace(game=options.game, worker=options.reference_worker), 'diagnose') as root:
        record = json.loads(child(root, 'evidence.json').read_bytes())
        check(record['schema'] == 'vc6-diagnosis-v1' and record['unit']['game'] == options.game and record['unit']['module_id'] == module['id'],
              'The reference worker measured another unit')
        return summary(record, root), dict(worker=options.reference_worker, source=record['unit']['source'])


def compatible(cases, index_file, reference):
    """Only the inserted typedefs may differ between counts. The reference may differ in source, not in tools or project."""
    base = cases[0]
    everything = [*cases.values()] + ([reference] if reference else [])
    check(all(x[key] == base[key] for x in everything for key in ('name', 'va', 'ruler', 'profile')), 'Builds differ in function, project, tools or flags')
    check(index_file in base['inputs'], f'{index_file} is not read by this unit')
    for count, case in cases.items():
        changed = sorted(k for k in case['inputs'].keys() | base['inputs'].keys() if case['inputs'].get(k) != base['inputs'].get(k))
        check(changed == ([index_file] if count else []), f'Unexpected inputs at K={count}: {changed}')
    if reference:
        return sorted(k for k in reference['inputs'].keys() | base['inputs'].keys() if reference['inputs'].get(k) != base['inputs'].get(k))


def branch(row):
    return all(re.match(r'[0-9a-f]+: j', side['text']) for side in row.values() if side)


def show(case, title, limit):
    """Rows where only a branch destination moved come last: they follow from the others."""
    print(f'{title}: {len(case["differences"])} differing rows')
    for row in sorted(case['differences'], key=branch)[:limit]:
        print('  retail', (row['retail'] or {}).get('text', '-'), '| built', (row['built'] or {}).get('text', '-'))
    if len(case['differences']) > limit:
        print('  ...')


def measured(tasks, jobs):
    """Yield each finished build. One failure cancels the rest."""
    with ProcessPoolExecutor(max_workers=min(jobs, JOBS)) as pool:
        futures = {pool.submit(measure, task): key for key, task in tasks.items()}
        try:
            for job in as_completed(futures):
                key = futures[job]
                try:
                    case = job.result()
                except Exception as exc:
                    raise ValueError(f'{key}: {exc}. No verdict from an incomplete run') from exc
                print(' ', key, case['state'], round(case['score'], 3), f'{case["seconds"]:.0f} s', flush=True)
                yield key, case
        except BaseException:
            pool.shutdown(wait=True, cancel_futures=True)
            raise


def run(options, root):
    spec = ws_paths.game(options.game)
    module = ws_paths.project_module(options.module.replace('\\', '/').removeprefix('code/'), options.game)
    check(module, 'Unknown module '+options.module)
    options.function = options.function.strip()
    trees = child(root, 'trees')
    trees.mkdir()
    started = time.monotonic()
    report = dict(schema='vc6-shift.v1', complete=False, game=options.game, module=options.module, counts=options.counts,
                  implementation=sha(Path(__file__)), scope='Diagnostic builds only. Never keep an inserted declaration in game source.')
    cases = {}
    reference = None
    try:
        original = trees/'original'
        original.mkdir()
        source, report['source'] = take_commit(spec, options.commit, original) if options.commit else take_folder(options.source or spec['source'], original)
        target = child(source, options.file)
        check(target.is_file(), f'No {options.file} in the source')
        text = target.read_bytes()
        index = insertion_line(text, options.before, options.line)
        report['insertion'] = dict(file=options.file, line=index+1, text=text.split(b'\n')[index].decode('latin1').strip())
        print('Insertion', f'{options.file}:{index+1}', report['insertion']['text'])
        project = trees/spec['project'].name
        private_project(spec, project)

        def task(key, tree, count=0):
            return dict(root=str(child(root, key)), game=options.game, module=options.module, function=options.function, original=str(tree),
                        tree=str(trees/key), code=source.name, project=str(project), file=options.file, index=index, count=count,
                        visible=count == options.counts[1])

        def build(tasks):
            nonlocal reference
            for key, case in measured(tasks, options.jobs):
                if key == 'reference':
                    reference = case
                else:
                    cases[int(key[1:])] = case

        tasks = {}
        if options.reference_worker:
            reference, report['reference_source'] = saved(options, module)
        elif options.reference_commit:
            folder = trees/'original-reference'
            folder.mkdir()
            _, report['reference_source'] = take_commit(spec, options.reference_commit, folder)
            tasks['reference'] = task('reference', folder)
        tasks.update({f'k{count}': task(f'k{count}', original, count) for count in options.counts})
        build(tasks)
        if options.sweep:
            build({f'k{count}': task(f'k{count}', original, count) for count in repeat_checks(cases)})
        report['reference_changes'] = compatible(cases, Path(options.file).as_posix().lower(), reference)
        report.update(function=cases[0]['name'], va=cases[0]['va'], **assess(cases, reference), complete=True)
    except BaseException as exc:
        report['failure'] = str(exc) or type(exc).__name__
        raise
    finally:
        discard(trees)
        report.update(cases={str(k): v for k, v in sorted(cases.items())}, reference=reference, seconds=round(time.monotonic()-started, 1))
        publish(child(root, 'report.json'), report)
    return report


def present(report, path):
    cases = {int(k): v for k, v in report['cases'].items()}
    print(report['function'])
    for number, group in enumerate(report['groups']):
        case = cases[group[0]]
        show(case, f'Code {number+1}, K={listed(group)}, {case["state"]} {case["score"]:.3f}', 6)
    if reference := report['reference']:
        show(reference, f'Reference, {reference["state"]} {reference["score"]:.3f}', 6)
        changes = report['reference_changes']
        print('Inputs changed from the K=0 source to the reference:', ', '.join(changes[:12]) or 'none', '...' if len(changes) > 12 else '')
    issues = sorted({x for case in [*cases.values(), *([reference] if reference else [])] for x in case['issues']})
    if issues:
        print('Review', ', '.join(issues))
    print('Verdict:', report['verdict'].upper())
    print(' ', report['reason'])
    for note in report['notes']:
        print(' ', note)
    print(f'Diagnostic only, {report["seconds"]:.0f} s.', path)


def main(argv):
    parser = argparse.ArgumentParser(prog='ws shift', description=__doc__)
    parser.add_argument('game')
    parser.add_argument('module')
    parser.add_argument('function', help='full native linkage, or a unique part of it')
    parser.add_argument('--worker', required=True, help='a new worker name')
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--source', type=Path, metavar='DIR', help='code directory to copy (default: the game source)')
    group.add_argument('--commit', help='measure this commit of the game repository instead')
    parser.add_argument('--file', required=True, help='source or header that receives the typedefs, relative to the code directory')
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--before', metavar='TEXT', help='insert on the one line that contains this text')
    group.add_argument('--line', type=int, help='insert on this line (one-based)')
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--counts', default=COUNTS, help=f'numbers of typedefs to try, K=0 is always added (default {COUNTS})')
    group.add_argument('--sweep', action='store_true', help=f'try K=0 through {PERIOD-1} and check that results repeat after {PERIOD} (65 builds or more)')
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--reference-commit', metavar='REV', help='also build this commit: its mismatch is the one to explain')
    group.add_argument('--reference-worker', metavar='NAME', help='use this ws diagnose worker as the build to explain')
    parser.add_argument('--jobs', type=int, default=JOBS, choices=range(1, JOBS+1), help='builds at the same time')
    options = parser.parse_args(argv)
    try:
        options.counts = list(range(PERIOD)) if options.sweep else counts(options.counts)
        with worker(options, 'shift') as root:
            attempt = child(root, 'attempt.json')
            check(not attempt.exists(), 'This worker already has a run, choose a new name')
            publish(attempt, {k: str(v) if isinstance(v, Path) else v for k, v in vars(options).items()})
            report = run(options, root)
            present(report, root/'report.json')
    except (ValueError, KeyError, TypeError, OSError, struct.error, tarfile.TarError) as exc:
        parser.error(str(exc))
    return 0


if __name__ == '__main__':
    raise SystemExit(main(sys.argv[1:]))
