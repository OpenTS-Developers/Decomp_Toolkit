"""ws: workspace command line. Generic commands; game-specific work runs through the adapters in each game.toml.

  ws games                                   list games (workspace.toml)
  ws setup [GAME...] [--packs DIR] [--no-reference]
                                             install workspace tools, toolchains and originals from packs, render the MCP
                                             config, export the reference, then run the doctor
  ws doctor [GAME]                           check configuration, originals, toolchain, diffzilla, reference, paths
  ws status GAME                             current build stamp and reference manifest
  ws build GAME [LABEL] [--full]             build into local/build/GAME; VC6 games rebuild only stale objects unless --full
  ws unit GAME SOURCE [--worker NAME] ...    single-unit build (worker builds go to local/workers/GAME/NAME);
                                             VC6 games: --into-build [--link] compiles into local/build/GAME instead
  ws capture GAME MODULE --worker NAME          capture and verify native VC6 IL replay
  ws diagnose GAME MODULE FUNCTION --worker NAME  inspect one FUNCTION against the original
  ws variants GAME MODULE --worker NAME          compare controlled VC6 probe contexts
  ws handles GAME MODULE --worker NAME          verify VC6 handle translation against ordinary builds
  ws shift GAME MODULE FUNCTION --file HEADER --before TEXT --worker NAME [--commit REV | --source DIR] [--reference-commit REV]
                                             is a mismatch only compiler symbol numbering? (unused typedefs in private copies)
  ws pairs MATRIX --worker NAME               compare explicit private VC6 source pairs
  ws tuples GAME MODULE [FUNCTION] --worker NAME          read VC6 source coordinates and costs
  ws vc5-site MODULE FUNCTION --worker NAME     locate one Dune game residual and a nearby control
  ws sensitivity GAME --diagnosis NAME --handles NAME --worker NAME   compare ordinary state controls
  ws callfit GAME --tuples NAME --diagnosis NAME --worker NAME   review inverse call constraints
  ws infer MATRIX --worker NAME          test explicit VC6 occurrence constraints
  ws hypotheses MATRIX --worker NAME          measure reviewed VC6 source alternatives
  ws frames GAME MODULE FUNCTION --worker NAME          verify VC6 frame coordinates and cleanup
  ws slots GAME MODULE [FUNCTION] --worker NAME         replay VC5 or VC6 stack slot order and its reference counts
  ws forecast GAME MODULE --worker NAME          test VC6 front-end predictions with phase controls
  ws registers GAME MODULE --worker NAME          test VC6 allocator decisions against ordered observations
  ws reloads GAME MODULE FUNCTION --worker NAME [--source DIR]   why VC6 stack reloads at one point come in their order
  ws schedule GAME MODULE FUNCTION --worker NAME [--find TEXT] [--why REGION A B] [--source DIR]   why VC6 put instructions in their order
  ws fragments GAME --module code/NAME --worker NAME     search native-profile C++ source fragments (optional parser)
  ws helpers GAME MODULE NAME --worker NAME          index native helper evidence in selected sources
  ws behavior GAME MATRIX --worker NAME          check finite synthetic i386 witnesses
  ws measured ACTION GAME FILE --digest HASH --worker NAME          seal measured inline forecasts in separate phases
  ws inline GAME MODULE FUNCTION --worker NAME [--source DIR]   trace native VC6 inline decisions with ordinary controls
  ws dsp GAME                                write a Visual C++ 6 project for a VC6 game to local/dsp/GAME (for the IDE; ws build matches)
  ws audit GAME KIND [ARGS...]               run an audit adapter (ws audit GAME lists the kinds)
  ws ref GAME [ARGS...]                      refresh the reference export (local/ref/GAME)
  ws compare GAME [--baseline NAME|PATH] [--save-baseline NAME] [--rebuilt-root DIR] [--unit MODULE]
                                             diffzilla scores for the current build; optional baseline comparison;
                                             --unit scores one module and lists its symbols that are not exact
  ws run GAME TOOL [ARGS...]                 run a legacy toolchain tool (cl, link, lib, dumpbin, nmake, ...)
  ws toolchain list                          components and their install state
  ws toolchain check GAME [--tool TOOL]      toolchain preflight
  ws toolchain install ID|GAME... [--from SRC]  install components from a pack (default, fetched if missing), directory, archive or disc image
  ws toolchain pack ID|GAME...               build local/packs/<id>.zip from installed components
  ws toolchain verify [ID|GAME...]           re-hash installed components
  ws originals status|install|pack GAME [--from SRC]
                                             original binaries in local/originals/GAME (pack, game installation or archive)
  ws clean GAME [build|workers|logs|reports|scratch|tmp ...]
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import ws_paths
from ws_paths import ROOT, LOCAL

CLEANABLE = {
    'build': lambda g: ws_paths.build_root(g),
    'workers': lambda g: LOCAL / 'workers' / g,
    'logs': lambda g: ws_paths.logs_root(g),
    'reports': lambda g: LOCAL / 'reports' / g,
    'scratch': lambda g: LOCAL / 'scratch',
    'tmp': lambda g: LOCAL / 'tmp',
}
COMPARED_KEYS = ('measured', 'summary', 'progress', 'decompilation', 'library')


def diffzilla_exe():
    """The installed CLI, or a candidate build named by WS_DIFFZILLA (for trying a fix before it is pinned)."""
    override = os.environ.get('WS_DIFFZILLA')
    return Path(override) if override else ws_paths.tool_root('diffzilla') / 'bin' / 'diffzilla.exe'


def adapter(game, name, args):
    spec = ws_paths.game(game).get('adapters', {})
    command = spec.get(name)
    if isinstance(command, str):
        command = [command]
    if not isinstance(command, list) or not command or not all(isinstance(arg, str) for arg in command):
        raise SystemExit(game + ' declares no ' + name + ' adapter')
    script, *fixed_args = command
    return subprocess.run([sys.executable, '-B', str(ws_paths.adapter_script(script)), *fixed_args, *args], cwd=ROOT).returncode


def image_path(spec):
    installed = LOCAL / 'originals' / spec['id'] / spec['image']
    if installed.is_file():
        return installed
    for binary in spec.get('binaries', []):
        if binary['name'] == spec['image'] and 'location' in binary:
            return binary['location']
    return installed


# --- compare ---------------------------------------------------------------------------------------------------

def run_diff(spec, project, rebuilt_root, output, scope=('--all',), *, raw=False):
    """diffzilla diff of the rebuilt objects against the original image: every unit, or scope=('--unit', UNIT_ID).
    Returns (exit code, stderr, command)."""
    command = [str(diffzilla_exe()), 'diff', str(project), '--image', str(image_path(spec)), *scope,
               '--rebuilt-root', str(rebuilt_root), '--format', 'json']
    library_dir = spec.get('toolchain', {}).get('comparison_library_dir')
    if library_dir:
        for extra in spec.get('toolchain', {}).get('library_dirs', []):
            command.extend(['--library-root', str(LOCAL / 'toolchains' / extra)])
        command.extend(['--library-root', str(LOCAL / 'toolchains' / library_dir)])
    with open(output, 'wb') as stream:
        result = subprocess.run(command, cwd=ROOT, stdout=stream, stderr=subprocess.PIPE)
    code = result.returncode
    # 3: the score gate is not ready (incomplete comparison). 1 with a report: some input could not be read (for example an
    # alias-only OLDNAMES member) or an exact scope failed; the report says which. Both are still measurements.
    if not raw and code in (1, 3):
        try:
            if json.loads(output.read_text(encoding='utf-8')).get('schema') == 'diffzilla.diff-report':
                if code == 1:
                    sys.stderr.write('diffzilla diff exited 1 but wrote its report; see unit diagnostics\n')
                code = 0
        except ValueError:
            pass
    return code, result.stderr.decode('utf-8', 'replace'), command


def project_copy(spec, folder=None):
    """A lock-free copy of the project files (the running diffzilla service holds the project lock; digests are
    content-based, so scores are the same). folder: a private location (worker builds); default local/scratch/compare/GAME."""
    target = ws_paths.reset(Path(folder) if folder else ws_paths.scratch('compare', spec['id']))
    copy = target / spec['project'].name
    shutil.copytree(spec['project'], copy, ignore=shutil.ignore_patterns('.local', 'out', '*.xlsx', '~$*'))
    return copy


def unit_summary(report):
    """Headline of a diffzilla report plus every symbol that is not exact (name, state, strict percent)."""
    rows = [{'name': r.get('base_name') or r.get('name') or r.get('target_name'), 'state': r.get('state'),
             'strict_percent': r.get('strict_percent'), 'kind': r.get('kind')}
            for r in report.get('symbols', []) if r.get('state') != 'exact']
    states = {}
    for r in report.get('symbols', []):
        states[r.get('state')] = states.get(r.get('state'), 0) + 1
    return {**{k: v for k, v in headline(report).items() if v is not None}, 'states': states,
            'not_exact': sorted(rows, key=lambda r: (r['strict_percent'] if r['strict_percent'] is not None else -1, r['name'] or ''))}


def compare_reports(current, baseline):
    """Equal when the headline sections and every symbol row (as a multiset of whole rows) are equal."""
    from collections import Counter
    differences = {key: current.get(key) != baseline.get(key) for key in COMPARED_KEYS}
    def row(r):
        # 'base:N' ids are symbol-table positions in the rebuilt object; .file records (absolute source and toolchain
        # header paths) shift them without changing any score, as in toolkit/normalized_objects.py.
        if str(r.get('id', '')).startswith('base:'):
            r = dict(r, id='base:*')
        return json.dumps(r, sort_keys=True)
    rows = lambda report: Counter(row(r) for r in report.get('symbols', []))
    a, b = rows(current), rows(baseline)
    only_current, only_baseline = a - b, b - a
    names = sorted({json.loads(r).get('base_name') or json.loads(r).get('target_name') or '?'
                    for r in (only_current + only_baseline)})
    return {
        'identical': not any(differences.values()) and not only_current and not only_baseline,
        'sections_differ': [k for k, v in differences.items() if v],
        'symbols': {'current': sum(a.values()), 'baseline': sum(b.values()),
                    'only_current': sum(only_current.values()), 'only_baseline': sum(only_baseline.values())},
        'changed_examples': names[:10],
    }


def headline(report):
    """Strict scores are labelled by scope: all units include the runtime library; decompilation is the project alone."""
    m, p, s = report.get('measured', {}), report.get('progress', {}), report.get('summary', {})
    scope = lambda name: ((report.get(name) or {}).get('summary') or {}).get('strict_percent')
    return {'functions_at_100': m.get('functions_at_100'), 'functions': m.get('functions'),
            'match_percent': m.get('match_percent'), 'strict_percent_all_units': s.get('strict_percent'),
            'strict_percent_decompilation': scope('decompilation'), 'strict_percent_library': scope('library'),
            'fully_matched_symbols': p.get('fully_matched_symbols'), 'symbols': p.get('symbols'),
            'project_digest': report.get('project', {}).get('project_digest'),
            'mapping_digest': report.get('project', {}).get('mapping_digest')}


def baseline_file(game, name):
    path = Path(name)
    if path.suffix == '.json' and path.exists():
        return path
    return ws_paths.baseline_root(game) / name / 'scores.json'


def require(game, name):
    """Stop with one message that lists what this machine still lacks for build, unit, compare or reference."""
    import ws_toolchain as tc
    missing = []
    if name != 'reference':
        missing += [cid for cid in tc.expand([game]) if tc.status(cid) == 'not installed' and not tc.component(cid).get('optional')]
    if name in ('compare', 'reference'):
        missing += [] if diffzilla_exe().is_file() else ['diffzilla']
        missing += [] if Path(image_path(ws_paths.game(game))).is_file() else ['the original executable']
    if missing:
        raise SystemExit(game + ' is not set up, missing: ' + ', '.join(missing) + '. Run setup.ps1, or ws setup ' + game)


def cmd_compare(args):
    require(args.game, 'compare')
    spec = ws_paths.game(args.game)
    rebuilt = Path(args.rebuilt_root) if args.rebuilt_root else ws_paths.native_root(args.game) / 'objects'
    out_dir = ws_paths.reports_root('compare', args.game)
    out_dir.mkdir(parents=True, exist_ok=True)
    output = out_dir / 'scores.json'
    scope = ('--all',)
    if args.unit:
        module = ws_paths.project_module(args.unit, args.game)
        if module is None:
            raise SystemExit('No module ' + repr(args.unit) + ' in the diffzilla project')
        scope = ('--unit', module['id'])
        output = out_dir / 'unit.json'
    code, err, _ = run_diff(spec, spec['project'], rebuilt, output, scope)
    source = 'project'
    if code != 0 and ('lock' in err.lower() or 'access is denied' in err.lower()):  # service lock or its state folder
        code, err, _ = run_diff(spec, project_copy(spec), rebuilt, output, scope)
        source = 'lock-free copy'
    if code != 0:
        sys.stderr.write(err)
        raise SystemExit('diffzilla diff failed (' + str(code) + ')')
    report = json.loads(output.read_text(encoding='utf-8'))
    if args.unit:
        if args.baseline or args.save_baseline:
            raise SystemExit('--unit scores one unit; baselines hold whole-game scores')
        print(json.dumps({'game': args.game, 'unit': args.unit, 'report': str(output), 'measured_on': source,
                          'rebuilt_root': str(rebuilt), **unit_summary(report)}, indent=2))
        return 0
    result = {'game': args.game, 'report': str(output), 'measured_on': source, 'rebuilt_root': str(rebuilt),
              'build': ws_paths.build_stamp(args.game), **headline(report)}
    if args.baseline:
        path = baseline_file(args.game, args.baseline)
        result['baseline'] = {'path': str(path), **compare_reports(report, json.loads(path.read_text(encoding='utf-8')))}
    if args.save_baseline:
        target = ws_paths.baseline_root(args.game) / args.save_baseline
        target.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(output, target / 'scores.json')
        result['saved_baseline'] = str(target)
    print(json.dumps(result, indent=2))
    return 1 if args.baseline and not result['baseline']['identical'] else 0


# --- doctor ----------------------------------------------------------------------------------------------------

PATH_SEGMENT_PROBLEMS = (
    (re.compile(r'(^|[/\\])(out|\.local)([/\\]|$)'), 'untracked output root'),
    # 8+ hex digits with at least one letter, so dates and plain numbers are not hashes
    (re.compile(r'(^|[/\\])[^/\\]*(?<![0-9a-z])(?=[0-9]*[a-f])[0-9a-f]{8,}(?![0-9a-z])[^/\\]*[/\\]', re.I),
     'hash-named folder'),
    (re.compile(r'(^|[/\\])[^/\\]*20\d{6}[^/\\]*[/\\]'), 'date-named folder'),
)


PROVENANCE_KEYS = {'evidence', 'basis', 'provenance', 'note', 'notes'}  # historical records, not paths in use


def path_strings(value):
    if isinstance(value, dict):
        for key, item in value.items():
            if key not in PROVENANCE_KEYS:
                yield from path_strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from path_strings(item)
    elif isinstance(value, str) and ('/' in value or '\\' in value) and '\n' not in value:
        yield value


def load_config(path):
    import tomllib
    text = path.read_text(encoding='utf-8')
    return tomllib.loads(text) if path.suffix == '.toml' else json.loads(text)


def doctor_game(gid, checks):
    def check(name, ok, detail='', note=False):  # note: nothing is wrong, but a step is still open
        checks.append({'game': gid, 'check': name, 'ok': bool(ok), 'detail': str(detail), 'note': note})

    try:
        spec = ws_paths.game(gid)
    except (Exception, SystemExit) as error:
        check('game.toml', False, error)
        return
    check('game.toml', True, spec['path'].relative_to(ROOT))
    check('project', (spec['project'] / 'project.toml').is_file(), spec['project'])
    check('source', spec['source'].is_dir(), spec['source'])
    if checker := spec.get('doctor', {}).get('text_fetch_lines'):
        script = spec['path'].parent / checker
        result = subprocess.run([sys.executable, '-I', str(script)], capture_output=True, text=True)
        check('text-fetch #line restores', result.returncode == 0, (result.stdout or result.stderr).strip())
    for key, path in spec.get('config', {}).items():
        check('config ' + key, path.is_file(), path.relative_to(ROOT) if path.is_relative_to(ROOT) else path)
    import ws_originals
    for row in ws_originals.status(gid):
        check('original ' + row['name'], row['installed'] or row['legacy_location'],
              (row['version'] or '') + (' in local/originals' if row['installed'] else
                                        ' only at ' + row['legacy_location'] if row['legacy_location'] else
                                        ' missing; ws originals install ' + gid + ' --from <install|pack>'))
    try:
        import ws_toolchain
        for cid in ws_toolchain.expand([gid]):
            state = ws_toolchain.status(cid)
            optional = ws_toolchain.component(cid).get('optional')
            check('component ' + cid, state == 'installed' or (optional and state == 'not installed'),
                  state + ('' if state == 'installed' else '; ws toolchain install ' + cid))
        report = ws_toolchain.preflight(gid)
        missing = [o['tool'] for o in report['optional_tools'] if o['status'] != 'ready']
        check('toolchain ' + report['environment'], report['status'] == 'ready',
              'fingerprint ' + report['fingerprint'][:12] + (', optional unavailable: ' + ', '.join(missing) if missing else ''))
    except Exception as error:
        check('toolchain', False, error)
    manifest = ws_paths.reference_manifest(gid)
    if 'reference' in spec.get('adapters', {}):
        check('reference', not manifest or ws_paths.reference_root(gid).is_dir(),
              'export ' + manifest['export_id'][:12] if manifest else 'not exported yet; ws ref ' + gid, note=not manifest)
    selector = spec.get('config', {}).get('reference_selector')
    if manifest and selector and selector.is_file():
        chosen = json.loads(selector.read_text(encoding='utf-8')).get('export_id')
        differs = chosen != manifest['export_id']
        kept = manifest.get('selector_kept', False)  # exported by ws setup, which leaves the tracked selector alone
        check('reference selector', not differs or kept, 'selector ' + str(chosen)[:12]
              + ('; ws ref ' + gid + ' records this export' if differs else ''), note=differs)
    stamp = ws_paths.build_stamp(gid)
    check('build', True, (stamp.get('label') or '') + ' @ ' + str(stamp.get('source_commit'))[:7] if stamp
          else 'not built yet; ws build ' + gid, note=stamp is None)
    tracked = [spec['path'], spec['project'] / 'diff.toml', *spec.get('config', {}).values()]
    for path in tracked:
        if not path.is_file() or path.stat().st_size > 1_000_000:
            continue
        problems = sorted({label for text in path_strings(load_config(path))
                           for pattern, label in PATH_SEGMENT_PROBLEMS if pattern.search(text)})
        check('stable paths ' + path.name, not problems, ', '.join(problems))


def cmd_doctor(args):
    checks = []
    def check(name, ok, detail=''):
        checks.append({'game': '-', 'check': name, 'ok': bool(ok), 'detail': str(detail)})
    try:
        known = ws_paths.games()
        check('workspace.toml', True, ', '.join(known))
    except Exception as error:
        check('workspace.toml', False, error)
        known = {}
    check('local/', LOCAL.is_dir(), LOCAL)
    try:
        temp = ws_paths.worker_temp('nmake')
        check('build TEMP length', True, str(len(str(temp))) + '/' + str(ws_paths.TEMP_BUDGET) + ' ' + str(temp))
    except SystemExit as error:
        check('build TEMP length', False, error)
    exe = diffzilla_exe()
    source = ws_paths.tool_root('diffzilla') / 'SOURCE.json'
    check('diffzilla', exe.is_file(), json.loads(source.read_text(encoding='utf-8-sig')).get('diffzilla_commit', '')[:12] if source.is_file() else exe)
    import ws_toolchain
    venv = ws_toolchain.status('diffzilla-mcp-venv')
    check('diffzilla MCP venv', venv == 'installed', '' if venv == 'installed' else venv + '; ws toolchain install diffzilla-mcp-venv')
    host = ws_paths.tool_root('diffzilla') / 'host' / 'mcp-host.json'
    check('MCP config', (ROOT / '.mcp.json').is_file() and host.is_file(), 'run ' + (ws_paths.TOOLKIT / 'render-mcp-config.py').relative_to(ROOT).as_posix() + ' to refresh')
    for path in (ROOT / '.mcp.json', ROOT / 'workspace.toml'):
        if path.is_file():
            problems = sorted({label for text in path_strings(load_config(path))
                               for pattern, label in PATH_SEGMENT_PROBLEMS if pattern.search(text)})
            check('stable paths ' + path.name, not problems, ', '.join(problems))
    named = [args.game] if isinstance(args.game, str) else args.game
    for gid in named or known:
        if not named and not known[gid].is_file():  # game checkouts are optional
            checks.append({'game': gid, 'check': 'game.toml', 'ok': True, 'detail': 'not checked out', 'note': True})
        else:
            doctor_game(gid, checks)
    try:
        import ws_instructions
        ws_instructions.check(check)
    except Exception as error:
        check('instructions', False, error)
    width = max(len(c['check']) for c in checks)
    for c in checks:
        print(('FAIL' if not c['ok'] else 'note' if c.get('note') else 'ok  ') + '  ' + c['game'].ljust(9) + c['check'].ljust(width + 2) + c['detail'])
    failed = sum(not c['ok'] for c in checks)
    print(str(len(checks)) + ' checks, ' + str(failed) + ' failed')
    return 1 if failed else 0


# --- other commands --------------------------------------------------------------------------------------------

SETUP_COMPONENTS = ['diffzilla', 'diffzilla-mcp-venv']  # workspace tools; workspace.toml [setup] components overrides


def cmd_setup(args):
    """Idempotent machine setup: skips what is already installed, reports what it could not do, and ends with the doctor."""
    import ws_originals as wo
    import ws_toolchain as tc
    settings = ws_paths.workspace().get('setup', {})
    games = args.games or [g for g in settings.get('games', ws_paths.games()) if g in ws_paths.games()]
    if args.packs:
        tc.PACKS = Path(args.packs).resolve()
    problems = []

    def step(label, action):
        try:
            result = action()
            print('ok    ' + label + ('  ' + result if result else ''))
        except (tc.ToolchainError, subprocess.CalledProcessError, OSError) as error:
            problems.append(label)
            print('FAIL  ' + label + '  ' + str(error))

    for cid in settings.get('components', SETUP_COMPONENTS) + tc.expand(games):
        data = tc.component(cid)
        if tc.status(cid) == 'installed':
            print('ok    ' + cid + '  already installed')
        elif data.get('optional') and not (tc.PACKS / (cid + '.zip')).is_file():
            print('skip  ' + cid + '  optional; ws toolchain install ' + cid)
        else:
            step(cid, lambda cid=cid: 'from ' + tc.install(cid)['source'])
    for game in games:
        if all(row['installed'] for row in wo.status(game)):
            print('ok    originals ' + game + '  already installed')
        else:
            step('originals ' + game, lambda game=game: ', '.join(wo.install(game)['installed']))
    local_config = LOCAL / 'workspace.local.json'
    if not local_config.is_file():
        local_config.write_text(json.dumps({'diffzilla': {'port': 8766}}, indent=2) + '\n', encoding='utf-8')
        print('ok    ' + local_config.relative_to(ROOT).as_posix() + '  created (edit it for IDA MCP and extra roots)')
    script = ws_paths.TOOLKIT / 'render-mcp-config.py'
    step('MCP config', lambda: subprocess.run([sys.executable, '-B', str(script)], cwd=ROOT, check=True, capture_output=True,
                                              text=True).stdout.strip())
    for game in games:
        if args.no_reference or 'reference' not in ws_paths.game(game).get('adapters', {}) or ws_paths.reference_manifest(game):
            continue
        print('...   reference ' + game + '  exporting; this takes minutes. Building and comparing do not need it (--no-reference skips it)', flush=True)
        if adapter(game, 'reference', ['--keep-selector']):
            problems.append('reference ' + game)
    print('setup: ' + (', '.join(problems) + ' failed' if problems else 'done'))
    code = cmd_doctor(argparse.Namespace(game=games))
    return 1 if problems else code


def cmd_games(args):
    for gid, path in ws_paths.games().items():
        if not path.is_file():
            print(gid.ljust(12) + 'not checked out')
            continue
        spec = ws_paths.game(gid)
        print(gid.ljust(12) + spec.get('name', '').ljust(24) + str(path.relative_to(ROOT)))
    return 0


def cmd_status(args):
    print(json.dumps({'game': args.game, 'build': ws_paths.build_stamp(args.game),
                      'reference': ws_paths.reference_manifest(args.game),
                      'build_root': str(ws_paths.build_root(args.game)),
                      'reference_root': str(ws_paths.reference_root(args.game))}, indent=2, default=str))
    return 0


def cmd_audit(args):
    kinds = ws_paths.game(args.game).get('adapters', {}).get('audit', {})
    if not args.kind:
        for kind, script in kinds.items():
            print(kind.ljust(16) + script)
        return 0
    if args.kind not in kinds:
        raise SystemExit('Unknown audit ' + repr(args.kind) + '; known: ' + ', '.join(kinds))
    env = os.environ.copy()
    extra = []
    if ws_paths.game(args.game).get('variant', {}).get('base') == 'dune2000':
        env['WS_DUNE_AUDIT_TARGET'] = args.game
        if args.kind == 'link-inputs':
            extra = ['--out', str(ws_paths.native_root(args.game))]
    return subprocess.run([sys.executable, '-B', str(ws_paths.adapter_script(kinds[args.kind])), *extra, *args.rest], cwd=ROOT, env=env).returncode


def cmd_run(args):
    import ws_toolchain
    rest = args.rest[1:] if args.rest[:1] == ['--'] else args.rest
    # Tools run without a console window, so their output is captured and relayed.
    result = ws_toolchain.run(args.game, args.tool, rest, cwd=Path.cwd(), capture_output=True)
    sys.stdout.buffer.write(result.stdout); sys.stderr.buffer.write(result.stderr)
    return result.returncode


def cmd_toolchain(args):
    import ws_toolchain as tc
    try:
        if args.action == 'check':
            report = tc.preflight(args.names[0] if args.names else ws_paths.DEFAULT_GAME, tool=args.tool)
            print(json.dumps(report, indent=2))
            return 0 if report['status'] == 'ready' else 1
        if args.action == 'list':
            for cid in tc.components():
                data = tc.component(cid)
                print(cid.ljust(20) + data['toolchain'].ljust(9) + str(len(data['files'])).rjust(5) + ' files  '
                      + tc.status(cid) + ('  (optional)' if data.get('optional') else ''))
            return 0
        names = tc.expand(args.names) if args.names else list(tc.components())
        failed = 0
        for cid in names:
            if args.action == 'install':
                # A game install can regenerate a local component without fetching or rewriting its installed inputs.
                if (cid not in args.names and not args.source and not tc.component(cid).get('generated')
                        and tc.status(cid) == 'installed' and not tc.verify(cid)):
                    print(cid + ' already installed')
                    continue
                print(json.dumps(tc.install(cid, args.source)))
            elif args.action == 'pack':
                if tc.component(cid).get('generated'):
                    print(cid + ' generated locally, no pack')
                else:
                    print(json.dumps(tc.pack(cid)))
            elif args.action == 'verify':
                bad = tc.verify(cid)
                failed += bool(bad)
                print(cid.ljust(20) + ('ok' if not bad else str(len(bad)) + ' files missing or different, e.g. ' + bad[0]))
        return 1 if failed else 0
    except tc.ToolchainError as error:
        raise SystemExit('toolchain: ' + str(error))


def cmd_originals(args):
    import ws_originals as wo
    from ws_toolchain import ToolchainError
    try:
        if args.action == 'status':
            for row in wo.status(args.game):
                print(row['name'].ljust(16) + str(row['version']).ljust(10) + ('installed' if row['installed'] else 'not installed')
                      + ('  (also at ' + row['legacy_location'] + ')' if row['legacy_location'] else ''))
            return 0
        print(json.dumps(wo.install(args.game, args.source) if args.action == 'install' else wo.pack(args.game)))
        return 0
    except ToolchainError as error:
        raise SystemExit('originals: ' + str(error))


def cmd_capture(args):
    import vc6_capture
    return vc6_capture.main(args.rest)


def cmd_diagnose(args):
    import vc6_diagnose
    return vc6_diagnose.main(args.rest)


def cmd_variants(args):
    import vc6_variants
    return vc6_variants.main(args.rest)


def cmd_vc5_site(args):
    import vc5_site
    return vc5_site.main(args.rest)


def cmd_sensitivity(args):
    import vc6_sensitivity
    return vc6_sensitivity.main(args.rest)


def cmd_handles(args):
    import vc6_handles
    return vc6_handles.main(args.rest)


def cmd_suffixes(args):
    import vc6_suffix
    return vc6_suffix.main(args.rest)


def cmd_shift(args):
    import vc6_shift
    return vc6_shift.main(args.rest)


def cmd_pairs(args):
    import vc6_pairs
    return vc6_pairs.main(args.rest)


def cmd_tuples(args):
    import vc6_frontend
    return vc6_frontend.main(args.rest)


def cmd_callfit(args):
    import vc6_callfit
    return vc6_callfit.main(args.rest)


def cmd_infer(args):
    import vc6_infer
    return vc6_infer.main(args.rest)


def cmd_hypotheses(args):
    import vc6_hypotheses
    return vc6_hypotheses.main(args.rest)


def cmd_frames(args):
    import vc6_frames
    return vc6_frames.main(args.rest)


def cmd_slots(args):
    import ws_toolchain
    game = args.rest[0] if args.rest else None
    if game in ws_paths.games() and ws_toolchain.spec(game)[0] == 'vc5':
        import vc5_slots as implementation
    else:
        import vc6_slots as implementation
    return implementation.main(args.rest)


def cmd_forecast(args):
    import vc6_forecast
    return vc6_forecast.main(args.rest)


def cmd_registers(args):
    import vc6_registers
    return vc6_registers.main(args.rest)


def cmd_reloads(args):
    import vc6_reloads
    return vc6_reloads.main(args.rest)


def cmd_schedule(args):
    import vc6_schedule
    return vc6_schedule.main(args.rest)


def cmd_fragments(args):
    import fragments
    return fragments.main(args.rest)


def cmd_helpers(args):
    import vc6_helpers
    return vc6_helpers.main(args.rest)


def cmd_behavior(args):
    import vc6_behavior
    return vc6_behavior.main(args.rest)


def cmd_measured(args):
    import vc6_measured
    return vc6_measured.main(args.rest)


def cmd_inline(args):
    import vc6_inline
    return vc6_inline.main(args.rest)


def cmd_dsp(args):
    import vc6_project
    print('Wrote ' + str(vc6_project.Project(args.game).write().relative_to(ROOT)))
    return 0


def cmd_clean(args):
    ws_paths.game(args.game)
    for what in args.what or ['build']:
        if what not in CLEANABLE:
            raise SystemExit('Cannot clean ' + repr(what) + '; choose from ' + ', '.join(CLEANABLE))
        path = CLEANABLE[what](args.game)
        if path.exists():
            ws_paths.reset(path)
            print('emptied ' + str(path.relative_to(ROOT)))
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog='ws', description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest='command', required=True)
    sub.add_parser('games').set_defaults(func=cmd_games)
    p = sub.add_parser('setup'); p.add_argument('games', nargs='*'); p.add_argument('--packs')
    p.add_argument('--no-reference', action='store_true'); p.set_defaults(func=cmd_setup)
    p = sub.add_parser('doctor'); p.add_argument('game', nargs='?'); p.set_defaults(func=cmd_doctor)
    p = sub.add_parser('status'); p.add_argument('game'); p.set_defaults(func=cmd_status)
    for name, adapter_name in (('build', 'build'), ('unit', 'unit'), ('ref', 'reference')):
        p = sub.add_parser(name, prefix_chars='\0')  # pass every remaining argument through unchanged
        p.add_argument('game'); p.add_argument('rest', nargs=argparse.REMAINDER)
        p.set_defaults(func=lambda a, n=adapter_name: require(a.game, n) or adapter(a.game, n, a.rest))
    p = sub.add_parser('audit', prefix_chars='\0'); p.add_argument('game'); p.add_argument('kind', nargs='?')
    p.add_argument('rest', nargs=argparse.REMAINDER); p.set_defaults(func=cmd_audit)
    p = sub.add_parser('compare'); p.add_argument('game'); p.add_argument('--baseline')
    p.add_argument('--save-baseline'); p.add_argument('--rebuilt-root'); p.add_argument('--unit')
    p.set_defaults(func=cmd_compare)
    p = sub.add_parser('run', prefix_chars='\0'); p.add_argument('game'); p.add_argument('tool')
    p.add_argument('rest', nargs=argparse.REMAINDER); p.set_defaults(func=cmd_run)
    p = sub.add_parser('toolchain'); p.add_argument('action', choices=('list', 'check', 'install', 'pack', 'verify'))
    p.add_argument('names', nargs='*'); p.add_argument('--tool'); p.add_argument('--from', dest='source')
    p.set_defaults(func=cmd_toolchain)
    p = sub.add_parser('originals'); p.add_argument('action', choices=('status', 'install', 'pack')); p.add_argument('game')
    p.add_argument('--from', dest='source'); p.set_defaults(func=cmd_originals)
    p = sub.add_parser('capture', prefix_chars='\0')
    p.add_argument('rest', nargs=argparse.REMAINDER)
    p.set_defaults(func=cmd_capture)
    p = sub.add_parser('diagnose', prefix_chars='\0')
    p.add_argument('rest', nargs=argparse.REMAINDER)
    p.set_defaults(func=cmd_diagnose)
    p = sub.add_parser('variants', prefix_chars='\0')
    p.add_argument('rest', nargs=argparse.REMAINDER)
    p.set_defaults(func=cmd_variants)
    p = sub.add_parser('handles', prefix_chars='\0')
    p.add_argument('rest', nargs=argparse.REMAINDER)
    p.set_defaults(func=cmd_handles)
    p = sub.add_parser('suffixes', prefix_chars='\0')
    p.add_argument('rest', nargs=argparse.REMAINDER)
    p.set_defaults(func=cmd_suffixes)
    p = sub.add_parser('shift', prefix_chars='\0')
    p.add_argument('rest', nargs=argparse.REMAINDER)
    p.set_defaults(func=cmd_shift)
    p = sub.add_parser('sensitivity', prefix_chars='\0')
    p.add_argument('rest', nargs=argparse.REMAINDER)
    p.set_defaults(func=cmd_sensitivity)
    p = sub.add_parser('vc5-site', prefix_chars='\0')
    p.add_argument('rest', nargs=argparse.REMAINDER)
    p.set_defaults(func=cmd_vc5_site)
    p = sub.add_parser('pairs', prefix_chars='\0')
    p.add_argument('rest', nargs=argparse.REMAINDER)
    p.set_defaults(func=cmd_pairs)
    p = sub.add_parser('tuples', prefix_chars='\0')
    p.add_argument('rest', nargs=argparse.REMAINDER)
    p.set_defaults(func=cmd_tuples)
    p = sub.add_parser('infer', prefix_chars='\0')
    p.add_argument('rest', nargs=argparse.REMAINDER)
    p.set_defaults(func=cmd_infer)
    p = sub.add_parser('callfit', prefix_chars='\0')
    p.add_argument('rest', nargs=argparse.REMAINDER)
    p.set_defaults(func=cmd_callfit)
    p = sub.add_parser('hypotheses', prefix_chars='\0')
    p.add_argument('rest', nargs=argparse.REMAINDER)
    p.set_defaults(func=cmd_hypotheses)
    p = sub.add_parser('frames', prefix_chars='\0')
    p.add_argument('rest', nargs=argparse.REMAINDER)
    p.set_defaults(func=cmd_frames)
    p = sub.add_parser('slots', prefix_chars='\0')
    p.add_argument('rest', nargs=argparse.REMAINDER)
    p.set_defaults(func=cmd_slots)
    p = sub.add_parser('forecast', prefix_chars='\0')
    p.add_argument('rest', nargs=argparse.REMAINDER)
    p.set_defaults(func=cmd_forecast)
    p = sub.add_parser('registers', prefix_chars='\0')
    p.add_argument('rest', nargs=argparse.REMAINDER)
    p.set_defaults(func=cmd_registers)
    p = sub.add_parser('reloads', prefix_chars='\0')
    p.add_argument('rest', nargs=argparse.REMAINDER)
    p.set_defaults(func=cmd_reloads)
    p = sub.add_parser('schedule', prefix_chars='\0')
    p.add_argument('rest', nargs=argparse.REMAINDER)
    p.set_defaults(func=cmd_schedule)
    p = sub.add_parser('fragments', prefix_chars='\0')
    p.add_argument('rest', nargs=argparse.REMAINDER)
    p.set_defaults(func=cmd_fragments)
    p = sub.add_parser('helpers', prefix_chars='\0')
    p.add_argument('rest', nargs=argparse.REMAINDER)
    p.set_defaults(func=cmd_helpers)
    p = sub.add_parser('behavior', prefix_chars='\0')
    p.add_argument('rest', nargs=argparse.REMAINDER)
    p.set_defaults(func=cmd_behavior)
    p = sub.add_parser('measured', prefix_chars='\0')
    p.add_argument('rest', nargs=argparse.REMAINDER)
    p.set_defaults(func=cmd_measured)
    p = sub.add_parser('inline', prefix_chars='\0')
    p.add_argument('rest', nargs=argparse.REMAINDER)
    p.set_defaults(func=cmd_inline)
    p = sub.add_parser('dsp'); p.add_argument('game'); p.set_defaults(func=cmd_dsp)
    p = sub.add_parser('clean'); p.add_argument('game'); p.add_argument('what', nargs='*'); p.set_defaults(func=cmd_clean)
    args = parser.parse_args(argv)
    from vc5_environment import ToolchainError
    try:
        return args.func(args)
    except ToolchainError as error:
        raise SystemExit('toolchain: ' + str(error))


if __name__ == '__main__':
    raise SystemExit(main())
