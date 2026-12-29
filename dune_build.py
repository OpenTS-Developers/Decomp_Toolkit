"""Build Dune 2000 from games/dune2000/build.vc5.toml.

The description becomes an NMAKE file in the output folder that runs in the game folder with relative paths, as the original
project did. Builds are incremental through the shared machinery in vc6_build: deps.json records each object's command and the
files it read, and `--full` rebuilds everything.

  dune_build.py build [LABEL] [--full]
  dune_build.py unit MODULE [--into-build [--link] | --worker NAME [--flag F ...] [--source DIR]] [--compare]
"""
import argparse
import concurrent.futures
import hashlib
import json
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path, PurePosixPath

import vc6_build
import vc6_suffix
import ws
import ws_paths
import ws_toolchain

GAME = ws_paths.DEFAULT_GAME
VQA = ws_paths.ROOT / 'libs/vqalib/code'
VQM = VQA.parent / 'vqm'
EXE = 'Dune2000.exe'


def recipe(source_root):
    return tomllib.loads((Path(source_root) / 'build.vc5.toml').read_text(encoding='utf-8'))


def description(source_root):
    return apply_variant(recipe(source_root), ws_paths.game(GAME).get('variant', {}))


def apply_variant(spec, variant):
    """Overlay a release on a fresh copy of the shared build description. A variant's defines take the place of the shared ones."""
    defines = variant.get('define') or spec.get('define', [])
    if isinstance(defines, str):
        defines = [defines]
    if variant.get('vqa_compiler', 'cl6') not in ('cl', 'cl6') or variant.get('vqa_assembler', 'ml') not in ('ml', 'tasm'):
        raise ValueError('Unknown VQA compiler or assembler')
    if variant.get('vqa_compiler') == 'cl':
        spec['vqa_compiler'] = 'cl'
        spec['vqa_flags'] = ['/nologo', '/W3', '/O2', '/DWIN32', '/DNDEBUG', '/D_MBCS', '/D_LIB', '/Zi']
    if variant.get('vqa_assembler', 'ml') == 'tasm':
        spec['vqa_assembler'] = 'tasm'
    for name in variant.get('single_pass', []):
        spec.setdefault('sources', {}).setdefault(name, {})['tasm_flags'] = [f for f in spec['tasm_flags'] if f != '/m']
    for define in defines:
        for key in ('game_flags', 'vqa_flags', 'masm_flags', 'tasm_flags'):
            spec[key].append('/D' + define)
        for library in spec.get('import_libraries', []):
            library['hint_flags'].append('/D' + define)
        for settings in spec.get('sources', {}).values():
            if 'tasm_flags' in settings:
                settings['tasm_flags'].append('/D' + define)
        spec['resource_flags'].extend(['/d', define])
    if 'line_paths' in variant:
        spec['line_paths'] = variant['line_paths']
    link = variant.get('link', {})
    for key, value in link.items():
        if key == 'archive_sources':
            continue
        if key == 'linker' and value in ('link5sp3', 'link'):
            spec[key] = value
        elif key in ('link_flags', 'libraries', 'dxguid_symbols'):
            spec[key] = value
        elif key in spec['link'] or key == 'include':
            spec['link'][key] = value
        else:
            raise ValueError('Unknown Dune variant link setting: ' + key)
    for name, group in link.get('archive_sources', {}).items():
        if group not in ('vqm', 'vqalib', 'volcheck'):
            raise ValueError('Unknown Dune archive: ' + group)
        if name in spec['link']['game']:
            spec['link']['game'].remove(name)
        if name not in spec['link'][group]:
            spec['link'][group].insert(0, name)
    return spec


def link_tool(spec):
    if 'linker' not in spec:
        return ws_toolchain.game_linker(GAME)
    from vc5_environment import tool_path, preflight
    tool = spec['linker']
    preflight(tool=tool)
    path = tool_path(tool)
    return {'path': str(path), 'tool': tool, 'sha256': hashlib.sha256(path.read_bytes()).hexdigest()}


def source_tool(source):
    from dune_source_language import source_tool as tool
    return tool(source)


def library_source(group, name, source_root):
    """A VQALib or VQM member's source, relative to the source root."""
    return Path(os.path.relpath((VQM if group == 'VQM' else VQA) / name, source_root)).as_posix()


def providers(source_root, spec=None):
    """Every object in LINK order: game objects, the volcheck library, then VQA archive members. Keys: object, source (relative to the source root,
    forward slashes), group (Game or archive name), tool (cl, cl6, tasm, ml), ordered (False for members outside the code order)."""
    spec = spec or description(source_root)
    result = []
    groups = [('Game', name, True) for name in spec['link']['game']]
    groups += [('volcheck', name, True) for name in spec['link']['volcheck']]
    groups += [('VQALib', name, True) for name in spec['link']['vqalib']]
    groups += [('VQALib', name, False) for name in spec['link'].get('vqalib_unordered', [])]
    groups += [('VQM', name, True) for name in spec['link']['vqm']]
    for group, name, ordered in groups:
        shared = group in ('VQALib', 'VQM') and not name.startswith(('asm/', 'code/'))
        source = library_source(group, name, source_root) if shared else name
        if shared:
            obj = 'code/' + group.lower() + '/' + PurePosixPath(name).stem + '.obj'
        else:
            obj = str(PurePosixPath('code/' + name[4:] if name.startswith('asm/') else name).with_suffix('.obj'))
        if not (Path(source_root) / source).is_file():
            raise SystemExit('Missing Dune build input: ' + source)
        tool = source_tool(source)
        if shared:
            tool = spec.get('vqa_assembler' if tool == 'ml' else 'vqa_compiler', tool)
        result.append({'object': obj, 'source': source, 'group': group, 'tool': tool, 'ordered': ordered,
                       'listing': bool(spec.get('sources', {}).get(name, {}).get('listing'))})
    if len({p['object'] for p in result}) != len(result):
        raise SystemExit('Two Dune sources build the same object')
    return result


def unit_name(provider):
    """The name of a game object in the suffix list, such as setup or networkcode/wonline."""
    return provider['object'].removeprefix('code/')[:-4]


def win(path):
    return str(path).replace('/', '\\')


def quoted(flag):
    """A command-line flag; quoted only when its path has a space, so other commands (and their digests) stay the same."""
    return f'"{flag}"' if ' ' in flag and '"' not in flag else flag


def tools(spec):
    from vc5_environment import tool_path
    from vc6_environment import configuration, TOOLS
    root = configuration()[1]
    if spec.get('masm') == 'vc6':
        check_masm()
        ml = root / TOOLS['ml']
    elif 'masm' not in spec:
        ml = tool_path('ml')
    else:
        raise ValueError('Unknown Dune MASM toolchain')
    return {'cl6': str(root / TOOLS['cl']), 'tasm': str(tool_path('tasm')), 'ml': str(ml)}


def check_masm():
    """Verify just the VC6 build-tools component entry needed alongside the Dune compiler."""
    from vc6_environment import check_components, TOOLS
    component = ws_toolchain.component('vc6-build-tools')
    pin, = [entry for entry in component['files'] if entry['path'] == TOOLS['ml']]
    return check_components(extras=[dict(component, files=[pin])])


def libraries(spec, out):
    """Resolve generated libraries relative to the build. SDK libraries stay on the toolchain search path."""
    generated = {PurePosixPath(e['definition']).stem: out / 'sdk' / (PurePosixPath(e['definition']).stem + '.lib')
                 for e in spec.get('import_libraries', [])}
    generated.update({name: out / (name + '.lib') for name in ('volcheck', 'VQALib', 'VQM')})
    order = spec['libraries']
    if len(set(order)) != len(order) or not generated.keys() <= set(order):
        raise ValueError('Expected unique libraries including all generated Dune libraries')
    return [generated.get(name, Path(name + '.lib')) for name in order]


def object_step(provider, spec, out, places, programs, extra=(), action='/c'):
    """The command that builds one object, run in the source root. extra goes after the group flags."""
    source, obj = provider['source'], out + '\\objects\\' + win(provider['object'])
    stem = obj[:-4]
    setting = spec.get('sources', {}).get(source, {})
    fill = lambda flags: [f.format(**places) for f in flags]
    tool = provider['tool']
    if tool in ('cl', 'cl6'):
        flags = fill(spec['vqa_flags' if provider['group'] in ('VQALib', 'VQM') else 'game_flags']) + setting.get('flags', []) + list(extra)
        program = 'cl.exe' if tool == 'cl' else '"' + programs['cl6'] + '"'
        pch = [f'/Fp"{stem}".pch'] if tool == 'cl6' else []
        outputs = [action] + ([f'/Fo"{obj}"', f'/Fd"{stem}".pdb'] if action == '/c' else [])
        command = ' '.join([program, *map(quoted, flags), *pch, *outputs, win(source)])
        preprocess = [f for f in flags if f.startswith(('/I', '/D'))]
    elif tool == 'tasm':
        flags = setting.get('tasm_flags', spec['tasm_flags']) + list(extra)
        # TASM 4 reads quotes literally, its own path included, so every path here is without spaces.
        command = ' '.join([programs['tasm'], *flags, '/i' + win(PurePosixPath(source).parent), win(source) + ',' + obj])
        preprocess = []
    else:
        flags = spec['masm_flags'] + list(extra)
        listing = [f'/Fl"{stem}.lst"'] if provider['listing'] else []
        command = ' '.join(['"' + programs['ml'] + '"', *flags, f'/Fo"{obj}"', *listing, '/c', win(source)])
        preprocess = []
    return {'tool': tool, 'command': command, 'target': obj, 'argument': win(source), 'preprocess': preprocess,
            'digest': hashlib.sha256(command.encode()).hexdigest()}


def recorded_source(source_root, output, item, paths):
    """Keep the original file as the dependency and translate only the path in recorded #line directives."""
    source = item['source']
    if not paths or item['group'] != 'Game' or item['tool'] != 'cl':
        return source
    data = (source_root / source).read_bytes()
    updated = data
    for old, new in paths.items():
        prefix = old.replace('\\', '\\\\').encode('ascii')
        replacement = new.replace('\\', '\\\\').encode('ascii')
        updated = re.sub(rb'(?m)^(#line [0-9]+ ")' + re.escape(prefix), lambda m: m[1] + replacement, updated)
    if updated == data:
        return source
    copy = output / 'recorded' / source
    copy.parent.mkdir(parents=True, exist_ok=True)
    if not copy.exists() or copy.read_bytes() != updated:
        copy.write_bytes(updated)
    return Path(os.path.relpath(copy, source_root)).as_posix()


def prepare(source_root, output, extra=None):
    """Write build.nmk into output. Returns (makefile, steps, providers); steps are keyed by object path below output.
    extra maps a source to added flags (worker experiments)."""
    from dune_nmake import directx_include, dplay_include
    source_root, output = Path(source_root).resolve(), Path(output).resolve()
    spec = description(source_root)
    items = providers(source_root, spec)
    out = os.path.relpath(output, source_root)
    for folder in {str(PurePosixPath(p['object']).parent) for p in items} | {'sdk'}:
        (output / 'objects' / folder if folder != 'sdk' else output / 'sdk').mkdir(parents=True, exist_ok=True)
    places = {'vqalib': str(VQA), 'dplay': str(dplay_include(output)), 'directx': str(directx_include())}
    programs = tools(spec)
    if ' ' in programs['tasm']:
        programs['tasm'] = os.path.relpath(programs['tasm'], source_root)
    # Name suffixes for the .bss order, taken out of the object again (see vc6_suffix.py). VC5 orders by the same hash.
    suffixes = vc6_suffix.read_list(source_root / spec['bss_suffixes']) if spec.get('bss_suffixes') else {}
    unused = suffixes.keys() - {unit_name(p) for p in items if p['tool'] == 'cl'}
    if unused:
        raise SystemExit('bss_suffixes names no VC5 source for: ' + ', '.join(sorted(unused)))
    steps, lines = {}, []
    for item in items:
        added = list((extra or {}).get(item['source'], ()))
        defines = vc6_suffix.options(suffixes, unit_name(item)) if item['tool'] == 'cl' else []
        if defines:
            response = 'objects/' + item['object'][:-4] + '.rsp'
            vc6_build.write_changed(output / response, '\n'.join(defines) + '\n')
            added.append('@' + out + '\\' + win(response))
        source = recorded_source(source_root, output, item, spec.get('line_paths'))
        settings = spec
        if source != item['source']:
            settings = dict(spec, game_flags=['/I' + win(PurePosixPath(item['source']).parent), *spec['game_flags']])
        step = object_step(dict(item, source=source), settings, out, places, programs, added)
        if defines:
            step['digest'] = hashlib.sha256('\n'.join([step['command'], *defines]).encode()).hexdigest()
        step['source'] = str(source_root / item['source'])
        steps['objects\\' + win(item['object'])] = step
        inputs = win(item['source'])
        if source != item['source']:
            inputs += ' ' + win(source)
        lines += [f'{step["target"]}: {inputs}', '\t' + step['command'], *([vc6_build.STRIP_SUFFIXES] if defines else []), '']
    targets = lambda group: [s['target'] for s, p in zip(steps.values(), items) if p['group'] == group]
    sdk = []
    for entry in spec.get('import_libraries', []):
        stem = PurePosixPath(entry['definition']).stem
        hint_obj, lib = f'{out}\\sdk\\{stem}_hint.obj', f'{out}\\sdk\\{stem}.lib'
        flags = [f.format(**places) for f in entry['hint_flags']]
        flags = [f'/I"{f[2:]}"' if f.startswith('/I') and Path(f[2:]).is_absolute() else f for f in flags]
        vc6_build.write_changed(output / 'sdk' / (stem + '_hint.flags'), ' '.join(flags) + '\n')
        lines += [f'{hint_obj}: {win(entry["hint"])} {out}\\sdk\\{stem}_hint.flags', '\tcl.exe ' + ' '.join(flags) + f' /Fo"{hint_obj}" {win(entry["hint"])}', '',
                  f'{lib}: {win(entry["definition"])} {hint_obj}',
                  f'\tlib.exe /nologo /machine:I386 /def:{win(entry["definition"])} /out:"{lib}" "{hint_obj}"', '']
        sdk.append(lib)
    res = f'{out}\\resource.res'
    rc = win(spec['resource'])
    vc6_build.write_changed(output / 'resource.flags', ' '.join(spec['resource_flags']) + '\n')
    lines += [f'{res}: {rc} {out}\\resource.flags', '\trc.exe ' + ' '.join(spec['resource_flags']) + f' /fo"{res}" {rc}', '']
    archives = []
    for group in dict.fromkeys(p['group'] for p in items if p['group'] != 'Game'):
        library = f'{out}\\{group}.lib'
        archives.append(library)
        rsp = group.lower() + '.rsp'
        members = targets(group)
        vc6_build.write_changed(output / rsp, '/nologo /machine:I386 /out:"' + library + '"\n' +
                                '\n'.join(f'"{t}"' for t in members) + '\n')
        lines += [f'{library}: ' + ' \\\n '.join(members + [f'{out}\\{rsp}']), f'\tlib.exe @{out}\\{rsp}', '']
    exe = f'{out}\\{EXE}'
    forced = spec['dxguid_symbols'] + spec['link'].get('include', [])
    link = [' '.join(spec['link_flags']), ' '.join(f'/LIBPATH:"{d}"' for d in vc6_build.library_dirs(GAME)), ' '.join('/INCLUDE:' + s for s in forced),
            f'/out:"{exe}" /map:"{out}\\Dune2000.map"', *[f'"{t}"' for t in targets('Game')], f'"{res}"',
            *[f'"{lib}"' for lib in libraries(spec, Path(out))]]
    vc6_build.write_changed(output / 'link.rsp', '\n'.join(link) + '\n')
    linker = link_tool(spec)
    vc6_build.write_changed(output / 'linker.json', json.dumps(linker, indent=2) + '\n')
    command = 'link.exe' if linker['path'] == 'link' else '"' + linker['path'] + '"'
    lines += [f'{exe}: ' + ' \\\n '.join(targets('Game') + archives + [res] + sdk + [f'{out}\\link.rsp', f'{out}\\linker.json']),
              f'\t{command} @{out}\\link.rsp', '']
    makefile = output / 'build.nmk'
    vc6_build.write_changed(makefile, '\n'.join(lines))
    return makefile, steps, items


INCLUDE = re.compile(r'^\s*include\s+([^\s;]+)', re.I | re.M)


def inputs(directory, output, step):
    """Files one object reads: the preprocessor's #line files for C++, include lines for assembly."""
    source = Path(step['source'])
    if step['tool'] in ('tasm', 'ml'):
        text = source.read_text(encoding='latin-1')
        found = [source.parent / name.strip('"\'') for name in INCLUDE.findall(text)]
        return sorted({str(source)} | {str(p.resolve()) for p in found if p.is_file()})
    import threading
    temp = ws_paths.worker_temp('dep' + str(threading.get_ident() % 100000))
    temp.mkdir(parents=True, exist_ok=True)
    done = ws_toolchain.run(GAME, 'cl', ['/nologo', '/E', *step['preprocess'], step['argument']], cwd=directory,
                            capture_output=True, ambient=dict(os.environ, TEMP=str(temp), TMP=str(temp)))
    if done.returncode:
        raise SystemExit('Preprocessing ' + step['argument'] + ' failed:\n' + done.stderr.decode('mbcs', 'replace')[-2000:])
    files = {str(source)}
    for raw in set(vc6_build.LINE.findall(done.stdout)):
        name = Path(raw.decode('mbcs').replace('\\\\', '\\'))
        path = name if name.is_absolute() else Path(directory) / name
        if path.is_file():
            files.add(str(path.resolve()))
    return sorted(files)


def link_inputs(output, source=None):
    """Use a worker checkout's own project when building outside the registered checkout."""
    roots = [output, output / 'sdk', vc6_build.library_folder(GAME)]
    if source is None or source == ws_paths.source(GAME):
        return vc6_build.link_inputs(GAME, output, 'Dune2000.map', roots)
    path = output / 'link-inputs.json'
    path.unlink(missing_ok=True)
    project = ws_paths.project(GAME).relative_to(ws_paths.source(GAME))
    vc6_build.draft_link_inputs(source / project, output, 'Dune2000.map', roots, path)


def run(source_root, output, target, steps, *, full=False, only=None):
    makefile = output / 'build.nmk'
    return vc6_build.build_target(GAME, makefile, source_root, target, steps, full=full, only=only,
                                  directory=Path(source_root), temp='nmake', inputs=inputs)


def build(label=None, *, full=False, source=None, root=None):
    """Build the game into local/build/dune2000 (or root) from the game repository (or another checkout of it, such as a
    worktree) and write BUILD.json. Returns the BUILD.json record."""
    root, source = Path(root or ws_paths.build_root(GAME)).absolute(), Path(source or ws_paths.source(GAME)).absolute()
    output = root / 'native'
    if full and output.exists():
        ws_paths.reset(output)
    stamp = root / 'BUILD.json'
    with vc6_build.output_lock(output):
        stamp.unlink(missing_ok=True)
        makefile, steps, _ = prepare(source, output)
        compiled = run(source, output, f'{os.path.relpath(output, source)}\\{EXE}', steps, full=full)
        absent = [obj for obj in steps if not (output / obj).is_file()]
        if absent:
            raise SystemExit('Build did not produce: ' + ', '.join(sorted(absent)))
        link_inputs(output, source)
        missing = [m['name'] for m in ws_paths.project_modules(GAME)
                   if not m['object_path'] or not (output / 'objects' / m['object_path']).is_file()]
        commit, dirty = vc6_build.source_state(source / 'code')
        dirty = dirty or bool(subprocess.check_output(['git', '-C', str(source), 'status', '--porcelain', '--untracked-files=no',
                                                       '--', 'build.vc5.toml', 'asm', 'sdk']))
        info = {'label': label or 'public', 'source': str(source), 'source_commit': commit, 'source_dirty': dirty, 'full': full,
                'compiled': len(compiled), 'objects': len(steps), 'modules_without_object': missing, 'rebuilt_since': []}
        stamp.write_text(json.dumps(info, indent=2) + '\n')
    return info


def build_main(argv=None):
    parser = argparse.ArgumentParser(prog='ws build dune2000')
    parser.add_argument('label', nargs='?')
    parser.add_argument('--full', action='store_true', help='rebuild every object instead of only the stale ones')
    parser.add_argument('--source', type=Path, help='another checkout of the game repository, such as a worktree')
    parser.add_argument('--out', type=Path, help='build folder in place of local/build/dune2000 (required with --source)')
    args = parser.parse_args(argv)
    if args.source and not args.out:
        parser.error('--source needs --out, so the canonical build keeps the main checkout')
    info = build(args.label, full=args.full, source=args.source, root=args.out)
    print(json.dumps({k: v for k, v in info.items() if k != 'rebuilt_since'}, indent=2))


def layout_check(source_root, provider, spec, output):
    """LAYOUT_CHECK static asserts are guarded out of the compared object (each costs VC5 front-end IDs that reorder operands);
    check them in a syntax-only pass that writes nothing."""
    from dune_nmake import directx_include, dplay_include
    places = {'vqalib': str(VQA), 'dplay': str(dplay_include(output)), 'directx': str(directx_include())}
    step = object_step(provider, spec, os.path.relpath(output, source_root), places, tools(spec), action='/Zs /DDUNE_LAYOUT_CHECKS')
    command = step['command']
    for flag in ('/Zi', '/FD', '/YX'):
        command = command.replace(' ' + flag + ' ', ' ')
    command = re.sub(r' /Fp"[^"]*"\.pch', '', command)
    program, rest = (command[1:].split('" ', 1) if command.startswith('"') else command.split(' ', 1))
    import shlex
    done = ws_toolchain.run(GAME, 'cl6' if provider['tool'] == 'cl6' else 'cl', shlex.split(rest, posix=False), cwd=source_root,
                            capture_output=True, text=True, errors='replace')
    if done.returncode:
        raise SystemExit('Layout checks failed (DUNE_LAYOUT_CHECKS pass):\n' + (done.stdout + done.stderr)[-2000:])


def unit_main(argv=None):
    parser = argparse.ArgumentParser(prog='ws unit dune2000')
    parser.add_argument('module', help='module name, e.g. code/memory')
    parser.add_argument('--worker', default='unit', help='private worker folder (default); ignored with --into-build')
    parser.add_argument('--into-build', action='store_true',
                        help='compile into the game build (local/build/dune2000/native), where diffzilla reads objects')
    parser.add_argument('--link', action='store_true', help='with --into-build: relink Dune2000.exe afterwards')
    parser.add_argument('--flag', action='append', default=[], help='extra compiler flag for a worker experiment (repeatable)')
    parser.add_argument('--source', type=Path, help='game folder to build (default: the game), e.g. a worker checkout')
    parser.add_argument('--compare', action='store_true')
    args = parser.parse_args(argv)
    name = args.module.replace('\\', '/')
    module = ws_paths.project_module(name, GAME)
    if not module or not module['object_path']:
        raise SystemExit('Unknown Dune module or no object: ' + args.module)
    if args.link and not args.into_build:
        raise SystemExit('--link goes with --into-build')
    if args.into_build and (args.source or args.flag):
        raise SystemExit('--into-build builds the game source as described; use --worker for experiments and other trees')
    source = args.source.resolve() if args.source else ws_paths.source(GAME)
    if args.into_build:
        output = ws_paths.native_root(GAME)
    else:
        if Path(args.worker).name != args.worker or args.worker in ('', '.', '..'):
            raise SystemExit('Expected a single worker name')
        output = ws_paths.worker_root(args.worker, GAME) / 'native'
    spec = description(source)
    found = [p for p in providers(source, spec) if p['object'] == module['object_path']
             or p['object'].endswith('/' + module['object_path'])]
    if len(found) != 1:
        raise SystemExit('No single source builds ' + module['object_path'])
    provider = found[0]
    if args.flag and provider['tool'] == 'tasm':
        raise SystemExit('TASM sources take their flags from build.vc5.toml')
    key = 'objects\\' + win(provider['object'])
    with vc6_build.output_lock(output):
        _, steps, _ = prepare(source, output, {provider['source']: args.flag})
        run(source, output, steps[key]['target'], steps, only=key)
        if provider['tool'] in ('cl', 'cl6'):
            layout_check(source, provider, spec, output)
        if args.link:
            run(source, output, f'{os.path.relpath(output, source)}\\{EXE}', steps)
            link_inputs(output, source)
        if args.into_build:
            stamp = ws_paths.build_root(GAME) / 'BUILD.json'
            if stamp.is_file():
                info = json.loads(stamp.read_text())
                info['rebuilt_since'] = sorted(set(info.get('rebuilt_since', [])) | {module['name']})
                info['source_dirty'] = info.get('source_dirty') or vc6_build.source_state(source / 'code')[1]
                info['linked_since'] = info.get('linked_since', False) or args.link
                stamp.write_text(json.dumps(info, indent=2) + '\n')
    print('Built ' + str(output / key), flush=True)
    if args.compare:
        spec_game = ws_paths.game(GAME)
        project = ws.project_copy(spec_game, output.parent / 'compare-project')
        report = output.parent / 'scores.json'
        code, error, _ = ws.run_diff(spec_game, project, output / 'objects', report, ('--unit', module['id']))
        if code and not report.is_file():
            raise SystemExit(error)
        print(json.dumps(ws.unit_summary(json.loads(report.read_bytes())), indent=2))


if __name__ == '__main__':
    action = sys.argv[1] if len(sys.argv) > 1 else ''
    if action not in ('build', 'unit'):
        raise SystemExit(__doc__)
    args = sys.argv[2:]
    if args[:1] == ['--target']:
        if len(args) < 2 or ws_paths.game(args[1]).get('variant', {}).get('base') != 'dune2000':
            raise SystemExit('Expected a Dune variant after --target')
        GAME, args = args[1], args[2:]
    (build_main if action == 'build' else unit_main)(args)
