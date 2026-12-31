"""Build VC6 games with VQA and assembly inputs from build.vc6.toml.

Builds are incremental. deps.json in the output folder records, per object, the command that built it and the files it read
(the source and every header the preprocessor opened, from `cl /E`; `include` lines for assembly). An object is rebuilt when
it is missing, its command changed, or one of those files is newer than it. `ws build GAME --full` rebuilds everything.
"""
import argparse
import concurrent.futures
import hashlib
import json
import msvcrt
import os
import re
import struct
import subprocess
import sys
import time
import tomllib
from contextlib import contextmanager
from pathlib import Path

import native_nmake
import vc6_suffix
import ws_toolchain
import ws
import ws_paths


VQA = ws_paths.ROOT / 'libs/vqalib/code'
# The VQA library's groups: the player and the codecs, each with its folder and object folder.
LIBRARY = {'vqa': (VQA, 'vqalib'), 'vqm': (VQA.parent / 'vqm', 'vqm')}


def write_changed(path, content):
    if not path.is_file() or path.read_text() != content:
        path.write_text(content)
        return True
    return False


@contextmanager
def output_lock(output):
    """One build at a time per output folder; the OS releases the lock when the process ends."""
    output.mkdir(parents=True, exist_ok=True)
    with open(output / '.lock', 'a+b') as handle:
        try:
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError:
            raise SystemExit('Another build is using ' + str(output) + '; wait for it to finish')
        try:
            yield
        finally:
            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)


def junction(target, link):
    # CPython on Windows exposes junctions without requiring symlink privileges.
    import _winapi
    _winapi.CreateJunction(str(target), str(link))


def compiler_directory(game, output, source):
    """Give CL equal-length working paths and ML the same relative source names in every build."""
    source_link = output / 'source'
    if source_link.is_junction() and source_link.resolve() != source:
        source_link.rmdir()
    if not source_link.is_junction():
        junction(source, source_link)

    # Each slot permanently names one private output directory, so paths in /Zi records still resolve
    # after NMAKE exits. Jobs for different outputs can compile concurrently.
    slots = ws_paths.LOCAL / 'compiler-paths' / game
    slots.mkdir(parents=True, exist_ok=True)
    for index in range(10000):
        slot = slots / f'{index:04d}'
        if not os.path.lexists(slot):
            try:
                junction(output, slot)
            except FileExistsError:
                pass  # Another build claimed it.
        if slot.is_junction() and slot.resolve() == output:
            return slot
    raise SystemExit('No free compiler directory in ' + str(slots))


def temp_name(game, directory):
    # TEMP length also changes VC6's RTTI output. Keep the full path the same length
    # when a workspace configures a different short TEMP base.
    prefix = game.replace('tibsun', 'ts', 1)
    digits = ws_paths.TEMP_BUDGET - len(str(ws_paths.temp_base().resolve() / prefix))
    return prefix + str(int(directory.name)).zfill(digits)


LINE = re.compile(rb'^#line\s+\d+\s+"(.*)"', re.M)
ASM_INCLUDE = re.compile(r'^\s*include\s+(\S+)', re.I | re.M)


def compile_inputs(game, directory, output, step, *, temp=None):
    """Files one object reads: the preprocessor's #line files for C and C++, include lines for assembly."""
    source = Path(step['source'])
    if step['tool'] == 'ml':
        text = source.read_text(encoding='latin-1')
        found = [source.parent / name for name in ASM_INCLUDE.findall(text)]
        return sorted({str(source)} | {str(p.resolve()) for p in found if p.is_file()})
    import threading
    temp = temp or ws_paths.worker_temp('dep' + str(threading.get_ident() % 100000))  # preprocessing only: TEMP length does not matter
    temp.mkdir(parents=True, exist_ok=True)
    done = ws_toolchain.run(game, 'cl', ['/nologo', '/E', *step['args'], step['argument']], cwd=directory,
                            capture_output=True, ambient=dict(os.environ, TEMP=str(temp), TMP=str(temp)))
    if done.returncode:
        raise SystemExit('Preprocessing ' + step['argument'] + ' failed:\n' + done.stderr.decode('mbcs', 'replace')[-2000:])
    files = {str(source)}
    for raw in set(LINE.findall(done.stdout)):
        name = Path(raw.decode('mbcs').replace('\\\\', '\\'))
        path = name if name.is_absolute() else output / name
        if path.is_file():
            files.add(str(path.resolve()))
    return sorted(files)


def stale_objects(output, steps, deps):
    stale = []
    for obj, step in steps.items():
        path = output / obj
        record = deps.get(obj)
        if not path.is_file() or not record or record['command'] != step['digest']:
            stale.append(obj)
            continue
        built = path.stat().st_mtime
        if any(not os.path.isfile(f) or os.path.getmtime(f) > built for f in record['inputs']):
            stale.append(obj)
    return stale


def build_target(game, makefile, source, target, steps, *, full=False, only=None, directory=None, temp=None, inputs=None):
    """Rebuild stale objects (all with full, or just the object `only`), make target, and refresh deps.json.
    Returns the objects that were compiled. Another game's builder can pass its own working directory, TEMP name
    and inputs(directory, output, step) function; step paths in deps.json are then relative to that directory."""
    output = makefile.parent
    directory = directory or compiler_directory(game, output, source)
    inputs = inputs or (lambda d, o, step: compile_inputs(game, d, o, step))
    deps_path = output / 'deps.json'
    deps = {} if full else json.loads(deps_path.read_text(encoding='utf-8')) if deps_path.is_file() else {}
    if full:
        stale = list(steps)
    elif only:
        stale = [only]
    else:
        stale = stale_objects(output, steps, deps)
    for obj in stale:
        (output / obj).unlink(missing_ok=True)
        deps.pop(obj, None)
    started = time.time()
    native_nmake.run(game, makefile, directory, target, temp or temp_name(game, directory), force=full,
                     log=output / 'nmake.log')
    compiled = [obj for obj in steps if (output / obj).is_file() and (obj in stale or (output / obj).stat().st_mtime >= started)]
    if compiled:
        print('Recording dependencies of ' + str(len(compiled)) + ' object(s)', flush=True)
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, os.cpu_count() or 1)) as pool:
        found = dict(zip(compiled, pool.map(lambda o: inputs(directory, output, steps[o]), compiled)))
    for obj, inputs in found.items():
        deps[obj] = {'command': steps[obj]['digest'], 'inputs': inputs}
    deps = {obj: deps[obj] for obj in steps if obj in deps}
    deps_path.write_text(json.dumps(deps, indent=1) + '\n', encoding='utf-8')
    return compiled


def import_library_rules(output, definition, argument):
    """NMAKE rules for an import library built from a module-definition file in the source tree.

    LIB /DEF prepends another underscore to a decorated export unless an object already mentions it, so a generated
    object declares each _Name@N export as a stdcall function with N bytes of arguments. LIB reads it for the
    decorations only; it adds no member. Each import's hint is its position in the file's sorted export names."""
    stem = definition.stem
    exports = []
    seen = False
    for line in definition.read_text(encoding='ascii').splitlines():
        line = line.split(';', 1)[0].strip()
        if line.upper() == 'EXPORTS':
            seen = True
        elif seen and line:
            name, size = line.split()[0][1:].rsplit('@', 1)
            exports.append((name, int(size)))
    declarations = [f'void __stdcall {name}({", ".join(["int"] * (size // 4)) or "void"});' for name, size in exports]
    hint = stem + '_decoration.c'
    write_changed(output / hint, '\n'.join(declarations + ['void * const ' + stem + '_decorations[] = {'] +
                                           [f'\t(void *){name},' for name, _ in exports] + ['};']) + '\n')
    obj = stem + '_decoration.obj'
    return [f'{obj}: {hint}', f'\tcl /nologo /c /Zl /Fo$@ {hint}', '',
            f'{stem}.lib: "{definition}" {obj}', f'\tlib /nologo /machine:I386 /def:"{argument}" /out:$@ {obj}', '']


STRIP_SUFFIXES = f'\t"{sys.executable}" -B "{Path(__file__).with_name("vc6_suffix.py")}" strip $@'


def target_folder(target, checkout):
    """The target's game.toml directory in a source checkout, including a patch's subdirectory."""
    root = target['source'].parent
    folder = target['path'].parent
    return checkout / folder.relative_to(root) if folder.is_relative_to(root) else folder


def read_description(description, target):
    """build.vc6.toml with the defines that name the release in every flag list. A variant's defines take the place of the family's; its `game_flags` are added."""
    spec = tomllib.loads(description.read_text())
    spec['game_flags'].extend(target.get('variant', {}).get('game_flags', []))
    defines = target.get('variant', {}).get('define') or ws_paths.define_list(spec.get('define', []), str(description) + ': expected define')
    for define in defines:
        for flags in ('game_flags', 'vqa_flags', 'asm_flags'):
            spec[flags].append('/D' + define)
        if 'resource_flags' in spec:
            spec['resource_flags'].extend(['/D', define])
    return spec


def prepare(game, source, layout, output, overlay=None, suffixes=True):
    """NMAKE file for one source tree. overlay (an untracked TOML file) adapts the file lists for another tree:
    remove = [names], game/assembly = [extra names], [object_names] source name -> object stem.
    suffixes=False leaves out the .bss name suffixes, for tools that read the objects themselves."""
    # A checkout of the game repository (a worker's) brings its own build description; another tree uses the game's.
    target = ws_paths.game(game)
    description = Path(source).parent / 'build.vc6.toml'
    if not description.exists():
        description = target['source'].parent / 'build.vc6.toml'
    spec = read_description(description, target)
    extra = tomllib.loads(overlay.read_text()) if overlay else {}
    removed = set(extra.get('remove', []))
    # The source list is shared; .bss order comes from this target's image, never the family's default.
    folder = target_folder(target, description.parent)
    suffix_path = folder / spec['bss_suffixes'] if suffixes and spec.get('bss_suffixes') else None
    if folder != description.parent and suffix_path and not suffix_path.is_file():
        suffix_path = None
    suffixes = vc6_suffix.read_list(suffix_path)
    groups = {'game': [n for n in spec['game'] if n not in removed] + extra.get('game', []),
              'assembly': [n for n in spec['assembly'] if n not in removed] + extra.get('assembly', []),
              'vqa': [n for n in spec['vqa'] if n not in removed], 'vqm': [n for n in spec.get('vqm', []) if n not in removed]}
    aliases = extra.get('object_names', {})
    output.mkdir(parents=True, exist_ok=True)
    for _, objects in LIBRARY.values():
        (output / 'objects' / objects).mkdir(parents=True, exist_ok=True)
    lines = []
    members = {}
    steps = {}
    # The rules name no compiler path. Objects of another VC6 release are stale; those of the default stay valid.
    toolchain = [n for n in [ws_toolchain.spec(game)[0]] if n != 'vc6']
    for group, names in groups.items():
        library = group in LIBRARY
        folder = LIBRARY[group][0] if library else source
        members[group] = []
        for name in names:
            src = folder / name
            if not src.is_file():
                raise SystemExit('Missing ' + layout + ' build input: ' + str(src))
            prefix = 'objects\\' + LIBRARY[group][1] + '\\' if library else 'objects\\'
            # A source in a subfolder (audio/audbag.cpp) keeps that folder in its object path, as the image's objects do.
            folder_part = Path('.') if library else Path(name).parent
            if folder_part != Path('.'):
                prefix += str(folder_part).replace('/', '\\') + '\\'
                (output / 'objects' / folder_part).mkdir(parents=True, exist_ok=True)
            stem = aliases.get(name, src.stem)
            obj = prefix + stem + '.obj'
            members[group].append(obj)
            assembly = src.suffix.lower() == '.asm'
            # /Zi PDBs are private to this build (including workers).
            if assembly:
                cmd = 'ml /nologo ' + ' '.join(spec['asm_flags'])
                args = []
            else:
                flags = spec['vqa_flags' if library else 'game_flags']
                args = ['/I' + str(VQA), *flags]
                cmd = 'cl /nologo /c /Fdcompiler.pdb /I"' + str(VQA) + '" ' + ' '.join(flags)
            # A checkout's absolute pathname changes VC6 RTTI emission and MASM dependency records.
            argument = src if library else Path('source') / name
            # Name suffixes for the .bss order, taken out of the object again (see vc6_suffix.py).
            unit = str(folder_part / stem).replace('\\', '/')
            defines = vc6_suffix.options(suffixes, unit) if suffixes and group == 'game' and not assembly else []
            if defines:
                response = Path('objects') / folder_part / (stem + '.rsp')
                write_changed(output / response, '\n'.join(defines) + '\n')
                args.append('@' + str(response))
                cmd += ' ' + args[-1]
            rule = f'\t{cmd} /Fo$@ "{argument}"'
            steps[obj] = {'tool': 'ml' if assembly else 'cl', 'args': args, 'argument': str(argument), 'source': str(src),
                          'digest': hashlib.sha256('\n'.join([rule, *defines, *toolchain]).encode()).hexdigest()}
            lines.extend([f'{obj}: "{src}"', rule, *([STRIP_SUFFIXES] if defines else []), ''])
    res = source / spec['resource']
    if res.suffix.lower() == '.res':
        resource_input = '"' + str(res) + '"'
    else:
        resource_input = 'sun.res'
        # Unlike objects, the resource has no deps.json entry. Rebuild when its command changes too.
        lines.extend([f'sun.res: "{res}" build.nmk', '\trc ' + ' '.join(spec['resource_flags']) + f' /i "{source}" /fo $@ "{res}"', ''])
    import_libraries = []
    for name in spec.get('import_libraries', []):
        lines.extend(import_library_rules(output, source / name, Path('source') / name))
        import_libraries.append(Path(name).stem + '.lib')
    # As the VC6 IDE links a project: the C++ of every group, the resources, then the assembly of every group.
    objects = [obj for group in ('game', 'assembly', 'vqa', 'vqm') for obj in members[group]]
    inputs = ([o for o in objects if steps[o]['tool'] == 'cl'] + [resource_input] + [o for o in objects if steps[o]['tool'] == 'ml'])
    write_changed(output / 'link.rsp', '\n'.join(spec['link_flags'] + [f'/LIBPATH:"{d}"' for d in library_dirs(game)] +
                                                 ['/out:Game.exe', '/pdb:Game.pdb'] + inputs +
                                                 [s + '.lib' for s in spec['libraries']]) + '\n')
    # LINK searches its working directory first, so a generated import library takes the place of an SDK one.
    linker = ws_toolchain.game_linker(game)
    write_changed(output / 'linker.json', json.dumps(linker, indent=2) + '\n')
    command = 'link' if linker['path'] == 'link' else '"' + linker['path'] + '"'
    lines.extend(['Game.exe: link.rsp linker.json ' + ' \\\n '.join(inputs + import_libraries), f'\t{command} /nologo @link.rsp', ''])
    makefile = output / 'build.nmk'
    write_changed(makefile, '\n'.join(lines))
    return makefile, steps


AMBIGUOUS = re.compile(r'^(\S+\.obj): several units have this object file name', re.M)


def library_folder(game):
    """The toolchain library folder game.toml names for comparisons (the C runtime and SDK import libraries)."""
    return ws_paths.LOCAL / 'toolchains' / ws_paths.game(game)['toolchain']['comparison_library_dir']


def library_dirs(game):
    """Toolchain folders game.toml names to search before the VC98 libraries, for SDK archives the game linked from another
    SDK (e.g. the DirectX 6.1 DXGUID.LIB). LINK gets them as /LIBPATH; comparisons as earlier library roots."""
    return [ws_paths.LOCAL / 'toolchains' / d for d in ws_paths.game(game)['toolchain'].get('library_dirs', [])]


def defined_symbols(data):
    """External, static and label definitions in an ordinary VC6 COFF object, in the MAP's byte spelling."""
    offset, count = struct.unpack_from('<II', data, 8)
    strings = offset + count * 18
    index = 0
    while index < count:
        name, _, section, _, storage, aux = struct.unpack_from('<8sIhHBB', data, offset + index * 18)
        index += 1 + aux
        if section <= 0 or storage not in (2, 3, 6):
            continue
        if name.startswith(bytes(4)):
            start = strings + int.from_bytes(name[4:], 'little')
            name = data[start:data.index(bytes(1), start)]
        yield name.rstrip(bytes(1))


def bind_map_lines(manifest, map_path, objects, name, modules):
    """LINK prints only basenames for direct objects. Bind a row only when one candidate defines its symbol."""
    paths = {m['id']: objects / m['object_path'] for m in modules}
    owners = {}
    for unit, path in paths.items():
        try:
            for symbol in defined_symbols(path.read_bytes()):
                owners.setdefault(symbol, set()).add(unit)
        except (ValueError, struct.error) as exc:
            print(f'Warning: cannot disambiguate {name} via {path}: {exc}')
            return

    data = map_path.read_bytes()
    lines = {}
    for number, line in enumerate(data.splitlines(), 1):
        fields = line.split()
        if len(fields) < 4 or fields[-1] != name.encode() or not re.fullmatch(rb'[0-9a-fA-F]{4}:[0-9a-fA-F]{8}', fields[0]):
            continue
        candidates = owners.get(fields[1], set())
        if len(candidates) == 1:
            lines.setdefault(next(iter(candidates)), []).append(number)
    for unit, numbers in lines.items():
        manifest['map_sha256'] = hashlib.sha256(data).hexdigest()
        manifest['inputs'].append({'id': unit, 'map_object': name, 'path': paths[unit].as_posix(), 'unit': unit, 'map_lines': numbers})


def draft_link_inputs(project, output, map_name, library_roots, path):
    """Write the objects list with diffzilla and return its messages, or None without a list. The build itself does not need one."""
    exe = ws.diffzilla_exe()
    if not exe.is_file():
        print('Note: diffzilla is not installed, so there is no objects list for ws compare. Run ws toolchain install diffzilla, then build again.',
              flush=True)
        return None
    done = subprocess.run([str(exe), 'link-inputs', str(project), '--map', str(output / map_name),
                           '--rebuilt-root', str(output / 'objects'),
                           *[a for root in library_roots for a in ('--library-root', str(root))], '--out', str(path)],
                          capture_output=True, text=True, errors='replace')
    if done.returncode or not path.is_file():
        print('Warning: no objects list for the linked comparison:\n' + (done.stderr or done.stdout)[-1500:], flush=True)
        return None
    return done.stderr + done.stdout


def link_inputs(game, output, map_name, library_roots, *, project=None):
    """Draft the objects list for diffzilla, resolving duplicate direct object names against the MAP."""
    path = output / 'link-inputs.json'
    path.unlink(missing_ok=True)
    project = project or ws_paths.project(game)
    messages = draft_link_inputs(project, output, map_name, library_roots, path)
    if messages is None:
        return
    manifest = json.loads(path.read_text(encoding='utf-8'))
    # The manifest schema is closed. Linker provenance stays in linker.json and BUILD.json.
    taken = {i['id'] for i in manifest['inputs']} | {i.get('unit') for i in manifest['inputs']}
    ambiguous = set(AMBIGUOUS.findall(messages))
    if ambiguous:
        modules = ws_paths.project_modules(game, folder=project)
        for name in sorted(ambiguous):
            objects = output / 'objects'
            found = [m for m in modules if m['object_path'] and Path(m['object_path']).name.lower() == name.lower()
                     and (objects / m['object_path']).is_file()]
            if any(m['id'] in taken for m in found):
                continue
            if len(found) > 1:
                bind_map_lines(manifest, output / map_name, objects, name, found)
            elif found and found[0]['object_path'].lower() == name.lower():
                unit = found[0]['id']
                manifest['inputs'].append({'id': unit, 'map_object': name, 'path': (objects / name).as_posix(), 'unit': unit})
    path.write_text(json.dumps(manifest, indent=2) + '\n', encoding='utf-8')


def source_state(source):
    """Commit and dirty flag of the git checkout that holds the source tree."""
    repo = Path(source).parent
    commit = subprocess.run(['git', '-C', repo, 'rev-parse', 'HEAD'], capture_output=True, text=True).stdout.strip() or None
    dirty = bool(subprocess.run(['git', '-C', repo, 'status', '--porcelain', '--untracked-files=no', '--', Path(source).name],
                                capture_output=True, text=True).stdout.strip())
    return commit, dirty


def build_project(game, source):
    target = ws_paths.game(game)
    folder = target_folder(target, source.parent)
    checkout_spec = folder / 'game.toml'
    if checkout_spec != target['path'] and checkout_spec.is_file():
        checkout = tomllib.loads(checkout_spec.read_text(encoding='utf-8'))
        return folder / checkout['project']
    return target['project']


def build_main(game, argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument('label', nargs='?')
    parser.add_argument('--full', action='store_true', help='rebuild every object instead of only the stale ones')
    parser.add_argument('--other-source', type=Path, help='build another code tree; output goes beside the --layout file')
    parser.add_argument('--layout', type=Path, help='untracked file-list overlay for --other-source (see prepare)')
    args = parser.parse_args(argv)
    if bool(args.other_source) != bool(args.layout):
        raise SystemExit('--other-source and --layout go together')
    layout = 'other' if args.other_source else 'public'
    overlay = args.layout
    root = args.layout.resolve().parent / 'build' if args.other_source else ws_paths.build_root(game)
    source = args.other_source.resolve() if args.other_source else ws_paths.source(game)
    stamp = root / 'BUILD.json'
    output = root / 'native'
    if args.full and output.exists():
        ws_paths.reset(output)  # a clean folder, as the original full build had (and a fresh compiler.pdb)
    with output_lock(output):
        stamp.unlink(missing_ok=True)
        makefile, steps = prepare(game, source, layout, output, overlay)
        compiled = build_target(game, makefile, source, 'Game.exe', steps, full=args.full)
        objects = set(steps)
        absent = [obj for obj in objects if not (output / obj).is_file()]
        if absent:
            raise SystemExit('Build did not produce: ' + ', '.join(sorted(absent)))
        project = build_project(game, source)
        # Incremental builds can still contain the former comparison-only import files.
        (output / 'objects/imports.obj').unlink(missing_ok=True)
        (output / 'imports.asm').unlink(missing_ok=True)
        if not args.other_source or (source.parent / 'game.toml').is_file():
            link_inputs(game, output, 'Game.map', [output, *library_dirs(game), library_folder(game)], project=project)
        missing = [m['name'] for m in ws_paths.project_modules(game, folder=project)
                   if not m['object_path'] or not (output / 'objects' / m['object_path']).is_file()]
        commit, dirty = source_state(source)
        info = {'label': args.label or layout, 'source': str(source), 'source_commit': commit, 'source_dirty': dirty,
                'full': args.full, 'compiled': len(compiled), 'objects': len(objects), 'modules_without_object': missing,
                'linker': json.loads((output / 'linker.json').read_text()), 'rebuilt_since': []}
        stamp.write_text(json.dumps(info, indent=2) + '\n')
    print(json.dumps({k: v for k, v in info.items() if k != 'rebuilt_since'}, indent=2))


def unit_main(game, argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument('module')
    parser.add_argument('--worker', default='unit', help='private worker folder (default); ignored with --into-build')
    parser.add_argument('--into-build', action='store_true',
                        help='compile into the game build (local/build/GAME/native), where diffzilla reads objects')
    parser.add_argument('--link', action='store_true', help='with --into-build: relink Game.exe afterwards')
    parser.add_argument('--compare', action='store_true')
    parser.add_argument('--source', type=Path, help='code tree to build (default: the game source), e.g. a worker checkout')
    args = parser.parse_args(argv)
    name = args.module.replace('\\', '/').removeprefix('code/')
    module = ws_paths.project_module(name, game) or ws_paths.project_module(name.replace('/', '\\'), game)
    if not module:
        raise SystemExit(f'Unknown {game} module: {args.module}')
    if not module['object_path']:
        raise SystemExit('No object path for ' + module['name'])
    if args.link and not args.into_build:
        raise SystemExit('--link goes with --into-build')
    if args.into_build:
        if args.source:
            raise SystemExit('--into-build builds the game source; use --worker for another tree')
        root = ws_paths.native_root(game)
        source = ws_paths.source(game)
    else:
        if Path(args.worker).name != args.worker or args.worker in ('', '.', '..'):
            raise SystemExit('Expected a single worker name')
        root = ws_paths.worker_root(args.worker, game)
        source = args.source.resolve() if args.source else ws_paths.source(game)
    target = str(Path('objects') / module['object_path'])
    with output_lock(root):
        makefile, steps = prepare(game, source, 'public', root)
        if target not in steps:
            raise SystemExit('No public source produces ' + target)
        build_target(game, makefile, source, target, steps, only=target)
        if args.link:
            build_target(game, makefile, source, 'Game.exe', steps)
            if args.into_build:
                link_inputs(game, root, 'Game.map', [root, *library_dirs(game), library_folder(game)])
        if args.into_build:
            stamp = ws_paths.build_root(game) / 'BUILD.json'
            if stamp.is_file():
                info = json.loads(stamp.read_text())
                info['rebuilt_since'] = sorted(set(info.get('rebuilt_since', [])) | {module['name']})
                info['source_dirty'] = info.get('source_dirty') or source_state(source)[1]
                if args.link:
                    info['linker'] = json.loads((root / 'linker.json').read_text())
                info['linked_since'] = info.get('linked_since', False) or args.link
                stamp.write_text(json.dumps(info, indent=2) + '\n')
    if args.compare:
        spec = ws_paths.game(game)
        project = ws.project_copy(spec, root / 'compare-project')
        output = root / 'scores.json'
        code, error, _ = ws.run_diff(spec, project, root / 'objects', output, ('--unit', module['id']))
        if code:
            raise SystemExit(error)
        print(json.dumps(ws.unit_summary(json.loads(output.read_bytes())), indent=2))


if __name__ == '__main__':
    command = argparse.ArgumentParser(description=__doc__)
    command.add_argument('action', choices=['build', 'unit'])
    command.add_argument('game')
    selected = command.parse_args(sys.argv[1:3])
    main = build_main if selected.action == 'build' else unit_main
    main(selected.game, sys.argv[3:])
