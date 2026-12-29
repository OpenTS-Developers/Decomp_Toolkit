"""The Dune build inventory (from build.vc5.toml, see dune_build) and the receipts the Dune audits read."""
import csv
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import struct
import time

import ws_paths

ROOT = Path(__file__).resolve().parents[1]
SRC = ws_paths.source()


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def description(source_root=SRC):
    from dune_build import description as read
    return read(source_root)


def objects(name='ORDERED_OBJECTS', source_root=SRC):
    """Object paths below objects/: GAME_OBJECTS (direct LINK inputs in order), VQA_OBJECTS (archive members in code order),
    VQA_ARCHIVE_OBJECTS (every archive member), ORDERED_OBJECTS (the code order) or BUILD_OBJECTS (everything)."""
    from dune_build import providers
    items = providers(source_root)
    select = {'GAME_OBJECTS': lambda p: p['group'] == 'Game',
              'VQA_OBJECTS': lambda p: p['group'] in ('VQALib', 'VQM') and p['ordered'],
              'VQA_ARCHIVE_OBJECTS': lambda p: p['group'] in ('VQALib', 'VQM'),
              'ORDERED_OBJECTS': lambda p: p['ordered'],
              'BUILD_OBJECTS': lambda p: True}
    if name not in select:
        raise ValueError('Unknown object list: ' + name)
    return [p['object'] for p in items if select[name](p)]


def dxguid_link_flags(source_root=SRC):
    return ['/INCLUDE:' + symbol for symbol in description(source_root)['dxguid_symbols']]


def vqalib_source(source_root=SRC, group='VQALib'):
    """The source folder of the VQA player (VQALib) or its codecs (VQM), relative to the game repository."""
    from dune_build import library_source
    return library_source(group, '.', source_root)


def inventory(source_root=SRC):
    from dune_build import providers
    # Both archives belong to the same VQALib source project in the source-order evidence.
    items = providers(source_root)
    for item in items:
        del item['ordered'], item['listing']
        if item['group'] == 'VQM':
            item['group'] = 'VQALib'
    return items


def masm_function_extent_sources(source_root=SRC):
    """Sources build.vc5.toml marks with listing = true; anything but a MASM provider refuses before building."""
    from dune_build import providers
    marked = {name for name, setting in description(source_root).get('sources', {}).items() if setting.get('listing')}
    entries = [p for p in providers(source_root) if p['listing']]
    if len(entries) != len(marked) or any(p['tool'] != 'ml' for p in entries):
        raise ValueError('Unsupported MASM function-extent source: ' + ', '.join(sorted(marked)))
    return {p['source'] for p in entries}


def argv(text):
    if os.name != 'nt':
        import shlex
        return shlex.split(text)
    count = ctypes.c_int()
    parse = ctypes.windll.shell32.CommandLineToArgvW
    parse.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_int)]
    parse.restype = ctypes.POINTER(ctypes.c_wchar_p)
    result = parse(text, ctypes.byref(count))
    if not result:
        raise ctypes.WinError()
    try:
        return [result[i] for i in range(count.value)]
    finally:
        free = ctypes.windll.kernel32.LocalFree
        free.argtypes = [ctypes.c_void_p]; free.restype = ctypes.c_void_p
        free(result)


def compile_commands(log, source_root=SRC):
    known = {p['source']: p for p in inventory(source_root)}
    result = {}
    for line in log.splitlines():
        line = line.strip()
        if not re.match(r'(?i)^(?:"[^"]+\.exe"|[^\s"]+\.exe)\s', line):
            continue
        command = argv(line)
        for argument in command[1:]:
            candidate = argument.split(',')[0].replace('\\', '/').removeprefix('./')
            if '/recorded/code/' in candidate:
                candidate = candidate.rsplit('/recorded/', 1)[1]
            if candidate in known:
                if candidate in result:
                    raise ValueError('Multiple native compile commands for ' + candidate)
                result[candidate] = command
    return result


DPLAY_HEADERS = ('DPLAY.H', 'DPLOBBY.H')  # DirectX 5 DirectPlay headers; VC5 ships the older DirectX 3 DPLAY.H
DIRECTX = ws_paths.LOCAL / 'toolchains/vc5/DXSDK52'  # the installed directx52-sdk component


def directx_include():
    """The DirectX 5.2 headers; {directx} in build.vc5.toml."""
    return DIRECTX / 'Include'


def dplay_include(output):
    """Stage the DirectPlay headers of the installed directx52-sdk component as <output>/include/lib/*.h, so that
    #include "lib/dplay.h" resolves without putting the other DirectX 5 headers on the VC5 include path."""
    installed = directx_include()
    folder = Path(output).resolve() / 'include'
    for name in DPLAY_HEADERS:
        source = installed / name
        if not source.is_file():
            raise SystemExit('Missing ' + str(source) + ': install the DirectX 5.2 SDK files (ws toolchain install directx52-sdk)')
        target = folder / 'lib' / name.lower()
        data = source.read_bytes()
        if not target.is_file() or target.read_bytes() != data:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
    return folder


def capture(label=None):
    """A full build (dune_build) with receipts for the Dune audits: the actual commands, objects and COFF records.

    The canonical build always lands in ws_paths.build_root(): receipts at the top, NMAKE output in native/.
    Both are emptied first. The label and source commit are stamped in BUILD.json instead of the folder name."""
    from vc5_environment import preflight, tool_path
    from dune_link_order import map_coff_object
    import ws_paths
    source_root = SRC
    run = ws_paths.reset(ws_paths.build_root())
    # TASM 4 misparses long output arguments as listing paths. Keep the native root short.
    output = ws_paths.native_root()
    output.mkdir(parents=True)
    providers = inventory(source_root)
    folders = ('code', 'asm', vqalib_source(source_root), vqalib_source(source_root, 'VQM'))
    snapshot = lambda folder: {Path(os.path.relpath(p, source_root)).as_posix(): sha(p)
                               for p in (source_root / folder).rglob('*') if p.is_file()}
    snapshots = {folder: snapshot(folder) for folder in folders}
    make_sha = sha(source_root / 'build.vc5.toml')
    save = lambda name, value: (run / name).write_text(json.dumps(value, indent=2) + '\n', encoding='utf-8')
    from dune_build import check_masm, link_tool
    tools = {'nmake', 'link', 'lib', *[p['tool'] for p in providers]}
    spec = description(source_root)
    environments = {tool: check_masm() if tool == 'ml' and spec.get('masm') == 'vc6' else preflight(tool=tool)
                    for tool in tools}
    environments['linker'] = link_tool(spec)
    extent_sources = masm_function_extent_sources(source_root)
    if extent_sources - {p['source'] for p in providers if p['tool'] == 'ml'}:
        raise ValueError('MASM extent registry contains a non-provider')
    extent_captures = {}
    if extent_sources:
        from masm_function_extents import capture_before
        extent_captures = {p['source']: capture_before(source_root, p['source'], output / 'objects' / p['object'])
                           for p in providers if p['source'] in extent_sources}
    start = time.perf_counter()
    from dune_build import build as full_build
    info = full_build(label, full=True)
    log = (output / 'nmake.log').read_text(encoding='mbcs', errors='replace')
    (run / 'nmake.log').write_text(log, encoding='utf-8')
    save('source-snapshot.json', snapshots['code']); save('assembly-source-snapshot.json', snapshots['asm'])
    save('vqalib-source-snapshot.json', {**snapshots[folders[2]], **snapshots[folders[3]]})
    save('native-build.json', {'exit_code': 0, 'seconds': time.perf_counter()-start,
                             'description_sha256': make_sha, 'output': str(output)})
    commands = compile_commands(log, source_root)
    if set(commands) != {p['source'] for p in providers}:
        raise ValueError('NMAKE compile commands do not cover the maintained inventory')
    results = []
    for provider in providers:
        original = output / 'objects' / provider['object']
        producer_contract = None
        if provider['source'] in extent_captures:
            from masm_function_extents import capture_after
            producer_contract = capture_after(extent_captures[provider['source']], commands[provider['source']])
        obj, conversion = map_coff_object(original, run / 'coff-conversions' / provider['object'],
                                          producer_contract=producer_contract)
        data = coff(obj)
        procedures = {}
        if provider['tool'] in ('tasm', 'ml'):
            text = (source_root / provider['source']).read_text(encoding='utf-8', errors='replace')
            names = re.findall(r'(?im)^\s*([A-Za-z_?@$][\w?@$]*)\s+proc\b', text)
            names += re.findall(r'(?im)^\s*proc\s+([A-Za-z_?@$][\w?@$]*)\s+C\b', text)
            names = {n if n.startswith('_') else '_' + n for n in names}
            from dune_source_layout import source_memberships
            import tomllib
            native = ws_paths.project()
            modules = [tomllib.loads(p.read_text(encoding='utf-8')) for p in (native/'modules').glob('*.toml')]
            owners = source_memberships(modules).get(provider['source'], set())
            contributions = {r['id']:r for p in (native/'contribs').glob('*.csv') for r in csv.DictReader(p.open(encoding='utf-8'))}
            symbols = [r for p in (native/'symbols').glob('*.csv') for r in csv.DictReader(p.open(encoding='utf-8'))]
            procedures = {}
            for symbol in data['symbols']:
                if symbol['section'] <= 0 or symbol['name'] not in names: continue
                matches = [s for s in symbols if s['kind']=='function' and s['name']==symbol['name']
                           and contributions.get(s['contribution'],{}).get('module') in owners]
                if len(matches)!=1:
                    raise ValueError('Assembly PROC requires one native owner/name identity: '+symbol['name'])
                procedures[symbol['name']] = matches[0]['id']
            if provider['tool'] == 'tasm':
                data['functions'] = [s for s in data['symbols'] if s['section'] > 0 and s['name'] in procedures]
        results.append({'source': provider['source'], 'source_sha256': sha(source_root / provider['source']),
                        'source_bytes': (source_root / provider['source']).stat().st_size, 'group': provider['group'],
                        'dsp': 'NMAKE', 'build_tool': provider['tool'], 'exit_code': 0,
                        'command': commands[provider['source']], 'object': obj.relative_to(ROOT).as_posix(),
                        'object_sha256': sha(obj), 'native_object': str(original), 'native_object_sha256': sha(original),
                        'conversion': conversion, 'asm_procedures': procedures, 'coff': data})
    if make_sha != sha(source_root / 'build.vc5.toml') or any(
            before != snapshot(folder) for folder, before in snapshots.items()):
        raise ValueError('Native build inputs changed during capture')
    summary = {'sources':len(results), 'declared_sources':len(results), 'compiled':len(results), 'failed':0,
               'empty_sources':sum(r['source_bytes']==0 for r in results),
               'defined_function_records':sum(len(r['coff']['functions']) for r in results),
               'compiler_sha256':sha(tool_path('cl')), 'tool_environments':environments, 'results':results,
               'native_output':str(output), 'link_exit_code':0, 'description_sha256':make_sha,
               'archives': {}}
    for group, members in archive_groups(source_root).items():
        archive = output / (group + '.lib')
        summary['archives'][group] = {'path': str(archive), 'sha256': sha(archive), 'objects': len(members)}
    summary['vqalib'] = summary['archives']['VQALib']
    save('build-summary.json',summary)
    return summary


def coff(path):
 b=path.read_bytes();machine,n,timestamp,ptr,count,opt,flags=struct.unpack_from('<HHIIIHH',b)
 if machine!=0x14c or opt!=0 or ptr+18*count+4>len(b):raise ValueError('Not ordinary i386 COFF')
 strings=b[ptr+18*count:];length=int.from_bytes(strings[:4],'little')
 if length>len(strings):raise ValueError('Truncated strings')
 sections=[]
 for i in range(n):
  name,vs,va,size,raw,reloc,line,nreloc,nline,chars=struct.unpack_from('<8sIIIIIIHHI',b,20+i*40)
  sections.append({'name':name.rstrip(b'\0').decode('ascii'),'size':size,'raw':raw,'flags':chars})
 symbols=[];i=0
 while i<count:
  off=ptr+18*i;rawname=b[off:off+8]
  if rawname[:4]==b'\0'*4:
   start=int.from_bytes(rawname[4:],'little')
   name=strings[start:strings.find(b'\0',start)].decode('utf-8',errors='replace')
  else:name=rawname.rstrip(b'\0').decode('utf-8',errors='replace')
  value,section,typ,storage,aux=struct.unpack_from('<IhHBB',b,off+8)
  symbols.append({'index':i,'name':name,'value':value,'section':section,'type':typ,'storage':storage,'aux':aux})
  i+=1+aux
 return {'sections':sections,'symbols':symbols,'functions':[s for s in symbols if s['section']>0 and (s['type']&0x30)==0x20]}


def archive_groups(source_root):
    from dune_build import providers
    groups = {}
    for provider in providers(source_root):
        if provider['group'] != 'Game':
            groups.setdefault(provider['group'], []).append(provider['object'])
    return groups


def validate_link_inputs(args, output, source_root=SRC):
    """Check all direct objects, libraries and forced symbols against the checkout that supplied the build."""
    from dune_build import libraries
    output = Path(output).resolve()
    spec = description(source_root)
    game = objects('GAME_OBJECTS', source_root)
    forced = [arg for arg in args if arg.lower().startswith(('/include:', '/wholearchive'))]
    expected = dxguid_link_flags(source_root) + ['/INCLUDE:' + symbol for symbol in spec['link'].get('include', [])]
    if forced != expected:
        raise ValueError('Forced LINK inputs differ from build.vc5.toml')
    inputs = [(source_root / arg).resolve() for arg in args
              if not arg.startswith('/') and Path(arg).suffix.lower() in ('.obj', '.lib')]
    ordered = [output / 'objects' / obj for obj in game] + [(source_root / lib).resolve() for lib in libraries(spec, output)]
    if inputs != ordered:
        raise ValueError('LINK objects or libraries differ from the ordered inputs in build.vc5.toml')
    return game


def verify_archive(output, source_root, group, objects):
    from dune_binary_providers import parse_archive
    archive = output / (group + '.lib')
    expected = [output / 'objects' / obj for obj in objects]
    rsp = (output / (group.lower() + '.rsp')).read_text().replace('\n', ' ')
    args = argv('lib.exe ' + rsp)[1:]
    if [(source_root / arg).resolve() for arg in args if not arg.startswith('/')] != expected:
        raise ValueError('LIB response differs from declared members of ' + group)
    if [(source_root / arg[5:]).resolve() for arg in args if arg.lower().startswith('/out:')] != [archive]:
        raise ValueError('Wrong LIB output for ' + group)
    actual = {}
    for member in parse_archive(archive.read_bytes()):
        if member.label in ('/', '//'):
            continue
        name = member.label.replace('\\', '/').rstrip('/').rsplit('/', 1)[-1]
        if name in actual:
            raise ValueError('Duplicate archive member: ' + name)
        actual[name] = member.payload
    if set(actual) != {path.name for path in expected}:
        raise ValueError('Archive differs from declared members of ' + group)
    converted = []
    for path in expected:
        data = path.read_bytes()
        if data[:1] == b'\x80':
            # LIB stores a TASM member as COFF. Compare a fresh conversion, excluding only the COFF timestamp.
            from dune_link_order import map_coff_object
            obj, _ = map_coff_object(path, output / 'archive-checks' / group / path.name)
            data = obj.read_bytes()
            payload = actual[path.name]
            if data[:4] + data[8:] != payload[:4] + payload[8:]:
                raise ValueError('Archive differs from checked OMF conversion: ' + path.name)
            converted.append(path.name)
        elif actual[path.name] != data:
            raise ValueError('Archive member differs from native object: ' + path.name)
    return converted


def verify_link(output):
    from dune_binary_providers import Coff, parse_archive
    from dune_resources import verify_resources
    output = Path(output).resolve()
    stamp = output.parent / 'BUILD.json'
    source_root = Path(json.loads(stamp.read_bytes())['source']).resolve() if stamp.is_file() else SRC
    args = argv('link.exe ' + (output / 'link.rsp').read_text().replace('\n', ' '))[1:]
    direct = validate_link_inputs(args, output, source_root)
    groups = archive_groups(source_root)
    maptext = (output / 'Dune2000.map').read_text()
    artifacts = ['Dune2000.exe', 'Dune2000.map', 'link.rsp', 'resource.res']
    expected = {}
    converted = []
    for group, members in groups.items():
        converted.extend(verify_archive(output, source_root, group, members))
        artifacts.extend([group + '.lib', group.lower() + '.rsp'])
        expected.update({Path(obj).name: group for obj in members})
    origins = re.findall(r'(?i)\b(volcheck|VQALib|VQM):([^\s:]+\.obj)\b', maptext)
    if not origins or any(expected.get(name) != group for group, name in origins):
        raise ValueError('MAP does not establish valid archive member extraction')
    extracted = list(dict.fromkeys(name for group, name in origins))
    declared = groups['volcheck'] + objects('VQA_OBJECTS', source_root)
    if 'VQM' in groups and extracted != [Path(obj).name for obj in declared]:
        raise ValueError('MAP differs from the declared archive code order')
    expected_guids = {option.split(':', 1)[1] for option in dxguid_link_flags(source_root)}
    guid_members = {}
    for member in parse_archive((DIRECTX / 'Lib/DXGUID.LIB').read_bytes()):
        if member.label in ('/', '//'):
            continue
        for symbol in Coff(member.payload).symbols.values():
            if symbol.name in expected_guids and symbol.storage == 2 and symbol.section > 0:
                if symbol.name in guid_members:
                    raise ValueError('Duplicate DXGUID archive symbol: ' + symbol.name)
                guid_members[symbol.name] = member.label.rstrip('/')
    linked_guids = dict(re.findall(r'(?im)^\s+[0-9a-f]+:[0-9a-f]+\s+(\S+)\s+[0-9a-f]+\s+dxguid:(\S+)\s*$', maptext))
    if set(guid_members) != expected_guids or linked_guids != guid_members:
        raise ValueError('MAP does not establish the complete DXGUID archive member inventory')
    return {'status':'passed','direct_game_objects':len(direct),'archive_members':len(expected),
            'archives': {group: len(members) for group, members in groups.items()},
            'dxguid_members': linked_guids,
            'archive_payloads_equal_native_objects':not converted,'verified_omf_conversions':converted,'extracted_members':extracted,
            'unextracted_members':sorted(set(expected)-set(extracted)),
            'resources':verify_resources(output/'Dune2000.exe',output/'resource.res'),
            'artifacts':{name:{'path':str(output/name),'sha256':sha(output/name)}
                         for name in artifacts},
            'scope':'native build/link contract; archive extraction may change original code order; no runtime or matching claim'}
