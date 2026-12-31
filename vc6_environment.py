"""Pinned VC6 compiler profile, dispatched only through the shared legacy tool launcher."""
import hashlib
import json
import os
import pathlib
import vc5_environment as vc5

MANIFEST = pathlib.Path(__file__).resolve().parent / 'vc6/toolchain.json'
# Environments: the service pack tools (vc6), the original release (vc6-rtm, see vc6_rtm_environment.py) and Service Pack 4 (vc6-sp4).
MANIFESTS = {'vc6': MANIFEST, 'vc6-rtm': MANIFEST.with_name('toolchain-rtm.json'), 'vc6-sp4': MANIFEST.with_name('toolchain-sp4.json')}


def configuration(profile='vc6'):
    manifest = json.loads(MANIFESTS[profile].read_text(encoding='utf-8'))
    root = pathlib.Path(manifest['root'])
    if not root.is_absolute():
        root = vc5.TOOLCHAINS / root  # installed by `ws toolchain install` (vc6-compiler, vc6-headers)
    return manifest, root.resolve()


def compiler(tool="cl6"):
    return configuration()[1] / ("VC98/Bin/LINK.EXE" if tool == "link6" else "VC98/Bin/CL.EXE")


def dune_preflight(ambient=None):
    vc5.preflight(ambient)
    return check_components(ambient)


def check_components(ambient=None, extras=(), profile='vc6'):
    manifest, root = configuration(profile)
    pins = {}
    for entry in manifest['components']:
        path = (root / entry['path']).resolve()
        if not path.is_relative_to(root) or not path.is_file():
            raise vc5.ToolchainError('Missing VC6 component: ' + str(path))
        if vc5.sha(path) != entry['sha256']:
            raise vc5.ToolchainError('VC6 component hash differs from reviewed manifest: ' + str(path))
        pins[path] = entry['sha256']
    all_files = dict(pins)
    for component in extras:
        for entry in component['files']:
            path = root / entry['path']
            if not path.is_file() or vc5.sha(path) != entry['sha256']:
                raise vc5.ToolchainError('Missing or changed VC6 component: ' + str(path))
            all_files[path] = entry['sha256']
            if path.suffix.lower() in {'.exe', '.dll'}:
                pins[path] = entry['sha256']
    private = [root / 'VC98/Bin', root / 'Common/MSDev98/Bin']
    dependencies = []
    for path in pins:
        for name in vc5.pe_imports(path):
            found = next((folder / name for folder in [path.parent, *private, *vc5.system_dirs(ambient or os.environ)]
                          if (folder / name).is_file()), None)
            if found is None:
                raise vc5.ToolchainError('Missing VC6 DLL ' + name + ' required by ' + str(path))
            found = found.resolve()
            if found.is_relative_to(root) and found not in pins:
                raise vc5.ToolchainError('Unpinned VC6 DLL: ' + str(found))
            vc5.pe_imports(found)  # Check the real x86 dependency, including system DLLs.
            dependencies.append({'component': str(path), 'dll': name, 'path': str(found)})
    include = root / 'VC98/Include'
    headers = {p.relative_to(include).as_posix(): vc5.sha(p) for p in sorted(include.rglob('*')) if p.is_file()}
    digest = hashlib.sha256(json.dumps(headers, sort_keys=True).encode()).hexdigest()
    if len(headers) != manifest['headers']['files'] or digest != manifest['headers']['tree_sha256']:
        raise vc5.ToolchainError('VC6 headers differ from reviewed SDK inventory')
    fingerprint = hashlib.sha256((vc5.sha(MANIFESTS[profile]) + vc5.sha(pathlib.Path(__file__)) + ''.join(c['manifest_sha256'] for c in extras)).encode()).hexdigest()
    return {'status': 'ready', 'sdk': str(root), 'fingerprint': fingerprint,
            'files': [{'path': str(p), 'sha256': h} for p, h in all_files.items()], 'dependencies': dependencies,
            'headers': manifest['headers']}


def dune_environment(ambient=None, *, linker=False):
    vc5.quiet_loader_errors()
    source = dict(os.environ if ambient is None else ambient)
    dune_preflight(source)
    _, root = configuration()
    env = {k: v for k, v in source.items() if k.upper() not in vc5.CLEAN}
    env['PATH'] = os.pathsep.join([str(root / 'VC98/Bin'), str(root / 'Common/MSDev98/Bin'),
                                  *map(str, vc5.system_dirs(source)), source.get('PATH', '')])
    env['INCLUDE'] = str(root / 'VC98/Include')
    env['LIB'] = str(vc5.VC / 'LIB') if linker else str(root / 'VC98/Lib')
    env['VCINSTALLDIR'] = str(root / 'VC98')
    env['VSINSTALLDIR'] = str(root)
    return env


def include_flags():
    return ['/X', '/I' + str(configuration()[1] / 'VC98/Include')]

TOOLS = {
    'cl': 'VC98/Bin/CL.EXE', 'link': 'VC98/Bin/LINK.EXE', 'lib': 'VC98/Bin/lib.exe',
    'ml': 'VC98/Bin/ml.exe', 'nmake': 'VC98/Bin/nmake.exe', 'cvtres': 'VC98/Bin/CVTRES.EXE',
    'rc': 'Common/MSDev98/Bin/RC.EXE',
}


def preflight(ambient=None, *, tool=None, profile='vc6'):
    from ws_toolchain import component
    if tool and tool.lower().removesuffix('.exe') not in TOOLS:
        raise vc5.ToolchainError('Unknown VC6 tool: ' + tool)
    return check_components(ambient, [component(profile + cid) for cid in ('-build-tools', '-sdk')], profile)


def environment(ambient=None, *, tool=None, profile='vc6'):
    vc5.quiet_loader_errors()
    source = dict(os.environ if ambient is None else ambient)
    preflight(source, tool=tool, profile=profile)
    _, root = configuration(profile)
    env = {k: v for k, v in source.items() if k.upper() not in vc5.CLEAN}
    env['PATH'] = os.pathsep.join(map(str, [root / 'VC98/Bin', root / 'Common/MSDev98/Bin', *vc5.system_dirs(source)]))
    env['INCLUDE'] = os.pathsep.join(str(root / p) for p in ('VC98/Include', 'VC98/ATL/Include', 'VC98/MFC/Include'))
    env['LIB'] = str(root / 'VC98/Lib')
    env['VCINSTALLDIR'] = str(root / 'VC98')
    env['VSINSTALLDIR'] = str(root)
    return env


def run_tool(tool, args, *, ambient=None, profile='vc6', **kwargs):
    return vc5.run_tool(tool, args, ambient=ambient, native_vc6=profile, **kwargs)
