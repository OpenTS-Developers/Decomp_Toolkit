"""Toolchain resolver and component packs.

Components (toolkit/toolchains/<id>.toml) list every file with its install path, size and SHA-256, the media member it comes
from and the known sources. A component installs into its toolchain root, local/toolchains/<toolchain>/<path>, so the
VC5 components (compiler, headers, CRT) together form the DEVSTUDIO tree the VC5 tools expect. Each installed component
leaves a receipt in local/toolchains/<toolchain>/.components/<id>.json.

Install sources, all verified against the same hashes:
  - a pack built by pack() (local/packs/<id>.zip, the default; fetched from the release workspace.toml [packs] names when
    it is missing),
  - a directory: an existing installation or extracted media,
  - an archive or disc image (.zip, .7z, .iso; read with the Windows tar.exe/libarchive), also nested: a source of
    kind "container" names the member (e.g. a disc image inside a .7z) that holds the files.

The game's environment module (game.toml [toolchain] environment: vc5_environment, vc6_environment, vc6_rtm_environment) builds
PATH/INCLUDE/LIB from local/toolchains and runs the preflight: preflight(game), environment(game), run(game, tool, args).
"""
import datetime
import hashlib
import importlib
import json
import os
import shutil
import subprocess
import tomllib
import zipfile
from pathlib import Path

import ws_paths
from vc5_environment import ToolchainError
from ws_paths import ROOT, LOCAL, TOOLKIT

ENVIRONMENTS = {'vc5': 'vc5_environment', 'vc6': 'vc6_environment', 'vc6-rtm': 'vc6_rtm_environment', 'vc6-sp4': 'vc6_sp4_environment'}
MANIFESTS = TOOLKIT / 'toolchains'
TOOLCHAINS = LOCAL / 'toolchains'
PACKS = LOCAL / 'packs'
TAR = Path(os.environ.get('SystemRoot', r'C:\Windows')) / 'System32' / 'tar.exe'
ZIP_TIME = (1980, 1, 1, 0, 0, 0)


# --- environment -----------------------------------------------------------------------------------------------

def spec(game=ws_paths.DEFAULT_GAME):
    toolchain = ws_paths.game(game).get('toolchain', {})
    name = toolchain.get('environment')
    if name not in ENVIRONMENTS:
        raise ToolchainError(game + ': unknown toolchain environment ' + repr(name))
    return name, toolchain


def module(game=ws_paths.DEFAULT_GAME):
    return importlib.import_module(ENVIRONMENTS[spec(game)[0]])


def preflight(game=ws_paths.DEFAULT_GAME, tool=None):
    """Run the environment's checks (pinned files, DLL dependencies, hashes). Returns a short report."""
    if tool == 'psx-probe' and spec(game)[1].get('psx_probe'):
        import psx_probe
        return psx_probe.preflight(game)
    name, toolchain = spec(game)
    env = module(game)
    report = env.preflight(tool=tool) if tool else env.preflight()
    result = {'game': game, 'environment': name, 'status': report['status'], 'sdk': report['sdk'],
              'fingerprint': report['fingerprint'], 'pinned_files': len(report['files']),
              'dependency_checks': len(report['dependencies']), 'components': toolchain.get('components', [])}
    linker = game_linker(game, probe=True)
    if linker['path'] != 'link':
        result['linker'] = linker
        result['fingerprint'] = hashlib.sha256((report['fingerprint'] + json.dumps(linker, sort_keys=True)).encode()).hexdigest()
    optional = []
    for opt in toolchain.get('optional_tools', []):
        try:
            env.preflight(tool=opt)
            optional.append({'tool': opt, 'status': 'ready'})
        except Exception as error:  # optional tools may be absent on a machine
            optional.append({'tool': opt, 'status': 'unavailable', 'reason': str(error)})
    result['optional_tools'] = optional
    return result


def environment(game=ws_paths.DEFAULT_GAME, tool=None):
    return module(game).environment(tool=tool)


def game_linker(game, *, probe=False):
    """The LINK of the game's builds: its compiler's own, or the copy with the period CRT sort."""
    name, toolchain = spec(game)
    cid = {'vc6-sp4': 'vc6'}.get(name, name) + '-period-qsort'  # Service Pack 4 keeps the LINK of vc6.
    if cid not in toolchain.get('components', []):
        return {'component': {'vc5': 'vc5-rtm-compiler', 'vc6': 'vc6-compiler', 'vc6-rtm': 'vc6-rtm-compiler', 'vc6-sp4': 'vc6-sp4-compiler'}[name], 'path': 'link'}
    import period_qsort as period
    data = component(cid)
    root = toolchain_root(data)
    if status(cid) != 'installed':
        raise ToolchainError('Run ws toolchain install ' + cid)
    host = period.validate(data, root, probe)
    result = {'component': cid, 'path': str(root / 'LINK.EXE'), 'manifest_sha256': data['manifest_sha256'],
              'recipe': data['recipe'], 'sha256': {row['path']: row['sha256'] for row in data['inputs'] + data['files']}}
    if host:
        result['host_msvcrt_sha256'] = host
    return result


def run(game, tool, args, **kwargs):
    if tool == 'psx-probe' and spec(game)[1].get('psx_probe'):
        import psx_probe
        return psx_probe.run(game, args)
    if 'ambient' not in kwargs:  # short TEMP under local/tmp, as for builds (VC5 fails with long TEMP paths)
        temp = ws_paths.worker_temp('ws-run')
        temp.mkdir(parents=True, exist_ok=True)
        kwargs['ambient'] = dict(os.environ, TEMP=str(temp), TMP=str(temp))
    if tool.lower().removesuffix('.exe') == 'link':
        linker = game_linker(game)
        if linker['path'] != 'link':
            kwargs['executable'] = linker['path']
    return module(game).run_tool(tool, args, **kwargs)


# --- components ------------------------------------------------------------------------------------------------

def components():
    return {p.stem: p for p in sorted(MANIFESTS.glob('*.toml'))}


def component(cid):
    known = components()
    if cid not in known:
        raise ToolchainError('Unknown component ' + repr(cid) + '; known: ' + ', '.join(known))
    data = tomllib.loads(known[cid].read_text(encoding='utf-8'))
    if data.get('id') != cid:
        raise ToolchainError(str(known[cid]) + ' declares id ' + repr(data.get('id')))
    data['manifest_sha256'] = hashlib.sha256(known[cid].read_bytes()).hexdigest()
    return data


def expand(names):
    """Component ids, or game ids standing for the components their game.toml lists."""
    games = ws_paths.games()
    result = []
    for name in names:
        ids = ws_paths.game(name).get('toolchain', {}).get('components', []) if name in games else [name]
        result += [i for i in ids if i not in result]
    return result


def toolchain_root(data):
    """local/toolchains/<toolchain>/, or local/<root>/ for a component that names its own root (workspace tools such as diffzilla)."""
    return LOCAL / data['root'] if data.get('root') else TOOLCHAINS / data['toolchain']


def receipt_path(data):
    return toolchain_root(data) / '.components' / (data['id'] + '.json')


def sha_file(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as stream:
        for block in iter(lambda: stream.read(1 << 20), b''):
            digest.update(block)
    return digest.hexdigest()


def check(path, row):
    return path.is_file() and path.stat().st_size == row['size'] and sha_file(path) == row['sha256']


def verify(cid):
    """Installed files that are missing or differ from the manifest."""
    data = component(cid)
    root = toolchain_root(data)
    return [row['path'] for row in data['files'] if not check(root / row['path'], row)]


def status(cid):
    data = component(cid)
    receipt = receipt_path(data)
    if not receipt.is_file():
        return 'not installed'
    recorded = json.loads(receipt.read_text(encoding='utf-8'))
    if recorded.get('manifest_sha256') != data['manifest_sha256']:
        return 'installed from an older manifest'
    return 'installed'


# --- install ---------------------------------------------------------------------------------------------------

def tar(*args, **kwargs):
    if not TAR.is_file():
        raise ToolchainError('Archive sources need the Windows tar.exe (libarchive): ' + str(TAR))
    return subprocess.run([str(TAR), *map(str, args)], capture_output=True, check=True, **kwargs)


def members(archive):
    names = tar('-tf', archive).stdout.decode('utf-8', 'replace').splitlines()
    return {n.rstrip('/').casefold(): n for n in names if n and not n.endswith('/')}


def candidates(row):
    return [row['path']] + ([row['media']] if row.get('media') else [])


def stage_from_directory(data, source, stage):
    """Files by install or media path; otherwise by content (size and SHA-256), for sources with another layout such as
    an archaic-msvc checkout."""
    found, by_size = {}, None
    for row in data['files']:
        path = next((source / c for c in candidates(row) if check(source / c, row)), None)
        if path is None:
            if by_size is None:
                by_size = {}
                for item in source.rglob('*'):
                    if item.is_file() and '.git' not in item.parts:
                        by_size.setdefault(item.stat().st_size, []).append(item)
            path = next((p for p in by_size.get(row['size'], []) if sha_file(p) == row['sha256']), None)
        if path is None:
            raise ToolchainError(data['id'] + ': ' + row['path'] + ' not found under ' + str(source))
        found[row['path']] = path
    return found


def stage_from_archive(data, source, stage, depth=0):
    index = members(source)
    wanted = {}
    for row in data['files']:
        member = next((index[c.casefold()] for c in candidates(row) if c.casefold() in index), None)
        if member is None:
            break
        wanted[row['path']] = member
    else:
        listing = stage / 'members.txt'
        listing.write_text('\n'.join(sorted(set(wanted.values()))) + '\n', encoding='utf-8')
        target = stage / 'extracted'
        target.mkdir()
        tar('-xf', source, '-C', target, '-T', listing)
        return {path: target / member for path, member in wanted.items()}
    # Not a flat source: look for a container member that holds the files (e.g. a disc image inside a .7z).
    for src in data.get('sources', []):
        if src.get('kind') == 'container' and src.get('member', '').casefold() in index and depth == 0:
            inner_name = src['member']
            media = next((s for s in data['sources'] if s.get('name', '').casefold() == inner_name.casefold()), None)
            cache = ws_paths.cache_root() / 'media'
            cache.mkdir(parents=True, exist_ok=True)
            inner = cache / Path(inner_name).name
            if not (inner.is_file() and media and sha_file(inner) == media['sha256']):
                tar('-xf', source, '-C', cache, index[inner_name.casefold()])
            if media and sha_file(inner) != media['sha256']:
                raise ToolchainError(inner_name + ' from ' + str(source) + ' differs from the recorded media hash')
            return stage_from_archive(data, inner, stage, depth + 1)
    raise ToolchainError(data['id'] + ': ' + str(source) + ' holds neither the component files nor a known container')


def fetch_pack(kind, name, refresh=False):
    """local/packs/<name>, downloaded first from the release workspace.toml [packs] <kind> names when it is missing.
    refresh: download it again, replacing a pack of an older release.

    The download is not trusted: install() accepts only files whose size and SHA-256 match the manifest or game.toml.
    The public release URL comes first; gh, when present, is the fallback for private repositories."""
    pack = PACKS / name
    release = ws_paths.workspace().get('packs', {}).get(kind)
    if not release or (pack.is_file() and not refresh):
        return pack
    PACKS.mkdir(parents=True, exist_ok=True)
    tmp = pack.with_name(name + '.download')
    tmp.unlink(missing_ok=True)
    try:
        import http.client
        import urllib.request
        url = 'https://github.com/' + release['repo'] + '/releases/download/' + release['tag'] + '/' + name
        try:
            with urllib.request.urlopen(url, timeout=60) as response, open(tmp, 'wb') as out:
                shutil.copyfileobj(response, out)
        except (OSError, http.client.HTTPException) as error:
            tmp.unlink(missing_ok=True)
            done = shutil.which('gh') and subprocess.run(
                ['gh', 'release', 'download', release['tag'], '--repo', release['repo'], '--pattern', name, '--output', str(tmp)],
                capture_output=True, text=True)
            if not done or done.returncode or not tmp.is_file():
                raise ToolchainError(name + ': not downloaded from ' + url + ': ' + str(error)
                                     + '; put the pack in ' + str(PACKS) + ' or check the connection') from error
        os.replace(tmp, pack)
    finally:
        tmp.unlink(missing_ok=True)
    print('fetched ' + name + ' from ' + release['repo'] + ' ' + release['tag'])
    return pack


def default_source(data, refresh=False):
    pack = fetch_pack('toolchains', data['id'] + '.zip', refresh)
    if pack.is_file():
        return pack
    raise ToolchainError(data['id'] + ': no pack at ' + str(pack) + '; give --from <pack|directory|archive|disc image>')


def ensure_venv(path, version=None):
    import sys
    if version and not ('%d.%d' % sys.version_info[:2]).startswith(version):
        raise ToolchainError('this component needs Python ' + version + '; run ws with that Python')
    if not (path / 'Scripts' / 'python.exe').is_file():
        subprocess.run([sys.executable, '-m', 'venv', str(path)], check=True)


def install(cid, source=None):
    data = component(cid)
    if data.get('generated'):
        import period_qsort
        return period_qsort.install(data)
    if data.get('venv'):  # files go into a virtual environment created here first (its Python must match)
        ensure_venv(LOCAL / data['venv'], data.get('requires_python'))
    if source is None:
        cached = (PACKS / (cid + '.zip')).is_file()
        try:
            return install_from(data, default_source(data))
        except (ToolchainError, subprocess.CalledProcessError):
            if not cached or not ws_paths.workspace().get('packs', {}).get('toolchains'):
                raise
        return install_from(data, default_source(data, refresh=True))  # the cached pack is of another release
    return install_from(data, Path(source))


def install_from(data, source):
    cid = data['id']
    if not source.exists():
        raise ToolchainError(str(source) + ' does not exist')
    stage = ws_paths.reset(TOOLCHAINS / '.staging' / cid)
    try:
        found = (stage_from_directory if source.is_dir() else stage_from_archive)(data, source, stage)
        bad = [p for p, path in found.items() if not check(path, next(r for r in data['files'] if r['path'] == p))]
        if bad:
            raise ToolchainError(cid + ': ' + str(len(bad)) + ' files differ from the manifest, e.g. ' + ', '.join(bad[:5]))
        root = toolchain_root(data)
        for row in data['files']:
            target = root / row['path']
            target.parent.mkdir(parents=True, exist_ok=True)
            if not check(target, row):
                tmp = target.with_name(target.name + '.installing')
                shutil.copyfile(found[row['path']], tmp)
                os.replace(tmp, target)
        receipt = receipt_path(data)
        receipt.parent.mkdir(parents=True, exist_ok=True)
        receipt.write_text(json.dumps({
            'id': cid, 'manifest_sha256': data['manifest_sha256'], 'files': len(data['files']),
            'source': str(source), 'source_kind': 'directory' if source.is_dir() else 'archive',
            'installed_at': datetime.datetime.now().astimezone().isoformat(timespec='seconds')}, indent=2) + '\n',
            encoding='utf-8')
    finally:
        shutil.rmtree(stage, ignore_errors=True)
    remaining = verify(cid)
    if remaining:
        raise ToolchainError(cid + ': installed files still differ: ' + ', '.join(remaining[:5]))
    return {'id': cid, 'toolchain': data['toolchain'], 'files': len(data['files']), 'source': str(source)}


def pack(cid):
    """Deterministic zip of an installed component (install paths plus its manifest) in local/packs/."""
    data = component(cid)
    bad = verify(cid)
    if bad:
        raise ToolchainError(cid + ' is not installed cleanly (' + str(len(bad)) + ' files differ); install it first')
    PACKS.mkdir(parents=True, exist_ok=True)
    target = PACKS / (cid + '.zip')
    tmp = target.with_suffix('.zip.tmp')
    root = toolchain_root(data)
    with zipfile.ZipFile(tmp, 'w', zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        info = zipfile.ZipInfo('component.toml', ZIP_TIME)
        archive.writestr(info, components()[cid].read_bytes(), zipfile.ZIP_DEFLATED)
        for row in sorted(data['files'], key=lambda r: r['path']):
            info = zipfile.ZipInfo(row['path'], ZIP_TIME)
            info.external_attr = 0o644 << 16
            archive.writestr(info, (root / row['path']).read_bytes(), zipfile.ZIP_DEFLATED)
    os.replace(tmp, target)
    return {'id': cid, 'pack': str(target), 'size': target.stat().st_size, 'sha256': sha_file(target)}
