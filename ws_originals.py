"""Original game binaries: verified install into local/originals/<game>/ and a private pack.

game.toml lists each original ([[binaries]]: name, version, size, sha256). Originals never enter a repository. Sources:
  - the pack (local/packs/originals-<game>.zip, the default; fetched from the release workspace.toml [packs] originals
    names when it is missing),
  - a directory such as the user's own game installation (a file counts only if its size and SHA-256 match, whatever its
    name, so gamemd.exe installs as gamemd_1001.exe and other versions in the same tree are ignored),
  - an archive or disc image readable by the Windows tar.exe (.zip, .7z, .iso).
"""
import os
import shutil
import zipfile
from pathlib import Path

import ws_paths
from ws_paths import LOCAL
import ws_toolchain
from ws_toolchain import ZIP_TIME, ToolchainError, fetch_pack, members, sha_file, tar


def binaries(game):
    return ws_paths.game(game).get('binaries', [])


def root(game):
    return LOCAL / 'originals' / game


def matches(path, binary):
    return path.is_file() and path.stat().st_size == binary['size'] and sha_file(path) == binary['sha256']


def status(game):
    rows = []
    for binary in binaries(game):
        installed = root(game) / binary['name']
        legacy = binary.get('location')
        rows.append({'name': binary['name'], 'version': binary.get('version'),
                     'installed': matches(installed, binary),
                     'legacy_location': str(legacy) if legacy and matches(legacy, binary) else None})
    return rows


def find_in_directory(source, binary):
    return next((path for path in source.rglob('*') if matches(path, binary)), None)


def install(game, source=None):
    source = Path(source) if source else fetch_pack('originals', 'originals-' + game + '.zip')
    if not source.exists():
        raise ToolchainError(str(source) + ' does not exist; give --from <game installation|archive|pack>')
    target = root(game)
    target.mkdir(parents=True, exist_ok=True)
    stage = ws_paths.reset(LOCAL / 'toolchains' / '.staging' / ('originals-' + game))
    installed = []
    try:
        index = None if source.is_dir() else members(source)
        for binary in binaries(game):
            if source.is_dir():
                found = find_in_directory(source, binary)
            else:
                # Our own name first, then any file of the same type: the game's name for it differs.
                name = binary['name'].casefold()
                candidates = sorted((m for key, m in index.items() if Path(key).suffix == Path(name).suffix),
                                    key=lambda m: Path(m).name.casefold() != name)
                found = None
                for n, member in enumerate(candidates):
                    out = stage / (binary['name'] + '-' + str(n))
                    out.mkdir()
                    tar('-xf', source, '-C', out, member)
                    if matches(out / member, binary):
                        found = out / member
                        break
            if found is None:
                raise ToolchainError(binary['name'] + ' ' + binary.get('version', '') + ' (sha256 ' + binary['sha256'][:12]
                                     + ') not found in ' + str(source))
            tmp = target / (binary['name'] + '.installing')
            shutil.copyfile(found, tmp)
            os.replace(tmp, target / binary['name'])
            installed.append(binary['name'])
    finally:
        shutil.rmtree(stage, ignore_errors=True)
    return {'game': game, 'installed': installed, 'root': str(target), 'source': str(source)}


def pack(game):
    rows = binaries(game)
    missing = [b['name'] for b in rows if not matches(root(game) / b['name'], b)]
    if missing:
        raise ToolchainError('Install the originals first (ws originals install ' + game + ' --from ...): ' + ', '.join(missing))
    ws_toolchain.PACKS.mkdir(parents=True, exist_ok=True)
    target = ws_toolchain.PACKS / ('originals-' + game + '.zip')
    tmp = target.with_suffix('.zip.tmp')
    with zipfile.ZipFile(tmp, 'w', zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for binary in sorted(rows, key=lambda b: b['name']):
            info = zipfile.ZipInfo(binary['name'], ZIP_TIME)
            info.external_attr = 0o644 << 16
            archive.writestr(info, (root(game) / binary['name']).read_bytes(), zipfile.ZIP_DEFLATED)
    os.replace(tmp, target)
    return {'game': game, 'pack': str(target), 'size': target.stat().st_size, 'sha256': sha_file(target)}
