"""Stable workspace locations. Every tool resolves build, reference, worker, log and scratch paths here.

All machine-specific and derived files live under local/ (gitignored). Folder names never carry hashes or dates;
version identity lives in stamp files (BUILD.json, local/ref/<game>.json).
"""
import functools
import json
import os
import re
import shutil
from pathlib import Path

TOOLKIT = Path(__file__).resolve().parent   # <workspace>/toolkit
ROOT = TOOLKIT.parent                       # the workspace root
LOCAL = ROOT / 'local'
# The Dune audit adapters share these defaults, including imports that bind them at startup.
DEFAULT_GAME = os.environ.get('WS_DUNE_AUDIT_TARGET', 'dune2000')
if not re.fullmatch(r'dune2000(?:-[a-z0-9]+)?', DEFAULT_GAME):
    raise SystemExit('Invalid Dune audit target')


def _confined(base, *parts):
    path = base.joinpath(*parts).resolve()
    if not path.is_relative_to(base.resolve()):
        raise ValueError('Path escapes ' + str(base) + ': ' + '/'.join(map(str, parts)))
    return path


def build_root(game=DEFAULT_GAME):
    """Canonical build: receipts at the top, native NMAKE output in native/ (kept short for TASM 4)."""
    return LOCAL / 'build' / game


def native_root(game=DEFAULT_GAME):
    return build_root(game) / 'native'


def build_stamp(game=DEFAULT_GAME):
    path = build_root(game) / 'BUILD.json'
    return json.loads(path.read_text(encoding='utf-8')) if path.exists() else None


def build_run(run=None, game=DEFAULT_GAME):
    """Receipt folder for a build. None, 'current' or the canonical build's label select the canonical build."""
    stamp = build_stamp(game)
    if run in (None, '', 'current') or (stamp and stamp.get('label') == run):
        return build_root(game)
    raise SystemExit('No build labelled ' + repr(run) + '; the canonical build is ' + repr(stamp and stamp.get('label')))


def worker_root(name, game=DEFAULT_GAME):
    """Fixed per-worker folder, reused across runs. One run per worker name at a time. Outside build_root()."""
    return _confined(LOCAL / 'workers' / game, name)


TEMP_BUDGET = 48  # characters; /YX compiles fail (C1001) from about 55, so keep a margin


def temp_base():
    """Where build TEMP folders go: local/tmp, or the "temp" folder in local/workspace.local.json for a workspace
    whose own path is too long for the legacy front ends."""
    configured = local_config().get('temp')
    return Path(configured) if configured else LOCAL / 'tmp'


def worker_temp(name):
    """Short TEMP per worker: the VC5 and VC6 front ends fail (C1001) with long TEMP/TMP paths."""
    path = _confined(temp_base(), name)
    if os.name == 'nt' and len(str(path)) > TEMP_BUDGET:
        raise SystemExit('TEMP path ' + str(path) + ' is ' + str(len(str(path))) + ' characters; the VC5/VC6 front ends fail '
                         '(C1001) beyond about ' + str(TEMP_BUDGET) + '. Set "temp" in local/workspace.local.json to a short '
                         'folder (e.g. "C:/wstmp"), or move the workspace to a shorter path.')
    return path


def reference_root(game=DEFAULT_GAME):
    """Current reference export; replaced atomically. Identity is in reference_manifest_path(), beside the package,
    because verifiers digest every file inside the package."""
    return LOCAL / 'ref' / game


def reference_manifest_path(game=DEFAULT_GAME):
    return LOCAL / 'ref' / (game + '.json')


def reference_package(export_id, game=DEFAULT_GAME):
    """A pinned reference: the current one if it matches, otherwise the cached previous package (None if gone)."""
    manifest = reference_manifest(game)
    if manifest and manifest['export_id'] == export_id:
        return reference_root(game)
    cached = cache_root() / export_id
    return cached if cached.is_dir() else None


def reference_manifest(game=DEFAULT_GAME):
    path = reference_manifest_path(game)
    return json.loads(path.read_text(encoding='utf-8')) if path.exists() else None


def cache_root():
    return LOCAL / 'cache'


def reports_root(kind, game=DEFAULT_GAME):
    """Last-run report folder for an audit kind (match, data, link, ...)."""
    return _confined(LOCAL / 'reports' / game, kind)


def logs_root(game=DEFAULT_GAME):
    """Unit build logs, last run per unit. Outside build_root(), which a full build empties."""
    return LOCAL / 'logs' / game


def inputs_root(game=DEFAULT_GAME):
    """Private derived inputs (IDA captures, workbook exports)."""
    return LOCAL / 'inputs' / game


def generated_root(game=DEFAULT_GAME):
    """Generated configuration that survives rebuilds (the reviewed source map and similar)."""
    return LOCAL / 'generated' / game


def source_map(game=DEFAULT_GAME):
    """Optional reviewed secondary source providers (dune_source_layout.reviewed_secondary_providers)."""
    return generated_root(game) / 'source-map.json'


def project_modules(game=DEFAULT_GAME, *, folder=None):
    """The diffzilla project's modules: [{'id' (also the comparison unit id), 'name', 'object_path'}]. object_path is the
    rebuilt object diffzilla compares: diff.toml [units.ID] object_path when set, else the module's own."""
    import tomllib
    folder = folder or project(game)
    diff = folder / 'diff.toml'
    units = tomllib.loads(diff.read_text(encoding='utf-8')).get('units', {}) if diff.is_file() else {}
    # A folded definition can give the Dune comparison unit its own ID.
    # Only use a unique unit of the same name, with an explicit object override.
    explicit = {}
    if game == 'dune2000' or game.startswith('dune2000-'):
        import csv
        for path in sorted((folder / 'comparison-units').glob('*.csv')):
            with path.open(encoding='utf-8-sig', newline='') as stream:
                for unit in csv.DictReader(stream):
                    key = (unit['module'], unit['name'])
                    explicit[key] = unit['id'] if key not in explicit else None
    rows = []
    for path in sorted((folder / 'modules').glob('*.toml')):
        data = tomllib.loads(path.read_text(encoding='utf-8'))
        unit_id = explicit.get((data['id'], data['name']))
        if unit_id not in units:
            unit_id = data['id']
        rows.append({'id': unit_id, 'name': data['name'],
                     'object_path': units.get(unit_id, {}).get('object_path', data.get('object_path'))})
    return rows


def project_module(name_or_id, game=DEFAULT_GAME):
    """One module by name (e.g. code/ai) or id, or None."""
    found = [m for m in project_modules(game) if name_or_id in (m['name'], m['id'])]
    return found[0] if len(found) == 1 else None


def scratch(*parts):
    return _confined(LOCAL / 'scratch', *parts)


def tool_root(name):
    """Installed external tools, e.g. local/tools/diffzilla."""
    return LOCAL / 'tools' / name


def local_config():
    """Untracked machine configuration (local/workspace.local.json), e.g. optional external donor checkouts."""
    path = LOCAL / 'workspace.local.json'
    return json.loads(path.read_text(encoding='utf-8')) if path.exists() else {}


def baseline_root(game=DEFAULT_GAME):
    """Named comparison baselines (scores, object digests), e.g. local/baseline/dune2000/<name>/."""
    return LOCAL / 'baseline' / game


def workspace():
    """The tracked workspace.toml."""
    import tomllib
    return tomllib.loads((ROOT / 'workspace.toml').read_text(encoding='utf-8'))


def games():
    """Game id -> game.toml path, from the tracked workspace.toml."""
    table = workspace()['games']
    return {gid: (ROOT / rel).resolve() for gid, rel in table.items()}


def checked_out():
    """The games() whose submodule is checked out; game checkouts are optional."""
    return {gid: path for gid, path in games().items() if path.is_file()}


def game(gid=DEFAULT_GAME):
    """A game's game.toml with its file paths resolved to absolute Paths (adapter commands keep workspace-relative script paths).
    Cached per process; callers get a fresh copy and may change it."""
    import copy
    return copy.deepcopy(_game(gid))


@functools.lru_cache(maxsize=None)
def _game(gid):
    import tomllib
    known = games()
    if gid not in known:
        raise SystemExit('Unknown game ' + repr(gid) + '; known: ' + ', '.join(sorted(known)))
    path = known[gid]
    if not path.is_file():  # game checkouts are optional
        raise SystemExit(gid + ' is not checked out; run setup.ps1 with the game named')
    data = tomllib.loads(path.read_text(encoding='utf-8'))
    if data.get('id') != gid:
        raise SystemExit(str(path) + ' declares id ' + repr(data.get('id')) + ', expected ' + repr(gid))
    base = path.parent
    data['path'] = path
    for key in ('project', 'source'):
        data[key] = (base / data[key]).resolve()
    data['config'] = {k: (base / v).resolve() for k, v in data.get('config', {}).items()}
    if 'variant' in data:
        variant = data['variant']
        if not isinstance(variant, dict) or not isinstance(variant.get('base'), str) or variant['base'] not in known:
            raise SystemExit(str(path) + ': variant.base must name a registered game')
        variant['define'] = define_list(variant.get('define', []), str(path) + ': expected variant.define')
        # A copied adapter or selector must never build or refresh the parent game.
        for name in ('build', 'unit', 'reference'):
            command = data.get('adapters', {}).get(name)
            if command is not None and (not isinstance(command, list) or command[-1:] != [gid]):
                raise SystemExit(str(path) + ': ' + name + ' adapter must end in ' + gid)
        if not data['config'].get('reference_selector', base).is_relative_to(base):
            raise SystemExit(str(path) + ': reference_selector must be local to this target')
    for binary in data.get('binaries', []):
        if 'location' in binary:
            binary['location'] = (base / binary['location']).resolve()
    return data


def define_list(value, message):
    """The release defines of a build description or a variant: one such as TS_PATCH=202, or a list of them."""
    defines = [value] if isinstance(value, str) else value
    if not isinstance(defines, list) or not all(isinstance(d, str) and re.fullmatch(r'[A-Za-z_]\w*(?:=\w+)?', d, re.ASCII) for d in defines):
        raise SystemExit(message + ' such as TS_PATCH=202, or a list of them')
    if len({d.split('=')[0] for d in defines}) != len(defines):
        raise SystemExit(message + ' without repeated names')
    return defines


def source(gid=DEFAULT_GAME):
    """The game's source tree (game.toml "source")."""
    return _game(gid)['source']


def project(gid=DEFAULT_GAME):
    """The game-specific diffzilla project directory declared in game.toml."""
    return _game(gid)['project']


def config(key, gid=DEFAULT_GAME):
    """A game configuration file named in game.toml [config]: module_layout or reference_selector."""
    table = _game(gid)['config']
    if key not in table:
        raise KeyError(gid + ' game.toml [config] declares no ' + repr(key))
    return table[key]


def image(gid=DEFAULT_GAME):
    """The original image diff.toml compares against: local/originals/<game>/<name> once installed, else the
    [[binaries]] location, else <workspace>/<name>."""
    spec = _game(gid)
    name = spec['image']
    installed = LOCAL / 'originals' / gid / name
    if installed.is_file():
        return installed
    for binary in spec.get('binaries', []):
        if binary.get('name') == name and 'location' in binary:
            return binary['location']
    return ROOT / name


def adapter_script(script):
    """An adapter path from game.toml: "toolkit/x.py" resolves into TOOLKIT; anything else is workspace-relative."""
    posix = str(script).replace('\\', '/')
    if posix.startswith('toolkit/'):
        return TOOLKIT / posix[len('toolkit/'):]
    return ROOT / posix


def projects():
    """Diffzilla project name -> folder: every checked-out game's project(), then workspace.toml [projects] (projects without a
    game.toml), then "projects" in local/workspace.local.json (private checkouts), in that order."""
    import tomllib
    table = tomllib.loads((ROOT / 'workspace.toml').read_text(encoding='utf-8'))
    result = {}
    for gid in checked_out():
        result[gid] = project(gid)
    for pid, rel in [*table.get('projects', {}).items(), *local_config().get('projects', {}).items()]:
        result.setdefault(pid, (ROOT / rel).resolve())
    return result


def reset(path):
    """Empty a fixed output folder before reuse: under local/, or under the configured build TEMP base (temp_base())."""
    path = Path(path)
    if path.exists():
        allowed = (LOCAL.resolve(), temp_base().resolve())
        if not any(path.resolve().is_relative_to(root) and path.resolve() != root for root in allowed):
            raise ValueError('Refusing to reset a folder outside local/ and the build TEMP base: ' + str(path))
        shutil.rmtree(path)
    path.mkdir(parents=True)
    return path
