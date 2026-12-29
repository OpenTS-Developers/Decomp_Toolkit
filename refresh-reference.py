"""Export the current diffzilla reference package into local/ref/<game>/ and update the reference selector.

The package is exported into local/cache/, then swapped into local/ref/<game>/; the previous package moves back into
local/cache/<export_id>/ so a pinned export_id stays resolvable (ws_paths.reference_package). The selector
(the game's [config] reference_selector, config/reference.json) and local/ref/<game>.json name the export; folder names never change. The package folder itself
holds only what diffzilla wrote, because verifiers digest every file in it.

Usage: ws ref GAME [--keep N] [--keep-selector]   (the adapter is ["toolkit/refresh-reference.py", "<game>"])
"""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import time
import tomllib
import uuid

import ws_paths
from ws_paths import ROOT

DIFFZILLA = ws_paths.tool_root('diffzilla')
CLI = DIFFZILLA / 'bin' / 'diffzilla.exe'


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_selector(path, current, manifest):
    """Record the export in the game's tracked selector; a fresh machine reproducing the selected export keeps the tracked record.
    An identical export from another diffzilla build updates the recorded build, which the diagnostic tools check."""
    if not path:
        return
    selector = {'export_path': current.relative_to(ROOT).as_posix(), 'export_id': manifest['export_id'],
                'mapping_digest': manifest['mapping_digest'], 'project_snapshot_digest': manifest.get('project_snapshot_digest'),
                'native_cli': CLI.relative_to(ROOT).as_posix(), 'native_cli_sha256': manifest['diffzilla_cli_sha256'],
                'note': 'Current reference selector. History is in git.'}
    tracked = json.loads(path.read_text(encoding='utf-8')) if path.is_file() else {}
    if any(tracked.get(k) != selector[k] for k in ('export_path', 'export_id', 'native_cli_sha256')):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(selector, indent=2) + '\n', encoding='utf-8', newline='\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('game', help='Game id from workspace.toml')
    parser.add_argument('--keep', type=int, default=3, help='Previous packages kept in local/cache (default 3)')
    parser.add_argument('--from', dest='source', type=os.path.abspath,
                        help='Install an already exported unfolded package (e.g. from an MCP export job) instead of exporting.'
                             ' Use this while the diffzilla service holds the project lock.')
    parser.add_argument('--project-digest', help='Project snapshot digest the package was exported from')
    parser.add_argument('--keep-selector', action='store_true',
                        help="Leave the game's tracked selector alone (ws setup: a new checkout stays unmodified)")
    args = parser.parse_args()
    game = args.game
    project, image = ws_paths.project(game), ws_paths.image(game)
    selector_path = None if args.keep_selector else ws_paths.game(game).get('config', {}).get('reference_selector')
    cache = ws_paths.cache_root(); cache.mkdir(parents=True, exist_ok=True)
    staging = cache / ('staging-' + uuid.uuid4().hex[:8])
    log = ''
    # The package folder holds exactly what diffzilla wrote: verifiers digest every file in it.
    if args.source:
        os.replace(args.source, staging)
        command = ['installed-package', args.source]
    else:
        command = [str(CLI), 'export', str(project), '--image', str(image), '--out', str(staging), '--all', '--mode', 'unfolded']
        done = subprocess.run(command, capture_output=True, text=True, encoding='utf-8', errors='replace')
        # diffzilla publishes the package even when it reports coverage gaps; the package itself decides below.
        if not (staging / 'export.toml').is_file():
            shutil.rmtree(staging, ignore_errors=True)
            raise SystemExit('Export failed (' + str(done.returncode) + '):\n' + (done.stderr or done.stdout)[-4000:])
        log = (done.stdout + done.stderr)[-8000:]
        if done.returncode:
            print('diffzilla export exited ' + str(done.returncode) + '; checking the published package', flush=True)
    package = tomllib.loads((staging / 'export.toml').read_text(encoding='utf-8'))
    if package['export_mode'] != 'unfolded' or package['blocked'] or package['exported'] + package.get('empty', 0) != package['units']:
        raise SystemExit('Export incomplete: ' + str({k: package[k] for k in ('units', 'exported', 'blocked', 'empty')}))
    manifest = {'game': game, 'export_id': package['export_id'], 'mapping_digest': package['mapping_digest'],
                'export_mode': package['export_mode'], 'units': package['units'], 'image_sha256': package['image_sha256'],
                'exporter_version': package['exporter_version'], 'diffzilla': json.loads((DIFFZILLA / 'SOURCE.json').read_text(encoding='utf-8-sig')),
                'diffzilla_cli_sha256': sha(CLI), 'command': command[1:], 'project_snapshot_digest': args.project_digest,
                'selector_kept': args.keep_selector,
                'installed_at': time.strftime('%Y-%m-%dT%H:%M:%S%z'), 'export_log_tail': log}

    current = ws_paths.reference_root(game); current.parent.mkdir(parents=True, exist_ok=True)
    manifest_path = ws_paths.reference_manifest_path(game)
    previous = ws_paths.reference_manifest(game)
    if previous and previous['export_id'] == manifest['export_id'] and current.exists():
        shutil.rmtree(staging)
        fields = ('exporter_version', 'diffzilla', 'diffzilla_cli_sha256', 'selector_kept')
        if any(previous.get(k) != manifest[k] for k in fields[2:]):
            previous.update({k: manifest[k] for k in fields})
            manifest_path.write_text(json.dumps(previous, indent=2) + '\n', encoding='utf-8', newline='\n')
        write_selector(selector_path, current, previous)
        print(json.dumps({'unchanged': True, 'export_id': manifest['export_id']}))
        return
    if current.exists():
        parked = cache / (previous['export_id'] if previous else 'unknown-' + uuid.uuid4().hex[:8])
        if parked.exists():
            shutil.rmtree(parked)
        os.replace(current, parked)  # fails cleanly if a viewer holds files open; nothing is half-replaced
        if previous:
            parked.with_suffix('.json').write_text(json.dumps(previous, indent=2) + '\n', encoding='utf-8', newline='\n')
    os.replace(staging, current)
    manifest_path.write_text(json.dumps(manifest, indent=2) + '\n', encoding='utf-8', newline='\n')

    kept = sorted((p for p in cache.iterdir() if p.is_dir() and not p.name.startswith('staging-')),
                  key=lambda p: p.stat().st_mtime, reverse=True)
    for old in kept[args.keep:]:
        shutil.rmtree(old, ignore_errors=True)
        old.with_suffix('.json').unlink(missing_ok=True)

    write_selector(selector_path, current, manifest)
    print(json.dumps({'export_id': manifest['export_id'], 'mapping_digest': manifest['mapping_digest'], 'reference': str(current)}))


if __name__ == '__main__':
    main()
