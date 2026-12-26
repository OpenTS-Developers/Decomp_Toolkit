"""Invoke a serial NMAKE build in its output directory using the game's checked environment."""
import os
import subprocess

import ws_paths
import ws_toolchain


def run(game, makefile, output, target, temp_name, *, force=False, log=None):
    temp = ws_paths.worker_temp(temp_name)
    temp.mkdir(parents=True, exist_ok=True)
    args = ['/nologo', '/f', str(makefile)]
    if force:
        args.append('/A')
    log = log or output / 'nmake.log'
    print('Building ' + str(target) + ' (log ' + str(log) + ')', flush=True)
    with log.open('wb') as stream:
        process = ws_toolchain.run(game, 'nmake', [*args, target], cwd=output, stdout=stream,
                                   stderr=subprocess.STDOUT, ambient=dict(os.environ, TEMP=str(temp), TMP=str(temp)))
    if process.returncode:
        print('\n'.join(log.read_text(encoding='mbcs', errors='replace').splitlines()[-30:]))
        raise SystemExit(process.returncode)
