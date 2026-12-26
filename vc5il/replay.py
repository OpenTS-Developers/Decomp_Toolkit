"""Replay a captured IL snapshot through the real C2, optionally with patched files.
replay(ildir, patch=None) -> listing text. patch(name_suffix, bytes) -> bytes."""
import sys, os, re, pathlib, shutil, tempfile
sys.path.insert(0, str(__import__('pathlib').Path(__file__).resolve().parents[1]))
from vc5_environment import run_tool
def flags_of(ildir):
    t = (pathlib.Path(ildir) / 'argv.txt').read_text()
    return re.search(r'^ENV MSC_CMD_FLAGS=(.*)$', t, re.M).group(1)
def replay(ildir, patch=None, keep=None):
    ildir = pathlib.Path(ildir)
    flags = flags_of(ildir)
    old_prefix = re.search(r'-il (\S+)', flags).group(1)
    stem = pathlib.PureWindowsPath(old_prefix).name
    tmp = pathlib.Path(tempfile.mkdtemp(prefix='c2r', dir=os.environ.get('LABTMP')))
    for p in ildir.iterdir():
        if p.name.startswith(stem):
            data = p.read_bytes()
            if patch: data = patch(p.name[len(stem):], data)
            (tmp / p.name).write_bytes(data)
    asm = tmp / 'out.asm'; obj = tmp / 'out.obj'
    f = flags.replace(old_prefix, str(tmp / stem))
    f = re.sub(r'-Fo\S+', lambda m: '-Fo' + str(obj), f)
    f = re.sub(r'-Fa \S+', lambda m: '-Fa ' + str(asm), f)
    env = dict(os.environ); env['MSC_CMD_FLAGS'] = f
    r = run_tool('c2', [], ambient=env, cwd=str(tmp), capture_output=True, text=True)
    if r.returncode: raise RuntimeError('c2 failed %d: %s %s' % (r.returncode, r.stdout, r.stderr))
    text = asm.read_text(errors='replace')
    if keep: shutil.copy(asm, keep)
    shutil.rmtree(tmp, ignore_errors=True)
    return text
if __name__ == '__main__':
    print(replay(sys.argv[1]))
