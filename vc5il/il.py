"""Compile SRC through the diagnostic C2 wrapper; IL snapshot goes to <SRC stem>.il/."""
import sys, os, pathlib, shutil
sys.path.insert(0, str(__import__('pathlib').Path(__file__).resolve().parents[1]))
from vc5_environment import run_tool
LAB = pathlib.Path(__file__).resolve().parents[2] / 'local' / 'scratch' / 'vc5il'
def capture(src, flags=(), base=('/nologo','/W3','/GX','/O2')):
    src = pathlib.Path(src).resolve()
    d = src.with_suffix('.il'); shutil.rmtree(d, ignore_errors=True); d.mkdir()
    env = dict(os.environ); env['C2WRAP_DIR'] = str(d)
    args = [*base, *flags, '/B2' + str(LAB / 'c2wrap.exe'), '/c', '/Fo' + str(src.with_suffix('.obj')),
            '/FAs', '/Fa' + str(src.with_suffix('.asm')), str(src)]
    r = run_tool('cl', args, ambient=env, cwd=str(src.parent), capture_output=True, text=True)
    if r.returncode: raise RuntimeError(r.stdout + r.stderr)
    return d
if __name__ == '__main__':
    d = capture(sys.argv[1], sys.argv[2:])
    print((d / 'argv.txt').read_text())
    for p in sorted(d.iterdir()): print(p.name, p.stat().st_size)
