"""Compile a C++ source with the checked VC5 CL; write .asm listing. usage: cc.py SRC [flags...]"""
import sys, pathlib, re
sys.path.insert(0, str(__import__('pathlib').Path(__file__).resolve().parents[1]))
from vc5_environment import run_tool
def compile(src, flags=(), base=('/nologo','/W3','/GX','/O2'), listing=True):
    src = pathlib.Path(src).resolve()
    out = src.with_suffix('.obj'); asm = src.with_suffix('.asm')
    args = [*base, *flags, '/c', '/Fo'+str(out)]
    if listing: args += ['/FAs', '/Fa'+str(asm)]
    args.append(str(src))
    r = run_tool('cl', args, cwd=str(src.parent), capture_output=True, text=True)
    if r.returncode: raise RuntimeError(r.stdout + r.stderr)
    return asm.read_text(errors='replace') if listing else None
def func(asm, name):
    """Return the instruction lines of a function in a listing (by substring of the PROC name)."""
    out, on = [], False
    for line in asm.splitlines():
        if re.search(r'\bPROC NEAR', line) and name in line: on = True; continue
        if on and re.search(r'\bENDP\b', line): break
        if on and line.strip() and not line.lstrip().startswith(';'): out.append(re.sub(r'\$L\d+', '$L', re.sub(r'\$T\d+', '$T', line.strip())))
    return out
if __name__ == '__main__':
    print(compile(sys.argv[1], sys.argv[2:]))
