"""Build the diagnostic C2 front (c2wrap.exe) into local/scratch/vc5il with the checked VC5 compiler."""
import sys, pathlib, shutil
HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE.parent))
from vc5_environment import run_tool, tool_path
OUT = ROOT / 'local' / 'scratch' / 'vc5il'
OUT.mkdir(parents=True, exist_ok=True)
shutil.copy(HERE / 'c2wrap.c', OUT / 'c2wrap.c')
real_c2 = pathlib.Path(tool_path('cl')).with_name('C2.EXE').as_posix()
r = run_tool('cl', ['/nologo', '/O2', '/DREAL_C2="' + real_c2 + '"', 'c2wrap.c', '/link', 'kernel32.lib'],
             cwd=str(OUT), capture_output=True, text=True)
print(r.stdout, r.stderr)
sys.exit(r.returncode)
