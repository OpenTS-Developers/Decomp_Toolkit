"""Side-by-side disassembly of one function: reference object vs a built object. usage: fdis.py MODULE OBJ SUBSTR"""
import sys, json, pathlib, re, difflib
sys.path.insert(0, str(__import__('pathlib').Path(__file__).resolve().parents[1]))
from vc5_environment import run_tool
import ws_paths
ROOT = pathlib.Path(__file__).resolve().parents[2]
REF = ROOT / json.load(open(ws_paths.config('reference_selector')))['export_path'] / 'objects'
def fn(obj, sub):
    t = run_tool('dumpbin', ['/disasm', str(obj)], capture_output=True, text=True).stdout
    blocks = re.split(r'\n(?=\S.*:\n)', t)
    for b in blocks:
        head = b.split('\n', 1)[0]
        if sub in head:
            lines = []
            for l in b.split('\n')[1:]:
                m = re.match(r'\s+([0-9A-F]{8}): (?:[0-9A-F]{2} )+\s+(.*)', l)
                if m: lines.append(re.sub(r'\s+', ' ', m.group(2)))
            return head, lines
    return None, []
if __name__ == '__main__':
    mod, obj, sub = sys.argv[1:4]
    h1, a = fn(REF / (mod + '.obj'), sub); h2, b = fn(obj, sub)
    print(h1); print(h2)
    for l in difflib.unified_diff(a, b, 'orig', 'ours', n=int(sys.argv[4]) if len(sys.argv) > 4 else 2, lineterm=''): print(l)
