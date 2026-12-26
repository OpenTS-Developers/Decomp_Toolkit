"""Apply includeclimb.py's best order (local/scratch/vc5il/includeclimb/<module>.json) to the module source in VC5IL_DUNE.
usage: apply_includes.py MODULE [MODULE...]"""
import sys, json, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from dune_il import DUNE, LAB, source_rel
from includeclimb import include_block, render

for module in sys.argv[1:]:
    r = json.load(open(LAB / 'includeclimb' / (module.replace('/', '_') + '.json')))
    if r['net'] <= 0 or r['best'] == r['original']:
        print(module, 'no change'); continue
    p = DUNE / source_rel(module)
    raw = p.read_bytes().decode('latin-1'); crlf = '\r\n' in raw
    lines, start, end, block = include_block(raw.replace('\r\n', '\n'))
    if block != r['original']:
        print(module, 'include block changed since the climb; skipped'); continue
    # permute only the #include lines in place: blank lines and their positions stay (they cost no IDs)
    seg = lines[start:end + 1]; order = iter(r['best'])
    seg = [next(order) if l.strip() else l for l in seg]
    text = '\n'.join(lines[:start] + seg + lines[end + 1:])
    p.write_bytes((text.replace('\n', '\r\n') if crlf else text).encode('latin-1'))
    print(module, 'applied, net %+.2f' % r['net'])
