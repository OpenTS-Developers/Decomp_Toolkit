"""Scratch-register rotation phase along one function: where does the reference use the next/previous of EAX->ECX->EDX
relative to our build? c2_local_reg_pick (C2 0x42F35F) takes the first free scratch register from a cursor and advances
the cursor past it, so a phase change marks the source point where one side made an extra or a missing rotated pick
(an extra/missing temporary, a different preference, a register still busy). Uses census.py's diff (run it first).
usage: rotphase.py MODULE FUNC_SUBSTR [--context 0]"""
import sys, json, re, pathlib, argparse
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from census import norm, REGTOK, FULL, SUFFIX
from dune_il import LAB, DUNE, source_rel

IDX = {'eax': 0, 'ecx': 1, 'edx': 2}

def pairs(module, sub):
    d = json.load(open(LAB / 'variants' / ('census_' + module.replace('/', '_') + SUFFIX) / 'out.obj.census.json'))
    L = [s for s in d['left']['symbols'] if sub in (s.get('demangled_name') or s['name']) and s.get('kind') == 'SYMBOL_FUNCTION'][0]
    R = d['right']['symbols'][L['target_symbol']]
    for a, b in zip(L['instructions'], R['instructions']):
        ia, ib = a.get('instruction'), b.get('instruction')
        yield (ia['formatted'] if ia else None, ib['formatted'] if ib else None, ib.get('line_number') if ib else None,
               a.get('diff_kind') or b.get('diff_kind'))

def phase(a, b):
    """(ref, ours) -> set of rotation deltas implied by scratch-register substitutions, or None."""
    if a is None or b is None or norm(a) != norm(b) or a == b: return None
    ra = [FULL.get(x, x) for x in REGTOK.findall(a)]; rb = [FULL.get(x, x) for x in REGTOK.findall(b)]
    if len(ra) != len(rb): return None
    ds = {(IDX[x] - IDX[y]) % 3 for x, y in zip(ra, rb) if x != y and x in IDX and y in IDX}
    return ds or None

if __name__ == '__main__':
    ap = argparse.ArgumentParser(); ap.add_argument('module'); ap.add_argument('func'); a = ap.parse_args()
    src = (DUNE / source_rel(a.module)).read_bytes().decode('latin-1').split('\n')
    segs = []; last_line = None; shape = 0
    for ref, ours, line, kind in pairs(a.module, a.func):
        if line: last_line = line
        if kind in ('DIFF_INSERT', 'DIFF_DELETE', 'DIFF_REPLACE'): shape += 1
        ds = phase(ref, ours)
        if ds is None:
            if ref is not None and ref == ours and segs and segs[-1][0] == 0: segs[-1][2] = last_line
            continue
        d = min(ds) if len(ds) == 1 else -1
        if segs and segs[-1][0] == d:
            segs[-1][2] = last_line; segs[-1][3] += 1
        else:
            segs.append([d, last_line, last_line, 1, shape]); shape = 0
    name = {0: 'same', 1: 'ref +1 (one extra pick before here in ref / missing in ours)', 2: 'ref -1 (extra pick in ours)', -1: 'mixed'}
    for d, l0, l1, n, sh in segs:
        txt = src[l0 - 1].strip()[:90] if l0 and l0 <= len(src) else ''
        print('lines %5s-%-5s %-60s %3d pairs  (%d shape diffs before)  | %s' % (l0, l1, name[d], n, sh, txt))
