"""Mismatch census: build every game module from the source tree, diff against the reference objects and classify each function
below 100% by the shape of its instruction differences.
usage: census.py [--modules code/ai,...] [--jobs 12] [--out census.json]
Classes (first that applies):
  reloc     only relocation/symbol operands differ (data placement, wrong global, literal pool)
  reg       only register names differ in otherwise identical instructions (allocation / rotation)
  frame     only [esp+N]/[ebp-N] displacements differ, possibly with registers (stack slot assignment)
  order     same multiset of register-normalised instructions, different order (evaluation order / scheduling)
  const     immediates differ (constants, sizes, enum values)
  shape     instructions inserted, deleted or replaced (source shape, CSE, branch layout)"""
import sys, re, json, pathlib, argparse, collections, multiprocessing as mp
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from variant import build, ROOT, REFOBJ
from dune_il import DUNE
import ws_paths
SUFFIX = '' if DUNE.resolve() == ws_paths.source().resolve() else '@' + DUNE.name
from multiflag import game_modules
import subprocess

REG = re.compile(r'\b(e?[abcd]x|[abcd][lh]|e?[sd]i|e?[sb]p)\b')
DISP = re.compile(r'([\+\-])\s*(0x[0-9a-f]+|\d+)\]')
IMM = re.compile(r'\b(0x[0-9a-f]+|\d+)\b')

def norm(s, regs=True, disp=False, imm=False):
    if regs: s = REG.sub('R', s)
    if disp: s = DISP.sub(r'\1N]', s)
    if imm: s = IMM.sub('N', s)
    return s

def diff_json(module, obj):
    import objscore
    d = objscore.diff_json(REFOBJ / (module + '.obj'), obj)
    pathlib.Path(str(obj) + '.census.json').write_text(json.dumps(d), encoding='utf8')
    return d

def fmt(i):
    ins = i.get('instruction')
    return ins['formatted'] if ins else None

FRAME = re.compile(r'^sub esp, (0x[0-9a-f]+|\d+)$')
def frame(fs):
    for x in fs[:6]:
        m = x and FRAME.match(x)
        if m: return int(m.group(1), 0)
    return 0

REGTOK = re.compile(r'\b(e[abcd]x|e[sd]i|ebp|[abcd][lh]|[abcd]x|[sd]i)\b')
FULL = {'al': 'eax', 'ah': 'eax', 'ax': 'eax', 'bl': 'ebx', 'bh': 'ebx', 'bx': 'ebx', 'cl': 'ecx', 'ch': 'ecx', 'cx': 'ecx',
        'dl': 'edx', 'dh': 'edx', 'dx': 'edx', 'si': 'esi', 'di': 'edi'}
def regmap(pairs):
    """Register substitutions (ours -> reference) in aligned pairs that differ only in register names."""
    c = collections.Counter(); n = 0
    for a, b in pairs:
        if norm(a) != norm(b): continue
        ra = [FULL.get(x, x) for x in REGTOK.findall(a)]; rb = [FULL.get(x, x) for x in REGTOK.findall(b)]
        if len(ra) != len(rb): continue
        n += 1
        for x, y in zip(ra, rb):
            if x != y: c[(y, x)] += 1
    return n, c

def classify(lsym, rsym):
    L = lsym.get('instructions', []); R = rsym.get('instructions', [])
    kinds = collections.Counter(i.get('diff_kind', 'none') for i in L) + collections.Counter(i.get('diff_kind', 'none') for i in R)
    kinds.pop('none', None)
    lf = [fmt(i) for i in L]; rf = [fmt(i) for i in R]
    pairs = [(a, b) for a, b in zip(lf, rf) if a is not None and b is not None and a != b]
    ins_del = kinds.get('DIFF_INSERT', 0) + kinds.get('DIFF_DELETE', 0)
    rel = [(a, b) for a, b in pairs if norm(a, True, True, True) == norm(b, True, True, True) and not (norm(a) == norm(b))]
    if not ins_del and kinds.get('DIFF_REPLACE', 0) == 0:
        if all(norm(a) == norm(b) for a, b in pairs) and pairs: cls = 'reg'
        elif all(norm(a, True, True) == norm(b, True, True) for a, b in pairs) and pairs: cls = 'frame'
        elif all(norm(a, True, True, True) == norm(b, True, True, True) for a, b in pairs) and pairs: cls = 'const'
        elif not pairs: cls = 'reloc'
        else: cls = 'shape'
    else:
        la = collections.Counter(norm(x, True, True) for x in lf if x); ra = collections.Counter(norm(x, True, True) for x in rf if x)
        cls = 'order' if la == ra else 'shape'
    nreg, rm = regmap(pairs)
    return cls, dict(kinds), len([x for x in lf if x]), len([x for x in rf if x]), frame(lf), frame(rf), nreg, rm

def _one(module):
    try:
        obj = build(module, [], 'census_' + module.replace('/', '_') + SUFFIX)
        d = diff_json(module, obj)
    except Exception as e:
        return module, None, str(e)[:300]
    rs = d['right']['symbols']; out = []
    for s in d['left']['symbols']:
        if s.get('kind') != 'SYMBOL_FUNCTION' or 'match_percent' not in s or s['match_percent'] >= 100: continue
        t = s.get('target_symbol')
        r = rs[t] if t is not None and t < len(rs) else {}
        cls, kinds, nl, nr, fl, fr, nreg, rm = classify(s, r)
        out.append(dict(name=s.get('demangled_name') or s['name'], match=s['match_percent'], size=int(s.get('size', 0)),
                        cls=cls, kinds=kinds, n_ref=nl, n_ours=nr, frame_ref=fl, frame_ours=fr, reg_only_pairs=nreg,
                        regmap={'%s<-%s' % k: v for k, v in rm.most_common(8)}, loss=(100 - s['match_percent']) * int(s.get('size', 0)) / 100))
    return module, out, None

if __name__ == '__main__':
    ap = argparse.ArgumentParser(); ap.add_argument('--modules'); ap.add_argument('--jobs', type=int, default=12)
    ap.add_argument('--out', default='census.json')
    a = ap.parse_args()
    mods = a.modules.split(',') if a.modules else game_modules()
    res = {}
    with mp.Pool(a.jobs) as pool:
        for mod, out, err in pool.imap_unordered(_one, mods):
            if out is None: print('%-22s ERROR %s' % (mod, err), flush=True); continue
            res[mod] = out
            print('%-22s %3d below 100%%, loss %.1f B' % (mod, len(out), sum(f['loss'] for f in out)), flush=True)
    json.dump(res, open(str(ROOT / 'local/scratch/vc5il' / a.out), 'w'), indent=1)
    by = collections.defaultdict(lambda: [0, 0.0])
    for fs in res.values():
        for f in fs: by[f['cls']][0] += 1; by[f['cls']][1] += f['loss']
    for c, (n, l) in sorted(by.items(), key=lambda kv: -kv[1][1]): print('%-7s %4d functions  %8.1f B' % (c, n, l))
