"""Permute runs of independent local initializers (`T name = expr;` with no calls, assignments or uses of names declared in the
same run) in the residual functions of a module and score each order. On equal scheduler priority, C2 issues in IL order
(VC5 internals 4.8), so such runs are a behaviour-preserving lever that also shows the original statement order.
usage: initperm.py MODULE [--min-gain 1] [--max-run 5] [--funcs SUBSTR,...]"""
import sys, re, json, pathlib, argparse, itertools
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from variant import build, score
from dune_il import DUNE, source_rel

DECL = re.compile(r'^\t(?:const\s+)?(?:unsigned\s+|signed\s+)?[A-Za-z_]\w*(?:\s*\*+\s*|\s+)(\w+)\s*=\s*([^;{}]+);\s*$')

def runs(body):
    lines = body.split('\n'); out = []; cur = []
    for i, l in enumerate(lines):
        m = DECL.match(l)
        ok = m and '(' not in m.group(2).replace('(unsigned', '').replace('(int', '').replace('(short', '') and '=' not in m.group(2) and '++' not in m.group(2) and '--' not in m.group(2)
        if ok:
            names = [DECL.match(lines[j]).group(1) for j in cur]
            if any(re.search(r'\b%s\b' % n, m.group(2)) for n in names): ok = False
        if ok: cur.append(i)
        else:
            if len(cur) >= 2: out.append(cur)
            cur = []
    if len(cur) >= 2: out.append(cur)
    return lines, out

STORE = re.compile(r'^(	+)([A-Za-z_][\w\.\->\[\]]*)\s*=\s*([^;{}=]+);\s*$')
CAST = re.compile(r'\((?:unsigned |signed )?(?:char|short|int|long)\s*\*?\)')

def store_key(lv):
    """Aliasing key: the last member name, and the array base; two stores sharing either may alias."""
    last = re.split(r'->|\.', lv)[-1]
    return {last.split('[')[0], lv.split('[')[0] if '[' in lv else None} - {None}

def store_runs(body):
    """Runs of adjacent plain stores at one indentation: pure right-hand sides (no calls, increments), no store reading
    another store's target, and no two targets that could alias (same member name or array base)."""
    lines = body.split('\n'); out = []; cur = []; keys = set(); ind = None
    def flush():
        if len(cur) >= 2: out.append(list(cur))
    for i, l in enumerate(lines):
        m = STORE.match(l)
        ok = bool(m)
        if ok:
            rhs = CAST.sub('', m.group(3))
            ok = '(' not in rhs and '++' not in rhs and '--' not in rhs and (ind is None or m.group(1) == ind or not cur)
        if ok:
            k = store_key(m.group(2))
            reads = any(re.search(r'\b%s\b' % re.escape(STORE.match(lines[j]).group(2).split('[')[0]), m.group(3)) for j in cur)
            back = any(re.search(r'\b%s\b' % re.escape(m.group(2).split('[')[0]), STORE.match(lines[j]).group(3)) for j in cur)
            if (k & keys) or reads or back:
                flush(); cur = []; keys = set()
            cur.append(i); keys |= k; ind = m.group(1)
        else:
            flush(); cur = []; keys = set(); ind = None
    flush()
    return lines, out

def functions(text):
    for m in re.finditer(r'\n([A-Za-z_][^\n;#]*\([^;{]*\)\s*\n\{\n)', text):
        start = m.start(1); end = text.index('\n}\n', start) + 3
        yield m.group(1).split('(')[0].split()[-1], start, end

if __name__ == '__main__':
    ap = argparse.ArgumentParser(); ap.add_argument('module'); ap.add_argument('--min-gain', type=float, default=1.0)
    ap.add_argument('--max-run', type=int, default=5); ap.add_argument('--funcs')
    ap.add_argument('--stores', action='store_true', help='permute runs of independent field/variable stores instead of initializers')
    a = ap.parse_args()
    rel = source_rel(a.module); raw = (DUNE / rel).read_bytes().decode('latin-1'); text = raw.replace('\r\n', '\n')
    base = score(a.module, build(a.module, [], 'ip_base_' + a.module.replace('/', '_')))
    below = {k for k, v in base.items() if v[0] < 100}
    tot0 = sum(p * s for p, s in base.values()) / 100
    for name, s, e in functions(text):
        key = next((k for k in below if ('%s(' % name) in k), None)
        if not key or (a.funcs and not any(f in name for f in a.funcs.split(','))): continue
        body = text[s:e]; lines, rs = (store_runs if a.stores else runs)(body)
        for r in rs:
            r = r[:a.max_run]; best = (0.0, None)
            for p in itertools.permutations(r):
                if list(p) == r: continue
                nl = list(lines)
                for dst, src in zip(r, p): nl[dst] = lines[src]
                nb = '\n'.join(nl)
                try:
                    sc = score(a.module, build(a.module, [(body, nb)], 'ip_' + a.module.replace('/', '_')))
                except Exception:
                    continue
                g = sum(v[0] * v[1] for v in sc.values()) / 100 - tot0
                if g > best[0]: best = (g, [(STORE.match(lines[i]).group(2) if a.stores else DECL.match(lines[i]).group(1)) for i in p], sc.get(key, (0,))[0])
            if best[1] and best[0] >= a.min_gain:
                print('%-30s %+8.2f  order %s  (%s %.2f -> %.2f)' % (name, best[0], ', '.join(best[1]), name, base[key][0], best[2]), flush=True)
