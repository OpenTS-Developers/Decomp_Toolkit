"""Apply initperm.py results: for each logged `FUNC +gain order a, b, c` line of one module, find the matching run (same set of
names, initializer or store mode) and reorder it. Prints the edits; with --verify measures the combined TU-net first; with --write
applies them to the source tree. Keeps only the best-scoring order per run.
usage: apply_perms.py MODULE LOG [--stores] [--verify] [--write]"""
import sys, re, pathlib, argparse
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from initperm import runs, store_runs, functions, DECL, STORE
from variant import try_variants
from dune_il import DUNE, source_rel

ap = argparse.ArgumentParser(); ap.add_argument('module'); ap.add_argument('log'); ap.add_argument('--stores', action='store_true')
ap.add_argument('--verify', action='store_true'); ap.add_argument('--write', action='store_true'); a = ap.parse_args()
section = '=== %s %s' % ('stores' if a.stores else 'init', a.module)
lines = open(a.log, encoding='utf-8', errors='replace').read().split('\n')
start = lines.index(section); res = {}
for l in lines[start + 1:]:
    if l.startswith('==='): break
    m = re.match(r'(\S+)\s+([+-][\d.]+)\s+order (.*?)  \(', l)
    if not m: continue
    names = [x.strip() for x in m.group(3).split(',')]
    k = (m.group(1), frozenset(names))
    if k not in res or float(m.group(2)) > res[k][0]: res[k] = (float(m.group(2)), names)
rel = source_rel(a.module); raw = (DUNE / rel).read_bytes().decode('latin-1'); crlf = '\r\n' in raw; text = raw.replace('\r\n', '\n')
from variant import build, score
base_tot = sum(p * z for p, z in score(a.module, build(a.module, [], 'ap_base_' + a.module.replace('/', '_'))).values()) / 100
edits = []
for (fn, keyset), (g, names) in sorted(res.items(), key=lambda kv: -kv[1][0]):
    # every run of this function with the same target names is a candidate; look-alike runs (mirrored loops) are common
    options = []
    for name, s, e in functions(text):
        if name != fn: continue
        body = text[s:e]; ls, rs = (store_runs if a.stores else runs)(body)
        get = (lambda i: STORE.match(ls[i]).group(2)) if a.stores else (lambda i: DECL.match(ls[i]).group(1))
        for r in rs:
            sub = r[:len(names)]
            if frozenset(get(i) for i in sub) != keyset: continue
            order = [next(i for i in sub if get(i) == n) for n in names]
            old = '\n'.join(ls[i] for i in range(sub[0], sub[-1] + 1)); new = '\n'.join(ls[i] for i in order)
            if old != new and text.count(old) == 1: options.append((old, new))
    if not options: continue
    if len(options) > 1:
        scored = []
        for o, n in options:
            sc = score(a.module, build(a.module, [(o + '\n', n + '\n')], 'ap_opt_' + a.module.replace('/', '_')))
            scored.append((sum(p * z for p, z in sc.values()) / 100 - base_tot, o, n))
        best = max(scored)
        if best[0] <= 0: continue
        options = [(best[1], best[2])]
    edits.append(options[0]); print('%s %+.2f: %s (%d look-alike runs)' % (fn, g, ', '.join(names), len(options)))
if a.verify and edits:
    try_variants(a.module, [('combined', [(o + '\n', n + '\n') for o, n in edits])], tag='ap_' + a.module.replace('/', '_'))
if a.write and edits:
    for o, n in edits: text = text.replace(o, n, 1)
    (DUNE / rel).write_bytes((text.replace('\n', '\r\n') if crlf else text).encode('latin-1'))
    print('written', len(edits), 'edits')
