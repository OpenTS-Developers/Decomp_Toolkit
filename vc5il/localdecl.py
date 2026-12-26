"""Insert k IDs at a source point of a module (default: right after its last #include) and score the whole TU for k = 1..KMAX.
The threshold is measured, not guessed: the module is compiled once more with one typedef at that point and the smallest ID that
moved is the insertion threshold. (afterheaders.py uses the first IL function body, which is usually a winnt.h inline, so its
"after headers" point lies inside the header stack.)
usage: localdecl.py MODULE [KMAX=512] [JOBS=12] [--anchor TEXT] [--tag TAG]"""
import sys, json, pathlib, argparse, multiprocessing as mp
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from dune_il import Mod, insert_at, _mirror, _compile, _files, walk, OTHER, ROOT

_M = None
def _init(module, tag):
    global _M; _M = Mod(module, tag=tag).load()
def _eval(job):
    t, k = job
    try: s = _M.score(_M.replay(insert_at(t, k)))
    except Exception: return (k, None)
    return (k, {n: v[0] for n, v in s.items()})

def threshold(m, anchor=None):
    """Smallest ID that moves when one typedef is inserted at the point (before `anchor`, or after the last #include)."""
    d = m.dir / 'mM'
    _mirror(d, m.source_root, m.rel, '')
    p = d / m.rel; text = p.read_bytes().decode('latin-1')
    if anchor:
        i = text.index(anchor); head = text[:i]
    else:
        lines = text.split('\n'); last = max(i for i, l in enumerate(lines) if l.lstrip().startswith('#include'))
        head = '\n'.join(lines[:last + 1]) + '\n'
    p.write_bytes((head + 'typedef int ilmark;\n' + text[len(head):]).encode('latin-1'))
    _compile(d, m.rel, m.dir / 'ilM', m.extra)
    _, fm = _files(m.dir / 'ilM')
    moved = []
    for k in ('ex', 'sy', 'in'):
        if k in m.fa: moved += [v for (_, _, v) in walk(m.fa[k], fm[k], 1, k)]
    del OTHER[:]
    t = min(moved)
    stay = [v for v in m.ids if v >= t and v not in set(moved)]
    return t, len(stay)

if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('module'); ap.add_argument('kmax', nargs='?', type=int, default=512); ap.add_argument('jobs', nargs='?', type=int, default=12)
    ap.add_argument('--anchor'); ap.add_argument('--tag'); ap.add_argument('--fresh', action='store_true')
    a = ap.parse_args()
    tag = a.tag or 'ld_' + a.module.replace('/', '_')
    m = Mod(a.module, tag=tag)
    m = m.capture() if a.fresh or not (m.dir / 'ilA').exists() else m.load()
    t, stay = threshold(m, a.anchor)
    base = m.score(m.replay()); b = {n: v[0] for n, v in base.items()}; sz = {n: v[1] for n, v in base.items()}
    res = []
    with mp.Pool(a.jobs, initializer=_init, initargs=(a.module, tag)) as pool:
        for k, s in pool.imap_unordered(_eval, [(t, k) for k in range(1, a.kmax + 1)], chunksize=4):
            if s is None: continue
            net = sum((s[n] - b[n]) * sz[n] / 100 for n in s if n in b)
            res.append((net, k, {n: (b[n], s[n]) for n in s if n in b and s[n] != b[n]}))
    res.sort(key=lambda r: -r[0])
    print('%s: threshold %s (%d IDs above it did not move), next-free %d' % (a.module, hex(t), stay, m.pos['gl'][0][2]))
    for net, k, ch in res[:8]:
        print('  k=%3d net %+8.2f  %s' % (k, net, {n.split('(')[0][-34:]: (round(x, 2), round(y, 2)) for n, (x, y) in
              sorted(ch.items(), key=lambda kv: -abs(kv[1][1] - kv[1][0]) * sz[kv[0]])[:6]}))
    json.dump(dict(module=a.module, t=t, anchor=a.anchor, results=[(n, k) for n, k, _ in sorted(res, key=lambda r: r[1])]),
              open(str(m.dir / 'localdecl.json'), 'w'))
