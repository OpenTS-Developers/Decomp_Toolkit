"""Insert k IDs between the headers/globals and the first function body (models file-local declarations the original .cpp may
have had: static tables, local prototypes, local types). Scores the whole TU for k = 1..KMAX.
Caveat: the first IL body is usually a winnt.h inline, so this point lies inside the header stack; localdecl.py measures
the real after-includes threshold.
usage: afterheaders.py MODULE [KMAX=512] [JOBS=12]"""
import sys, json, pathlib, multiprocessing as mp
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from dune_il import Mod, insert_at
from landscape import boundaries
_M = None
def _init(module):
    global _M; _M = Mod(module).load()
def _eval(job):
    t, k = job
    try: s = _M.score(_M.replay(insert_at(t, k)))
    except Exception: return (k, None)
    return (k, {n: v[0] for n, v in s.items()})
if __name__ == '__main__':
    module = sys.argv[1]; kmax = int(sys.argv[2]) if len(sys.argv) > 2 else 512; jobs = int(sys.argv[3]) if len(sys.argv) > 3 else 12
    m = Mod(module); m = m.load() if (m.dir / 'ilA').exists() else m.capture()
    base = m.score(m.replay()); b = {n: v[0] for n, v in base.items()}; sz = {n: v[1] for n, v in base.items()}
    t = boundaries(m)[0][0]
    res = []
    with mp.Pool(jobs, initializer=_init, initargs=(module,)) as pool:
        for k, s in pool.imap_unordered(_eval, [(t, k) for k in range(1, kmax + 1)], chunksize=4):
            if s is None: continue
            net = sum((s[n] - b[n]) * sz[n] / 100 for n in s if n in b)
            res.append((net, k, {n: (b[n], s[n]) for n in s if n in b and s[n] != b[n]}))
    res.sort(key=lambda r: -r[0])
    print('%s: insertion point %s (before the first function body)' % (module, hex(t)))
    for net, k, ch in res[:6]:
        print('  k=%3d net %+8.2f  %s' % (k, net, {n.split('(')[0][-34:]: (round(a, 2), round(c, 2)) for n, (a, c) in sorted(ch.items(), key=lambda kv: -abs(kv[1][1] - kv[1][0]) * sz[kv[0]])[:6]}))
    json.dump(dict(module=module, t=t, results=[(n, k) for n, k, _ in res]), open(str(m.dir / 'afterheaders.json'), 'w'))
