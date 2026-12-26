"""TU-wide front-end ID landscape: insert k IDs at the top of the TU and at function-definition boundaries.
usage: landscape.py MODULE [--top 256] [--kb 24] [--jobs 12] [--root SRCROOT --tag TAG] [--before SUBSTR] [--out NAME]
Diagnostic only: models "the original translation unit had k more front-end IDs before this point"."""
import sys, json, pathlib, argparse, multiprocessing as mp
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from dune_il import Mod, functions, insert_at

def boundaries(m):
    fs = functions(m); out = []; seen = 0
    for f in fs:
        fresh = [v for v in f['ids'] if v > seen]
        if fresh:
            out.append((min(fresh), f['name'])); seen = max(seen, max(f['ids']))
    return out

_M = None
def _init(module, tag):
    global _M
    _M = Mod(module, tag=tag).load()
def _eval(job):
    t, k = job
    try:
        s = _M.score(_M.replay(insert_at(t, k)))
    except Exception as e:
        return (t, k, None, str(e)[:200])
    return (t, k, {n: v[0] for n, v in s.items()}, None)

if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('module'); ap.add_argument('--top', type=int, default=256); ap.add_argument('--kb', type=int, default=24)
    ap.add_argument('--jobs', type=int, default=12); ap.add_argument('--root'); ap.add_argument('--tag')
    ap.add_argument('--before'); ap.add_argument('--out', default='landscape.json')
    a = ap.parse_args()
    m = Mod(a.module, tag=a.tag, **({'source_root': pathlib.Path(a.root)} if a.root else {}))
    m = m.load() if (m.dir / 'ilA').exists() else m.capture()
    base = m.score(m.replay())
    sizes = {n: v[1] for n, v in base.items()}; b = {n: v[0] for n, v in base.items()}
    bnd = boundaries(m)
    if a.before:
        idx = next(i for i, (t, n) in enumerate(bnd) if a.before in n)
        bnd = bnd[:idx + 1]
    work = [(0, k) for k in range(1, a.top + 1)] + [(t, k) for (t, _) in bnd for k in range(1, a.kb + 1)]
    res = []
    with mp.Pool(a.jobs, initializer=_init, initargs=(a.module, m.tag)) as pool:
        for i, r in enumerate(pool.imap_unordered(_eval, work, chunksize=4)):
            t, k, s, err = r
            if s is None: res.append(dict(t=t, k=k, err=err)); continue
            diff = {n: v for n, v in s.items() if abs(v - b.get(n, -1)) > 1e-9}
            res.append(dict(t=t, k=k, diff=diff))
            if i % 500 == 0: print(i, len(work), flush=True)
    out = dict(module=a.module, tag=m.tag, base=b, sizes=sizes, boundaries=[(0, '<top of TU>')] + bnd, results=res)
    json.dump(out, open(str(m.dir / a.out), 'w'))
    print('done', len(res), m.dir / a.out)
