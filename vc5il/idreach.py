"""ID reachability per function: replay C2 with k extra IDs (a) at the top of the TU and (b) right after the .cpp's includes
(function bodies move relative to all header symbols), k = 1..KMAX, and record per function the base score, best score, the
fraction of shifts reaching 100% and the number of distinct outcomes.
usage: idreach.py [--modules code/ai,...] [--kmax 256] [--jobs 12]   -> local/scratch/vc5il/idreach/<module>.json
Interpretation: states 1 = ID-insensitive (source shape); best == base < 100 = ID-sensitive but already on its best side;
best > base = an ID lever exists (include order, header/file-local declarations)."""
import sys, json, pathlib, argparse, multiprocessing as mp
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from dune_il import Mod, insert_at, LAB
from localdecl import threshold
from multiflag import game_modules

_M = None
def _init(module, tag):
    global _M; _M = Mod(module, tag=tag).load()
def _eval(job):
    t, k = job
    try: s = _M.score(_M.replay(insert_at(t, k)))
    except Exception: return (t, k, None)
    return (t, k, {n: v[0] for n, v in s.items()})

def run(module, kmax, jobs):
    tag = 'ir_' + module.replace('/', '_')
    m = Mod(module, tag=tag).capture()
    t_after, _ = threshold(m)
    base = m.score(m.replay()); b = {n: v[0] for n, v in base.items()}; sz = {n: v[1] for n, v in base.items()}
    res = {'top': {}, 'after': {}}
    work = [(0, k) for k in range(1, kmax + 1)] + [(t_after, k) for k in range(1, kmax + 1)]
    with mp.Pool(jobs, initializer=_init, initargs=(module, tag)) as pool:
        for t, k, s in pool.imap_unordered(_eval, work, chunksize=4):
            if s is not None: res['top' if t == 0 else 'after'][k] = s
    out = {}
    for n in b:
        if b[n] >= 100 and all(s.get(n, 100) >= 100 for d in res.values() for s in d.values()): continue
        row = dict(base=b[n], size=sz[n])
        for axis, d in res.items():
            v = [s.get(n, b[n]) for s in d.values()]
            if not v: continue
            best = max(v)
            row[axis] = dict(best=best, best_k=[k for k, s in sorted(d.items()) if s.get(n, b[n]) == best][:12],
                             at100=sum(x >= 100 for x in v) / len(v), states=len(set(round(x, 2) for x in v)), worst=min(v))
        out[n] = row
    p = LAB / 'idreach'; p.mkdir(exist_ok=True)
    json.dump(dict(module=module, after_threshold=t_after, kmax=kmax, functions=out), open(p / (module.replace('/', '_') + '.json'), 'w'), indent=1)
    return out

if __name__ == '__main__':
    ap = argparse.ArgumentParser(); ap.add_argument('--modules'); ap.add_argument('--kmax', type=int, default=256)
    ap.add_argument('--jobs', type=int, default=12)
    a = ap.parse_args()
    for mod in (a.modules.split(',') if a.modules else game_modules()):
        try:
            out = run(mod, a.kmax, a.jobs)
        except Exception as e:
            print('%-22s ERROR %s' % (mod, str(e)[:200]), flush=True); continue
        below = {n: r for n, r in out.items() if r['base'] < 100}
        reach = sum(1 for r in below.values() if max(r.get('top', {}).get('best', 0), r.get('after', {}).get('best', 0)) > r['base'] + 1e-6)
        print('%-22s %3d below 100, %3d with an improving shift' % (mod, len(below), reach), flush=True)
