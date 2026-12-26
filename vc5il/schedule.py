"""Greedy per-boundary ID schedule: walk function boundaries in TU order and choose k_i (0..KMAX) inserted at boundary i that
maximises the weighted score of the functions in segment i, given earlier choices.
Models "the original TU had k_i more front-end IDs just before function i" (missing bodies, prototypes, locals, literals).
usage: schedule.py MODULE [--kmax 64] [--jobs 14]   -> local/scratch/vc5il/dune/<tag>/schedule.json"""
import sys, json, pathlib, argparse, multiprocessing as mp
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from dune_il import Mod, functions

def segments(m, names_scored):
    fs = functions(m); segs = []; seen = 0
    for f in fs:
        fresh = [v for v in f['ids'] if v > seen]
        if fresh:
            segs.append(dict(t=min(fresh), names=[f['name']])); seen = max(seen, max(f['ids']))
        elif segs:
            segs[-1]['names'].append(f['name'])
    return segs

_M = None
def _init(module):
    global _M; _M = Mod(module).load()
def remap_of(sched):
    pts = sorted(sched)
    def r(v):
        add = 0
        for t, k in pts:
            if v >= t: add += k
        return v + add
    return r
def _eval(job):
    sched, k = job
    try: s = _M.score(_M.replay(remap_of(sched)))
    except Exception: return (k, None)
    return (k, {n: v for n, v in s.items()})

def mangled_match(scored_name, mangled):
    # mangled '?Name@...' -> plain function name inside the demangled string
    core = mangled.lstrip('?').split('@')[0]
    return (' ' + core + '(') in scored_name or ('::' + core + '(') in scored_name

if __name__ == '__main__':
    ap = argparse.ArgumentParser(); ap.add_argument('module'); ap.add_argument('--kmax', type=int, default=64)
    ap.add_argument('--jobs', type=int, default=14); a = ap.parse_args()
    m = Mod(a.module); m = m.load() if (m.dir / 'ilA').exists() else m.capture()
    base = m.score(m.replay()); b = {n: v[0] for n, v in base.items()}; sz = {n: v[1] for n, v in base.items()}
    segs = segments(m, b)
    sched = []; cur = dict(b); log = []
    with mp.Pool(a.jobs, initializer=_init, initargs=(a.module,)) as pool:
        for seg in segs:
            members = [n for n in b if any(mangled_match(n, mg) for mg in seg['names'])]
            if not members or all(cur[n] == 100.0 for n in members): continue
            jobs = [(sched + [(seg['t'], k)], k) for k in range(1, a.kmax + 1)]
            def segscore(s): return sum(s[n][0] * sz[n] for n in s if n in sz) / 100
            best = (sum(cur[n] * sz[n] for n in cur) / 100, 0, None)
            for k, s in pool.imap_unordered(_eval, jobs, chunksize=2):
                if s is None: continue
                v = segscore(s)
                if v > best[0] + 1e-6 or (abs(v - best[0]) < 1e-6 and best[1] and k < best[1]): best = (v, k, s)
            if best[1]:
                sched.append((seg['t'], best[1])); s = best[2]
                gained = {n: (cur[n], s[n][0]) for n in members if s[n][0] != cur[n]}
                cur = {n: v[0] for n, v in s.items()}
                tot = sum((cur[n] - b[n]) * sz[n] / 100 for n in cur)
                log.append(dict(t=seg['t'], k=best[1], segment=seg['names'], gained=gained, tu_net=tot))
                print('k=%2d before %-50s %s  TU net %+.1f' % (best[1], seg['names'][0][:50], {n[:40]: v for n, v in gained.items()}, tot), flush=True)
    tot = sum((cur[n] - b[n]) * sz[n] / 100 for n in cur)
    print('schedule', [(hex(t), k) for t, k in sched], 'TU net %+.1f' % tot)
    json.dump(dict(module=a.module, schedule=sched, log=log, tu_net=tot, final=cur, base=b), open(str(m.dir / 'schedule.json'), 'w'), indent=1)
