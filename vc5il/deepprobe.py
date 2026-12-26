"""High-bit ID probe: for every function below 100%, insert large k (64..2048) right before its first fresh ID and report changes.
Catches decisions that depend on high ID bits (e.g. crossing a multiple of 0x400), which small landscapes miss.
usage: deepprobe.py MODULE [--jobs 14]"""
import sys, json, pathlib, argparse, multiprocessing as mp
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from dune_il import Mod, functions, insert_at
from schedule import segments, mangled_match
KS = [64, 96, 128, 160, 192, 256, 320, 384, 512, 640, 768, 1024, 1280, 1536, 2048]
_M = None
def _init(module):
    global _M; _M = Mod(module).load()
def _eval(job):
    t, k = job
    try: s = _M.score(_M.replay(insert_at(t, k)))
    except Exception: return (t, k, None)
    return (t, k, {n: v[0] for n, v in s.items()})
if __name__ == '__main__':
    ap = argparse.ArgumentParser(); ap.add_argument('module'); ap.add_argument('--jobs', type=int, default=14); a = ap.parse_args()
    m = Mod(a.module); m = m.load() if (m.dir / 'ilA').exists() else m.capture()
    base = m.score(m.replay()); b = {n: v[0] for n, v in base.items()}; sz = {n: v[1] for n, v in base.items()}
    segs = segments(m, b); jobs = []; owner = {}
    for seg in segs:
        members = [n for n in b if b[n] < 100 and any(mangled_match(n, mg) for mg in seg['names'])]
        if members:
            owner[seg['t']] = members
            jobs += [(seg['t'], k) for k in KS]
    res = {}
    with mp.Pool(a.jobs, initializer=_init, initargs=(a.module,)) as pool:
        for t, k, s in pool.imap_unordered(_eval, jobs, chunksize=2):
            if s is None: continue
            for n in owner[t]:
                res.setdefault(n, []).append((k, s.get(n, b[n])))
    for n in sorted(res, key=lambda n: -(100 - b[n]) * sz[n]):
        vals = sorted(res[n]); best = max(v for _, v in vals)
        tag = 'HIGH-BIT SENSITIVE' if any(abs(v - b[n]) > 1e-9 for _, v in vals) else 'insensitive'
        print('%-60s %7.3f -> best %7.3f  %s  %s' % (n[:60], b[n], best, tag, ' '.join('%d:%.1f' % kv for kv in vals if abs(kv[1] - b[n]) > 1e-9)[:200]))
    json.dump(dict(module=a.module, base=b, res=res), open(str(m.dir / 'deepprobe.json'), 'w'))
