"""Parallel insertion search at every ID used by FUNC (k=1..KMAX): models declarations missing between header symbols.
usage: slotsearch.py MODULE FUNCSUBSTR [KMAX=32] [JOBS=14]"""
import sys, json, pathlib, multiprocessing as mp
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from dune_il import Mod, functions, insert_at, id_names
_M = None
def _init(module):
    global _M; _M = Mod(module).load()
def _eval(job):
    t, k = job
    try: s = _M.score(_M.replay(insert_at(t, k)))
    except Exception as e: return (t, k, None)
    return (t, k, {n: v[0] for n, v in s.items()})
if __name__ == '__main__':
    module, sub = sys.argv[1], sys.argv[2]
    kmax = int(sys.argv[3]) if len(sys.argv) > 3 else 32; jobs = int(sys.argv[4]) if len(sys.argv) > 4 else 14
    m = Mod(module); m = m.load() if (m.dir / 'ilA' / 'argv.txt').exists() else m.capture(); nm = id_names(m)
    f = [f for f in functions(m) if sub in f['name']][0]
    used = sorted(set(f['ids']))
    if '--fresh-only' in sys.argv:
        prev_max = max([v for g in functions(m) if g['start'] < f['start'] for v in g['ids']] or [0])
        used = [v for v in used if v > prev_max]
        print('fresh IDs of the function:', len(used))
    base = m.score(m.replay())
    core = sub.strip('?@(')
    key = next((k for k in base if (core + '(') in k), None) or [k for k in base if sub in k][0]
    b = {n: v[0] for n, v in base.items()}; sz = {n: v[1] for n, v in base.items()}
    work = [(t, k) for t in used for k in range(1, kmax + 1)]
    out = []
    with mp.Pool(jobs, initializer=_init, initargs=(module,)) as pool:
        for t, k, s in pool.imap_unordered(_eval, work, chunksize=4):
            if s is None: continue
            net = sum((s[n] - b[n]) * sz[n] / 100 for n in s if n in b)
            out.append((s[key], net, t, k))
    out.sort(key=lambda r: (-r[0], -r[1]))
    print('base', b[key])
    for pct, net, t, k in out[:25]:
        print('%.3f net %+.1f  insert %d before id %s (%s)' % (pct, net, k, hex(t), nm.get(t)))
    json.dump(out, open(str(m.dir / ('slots_' + ''.join(c if c.isalnum() or c in '_-' else '_' for c in sub) + '.json')), 'w'))
