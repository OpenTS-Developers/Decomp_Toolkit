"""Which IDs used by FUNC matter: shift each used ID alone by +k (to a free slot of same width) and score FUNC."""
import sys, pathlib, multiprocessing as mp
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from dune_il import Mod, functions
_M = None
def _init(module):
    global _M; _M = Mod(module).load()
def _one(job):
    u, nv, key = job
    try: return (u, nv, _M.score(_M.replay(lambda v: nv if v == u else v)).get(key, (None,))[0])
    except Exception as e: return (u, nv, 'ERR ' + str(e)[:80])
if __name__ == '__main__':
    module, sub = sys.argv[1], sys.argv[2]; ks = [int(x) for x in sys.argv[3].split(',')]
    m = Mod(module).load()
    f = [f for f in functions(m) if sub in f['name']][0]
    used = sorted(set(f['ids'])); allids = set(m.ids)
    base = m.score(m.replay())
    core = sub.strip('?@(')
    key = next((k for k in base if (core + '(') in k), None) or [k for k in base if sub in k][0]
    print('base', base[key][0], 'used ids', len(used))
    jobs = []
    for u in used:
        for k in ks:
            nv = u + k
            while nv in allids or (nv < 0x8000) != (u < 0x8000): nv += 1
            jobs.append((u, nv, key))
    with mp.Pool(14, initializer=_init, initargs=(module,)) as pool:
        for u, nv, s in sorted(pool.map(_one, jobs)):
            if s != base[key][0]: print(hex(u), '->', hex(nv), s)
