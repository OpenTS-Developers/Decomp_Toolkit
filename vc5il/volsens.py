"""Is a `volatile` hack standing in for a front-end ID effect?
Build a mirror without the volatile, capture IL, then flip each bit (0..11) of every ID the function uses, alone.
usage: volsens.py MODULE FUNCSUBSTR TAG 'old text' 'new text' [JOBS]"""
import sys, json, shutil, pathlib, multiprocessing as mp
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from dune_il import DUNE, Mod, functions, id_names, ROOT, source_rel
from variant import apply_edits
LAB = pathlib.Path(__file__).resolve().parents[2] / 'local' / 'scratch' / 'vc5il'
_M = None
def _init(module, tag, root):
    global _M; _M = Mod(module, tag=tag, source_root=root).load()
def _eval(job):
    u, nv, key = job
    try: s = _M.score(_M.replay(lambda v: nv if v == u else v))
    except Exception as e: return (u, nv, None)
    return (u, nv, s[key][0])
if __name__ == '__main__':
    module, sub, tag, old, new = sys.argv[1:6]; jobs = int(sys.argv[6]) if len(sys.argv) > 6 else 14
    root = LAB / 'variants' / ('src_' + tag)
    if root.exists(): shutil.rmtree(root)
    shutil.copytree(DUNE / 'code', root / 'code')
    p = root / source_rel(module)
    p.write_bytes(apply_edits(p.read_bytes().decode('latin-1'), [(old, new)]).encode('latin-1'))
    ref = Mod(module); ref = ref.load() if (ref.dir / 'ilA').exists() else ref.capture()
    base = ref.score(ref.replay()); key = [k for k in base if sub in k][0]
    m = Mod(module, tag=tag, source_root=root).capture()
    nov = m.score(m.replay())
    print('with volatile %.3f   without %.3f' % (base[key][0], nov[key][0]), flush=True)
    f = [f for f in functions(m) if sub in f['name']][0]
    used = sorted(set(f['ids'])); allids = set(m.ids); nm = id_names(m)
    jobsl = []
    for u in used:
        for b in range(12):
            nv = u ^ (1 << b)
            if nv in allids or nv <= 0 or (nv < 0x8000) != (u < 0x8000): continue
            jobsl.append((u, nv, key))
    res = []
    with mp.Pool(jobs, initializer=_init, initargs=(module, tag, root)) as pool:
        for u, nv, s in pool.imap_unordered(_eval, jobsl, chunksize=4):
            if s is not None: res.append((s, u, nv))
    res.sort(reverse=True)
    for s, u, nv in res[:12]:
        print('  %.3f  %s %s -> %s' % (s, nm.get(u, ''), hex(u), hex(nv)))
    json.dump(dict(with_volatile=base[key][0], without=nov[key][0], flips=res), open(str(m.dir / 'volsens.json'), 'w'))
