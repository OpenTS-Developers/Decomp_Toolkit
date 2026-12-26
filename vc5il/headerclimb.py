"""Hill-climb the #include order inside one header, scored by the summed TU-net of every module (cross-TU effect).
usage: headerclimb.py code/display.h [--jobs 6] [--passes 2]
Only include lines are moved (within the header's first contiguous include block). Writes local/scratch/vc5il/headerclimb/<header>.json."""
import sys, json, re, pathlib, argparse, multiprocessing as mp
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from variant import build, score, ROOT
from dune_il import DUNE
from multiflag import game_modules

def block(text):
    lines = text.split('\n')
    idx = [i for i, l in enumerate(lines) if re.match(r'\s*#include\s', l)]
    start = idx[0]; end = start
    while end + 1 < len(lines) and re.match(r'\s*#include\s', lines[end + 1]): end += 1
    return lines, start, end

_BASE = {}
def _mod(job):
    mod, files, tag = job
    try:
        s = score(mod, build(mod, [], tag + '_' + mod.replace('/', '_'), files=files))
    except Exception as e:
        return mod, None
    return mod, s

def total(pool, files, tag, mods):
    res = dict(pool.map(_mod, [(m, files, tag) for m in mods]))
    return res

if __name__ == '__main__':
    ap = argparse.ArgumentParser(); ap.add_argument('header'); ap.add_argument('--jobs', type=int, default=6)
    ap.add_argument('--passes', type=int, default=2); ap.add_argument('--min-gain', type=float, default=0.5); a = ap.parse_args()
    raw = (DUNE / a.header).read_bytes().decode('latin-1'); crlf = '\r\n' in raw
    text = raw.replace('\r\n', '\n'); lines, start, end = block(text)
    cur = lines[start:end + 1]; orig = list(cur)
    mods = game_modules()
    with mp.Pool(a.jobs) as pool:
        base = total(pool, {}, 'hc0', mods)
        mods = [m for m in mods if base.get(m)]
        def evaluate(order, tag):
            new = '\n'.join(lines[:start] + order + lines[end + 1:])
            old_blk = '\n'.join(orig); new_blk = '\n'.join(order)
            files = {a.header: [(old_blk, new_blk)]}
            res = total(pool, files, tag, mods)
            net = 0.0; ch = {}
            for m in mods:
                s = res.get(m)
                if not s: return None, None
                for k, v in s.items():
                    b = base[m].get(k)
                    if b and b[0] != v[0]:
                        net += (v[0] - b[0]) * b[1] / 100; ch[k] = (b[0], v[0])
            return net, ch
        best_net, best = 0.0, list(cur); hist = []
        for p in range(a.passes):
            cands = []
            for i in range(len(cur)):
                for j in range(len(cur)):
                    if i == j or j == i + 1: continue
                    b = cur[:]; x = b.pop(i); b.insert(j if j < i else j - 1, x)
                    if b != cur and b not in cands: cands.append(b)
            improved = None
            for n, c in enumerate(cands):
                net, ch = evaluate(c, 'hc%d_%d' % (p, n))
                if net is None: print('  candidate failed to compile'); continue
                print('  cand %d net %+.2f' % (n, net), flush=True)
                if net > best_net + a.min_gain and (improved is None or net > improved[0]): improved = (net, c, ch)
            if not improved: print('pass %d: no improvement' % p); break
            best_net, cur, ch = improved; best = cur; hist.append(dict(net=best_net, order=cur, changed=ch))
            print('pass %d: net %+.2f %s' % (p, best_net, {k[:40]: v for k, v in list(ch.items())[:8]}), flush=True)
    out = ROOT / 'local/scratch/vc5il/headerclimb'; out.mkdir(parents=True, exist_ok=True)
    json.dump(dict(header=a.header, original=orig, best=best, net=best_net, history=hist), open(out / (a.header.replace('/', '_') + '.json'), 'w'), indent=1)
    print('BEST net %+.2f' % best_net); print('\n'.join(best))
