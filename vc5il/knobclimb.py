"""Greedy climb over legitimate cross-TU source knobs, scored by the summed TU-net of every game module.
Knob family `localprotos`: move the prototypes of a header that only its own .cpp uses into that .cpp, right after its includes.
Each round builds the base once, then every remaining knob; the best knob above --min-gain is written to the source tree
(VC5IL_DUNE, normally a private git worktree) and the next round starts from it.
usage: knobclimb.py [--rounds 6] [--jobs 12] [--min-gain 5] [--apply] [--only display,main]"""
import sys, re, json, pathlib, argparse, multiprocessing as mp
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from variant import build, score, apply_edits, ROOT
from dune_il import DUNE
from multiflag import game_modules

CODE = DUNE / 'code'

def read(rel):
    return (DUNE / rel).read_bytes().decode('latin-1').replace('\r\n', '\n')

def localproto_knobs(only=None):
    texts = {}
    for p in list(CODE.glob('*.cpp')) + list(CODE.glob('*/*.cpp')) + list(CODE.glob('*.h')) + list(CODE.glob('*/*.h')):
        texts[p.relative_to(DUNE).as_posix()] = p.read_bytes().decode('latin-1')
    knobs = []
    for h in sorted(CODE.glob('*.h')):
        mod = h.stem
        cpp = CODE / (mod + '.cpp')
        if not cpp.exists() or (only and mod not in only): continue
        hrel, crel = h.relative_to(DUNE).as_posix(), cpp.relative_to(DUNE).as_posix()
        H = read(hrel)
        lines = []
        for m in re.finditer(r'^([A-Za-z_][\w \*]*?\b(\w+)\s*\([^;{]*\)\s*;)[ \t]*$', H, re.M):
            line, name = m.group(1), m.group(2)
            if name in ('if', 'while', 'for', 'return', 'LAYOUT_CHECK') or line.startswith(('typedef', 'extern "C"', '#')): continue
            if any(re.search(r'\b%s\b' % re.escape(name), t) for f, t in texts.items() if f not in (hrel, crel)): continue
            lines.append(line)
        if not lines: continue
        C = read(crel).split('\n')
        last = max(i for i, l in enumerate(C[:150]) if l.startswith('#include'))
        anchor = C[last] + '\n'
        edits = {hrel: [(l + '\n', '') for l in lines], crel: [(anchor, anchor + '\n'.join(lines) + '\n')]}
        knobs.append(('localprotos:' + mod, edits))
    return knobs

def _one(job):
    mod, files, tag = job
    try:
        return mod, score(mod, build(mod, [], tag + '_' + mod.replace('/', '_'), files=files)), None
    except Exception as e:
        return mod, None, str(e)[:200]

def build_all(pool, files, tag, mods):
    out = {}
    for mod, s, err in pool.imap_unordered(_one, [(m, files, tag) for m in mods]):
        if s is None: raise RuntimeError('%s: %s' % (mod, err))
        out[mod] = s
    return out

def net(base, var):
    tot = 0.0; per = {}
    for mod, s in var.items():
        b = base[mod]
        n = sum((s[k][0] - b[k][0]) * b[k][1] / 100 for k in s if k in b and s[k][0] != b[k][0])
        if n: per[mod] = n
        tot += n
    return tot, per

def write_edits(files):
    for rel, ed in files.items():
        p = DUNE / rel
        p.write_bytes(apply_edits(p.read_bytes().decode('latin-1'), ed).encode('latin-1'))

if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--rounds', type=int, default=6); ap.add_argument('--jobs', type=int, default=12)
    ap.add_argument('--min-gain', type=float, default=5.0); ap.add_argument('--apply', action='store_true')
    ap.add_argument('--only'); ap.add_argument('--tag', default='kc')
    a = ap.parse_args()
    only = set(a.only.split(',')) if a.only else None
    mods = game_modules()
    log = []
    with mp.Pool(a.jobs) as pool:
        for rnd in range(a.rounds):
            knobs = localproto_knobs(only)
            if not knobs: break
            base = build_all(pool, None, '%s_base' % a.tag, mods)
            res = []
            for name, files in knobs:
                try:
                    tot, per = net(base, build_all(pool, files, '%s_k' % a.tag, mods))
                except RuntimeError as e:
                    print('  %-26s ERROR %s' % (name, e), flush=True); continue
                res.append((tot, name, files, per))
                print('  round %d %-26s %+8.2f  %s' % (rnd, name, tot, {k.split('/')[-1]: round(v, 1) for k, v in sorted(per.items(), key=lambda kv: -abs(kv[1]))[:6]}), flush=True)
            res.sort(key=lambda r: -r[0])
            if not res or res[0][0] < a.min_gain:
                print('round %d: no knob above %.1f' % (rnd, a.min_gain)); break
            tot, name, files, per = res[0]
            print('round %d: BEST %s %+.2f' % (rnd, name, tot), flush=True)
            log.append(dict(round=rnd, knob=name, net=tot, per=per))
            if not a.apply: break
            write_edits(files)
    json.dump(log, open(str(ROOT / 'local/scratch/vc5il' / (a.tag + '.json')), 'w'), indent=1)
