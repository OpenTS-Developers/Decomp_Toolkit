"""Cross-module effect of a compiler flag or of header edits: build every listed module with and without it, score, sum TU-nets.
usage: multiflag.py --flag /DPSX [--modules code/ai,code/main,...] [--jobs 4]
Header edits can be given with --header-edit FILE OLD NEW (repeatable) or --edits-json to evaluate shared-header changes across TUs."""
import sys, json, pathlib, argparse, multiprocessing as mp
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from variant import build, score, ROOT
from dune_il import DUNE

def game_modules():
    mods = []
    for p in sorted((DUNE / 'code').glob('*.cpp')):
        mods.append('code/' + p.stem)
    mods.append('networkcode/wonline')
    return [m for m in mods if (DUNE / ('code/' + m.split('/', 1)[1] if m.startswith('networkcode') else m)).exists() or True]

def _one(job):
    mod, flags, files, tag = job
    try:
        a = score(mod, build(mod, [], tag + '_a_' + mod.replace('/', '_')))
        b = score(mod, build(mod, [], tag + '_b_' + mod.replace('/', '_'), files=files, flags=flags))
    except Exception as e:
        return (mod, None, str(e)[:200])
    ch = {k: (a[k][0], b[k][0], a[k][1]) for k in b if k in a and a[k][0] != b[k][0]}
    net = sum((y - x) * s / 100 for x, y, s in ch.values())
    ex = (sum(v[0] == 100 for v in a.values()), sum(v[0] == 100 for v in b.values()))
    return (mod, dict(net=net, exact=ex, changed=ch), None)

if __name__ == '__main__':
    ap = argparse.ArgumentParser(); ap.add_argument('--flag', action='append', default=[])
    ap.add_argument('--modules'); ap.add_argument('--jobs', type=int, default=4); ap.add_argument('--tag', default='mf')
    ap.add_argument('--header-edit', nargs=3, action='append', default=[])
    ap.add_argument('--edits-json', help='JSON list of [file, old, new] edits (for edit sets too long for a command line)')
    a = ap.parse_args()
    mods = a.modules.split(',') if a.modules else game_modules()
    files = {}
    edits = list(a.header_edit) + (json.load(open(a.edits_json)) if a.edits_json else [])
    for f, old, new in edits: files.setdefault(f, []).append((old, new))
    tot = 0; exa = [0, 0]; out = {}
    with mp.Pool(a.jobs) as pool:
        for mod, r, err in pool.imap_unordered(_one, [(m, a.flag, files, a.tag) for m in mods]):
            if r is None: print('%-22s ERROR %s' % (mod, err), flush=True); continue
            out[mod] = r; tot += r['net']; exa[0] += r['exact'][0]; exa[1] += r['exact'][1]
            print('%-22s net %+8.2f  exact %d -> %d  %s' % (mod, r['net'], r['exact'][0], r['exact'][1],
                  {k[:40]: (round(x, 2), round(y, 2)) for k, (x, y, s) in list(r['changed'].items())[:6]}), flush=True)
    print('TOTAL net %+.2f  exact %d -> %d' % (tot, exa[0], exa[1]))
    json.dump(out, open(str(ROOT / 'local/scratch/vc5il' / (a.tag + '.json')), 'w'), indent=1)
