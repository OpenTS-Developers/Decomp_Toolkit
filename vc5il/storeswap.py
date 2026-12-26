"""Hill-climb adjacent swaps inside runs of independent stores (or initializers) longer than initperm.py's permutation limit.
Uses initperm.py's run detection (same safety rules); every accepted swap must raise the module's TU-net by --min-gain.
usage: storeswap.py MODULE [--min-len 5] [--min-gain 1] [--inits] [--write]"""
import sys, re, pathlib, argparse
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from initperm import runs, store_runs, functions
from variant import build, score
from dune_il import DUNE, source_rel

ap = argparse.ArgumentParser(); ap.add_argument('module'); ap.add_argument('--min-len', type=int, default=5)
ap.add_argument('--min-gain', type=float, default=1.0); ap.add_argument('--inits', action='store_true')
ap.add_argument('--write', action='store_true'); a = ap.parse_args()
rel = source_rel(a.module); raw = (DUNE / rel).read_bytes().decode('latin-1'); crlf = '\r\n' in raw; text = raw.replace('\r\n', '\n')
tag = 'ss_' + a.module.replace('/', '_')

def total(t):
    edits = [(text, t)] if t != text else []
    s = score(a.module, build(a.module, edits, tag))
    return sum(p * z for p, z in s.values()) / 100, s

base_total, base = total(text)
below = {k for k, v in base.items() if v[0] < 100}
cur_text, cur_total = text, base_total
for name, s, e in list(functions(text)):
    if not any(('%s(' % name) in k for k in below): continue
    body = cur_text[cur_text.index(text[s:s + 200]):]
    body = body[:body.index('\n}\n') + 3]
    lines, rs = (runs if a.inits else store_runs)(body)
    for r in rs:
        if len(r) < a.min_len: continue
        improved = True
        while improved:
            improved = False
            for i in range(len(r) - 1):
                nl = list(lines); nl[r[i]], nl[r[i + 1]] = lines[r[i + 1]], lines[r[i]]
                nb = '\n'.join(nl); nt = cur_text.replace(body, nb, 1)
                try: t2, _ = total(nt)
                except Exception: continue
                if t2 - cur_total >= a.min_gain:
                    print('%-28s swap %r <-> %r  %+.2f' % (name, lines[r[i]].strip()[:40], lines[r[i + 1]].strip()[:40], t2 - cur_total), flush=True)
                    cur_text, cur_total, lines, body = nt, t2, nl, nb
                    improved = True
print('module %s: %+.2f B over base' % (a.module, cur_total - base_total))
if a.write and cur_text != text:
    (DUNE / rel).write_bytes((cur_text.replace('\n', '\r\n') if crlf else cur_text).encode('latin-1'))
    print('written')
