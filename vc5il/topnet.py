"""Net weighted-byte gain per top-of-TU shift k for each finished landscape."""
import sys, json, glob, pathlib
LAB = pathlib.Path(__file__).resolve().parents[2] / 'local' / 'scratch' / 'vc5il'
rows = {}
for f in sorted(glob.glob(str(LAB / 'dune' / '*' / 'landscape.json'))):
    L = json.load(open(f)); b, sz = L['base'], L['sizes']
    net = {}
    for r in L['results']:
        if r['t'] == 0 and 'diff' in r:
            net[r['k']] = sum((v - b[n]) * sz[n] / 100 for n, v in r['diff'].items())
    rows[L['module']] = net
ks = sorted({k for n in rows.values() for k in n})
lo, hi = (int(sys.argv[1]), int(sys.argv[2])) if len(sys.argv) > 2 else (1, 256)
print('k     ' + ' '.join('%12s' % m[-12:] for m in rows) + '        sum')
for k in ks:
    if lo <= k <= hi:
        vals = [rows[m].get(k, 0.0) for m in rows]
        print('%-5d ' % k + ' '.join('%12.1f' % v for v in vals) + '   %8.1f' % sum(vals))
