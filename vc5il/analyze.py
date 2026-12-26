"""Summarize a landscape.json: ID-sensitive functions, per-function fixes, best TU-net single insertions."""
import sys, json, collections
L = json.load(open(sys.argv[1]))
base, sizes = L['base'], L['sizes']
bname = {t: n for t, n in L['boundaries']}
def short(n): return n.split('(')[0].replace('public: ', '').replace('__thiscall ', '')[-60:]
sens = collections.defaultdict(set); fixes = collections.defaultdict(list); tu = []
for r in L['results']:
    if 'diff' not in r: continue
    net = 0.0
    for n, v in r['diff'].items():
        sens[n].add((r['t'], r['k']))
        net += (v - base[n]) * sizes[n] / 100.0
        if v == 100.0 and base[n] < 100.0: fixes[n].append((r['t'], r['k']))
    tu.append((net, r['t'], r['k'], r['diff']))
errs = [r for r in L['results'] if 'err' in r]
print('module', L['module'], 'evaluations', len(L['results']), 'errors', len(errs))
nonperfect = [n for n in base if base[n] < 100]
print('functions below 100:', len(nonperfect))
for n in sorted(nonperfect, key=lambda n: -(100 - base[n]) * sizes[n]):
    f = fixes.get(n, [])
    best = max((r['diff'].get(n, base[n]) for r in L['results'] if 'diff' in r), default=base[n])
    print('  %-60s %7.3f%% size %5d  ID-sensitive %-5s best %7.3f  fixes %d %s' % (
        short(n), base[n], sizes[n], bool(sens.get(n)), best, len(f),
        ' '.join('%s+%d' % (short(bname.get(t, hex(t)))[:28], k) for t, k in f[:4])))
tu.sort(key=lambda x: -x[0])
print('best TU-net single insertions:')
for net, t, k, d in tu[:12]:
    print('  %+8.2f B  at %-40s k=%2d  ' % (net, short(bname.get(t, hex(t)))[:40], k) +
          ', '.join('%s %.2f->%.2f' % (short(n)[:30], base[n], v) for n, v in sorted(d.items(), key=lambda kv: -abs(kv[1] - base[kv[0]]) * sizes[kv[0]])[:5]))
