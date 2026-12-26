"""First divergence of every function below 100%: our source line, reference/our instruction and a short classification.
Uses census.py's diffs (local/scratch/vc5il/variants/census_<module>[@checkout]/out.obj.census.json).
usage: firstdiv.py [--top 60] [--module code/unit] [--out firstdiv.md]
Kinds: frame-size (different sub esp), scratch-phase (EAX/ECX/EDX substitution only), callee-reg (ESI/EDI/EBX/EBP involved), frame (stack displacement),
const (immediate), schedule (same instruction elsewhere nearby), insert/delete (extra or missing instruction), replace."""
import sys, json, pathlib, argparse, re, glob
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from census import norm, REGTOK, FULL, SUFFIX
from dune_il import LAB, DUNE, source_rel

SCR = {'eax', 'ecx', 'edx'}

def kind(a, b, ref_window, our_window):
    if a and b:
        if a.startswith('sub esp,') and b.startswith('sub esp,'): return 'frame-size'
        if norm(a) == norm(b):
            ra = {FULL.get(x, x) for x in REGTOK.findall(a)}; rb = {FULL.get(x, x) for x in REGTOK.findall(b)}
            return 'scratch-phase' if (ra | rb) <= SCR else 'callee-reg'
        if norm(a, True, True) == norm(b, True, True): return 'frame'
        if norm(a, True, True, True) == norm(b, True, True, True): return 'const'
        if norm(b, True, True) in {norm(x, True, True) for x in ref_window if x}: return 'schedule'
        return 'replace'
    if a and not b:
        return 'schedule' if norm(a, True, True) in {norm(x, True, True) for x in our_window if x} else 'delete (ref only)'
    return 'schedule' if norm(b, True, True) in {norm(x, True, True) for x in ref_window if x} else 'insert (ours only)'

def first(module, sym_l, sym_r):
    L = sym_l.get('instructions', []); R = sym_r.get('instructions', [])
    fa = [x['instruction']['formatted'] if x.get('instruction') else None for x in L]
    fb = [x['instruction']['formatted'] if x.get('instruction') else None for x in R]
    ln = [x['instruction'].get('line_number') if x.get('instruction') else None for x in R]
    last = None
    for i, (a, b) in enumerate(zip(fa, fb)):
        if ln[i]: last = ln[i]
        if a != b and (L[i].get('diff_kind') or R[i].get('diff_kind')):
            line = last or next((x for x in ln[i:] if x), None)
            return i, len(fa), line, a, b, kind(a, b, fa[max(0, i - 8):i + 8], fb[max(0, i - 8):i + 8])
    return None

if __name__ == '__main__':
    ap = argparse.ArgumentParser(); ap.add_argument('--top', type=int, default=60); ap.add_argument('--module')
    ap.add_argument('--out', default='firstdiv.md'); a = ap.parse_args()
    rows = []
    for f in glob.glob(str(LAB / 'variants' / ('census_*' + SUFFIX) / 'out.obj.census.json')):
        tag = pathlib.Path(f).parent.name[len('census_'):]
        if SUFFIX and not tag.endswith(SUFFIX) or not SUFFIX and '@' in tag: continue
        tag = tag[:len(tag) - len(SUFFIX)] if SUFFIX else tag
        module = tag.replace('_', '/', 1)
        if a.module and module != a.module: continue
        src = (DUNE / source_rel(module)).read_bytes().decode('latin-1').split('\n')
        d = json.load(open(f)); rs = d['right']['symbols']
        for s in d['left']['symbols']:
            if s.get('kind') != 'SYMBOL_FUNCTION' or s.get('match_percent', 100) >= 100 or s.get('target_symbol') is None: continue
            r = first(module, s, rs[s['target_symbol']])
            if not r: continue
            i, n, line, x, y, k = r
            loss = (100 - s['match_percent']) * int(s.get('size', 0)) / 100
            text = src[line - 1].strip()[:80] if line and line <= len(src) else ''
            rows.append((loss, module, (s.get('demangled_name') or s['name']).split('(')[0].split(' ')[-1], s['match_percent'], i, n, line, x, y, k, text))
    rows.sort(key=lambda r: -r[0])
    out = ['| Loss | Module | Function | Match | First diff (insn/total) | Line | Reference | Ours | Kind | Source |', '| ---: | --- | --- | ---: | --- | ---: | --- | --- | --- | --- |']
    for r in rows[:a.top]:
        out.append('| %.0f | %s | %s | %.2f | %d/%d | %s | `%s` | `%s` | %s | `%s` |' % (r[0], r[1].split('/')[-1], r[2], r[3], r[4], r[5], r[6], r[7] or '', r[8] or '', r[9], r[10].replace('|', '\\|')))
    (LAB / a.out).write_text('\n'.join(out) + '\n', encoding='utf-8')
    import collections
    c = collections.Counter(); l = collections.Counter()
    for r in rows: c[r[9]] += 1; l[r[9]] += r[0]
    for k in c: print('%-20s %4d functions  %8.1f B' % (k, c[k], l[k]))
    print('wrote', LAB / a.out)
