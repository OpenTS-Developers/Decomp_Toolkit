"""Hill-climb the #include order of one module by TU-net weighted match (compiles real source variants in private mirrors).
usage: includeclimb.py MODULE [--jobs 12] [--min-gain 0.5] [--passes 4] [--system-too]
Moves: take one #include line and reinsert it at another position in the same contiguous include block.
Only the module's .cpp changes; headers are untouched. Writes local/scratch/vc5il/includeclimb/<module>.json and prints the best order.
Policy: an accepted order still needs review (does it compile cleanly, is the gain real, does it look like an original order?)."""
import sys, json, pathlib, argparse, multiprocessing as mp, re, shutil
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from variant import build, score, LAB, ROOT
from dune_il import DUNE, source_rel

def include_block(text):
    lines = text.split('\n')
    idx = [i for i, l in enumerate(lines) if re.match(r'\s*#include\s', l)]
    if not idx: raise RuntimeError('no includes')
    # first contiguous run of include/blank/comment lines containing the first include
    start = idx[0]; end = start
    while end + 1 < len(lines) and (re.match(r'\s*#include\s', lines[end + 1]) or lines[end + 1].strip() == ''):
        end += 1
    block = [l for l in lines[start:end + 1] if l.strip()]
    return lines, start, end, block

def render(lines, start, end, block):
    return '\n'.join(lines[:start] + block + lines[end + 1:])

_ctx = {}
def _init(module, lines, start, end, crlf):
    _ctx.update(module=module, lines=lines, start=start, end=end, crlf=crlf, tag='ic_%s_%d' % (module.replace('/', '_'), mp.current_process().pid))
def _eval(block):
    text = render(_ctx['lines'], _ctx['start'], _ctx['end'], list(block))
    if _ctx['crlf']: text = text.replace('\n', '\r\n')
    d = LAB / 'variants' / _ctx['tag']
    try:
        if d.exists(): shutil.rmtree(d)
        shutil.copytree(DUNE / 'code', d / 'code'); shutil.copytree(DUNE / 'sdk', d / 'sdk')
        (d / source_rel(_ctx['module'])).write_bytes(text.encode('latin-1'))
        from dune_il import run_tool, source_flags
        obj = d / 'out.obj'
        flags = [*source_flags(source_rel(_ctx['module'])), '/c', '/Fo' + str(obj), '/Fd' + str(d / 'out.pdb'), source_rel(_ctx['module'])]
        r = run_tool('cl', flags, cwd=str(d), capture_output=True, text=True, errors='replace')
        if r.returncode or 'warning' in r.stdout.lower() and 'C4' in r.stdout and False: return (block, None)
        if r.returncode: return (block, None)
        s = score(_ctx['module'], obj)
        return (block, {n: v for n, v in s.items()})
    except Exception as e:
        return (block, None)

def net(s, base):
    return sum((s[n][0] - base[n][0]) * base[n][1] / 100 for n in s if n in base)

if __name__ == '__main__':
    ap = argparse.ArgumentParser(); ap.add_argument('module'); ap.add_argument('--jobs', type=int, default=12)
    ap.add_argument('--min-gain', type=float, default=0.5); ap.add_argument('--passes', type=int, default=4); ap.add_argument('--swaps', action='store_true')
    a = ap.parse_args()
    src = (DUNE / source_rel(a.module)).read_bytes().decode('latin-1')
    crlf = '\r\n' in src; text = src.replace('\r\n', '\n')
    lines, start, end, block = include_block(text)
    base = score(a.module, build(a.module, [], 'ic_base_' + a.module.replace('/', '_')))
    cur = list(block); cur_s = base; cur_net = 0.0; history = []
    print('include block (%d lines):' % len(block)); print('\n'.join(block), flush=True)
    with mp.Pool(a.jobs, initializer=_init, initargs=(a.module, lines, start, end, crlf)) as pool:
        for p in range(a.passes):
            cands = []
            for i in range(len(cur)):
                for j in range(len(cur)):
                    if i == j or j == i + 1: continue
                    b = cur[:]; x = b.pop(i); b.insert(j if j < i else j - 1, x)
                    if b != cur and b not in cands: cands.append(b)
            if a.swaps:
                for i in range(len(cur)):
                    for j in range(i + 2, len(cur)):
                        b = cur[:]; b[i], b[j] = b[j], b[i]
                        if b not in cands: cands.append(b)
            best = None
            for b, s in pool.imap_unordered(_eval, [tuple(c) for c in cands], chunksize=1):
                if s is None: continue
                g = net(s, base)
                if best is None or g > best[0]: best = (g, list(b), s)
            if best is None or best[0] <= cur_net + a.min_gain:
                print('pass %d: no improving move (best %+.2f, current %+.2f)' % (p, best[0] if best else 0, cur_net)); break
            cur_net, cur, cur_s = best[0], best[1], best[2]
            changed = {n: (base[n][0], cur_s[n][0]) for n in cur_s if n in base and abs(cur_s[n][0] - base[n][0]) > 1e-9}
            history.append(dict(net=cur_net, block=cur, changed=changed))
            print('pass %d: net %+.2f  %s' % (p, cur_net, {k[:40]: v for k, v in changed.items()}), flush=True)
    out = LAB / 'includeclimb'; out.mkdir(parents=True, exist_ok=True)
    json.dump(dict(module=a.module, original=block, best=cur, net=cur_net, history=history), open(out / (a.module.replace('/', '_') + '.json'), 'w'), indent=1)
    print('BEST net %+.2f' % cur_net); print('\n'.join(cur))
