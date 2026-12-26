"""Swap the operands of each simple comparison in one function (a < b -> b > a) and score the module TU-net.

usage: python -B toolkit/vc5il/cmpswap.py MODULE "FUNCTION SIGNATURE START" [--greedy] [--jobs N]
Only side-effect-free operands (identifiers, member/array access, literals, casts of those) are swapped, so behaviour is
unchanged. Compare operand order can follow IL order where the XOR-hash sort does not apply (UnitStepFacing).
Mirrors go to local/scratch/vc5il/variants/zcs_* and are deleted after scoring."""
import sys, re, shutil, argparse, multiprocessing as mp, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from variant import build, score, LAB
from dune_il import DUNE, source_rel

ATOM = r"(?:\([\w\s\*]+\)\s*)?-?[A-Za-z_0-9][\w]*(?:(?:->|\.)\w+|\[[\w\s\+\-\*>\.]+\])*"
CMP = re.compile(r"(?<![\w\]\)\.>&|=!<+\-*/%])(" + ATOM + r")\s*(==|!=|<=|>=|<|>)\s*(" + ATOM + r")(?=\s*(?:\)|&&|\|\||;|\?))")
MIRROR = {'==': '==', '!=': '!=', '<': '>', '>': '<', '<=': '>=', '>=': '<='}

def body_span(text, sig):
    i = text.index(sig)
    while text.find(';', i) < text.index('{', i): i = text.index(sig, i + 1)  # skip prototypes
    j = text.index('{', i); depth = 0
    for k in range(j, len(text)):
        if text[k] == '{': depth += 1
        elif text[k] == '}':
            depth -= 1
            if not depth: return j, k + 1
    raise ValueError('unbalanced body')

def sites(text, sig):
    a, b = body_span(text, sig)
    out = []
    for m in CMP.finditer(text, a, b):
        l, op, r = m.group(1), m.group(2), m.group(3)
        if l.strip() == r.strip() or any(re.fullmatch(r'-?(0x[0-9A-Fa-f]+|\d+)[UuLl]*', x.strip()) for x in (l, r)): continue
        out.append((m.start(), m.end(), '%s %s %s' % (r, MIRROR[op], l), m.group(0)))
    return out

def apply(text, chosen):
    for s, e, new, _ in sorted(chosen, reverse=True): text = text[:s] + new + text[e:]
    return text

def run(job):
    module, tag, text = job
    rel = source_rel(module); orig = (DUNE / rel).read_bytes().decode('latin-1')
    try: return tag, score(module, build(module, [(orig, text)], tag))
    except Exception as ex: return tag, None
    finally: shutil.rmtree(LAB / 'variants' / tag, ignore_errors=True)

def summary(base, s):
    t = sum(p * z for p, z in s.values()) / 100 - sum(p * z for p, z in base.values()) / 100
    lost = [k for k in base if base[k][0] >= 100 and s.get(k, (0,))[0] < 100]
    gained = [k for k in s if s[k][0] >= 100 and base.get(k, (0,))[0] < 100]
    return t, gained, lost

if __name__ == '__main__':
    ap = argparse.ArgumentParser(); ap.add_argument('module'); ap.add_argument('sig')
    ap.add_argument('--greedy', action='store_true'); ap.add_argument('--jobs', type=int, default=12)
    a = ap.parse_args()
    text = (DUNE / source_rel(a.module)).read_bytes().decode('latin-1')
    ss = sites(text, a.sig)
    print('%d comparison sites' % len(ss), flush=True)
    jobs = [(a.module, 'zcs_base', text)] + [(a.module, 'zcs_%d' % i, apply(text, [s])) for i, s in enumerate(ss)]
    with mp.Pool(a.jobs) as p: res = dict(p.map(run, jobs))
    base = res['zcs_base']; good = []
    for i, s in enumerate(ss):
        r = res.get('zcs_%d' % i)
        if not r: print('ERR', s[3]); continue
        t, g, l = summary(base, r)
        if abs(t) > 1e-6 or g or l:
            print('%+8.2f gained=%s lost=%s  %r -> %r' % (t, [x[:40] for x in g], [x[:40] for x in l], s[3], s[2]), flush=True)
        if t > 1e-6 and not l: good.append((t, s))
    if a.greedy and len(good) > 1:
        chosen = [s for t, s in sorted(good, reverse=True)]
        tag, r = run((a.module, 'zcs_all', apply(text, chosen)))
        t, g, l = summary(base, r)
        print('combined %d: %+8.2f gained=%s lost=%s' % (len(chosen), t, [x[:40] for x in g], [x[:40] for x in l]))
