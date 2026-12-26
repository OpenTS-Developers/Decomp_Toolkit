"""Local stack slots of one function, reference versus ours: which frame offsets each side reads/writes, access widths, and our
first source line per slot. ESP is tracked linearly (push/pop, add/sub esp, callee-popped stdcall/thiscall arguments when no
`add esp` follows a call), which holds for VC5 /O2 code where every block leaves ESP balanced.
usage: frameslots.py MODULE FUNC_SUBSTR"""
import sys, json, re, pathlib, collections
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from census import SUFFIX
from dune_il import LAB

MEM = re.compile(r'(byte|word|dword|qword|tbyte)?\s*(?:ptr\s*)?\[esp(?:\+(0x[0-9a-f]+|\d+))?\]')
WIDTH = {'byte': 1, 'word': 2, 'dword': 4, 'qword': 8, 'tbyte': 10}
R8 = re.compile(r'\b[abcd][lh]\b'); R16 = re.compile(r'\b([abcd]x|[sd]i|[sb]p)\b')

def width(f, m):
    if m.group(1): return WIDTH[m.group(1)]
    rest = f[:m.start()] + f[m.end():]
    if R8.search(rest): return 1
    if R16.search(rest): return 2
    return 4

def slots(insns, per=None, nparams=99):
    """per (optional dict): instruction index -> [frame offsets accessed], for aligning the two sides."""
    frame = None; depth = 0; pending = 0; out = collections.OrderedDict(); prologue = True; saved = 0
    for i, (f, line) in enumerate(insns):
        if f is None: continue
        if frame is None and f.startswith('sub esp,'):
            frame = int(f.split(',')[1], 0); continue
        op = f.split(' ')[0]
        is_saved_push = prologue and re.match(r'push (ebx|ebp|esi|edi)$', f)
        if (op == 'push' and not is_saved_push) or op == 'call': prologue = False
        if is_saved_push: saved += 1
        for m in MEM.finditer(f):
            rel = (int(m.group(2), 0) if m.group(2) else 0) - depth
            home = rel - (frame or 0) - 4  # depth already includes the saved-register pushes
            if frame is not None and 0 <= home < 4 * nparams and m.start() < f.find(',') and op == 'mov':
                # a write into a parameter's stack home: a local sharing a dead parameter's home
                k = ('arg%d' % (home // 4), width(f, m))
                if k not in out: out[k] = [line, f, 0]
                out[k][2] += 1
                if per is not None: per.setdefault(i, []).append(k[0])
            if frame is not None and 0 <= rel < frame:
                k = (rel, width(f, m))
                if k not in out: out[k] = [line, f, 0]
                out[k][2] += 1
                if per is not None: per.setdefault(i, []).append(rel)
        if op == 'push':
            depth += 4
            if not is_saved_push: pending += 4
        elif op == 'pop':
            depth -= 4
            if not re.match(r'pop (ebx|ebp|esi|edi)$', f): pending = max(0, pending - 4)
        elif f.startswith('add esp,'):
            n = int(f.split(',')[1], 0); depth -= n; pending = max(0, pending - n)
        elif f.startswith('sub esp,'): depth += int(f.split(',')[1], 0)
        elif op == 'call':
            # cdecl cleanup may be scheduled a few instructions later; look ahead to the next push/call/branch
            cleaned = False
            for x, _ in insns[i + 1:]:
                if not x: continue
                if x.startswith('add esp,'): cleaned = True; break
                if x.split(' ')[0] in ('push', 'call', 'ret') or x.startswith('j'): break
            if not cleaned: depth -= pending
            pending = 0
    return frame or 0, out

def load(module, sub):
    d = json.load(open(LAB / 'variants' / ('census_' + module.replace('/', '_') + SUFFIX) / 'out.obj.census.json'))
    core = sub.strip('?@(')
    L = next(s for s in d['left']['symbols'] if s.get('kind') == 'SYMBOL_FUNCTION' and (core + '(') in (s.get('demangled_name') or ''))
    R = d['right']['symbols'][L['target_symbol']]
    ref = [(x['instruction']['formatted'] if x.get('instruction') else None, None) for x in L['instructions']]
    ours = [(x['instruction']['formatted'] if x.get('instruction') else None, x['instruction'].get('line_number') if x.get('instruction') else None)
            for x in R['instructions']]
    sig = (L.get('demangled_name') or '').split('(', 1)[1].rsplit(')', 1)[0]
    nparams = 0 if sig in ('', 'void') else sig.count(',') + 1
    if '__thiscall' in (L.get('demangled_name') or ''): nparams += 0  # this travels in ECX
    return ref, ours, nparams

if __name__ == '__main__':
    ref, ours, nparams = load(sys.argv[1], sys.argv[2])
    fr, a = slots(ref, None, nparams); fo, b = slots(ours, None, nparams)
    print('frame: reference %#x, ours %#x' % (fr, fo))
    fmt = lambda k: (k[0] if isinstance(k[0], str) else '%#x' % k[0]) + '/%d' % k[1]
    key = lambda k: (isinstance(k[0], str), str(k[0]) if isinstance(k[0], str) else k[0], k[1])
    print('reference slots (offset/width x accesses):', ' '.join('%sx%d' % (fmt(k), a[k][2]) for k in sorted(a, key=key)))
    print('our slots:                                ', ' '.join('%sx%d' % (fmt(k), b[k][2]) for k in sorted(b, key=key)))
    print('ours, first use per slot:')
    for k in sorted(b, key=key): print('  %-8s x%-3d line %-6s %s' % (fmt(k), b[k][2], b[k][0], b[k][1]))
    # slot correspondence from aligned instructions that differ at most in registers and stack displacements
    from census import norm
    pa, pb = {}, {}; slots(ref, pa, nparams); slots(ours, pb, nparams)
    votes = collections.Counter()
    for i in set(pa) & set(pb):
        if ref[i][0] and ours[i][0] and norm(ref[i][0], True, True) == norm(ours[i][0], True, True) and len(pa[i]) == len(pb[i]):
            for x, y in zip(pb[i], pa[i]): votes[(x, y)] += 1
    first = {k[0]: v for k, v in sorted(b.items(), key=lambda kv: -kv[0][1])}
    print('slot correspondence (ours -> reference, votes), mismatches only:')
    for (x, y), n in sorted(votes.items(), key=lambda kv: (str(kv[0][0]), str(kv[0][1]))):
        if x != y: print('  ours %-6s -> ref %-6s x%-3d first use line %s' % (x if isinstance(x, str) else '%#x' % x, y if isinstance(y, str) else '%#x' % y, n, first.get(x, ['?'])[0]))
