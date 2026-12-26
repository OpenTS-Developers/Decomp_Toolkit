"""Order of first reference to symbols (string literals by default) inside one function's COMDAT section.
Compares the reference object with a built object. usage: litorder.py MODULE OBJ FUNC_SUBSTR [--all]"""
import sys, struct, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from dune_il import REFOBJ

def coff(path):
    d = pathlib.Path(path).read_bytes()
    nsec = struct.unpack_from('<H', d, 2)[0]; symptr, nsym = struct.unpack_from('<II', d, 8)
    strtab = symptr + nsym * 18
    def name(raw):
        if raw[:4] == b'\0\0\0\0':
            off = struct.unpack_from('<I', raw, 4)[0]; e = d.index(b'\0', strtab + off); return d[strtab + off:e].decode('latin-1')
        return raw.rstrip(b'\0').decode('latin-1')
    syms = []; i = 0
    while i < nsym:
        raw = d[symptr + i * 18: symptr + i * 18 + 18]
        val, sec, typ, cls, naux = struct.unpack_from('<IhHBB', raw, 8)
        syms.append((name(raw[:8]), val, sec, typ, cls))
        for _ in range(naux): syms.append(None)
        i += 1 + naux
    secs = []
    for s in range(nsec):
        o = 20 + s * 40
        nm, vs, va, sz, rawp, relp, lnp, nrel, nln, ch = struct.unpack_from('<8sIIIIIIHHI', d, o)
        rel = [struct.unpack_from('<IIH', d, relp + r * 10) for r in range(nrel)]
        secs.append(dict(size=sz, rel=rel))
    return syms, secs

def refs(path, sub, everything=False):
    syms, secs = coff(path)
    fn = [s for s in syms if s and s[4] == 2 and sub in s[0] and s[3] == 0x20]
    if not fn: return None, []
    f = fn[0]; sec = secs[f[2] - 1]
    starts = sorted(s[1] for s in syms if s and s[2] == f[2] and s[4] in (2, 3) and s[3] == 0x20)
    end = next((v for v in starts if v > f[1]), sec['size'])
    out = []
    for off, si, typ in sorted(sec['rel']):
        if not f[1] <= off < end: continue
        s = syms[si]
        if s is None: continue
        n = s[0]
        if (everything or n.startswith('??_C@') or n.startswith('$SG')) and n not in out: out.append(n)
    return f[0], out

if __name__ == '__main__':
    mod, obj, sub = sys.argv[1:4]; every = '--all' in sys.argv
    fa, a = refs(REFOBJ / (mod + '.obj'), sub, every); fb, b = refs(obj, sub, every)
    print(fa, len(a), '|', fb, len(b))
    for i in range(max(len(a), len(b))):
        x = a[i] if i < len(a) else ''; y = b[i] if i < len(b) else ''
        print('%3d %s %-62s %s' % (i, '  ' if x == y else '!=', x[:62], y[:62]))
