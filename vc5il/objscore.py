"""Fast function scores for VC5 research builds: a built object against the reference export object of the same module.

score(reference, built)     -> {linkage name: (percent, reference size)} for functions present in the reference
diff_json(reference, built) -> the aligned instruction listing census.py and firstdiv.py read

100 means equal instruction bytes and equal relocation targets. Below 100 the number is the share of aligned instructions, where a
row that differs only in its operands counts half. It ranks variants. It is not the diffzilla score: accept source changes with
`ws unit GAME MODULE --worker NAME --compare`.
Run as a program to compare the scores of the current build with the last `ws compare`:
usage: objscore.py [--modules code/ai,...] [--objects DIR]"""
import argparse, difflib, functools, json, pathlib, re, struct
import capstone

MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
DIR32, REL32 = 6, 0x14
CODE = 0x20


class Obj:
    def __init__(self, path):
        d = self.data = pathlib.Path(path).read_bytes()
        machine, count, _, table, total, optional, _ = struct.unpack_from('<HHIIIHH', d)
        if machine != 0x14C: raise ValueError('not an x86 COFF object: %s' % path)
        strings = table + total * 18
        self.sections = [None] + [struct.unpack_from('<8sIIIIIIHHI', d, 20 + optional + 40 * i) for i in range(count)]
        self.symbols = {}
        i = 0
        while i < total:
            r = d[table + 18 * i:table + 18 * i + 18]
            if r[:4] == b'\0\0\0\0':
                a = strings + struct.unpack_from('<I', r, 4)[0]; name = d[a:d.index(b'\0', a)]
            else: name = r[:8].rstrip(b'\0')
            value, section, kind, storage, aux = struct.unpack_from('<IhHBB', r, 8)
            self.symbols[i] = (name.decode('latin-1'), value, section, kind, storage)
            i += 1 + aux
        self.relocs = {}
        for n, s in enumerate(self.sections):
            if not s or not s[9] & CODE: continue
            at, number = s[5], s[7]
            if s[9] & 0x01000000 and number == 0xFFFF:
                number = struct.unpack_from('<I', d, at)[0] - 1; at += 10
            self.relocs[n] = {v: (sym, t) for v, sym, t in (struct.unpack_from('<IIH', d, at + 10 * k) for k in range(number))}
        starts = {}
        for name, value, section, kind, storage in self.symbols.values():
            if section > 0 and self.sections[section][9] & CODE and kind == 0x20 and storage in (2, 3):
                starts.setdefault(section, {}).setdefault(value, []).append(name)
        self.functions = {}
        for section, by in starts.items():
            order = sorted(by) + [self.sections[section][3]]
            for a, b in zip(order, order[1:]):
                for name in by[a]: self.functions[name] = (section, a, b)

    def raw(self, section):
        s = self.sections[section]
        return self.data[s[4]:s[4] + s[3]] if s[4] else b''

    def target(self, index, addend, section, start, end, width=4):
        """Name a relocation target so that both objects agree on compiler-generated labels and literals."""
        name, value, where, kind, storage = self.symbols[index]
        if where == section and (kind != 0x20 or value == start) and start <= value + addend < end: return 'self', value + addend - start
        if name.startswith(('__real@', '??_C@')): return name, addend
        if where > 0 and name[:1] in '$.':
            s = self.sections[where]
            if s[9] & CODE: return 'code', name if name[:1] != '$' else '$', addend
            body = self.raw(where)[value + addend:]
            if s[9] & 0x80: return 'bss', addend
            text = body.split(b'\0', 1)[0]
            return 'data', bytes(text) if name.startswith('$SG') or len(text) > 3 else bytes(body[:width])
        return re.sub(r'\$S\d+$', '$S', name), addend

    def lines(self, section):
        s = self.sections[section]; out = {}; base = None
        for k in range(s[8]):
            address, line = struct.unpack_from('<IH', self.data, s[6] + 6 * k)
            if line == 0: base = address
            else: out[address] = line
        return out, base


@functools.lru_cache(maxsize=None)
def reference(path):
    o = Obj(path)
    return o, {}


def body(o, name):
    """Instructions of one function: (mnemonic, operands without relocated values, relocation keys, offset)."""
    section, a, b = o.functions[name]; raw = o.raw(section)[a:b]; relocs = o.relocs[section]; at = 0
    # Jump and index tables sit after the last instruction. The first indirect-jump table starts the data.
    tables = [k for r, (sym, t) in relocs.items() if a <= r < b and t == DIR32
              for k in [o.target(sym, struct.unpack_from('<I', raw, r - a)[0], section, a, b)] if k[0] == 'self']
    limit = min((k[1] for k in tables if k[1] > 0 and k[1] + a in relocs), default=len(raw))
    out = []
    while at < limit:
        ins = next(MD.disasm(raw[at:min(at + 16, limit)], at, 1), None)
        if ins is None: out.append(('db', '%02x' % raw[at], (), at)); at += 1; continue
        keys = []; blank = bytearray(ins.bytes)
        for r in range(at, at + ins.size):
            if r + a not in relocs: continue
            sym, kind = relocs[r + a]
            keys.append((r - at, kind, o.target(sym, struct.unpack_from('<I', raw, r)[0], section, a, b, 8 if 'qword' in ins.op_str else 4)))
            blank[r - at:r - at + 4] = b'\0\0\0\0'
        operands = ins.op_str
        if keys and kind != REL32: operands = next(MD.disasm(bytes(blank), at, 1), ins).op_str
        elif keys: operands = 'sym'
        out.append((ins.mnemonic, operands, tuple(keys), at)); at += ins.size
    while out and out[-1][0] in ('nop', 'int3'): out.pop()
    table = tuple((r - a - limit, o.target(relocs[r][0], struct.unpack_from('<I', raw, r - a)[0], section, a, b)) if r in relocs else raw[r - a]
                  for r in (range(a + limit, a + len(raw)) if limit < len(raw) else ())
                  if r in relocs or not any(q in relocs for q in range(r - 3, r)))
    return out, table


def jumps(rows):
    """Replace local branch distances by instruction numbers so that a size change does not mark every branch."""
    index = {r[3]: i for i, r in enumerate(rows)}; out = []
    for i, r in enumerate(rows):
        if r[0].startswith(('j', 'loop')) and not r[2] and r[1].startswith('0x') and int(r[1], 16) in index:
            out.append((r[0], 'L%+d' % (index[int(r[1], 16)] - i), r[2]))
        else: out.append(r[:3])
    return out


def shape(r): return r[0], r[1] if r[0].startswith('j') else r[1].count(',')


def align(a, b):
    """Pairs of row numbers. None marks a missing row."""
    out = []
    for tag, i, j, k, l in difflib.SequenceMatcher(None, a, b, False).get_opcodes():
        if tag == 'equal': out += zip(range(i, j), range(k, l)); continue
        inner = difflib.SequenceMatcher(None, [r[0] for r in a[i:j]], [r[0] for r in b[k:l]], False)
        for t, p, q, x, y in inner.get_opcodes():
            if t == 'equal': out += zip(range(i + p, i + q), range(k + x, k + y))
            else: out += [(z, None) for z in range(i + p, i + q)] + [(None, z) for z in range(k + x, k + y)]
    return out


def tail(table): return tuple(t for t in table if isinstance(t, tuple))


def equal(a, ta, b, tb): return a == b and tail(ta) == tail(tb)


def score(ref, obj):
    o, cache = reference(str(ref)); n = Obj(obj); out = {}
    for name, (_, a, b) in o.functions.items():
        if name not in n.functions: continue
        if name not in cache:
            rows, table = body(o, name); cache[name] = jumps(rows), table, {}
        rows, table, seen = cache[name]
        new, t2 = body(n, name); new = tuple(jumps(new))
        key = new, tail(t2)
        if key not in seen:
            if equal(rows, table, list(new), t2): seen[key] = 100.0
            else:
                good = sum(1.0 if rows[i] == new[j] else 0.5 for i, j in align(rows, new) if i is not None and j is not None)
                seen[key] = min(99.999, 200.0 * good / (len(rows) + len(new))) if rows or new else 100.0
        out[name] = (seen[key], b - a)
    return out


def diff_json(ref, obj):
    """The part of the former comparison format that census.py and firstdiv.py use. left is the reference."""
    o, _ = reference(str(ref)); n = Obj(obj); marks = score(ref, obj); left = []; right = []
    for name, (percent, size) in marks.items():
        x, _ = body(o, name); y, _ = body(n, name); p, q = jumps(x), jumps(y); section, start, _ = n.functions[name]
        lines, _ = n.lines(section); base = next((v for v in [begin(n, name)] if v), 0); L = []; R = []
        for i, j in align(p, q):
            kind = None if i is not None and j is not None and p[i] == q[j] else \
                'DIFF_INSERT' if i is None else 'DIFF_DELETE' if j is None else 'DIFF_ARG_MISMATCH'
            for side, rows, at, z in ((L, p, x, i), (R, q, y, j)):
                if z is None: side.append(dict(diff_kind=kind)); continue
                text = (rows[z][0] + ' ' + rows[z][1]).strip()
                if rows[z][2]: text += ' {' + ', '.join(str(k[2][0] if k[2][0] not in ('self', 'data') else k[2]) + (
                    '%+d' % k[2][1] if k[2][0] not in ('self', 'data', 'code') and isinstance(k[2][1], int) and k[2][1] else '') for k in rows[z][2]) + '}'
                row = dict(instruction=dict(formatted=text, address=at[z][3]))
                if side is R and start + at[z][3] in lines: row['instruction']['line_number'] = base + lines[start + at[z][3]]
                if kind: row['diff_kind'] = kind
                side.append(row)
        left.append(dict(name=name, kind='SYMBOL_FUNCTION', size=size, match_percent=percent, target_symbol=len(right), instructions=L))
        right.append(dict(name=name, kind='SYMBOL_FUNCTION', instructions=R))
    return dict(left=dict(symbols=left), right=dict(symbols=right))


def begin(o, name):
    """Source line of the function's opening brace (.bf). COFF line numbers count from it."""
    section = o.functions[name][0]
    for i, s in o.symbols.items():
        if s[0] == '.bf' and s[2] == section:
            d = o.data; table = struct.unpack_from('<I', d, 8)[0]
            return struct.unpack_from('<H', d, table + 18 * (i + 1) + 4)[0]
    return 0


if __name__ == '__main__':
    import dune_il, ws_paths
    from multiflag import game_modules
    ap = argparse.ArgumentParser(); ap.add_argument('--modules'); ap.add_argument('--objects', default=str(ws_paths.LOCAL / 'build/dune2000/native/objects'))
    a = ap.parse_args(); scores = json.load(open(ws_paths.LOCAL / 'reports/dune2000/compare/scores.json')); official = {}
    names = {u['id']: u['name'] for u in scores['units']}
    for s in scores['symbols']:
        if s['kind'] == 'code' and s.get('count_symbol'): official[names[s['unit_id']], s['name']] = s['strict_percent']
    agree = 0; wrong = []; gap = []
    for m in a.modules.split(',') if a.modules else game_modules():
        src = pathlib.Path(a.objects) / (dune_il.source_rel(m).rsplit('.', 1)[0] + '.obj')
        for name, (p, size) in score(dune_il.REFOBJ / (m + '.obj'), src).items():
            q = official.get((m, name))
            if q is None: continue
            if (p == 100) == (q == 100): agree += 1; gap.append(abs(p - q))
            else: wrong.append((m, name, p, q))
    print('exactness agrees for %d functions, differs for %d; mean score gap %.2f' % (agree, len(wrong), sum(gap) / max(1, len(gap))))
    for w in wrong: print(' ', *w)
