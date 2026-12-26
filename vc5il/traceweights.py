"""Frame-candidate weight history of one function (pinned VC5 C2 6d1406af), diagnostic only.

Hardware breakpoints, no instruction patches (see tracealloc.py for the debugger loop):
  0x42BE18  c2_frame_count_references entry (caller 0x42BBB6): starts one function's count.
  0x42F215  c2_frame_candidate_add_weight (ECX symbol, EDX increment, EBX tuple, EBP operand): one weight request.
  0x436E2B  c2_frame_pack density-sort call site (> 0x80 raw local bytes only): slot table before the sort.
  0x436B64  c2_frame_pack after placement and the optional sort: final slot table and candidate list.
Each request records the tuple opcode/kind, its source line (tuple +10h low word is the line relative to the function's
COFF .bf line, which is offset 1), the operand role and the weight after the increment. The candidate-list update
(size ascending, then weight descending; an updated item passes only strictly lower-weight predecessors; a new item
is appended at the end of its size group) is replayed and must equal the observed list; the density quicksort
(K&R, middle pivot, strict `>` on 1000*weight/size) is replayed and must equal the observed sorted slots.
The traced object must equal --control (same-input ordinary object) in every nondebug section and named relocation.

usage: python -B toolkit/vc5il/traceweights.py CAPTURE local/scratch/vc5il/FRESH --function '?Name@@' --control CAPTURE/base.obj
       [--focus name1,name2]       per-request history of the named candidates in weights.txt
"""
import argparse
import ctypes as C
import hashlib
import json
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import tracealloc as T

COUNT, ADD, PRESORT, PLACED = 0x42BE18, 0x42F215, 0x436E2B, 0x436B64
CALLERS = {0x42BE67: 'src', 0x42BEB9: 'dst', 0x46C365: 'src-call-arg', 0x46C3CB: 'dst-call-arg'}
LIMIT = 50000


def density(slot):
    return int(1000 * slot['weight'] / slot['size']) if slot['size'] else 0


def replay_sort(slots, left, right):
    """c2_frame_density_sort 0x4498E6 on a Python list (in place)."""
    def swap(i, j):
        slots[i], slots[j] = slots[j], slots[i]
    while left < right:
        swap(left, (left + right) // 2)
        last = left
        for i in range(left + 1, right + 1):
            if density(slots[i]) > density(slots[left]):
                last += 1
                swap(last, i)
        swap(left, last)
        replay_sort(slots, left, last - 1)
        left = last + 1


class WeightTrace(T.AllocationTrace):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.points = (COUNT, ADD, PRESORT, PLACED)
        self.hit_counts = {hex(p): 0 for p in self.points}
        self.inside = False
        self.counted = False
        self.syms = {}
        self.tuples = {}
        self.requests = []
        self.counts = 0

    def word(self, p):
        v = self.u32(p)
        if v is None:
            raise RuntimeError('Cannot read DWORD at ' + hex(p))
        return v

    def sym(self, p):
        raw = self.read(p, 0x3C)
        if raw is None:
            raise RuntimeError('Cannot read symbol')
        w = lambda o: struct.unpack_from('<I', raw, o)[0]
        row = {'symbol': p, 'kind': raw[4], 'size': w(0x20), 'weight': w(0x34), 'index': w(0x38)}
        if p not in self.syms:
            info = self.symbol_info(p)
            name = info.get('name') or ('t%d' % info['temporary'] if 'temporary' in info else 'k%d@%x' % (raw[4], p))
            self.syms[p] = {'name': name, 'frontend_id': info.get('frontend_id'), 'kind': raw[4]}
        row.update(self.syms[p])
        return row

    def operand_names(self, head):
        out, seen = [], set()
        while head and len(seen) < 64:
            if head in seen:
                break
            seen.add(head)
            data = self.read(head, 32)
            if data is None:
                break
            kind = data[8]
            if kind == 7:
                out.append('#%d' % struct.unpack_from('<i', data, 24)[0])
            elif 2 <= kind <= 10:
                parts = []
                for off in (0x14, 0x1C):
                    node = struct.unpack_from('<I', data, off)[0]
                    s = self.u32(node + 8) if node else None
                    if s:
                        k = (self.read(s, 5) or b'\0' * 5)[4]
                        if k in (3, 4, 5):
                            parts.append(self.sym(s)['name'])
                out.append(('k%d:' % kind) + '+'.join(parts) if parts else 'k%d' % kind)
            else:
                out.append('k%d' % kind)
            head = struct.unpack_from('<I', data, 0)[0]
        return out

    def tuple_info(self, t):
        if t not in self.tuples:
            raw = self.read(t, 0x20)
            if raw is None:
                raise RuntimeError('Cannot read tuple')
            line = struct.unpack_from('<I', raw, 0x10)[0]
            self.tuples[t] = {'tuple': t, 'opcode': struct.unpack_from('<I', raw, 4)[0], 'kind': raw[8],
                              'line_rel': line & 0xFFFF, 'line_flags': line >> 16,
                              'src': self.operand_names(struct.unpack_from('<I', raw, 0x18)[0]),
                              'dst': self.operand_names(struct.unpack_from('<I', raw, 0x1C)[0])}
        return self.tuples[t]

    def candidates(self):
        rows, seen, p = [], set(), self.word(0x49B30C)
        while p:
            if p in seen or len(seen) >= 4096:
                raise RuntimeError('Candidate list cycle/bound')
            seen.add(p)
            rows.append(self.sym(p))
            p = self.word(p + 0x2C)
        return rows

    def sparse(self, p):
        node, out, seen = self.word(p), [], set()
        while node:
            if node in seen or len(seen) > 4096:
                raise RuntimeError('Sparse set cycle')
            seen.add(node)
            base, nxt, mask = struct.unpack('<III', self.read(node, 12))
            out += [base + b for b in range(32) if mask >> b & 1]
            node = nxt
        return sorted(out)

    def slots(self):
        n, table = self.word(0x49B310), self.word(0x49B314)
        rows = []
        for i in range(n):
            members, _, size, weight, disp = struct.unpack('<IIIII', self.read(table + 20 * i, 20))
            rows.append({'slot': i, 'size': size, 'weight': weight, 'displacement': C.c_int32(disp).value,
                         'members': self.sparse(members)})
        return {'count': n, 'incoming': self.word(0x49B308), 'slots': rows}

    def hit(self, ctx, tid):
        a = ctx.Eip
        if a not in self.points:
            raise RuntimeError('Unexpected hardware trap at ' + hex(a))
        self.hit_counts[hex(a)] += 1
        if sum(self.hit_counts.values()) > LIMIT:
            raise RuntimeError('Trace hit limit reached')
        if a == COUNT:
            self.ordinal += 1
            self.function = self.describe_function(ctx.Ecx)
            self.inside = self.selected()
            if self.inside:
                if self.word(ctx.Esp) != 0x42BBB6 or self.word(0x49B30C):
                    raise RuntimeError('Count caller / non-empty list guard')
                self.counts += 1
                self.requests = []
                self.snapshots.append({'phase': 'count_entry', 'function': self.function})
        elif a == ADD and self.inside:
            ret = self.word(ctx.Esp)
            if ret not in CALLERS or ctx.Edx != 1:
                raise RuntimeError('Weight request caller/increment guard')
            s = self.sym(ctx.Ecx)
            t = self.tuple_info(ctx.Ebx)
            self.requests.append({'n': len(self.requests), 'symbol': ctx.Ecx, 'name': s['name'], 'size': s['size'],
                                  'weight_before': s['weight'] if s['symbol'] in self.listed() else 0,
                                  'role': CALLERS[ret], 'tuple': ctx.Ebx})
        elif a in (PRESORT, PLACED) and self.selected():
            if not self.inside:
                raise RuntimeError('Pack observation without a counted function')
            self.snapshots.append({'phase': 'presort' if a == PRESORT else 'placed', 'function': self.function,
                                   'slot_table': self.slots(), 'candidates': self.candidates() if a == PLACED else None})
            if a == PLACED:
                self.snapshots.append({'phase': 'requests', 'requests': self.requests,
                                       'tuples': {hex(k): v for k, v in self.tuples.items()}})
                self.inside = False
        ctx.Dr6 = 0
        ctx.EFlags |= 0x10000
        ctx.ContextFlags = 0x10011
        self.check(self.k.Wow64SetThreadContext(self.threads[tid], C.byref(ctx)), 'resume')

    def listed(self):
        # Membership only (cheap): walk links without reading records.
        out, p, n = set(), self.word(0x49B30C), 0
        while p and n < 4096:
            out.add(p)
            p = self.word(p + 0x2C)
            n += 1
        return out


def replay_list(requests, observed):
    """Replay c2_frame_candidate_add_weight; returns list of (symbol, weight) and per-request (position, passed)."""
    excluded = {r['symbol'] for r in requests} - {c['symbol'] for c in observed}
    lst, weight, steps = [], {}, []
    size = {r['symbol']: r['size'] for r in requests}
    for r in requests:
        s = r['symbol']
        if s in excluded:
            steps.append(None)
            continue
        if s not in weight:
            weight[s] = 1
            i = 0
            while i < len(lst) and size[lst[i]] <= size[s]:
                i += 1
            lst.insert(i, s)
            steps.append({'new': True, 'position': i, 'passed': []})
            continue
        weight[s] += 1
        i = lst.index(s)
        j = i
        while j > 0 and size[lst[j - 1]] == size[s] and weight[lst[j - 1]] < weight[s]:
            j -= 1
        passed = lst[j:i]
        lst.pop(i)
        lst.insert(j, s)
        steps.append({'new': False, 'position': j, 'passed': passed})
    return lst, weight, steps, excluded


def bf_lines(obj):
    """Function linkage name -> COFF .bf line from an object's symbol table."""
    d = pathlib.Path(obj).read_bytes()
    _, _, _, sp, sc, _, _ = struct.unpack_from('<HHIIIHH', d)
    st = sp + 18 * sc
    def nm(raw):
        if raw[:4] == b'\0' * 4:
            o = struct.unpack_from('<I', raw, 4)[0]
            return d[st + o:d.index(b'\0', st + o)].decode('latin1')
        return raw.split(b'\0')[0].decode('latin1')
    out, i = {}, 0
    while i < sc:
        a = sp + 18 * i
        aux = d[a + 17]
        if d[a + 16] == 2 and struct.unpack_from('<H', d, a + 14)[0] == 0x20 and aux:
            tag = struct.unpack_from('<I', d, a + 18)[0]  # function aux TagIndex -> .bf record
            b = sp + 18 * tag
            if 0 < tag < sc and nm(d[b:b + 8]) == '.bf':
                out[nm(d[a:a + 8])] = struct.unpack_from('<H', d, b + 18 + 4)[0]
        i += 1 + aux
    return out


def analyse(receipt, control, focus):
    snaps = receipt['snapshots']
    if sum(s['phase'] == 'count_entry' for s in snaps) != 1:
        raise RuntimeError('Expected exactly one counted body for the function filter')
    placed = next(s for s in snaps if s['phase'] == 'placed')
    presort = next((s for s in snaps if s['phase'] == 'presort'), None)
    req = next(s for s in snaps if s['phase'] == 'requests')
    requests, tuples = req['requests'], req['tuples']
    name = placed['function']['name']
    bf = bf_lines(control).get(name)
    observed = placed['candidates']
    lst, weight, steps, excluded = replay_list(requests, observed)
    if [c['symbol'] for c in observed] != lst or any(c['weight'] != weight[c['symbol']] for c in observed):
        raise RuntimeError('Replayed candidate list differs from the observed list')
    names = {r['symbol']: r['name'] for r in requests}
    names.update({c['symbol']: c['name'] for c in observed})
    line = lambda t: (bf - 1 + t['line_rel']) if bf and t['line_rel'] else None
    lines = []
    out = lines.append
    out('function %s  .bf line %s  requests %d  candidates %d  excluded %s' % (
        name, bf, len(requests), len(observed), sorted(names[s] for s in excluded)))
    # Reach order of each final weight.
    reach = {}
    w = {}
    for r in requests:
        s = r['symbol']
        if s in excluded:
            continue
        w[s] = w.get(s, 0) + 1
        if w[s] == weight[s]:
            reach[s] = r['n']
    out('')
    out('final candidate list (head first; offsets are assigned walking slots from the end)')
    for i, c in enumerate(observed):
        r = requests[reach[c['symbol']]]
        t = tuples[hex(r['tuple'])]
        out('  %2d %-24s size %4d weight %3d idx %3d  reached at #%d line %s op %d %s' % (
            i, c['name'][:24], c['size'], c['weight'], c['index'], r['n'], line(t), t['opcode'], r['role']))
    out('')
    out('equal-weight same-size neighbours (the earlier to reach the final weight stays ahead)')
    for a, b in zip(observed, observed[1:]):
        if a['size'] == b['size'] and a['weight'] == b['weight']:
            ra, rb = requests[reach[a['symbol']]], requests[reach[b['symbol']]]
            ta, tb = tuples[hex(ra['tuple'])], tuples[hex(rb['tuple'])]
            out('  %s ahead of %s (weight %d): #%d line %s op %d %s  vs  #%d line %s op %d %s' % (
                a['name'], b['name'], a['weight'], ra['n'], line(ta), ta['opcode'], ra['role'],
                rb['n'], line(tb), tb['opcode'], rb['role']))
    for label, snap in (('slots before density sort', presort), ('slots after placement/sort', placed)):
        if not snap:
            continue
        table = snap['slot_table']
        out('')
        out('%s (incoming %d)' % (label, table['incoming']))
        idx = {c['index']: c['name'] for c in observed}
        for s in table['slots']:
            out('  slot %2d size %4d weight %3d density %5d  %s' % (
                s['slot'], s['size'], s['weight'], density(s),
                ','.join(idx.get(m, '#%d' % m) for m in s['members'])))
    if presort:
        before = [dict(s) for s in presort['slot_table']['slots']]
        lo = presort['slot_table']['incoming']
        replay_sort(before, lo, len(before) - 1)
        got = [s['members'] for s in placed['slot_table']['slots']]
        if [s['members'] for s in before] != got:
            raise RuntimeError('Replayed density sort differs from observed slots')
        out('density-sort replay equals observed order')
    for f in focus:
        out('')
        out('history of %s' % f)
        for r, st in zip(requests, steps):
            if r['name'] != f or st is None:
                continue
            t = tuples[hex(r['tuple'])]
            out('  #%-4d line %-5s op %4d k%-3d %-12s -> w%-3d pos %-3d passed %-30s src %s dst %s' % (
                r['n'], line(t), t['opcode'], t['kind'], r['role'], r['weight_before'] + 1, st['position'],
                ','.join(names[p] for p in st['passed']), t['src'], t['dst']))
    return '\n'.join(lines) + '\n', {'bf_line': bf, 'reach': {names[s]: n for s, n in reach.items()}}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('capture', type=pathlib.Path)
    ap.add_argument('output', type=pathlib.Path)
    ap.add_argument('--function', required=True)
    ap.add_argument('--control', type=pathlib.Path, required=True)
    ap.add_argument('--focus', default='')
    ap.add_argument('--reanalyse', action='store_true', help='Re-run only the analysis of an existing trace.json')
    args = ap.parse_args()
    control = args.control.resolve()
    if args.reanalyse:
        receipt = json.loads((args.output / 'trace.json').read_text(encoding='utf-8'))
        if not receipt.get('nondebug_sections_and_relocations_equal') or receipt['control_sha256'] != hashlib.sha256(control.read_bytes()).hexdigest():
            raise RuntimeError('Existing trace lacks a passed control for this object')
        text, _ = analyse(receipt, control, [f for f in args.focus.split(',') if f])
        (args.output / 'weights.txt').write_text(text, encoding='utf-8')
        print(text)
        return
    expected = T.object_shape(control)
    digest = hashlib.sha256(control.read_bytes()).hexdigest()
    orig = T.AllocationTrace
    T.AllocationTrace = WeightTrace
    try:
        receipt = T.trace(args.capture, args.output, function_filter=args.function, timeout=600)
    finally:
        T.AllocationTrace = orig
    out = args.output.resolve()
    if receipt['exit_code'] or receipt['terminal_returncode']:
        raise RuntimeError('Traced C2 failed')
    if hashlib.sha256(control.read_bytes()).hexdigest() != digest or T.object_shape(out / 'traced.obj') != expected:
        raise RuntimeError('Traced nondebug sections/named relocations differ from the control')
    text, summary = analyse(receipt, control, [f for f in args.focus.split(',') if f])
    receipt.update(control=str(control), control_sha256=digest, nondebug_sections_and_relocations_equal=True,
                   instruction_patches=0, analysis=summary,
                   script_sha256=hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest())
    (out / 'trace.json').write_text(json.dumps(receipt, indent=1) + '\n', encoding='utf-8')
    (out / 'weights.txt').write_text(text, encoding='utf-8')
    print(text)


if __name__ == '__main__':
    main()
