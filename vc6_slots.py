"""Observe and replay how the pinned VC6 C2 assigns optimized locals to stack slots.

C2 counts one reference per optimized operand, keeps the candidates ordered by size and then weight, packs them into slots
and, above 0x80 raw bytes, sorts the slots by 1000 * weight / size. The replay must equal the observed result for every
function before any what-if answer is given. Slot order follows references and lifetimes, never declaration order.
"""
import argparse
import ctypes
import json
from collections import Counter, defaultdict
from pathlib import Path
import re
import struct
import time

import ws_paths
from vc5il import tracealloc
from vc6_inline import BASE, debug_compile
from vc6_lab import check, check_pins, child, control, publish, sha, worker

COUNT, ADD, PLACED, END = 0x32170, 0x1fc89, 0x49a68, 0x31fde
SIGNATURES = {COUNT: '83ec088b4108', ADD: '555657', PLACED: '8b44241c33db', END: 'a124f27910'}
CALLERS = {0x321da: 'src', 0x3227c: 'dst', 0x93ba5: 'src call', 0x93c0f: 'dst call'}
INCOMING, HEAD, SLOTS, TABLE, CONFLICTS = 0x9f21c, 0x9f220, 0x9f224, 0x9f228, 0x9f204
PARAMETER = 5
RETRY, SORT = 0x70, 0x80


# ---- Model -----------------------------------------------------------------------------------------------------------------

def order(requests, sizes):
    """The candidate list and weights after the ordered reference requests."""
    result, weight = [], {}
    for s in requests:
        if s not in weight:
            weight[s] = 1
            i = 0
            while i < len(result) and sizes[result[i]] <= sizes[s]:
                i += 1
            result.insert(i, s)
            continue
        weight[s] += 1
        i = j = result.index(s)
        while j and sizes[result[j-1]] == sizes[s] and weight[result[j-1]] < weight[s]:
            j -= 1
        if j != i:
            result.insert(j, result.pop(i))
    return result, weight


def density(slot):
    return 1000*slot['weight']//slot['size']


def density_sort(slots, left, right):
    """The compiler's unstable quicksort: middle pivot, strict comparison."""
    while left < right:
        def swap(i, j):
            slots[i], slots[j] = slots[j], slots[i]
        swap(left, (left+right)//2)
        last = left
        for i in range(left+1, right+1):
            if density(slots[i]) > density(slots[left]):
                last += 1
                swap(last, i)
        swap(left, last)
        density_sort(slots, left, last-1)
        left = last+1


def pack(names, weight, sizes, kinds, conflicts, incoming, *, fpo, aligned):
    """Return slots in final order. Each has its members, size and weight. Parameter homes come first."""
    def joins(slot, s):
        return not any(m in conflicts[s] or s in conflicts[m] for m in slot['members'])

    def place(slots, s, first, raw):
        for slot in reversed(slots[first:]):
            if sizes[s] <= 2*slot['size'] and joins(slot, s):
                slot['members'].append(s)
                slot['weight'] += weight[s]
                grown = max(0, sizes[s]-slot['size'])
                slot['size'] += grown
                return raw+grown
        slots.append(dict(members=[s], size=sizes[s], weight=weight[s]))
        return raw+sizes[s]

    local = [s for s in names if kinds[s] != PARAMETER]
    slots = [dict(members=[s], size=size, weight=0) for s, size in incoming]
    first, raw, reused = len(slots), 0, 0
    for s in local:
        home = None if aligned else next((h for h in slots[:first] if sizes[s] <= h['size'] and joins(h, s)), None)
        if home:
            home['members'].append(s)
            reused += 1
        else:
            raw = place(slots, s, first, raw)
    if fpo and reused and raw >= RETRY:
        slots, first, raw = [], 0, 0
        for s in local:
            raw = place(slots, s, 0, raw)
    if raw > SORT:
        density_sort(slots, first, len(slots)-1)
    return dict(slots=slots, first=first, raw=raw, sorted=raw > SORT)


def shape(slots):
    return [(sorted(s['members']), s['size']) for s in slots]


def rerun(record, requests):
    sizes = {int(k): v['size'] for k, v in record['symbols'].items()}
    kinds = {int(k): v['kind'] for k, v in record['symbols'].items()}
    conflicts = {int(k): set(v['conflicts']) for k, v in record['symbols'].items()}
    names, weight = order(requests, sizes)
    result = pack(names, weight, sizes, kinds, conflicts, record['incoming'], fpo=record['fpo'], aligned=record['aligned'])
    return names, weight, result


def requests_of(record):
    return [r[0] for r in record['requests'] if str(r[0]) in record['symbols']]


def replay(record):
    """Reproduce the list, weights, membership, sizes and order of one observed function."""
    names, weight, result = rerun(record, requests_of(record))
    check(names == record['order'], 'Replayed candidate order differs')
    check(all(weight[s] == record['symbols'][str(s)]['weight'] for s in names), 'Replayed weight differs')
    observed = record['slots']
    check(shape(result['slots']) == shape(observed) and result['first'] == record['first'], 'Replayed slots differ')
    check(all(a['weight'] == b['weight'] for a, b in zip(result['slots'][result['first']:], observed[result['first']:])),
          'Replayed slot weight differs')
    return result


def vary(record, changes):
    """Requests with n extra references to a symbol at the end, or without its last n references."""
    requests = requests_of(record)
    for s, n in changes.items():
        if n > 0:
            requests += [s]*n
        for _ in range(-n):
            check(s in requests, 'No reference left to remove')
            requests.pop(len(requests)-1-requests[::-1].index(s))
    return requests


def local_order(record, result):
    """Locals in final slot order, each slot as a frozen member set."""
    return [frozenset(s['members']) for s in result['slots'][result['first']:]]


def solve(record, wanted, *, reach=6, limit=20000):
    """Reference changes of one or two locals which satisfy every wanted (earlier, later) pair of final slots."""
    base = replay(record)
    movable = [s for s in record['order'] if record['symbols'][str(s)]['kind'] != PARAMETER]
    tried = 0
    found = []

    def test(changes):
        nonlocal tried
        tried += 1
        try:
            result = rerun(record, vary(record, changes))[2]
        except ValueError:
            return
        slots = local_order(record, result)
        where = {m: i for i, group in enumerate(slots) for m in group}
        if all(a in where and b in where and where[a] < where[b] for a, b in wanted):
            found.append(dict(changes={str(k): v for k, v in changes.items()}, raw=result['raw'],
                              same_sharing=set(slots) == set(local_order(record, base))))

    steps = [n for k in range(1, reach+1) for n in (k, -k)]
    for s in movable:
        for n in steps:
            test({s: n})
    if not found:
        focus = sorted({x for pair in wanted for x in pair})
        for i, a in enumerate(focus):
            for b in focus[i+1:]:
                for n in steps:
                    for m in steps:
                        if tried >= limit:
                            return dict(found=found, tried=tried, exhausted=False)
                        test({a: n, b: m})
    found.sort(key=lambda x: (not x['same_sharing'], sum(abs(v) for v in x['changes'].values())))
    return dict(found=found, tried=tried, exhausted=True)


# ---- Retail positions ------------------------------------------------------------------------------------------------------

STACK = re.compile(r'\[(esp|ebp)(?:\+[a-z]{3}(?:\*\d)?)?([+-]0x[0-9a-f]+)?\]')


GENERAL = {name: width for width, names in ((1, 'al cl dl bl ah ch dh bh'), (2, 'ax cx dx bx si di'), (4, 'eax ecx edx ebx esi edi'))
           for name in names.split()}


def instruction(text):
    """An instruction without its stack displacement and its choice of general registers.

    The operation, the operand order and widths, the constants and the bound names remain.
    """
    scale = re.search(r'\[e[sb]p\+[a-z]{3}\*?(\d?)', text)
    text = STACK.sub('[slot%s]' % (' index '+(scale.group(1) or '1') if scale else ''), text)
    return re.sub(r'(?<![\w?@$.])[a-z]{2,3}(?![\w?@$.])', lambda m: 'r%d' % GENERAL[m.group()] if m.group() in GENERAL else m.group(), text)


def pairs_of(rows):
    """Aligned rows with the same instruction apart from one stack displacement and the general registers, located in the source."""
    first = next((r['base_source_line'] for r in rows if r.get('base_source_line')), None)
    result = []
    for row in rows:
        if not row.get('target') or not row.get('base') or not row.get('base_source_line'):
            continue
        sides = [row[k].partition(': ')[2] for k in ('target', 'base')]
        found = [STACK.findall(x) for x in sides]
        if any(len(f) != 1 for f in found) or found[0][0][0] != found[1][0][0]:
            continue
        if instruction(sides[0]) != instruction(sides[1]):
            continue
        retail, rebuilt = (int(f[0][1] or '0', 0) for f in found)
        result.append(dict(register=found[0][0][0], retail=retail, rebuilt=rebuilt, line=row['base_source_line']-first+1))
    return result


def place(record, s):
    """The offset from the entry stack pointer. C2 counts a saved EBP before the parameters even when the frame has none."""
    offset = record['symbols'][str(s)]['offset']
    return offset-4 if offset > 0 and record['fpo'] else offset


def frame_growth(rows):
    """How many more bytes the retail prologue reserves, or None when only one side has a known reservation.

    A reservation after the first call or branch makes room for arguments.
    """
    sizes = []
    for side in ('target', 'base'):
        size = previous = None
        for text in (r[side].partition(': ')[2] for r in rows if r.get(side)):
            found = re.fullmatch(r'sub esp, 0x([0-9a-f]+)', text)
            probe = re.fullmatch(r'mov eax, 0x([0-9a-f]+)', previous or '') if re.match(r'call .*(chkstk|alloca_probe)', text) else None
            if found or probe:
                size = int((found or probe).group(1), 16)
            if found or re.match(r'(call|j[a-z]+|ret)\b', text):
                break
            previous = text
        sizes.append(size)
    if sizes == [None, None]:
        return 0
    return None if None in sizes else sizes[0]-sizes[1]


def retail_offsets(record, rows, seen=None):
    """Votes for the retail offset of each local.

    The depth of the frame register is the one which explains most accesses by line and extent. Pushed arguments can add to it.
    Scheduling moves instructions between lines, so a sole occupant needs no line and nearby lines settle a shared slot.
    A row that still fits more than one local gives no vote. The list seen receives each vote with its line.
    """
    lines = defaultdict(set)
    for s, _, line in record['requests']:
        if str(s) in record['symbols']:
            lines[line].add(s)
    extent = {int(k): (place(record, k), place(record, k)+v['size']) for k, v in record['symbols'].items()}
    votes = defaultdict(Counter)
    growth = frame_growth(rows)
    rows = pairs_of(rows)
    for register in ('esp', 'ebp'):
        group = [r for r in rows if r['register'] == register]

        def fits(row, depth):
            at = row['rebuilt']-depth
            return [s for s in lines[row['line']] if extent[s][0] <= at < extent[s][1]]

        def nearest(row, depth):
            at = row['rebuilt']-depth
            inside = [s for s in extent if extent[s][0] <= at < extent[s][1]]
            if len(inside) < 2:
                return inside
            for far in range(1, 5):
                near = [s for s in inside if s in lines[row['line']-far] or s in lines[row['line']+far]]
                if near:
                    return near
            return []

        tests = Counter(r['rebuilt']-extent[s][0] for r in group for s in lines[r['line']])
        if not tests:
            continue
        depth = max(sorted(tests), key=lambda d: sum(bool(fits(r, d)) for r in group))
        for row in group:
            hits = fits(row, depth)
            if not hits and register == 'esp':
                hits = [s for extra in range(4, 36, 4) for s in fits(row, depth+extra)]
            hits = hits or nearest(row, depth)
            if len(hits) == 1:
                shift = growth if register == 'esp' else 0
                if shift is not None:
                    at = extent[hits[0]][0]+row['retail']-row['rebuilt']-shift
                    votes[hits[0]][at] += 1
                    if seen is not None:
                        seen.append((hits[0], at, row['line']))
    return votes


def compare(record, votes):
    """Locals with their retail offsets, and the slot order retail needs when both sides share slots alike.

    A position is certain when all its votes agree and single when it has only one vote.
    """
    result = []
    for s in record['order']:
        seen = votes.get(s)
        if seen:
            offset = place(record, s)
            result.append(dict(local=s, name=label(record, s), size=record['symbols'][str(s)]['size'], ours=offset,
                               retail=[[o, n] for o, n in seen.most_common()], moved=set(seen) != {offset},
                               certain=len(seen) == 1, single=sum(seen.values()) == 1))
    certain = {r['local']: r['retail'][0][0] for r in result if len(r['retail']) == 1}
    single = {r['local'] for r in result if r['single']}
    kinds = record['symbols']
    split = []
    for slot in record['slots']:
        homes = {certain[m] for m in slot['members'] if m in certain}
        if len(homes) > 1:
            split.append([(label(record, m), certain[m], m in single) for m in slot['members'] if m in certain])
    ranked = sorted((o, s) for s, o in certain.items() if kinds[str(s)]['kind'] != PARAMETER and o < 0)
    homes = defaultdict(list)
    for offset, m in ranked:
        homes[offset].append(m)
    merged = [[(label(record, m), kinds[str(m)]['offset'], m in single) for m in group] for group in homes.values()
              if len({kinds[str(m)]['offset'] for m in group}) > 1]
    wanted = [(a, b) for (x, a), (y, b) in zip(ranked, ranked[1:]) if x < y]
    return dict(locals=result, split=split, merged=merged, wanted=wanted, tentative=[p for p in wanted if single & set(p)])


# ---- Observation -----------------------------------------------------------------------------------------------------------

class SlotTrace(tracealloc.AllocationTrace):
    """Passive reader of the frame packer. A subclass gives the addresses of another C2 with the same records."""
    image = BASE
    count, add, placed, end = COUNT, ADD, PLACED, END
    signatures, callers = SIGNATURES, CALLERS
    incoming, head, slot_count, table, conflicts = INCOMING, HEAD, SLOTS, TABLE, CONFLICTS
    context_at, fpo_at = 0x20, 0x1c    # stack arguments of the packer at PLACED
    aligned = 0x600040                 # function flags which disable parameter homes

    def __init__(self, select=None):
        super().__init__()
        self.select = select
        self.points = tuple(self.image+k for k in (self.count, self.count, self.placed, self.end))
        self.functions = []
        self.current = None
        self.total = 0
        self.unpacked = []
        self.checked = set()

    def word(self, address):
        value = self.u32(address)
        check(value is not None, 'Unreadable frame field')
        return value

    def members(self, pointer):
        node, result = self.word(pointer), []
        for _ in range(4096):
            if not node:
                return result
            raw = self.read(node, 12)
            check(raw, 'Unreadable set')
            base, node, mask = struct.unpack('<III', raw)
            result += [base+i for i in range(32) if mask >> i & 1]
        raise ValueError('Unbounded set')

    def symbol(self, pointer):
        raw = self.read(pointer, 0x3c)
        check(raw, 'Unreadable frame candidate')
        front, kind = struct.unpack_from('<IB', raw)
        row = dict(kind=kind, size=struct.unpack_from('<I', raw, 0x20)[0], weight=struct.unpack_from('<I', raw, 0x34)[0],
                   index=struct.unpack_from('<I', raw, 0x38)[0])
        name = None
        if front:
            text = self.read(self.word(front+24), 256) or self.read(self.word(front+24), 32) or b''
            name = text.partition(b'\0')[0].decode('latin1') or None
            row['handle'] = self.word(front+40)
        row['name'] = name or 'temporary %d' % struct.unpack_from('<I', raw, 28)[0]
        return row

    def slots(self):
        count, table = self.word(self.image+self.slot_count), self.word(self.image+self.table)
        check(count < 4096, 'Unexpected slot count')
        result = []
        for i in range(count):
            members, _, size, weight, _ = struct.unpack('<IIIII', self.read(table+20*i, 20))
            result.append(dict(members=self.members(members), size=size, weight=weight))
        return result

    def hit(self, ctx, tid):
        key = ctx.Eip-self.image
        self.total += 1
        check(self.total < 2000000 and key in self.signatures, 'Unexpected frame event or limit')
        if key not in self.checked:
            raw = bytes.fromhex(self.signatures[key])
            check(self.read(ctx.Eip, len(raw)) == raw, 'Unsupported frame instruction')
            self.checked.add(key)
        cur = self.current
        if key == self.count:
            front = self.word(ctx.Ecx)
            name = (self.read(self.word(front+24), 1024) or self.read(self.word(front+24), 96) or b'').partition(b'\0')[0].decode('latin1')
            # A function without stack candidates leaves before the packer and has no end event.
            check((cur is None or cur['slots'] is None) and name and not self.word(self.image+self.head), 'Overlapping frame passes')
            if cur:
                self.unpacked.append(cur['name'])
            self.current = None
            ctx.Dr1 = self.image+self.count
            if self.select is None or name == self.select:
                self.current = dict(name=name, handle=self.word(front+40), requests=[], symbols={}, slots=None)
                ctx.Dr1 = self.image+self.add
        elif key == self.add:
            role = self.callers.get(self.word(ctx.Esp)-self.image)
            check(cur and role and ctx.Edx == 1, 'Unknown reference request')
            line = struct.unpack('<I', self.read(ctx.Ebx+16, 4))[0]
            cur['requests'].append((ctx.Ecx, role, line & 0xffff))
        elif key == self.placed and cur:
            context = self.word(ctx.Esp+self.context_at)
            flags = self.word(context+0x34)
            pointers, node = [], self.word(self.image+self.head)
            while node:
                check(node not in pointers and len(pointers) < 4096, 'Unbounded candidate list')
                pointers.append(node)
                node = self.word(node+0x2c)
            sets = self.word(self.image+self.conflicts)
            for p in pointers:
                row = self.symbol(p)
                row['conflicts'] = self.members(self.word(sets+4*row['index']))
                cur['symbols'][p] = row
            index = {row['index']: p for p, row in cur['symbols'].items()}
            for row in cur['symbols'].values():
                row['conflicts'] = [index[i] for i in row['conflicts'] if i in index]
            slots = self.slots()
            for slot in slots:
                slot['members'] = [index[i] for i in slot['members']]
            # The home size is the front-end size. It can be smaller than the lowered size.
            parameters = [(p, (self.word(self.word(p)+16)+3) & ~3) for p in pointers if cur['symbols'][p]['kind'] == PARAMETER]
            # A frame packed again after the 0x70 test keeps no parameter slots.
            cur.update(order=pointers, slots=slots, first=self.word(self.image+self.incoming), incoming=parameters,
                       fpo=bool(self.word(ctx.Esp+self.fpo_at)), aligned=bool(flags & self.aligned))
        elif key == self.end and cur:
            check(cur and cur['slots'] is not None, 'Frame end without placement')
            for p, row in cur['symbols'].items():
                front = self.word(p)
                offset = self.word(front+12) if row['kind'] != 3 and front else self.word(p+0x28)
                row['offset'] = ctypes.c_int32(offset).value
            self.functions.append(cur)
            self.current = None
            ctx.Dr1 = self.image+self.count
        ctx.Dr6 = 0
        ctx.EFlags |= 0x10000
        ctx.ContextFlags = 0x10011
        self.check(self.k.Wow64SetThreadContext(self.threads[tid], ctypes.byref(ctx)), 'resume compiler')


def observe(unit, folder, expected, select=None):
    """Trace the packer for one linkage name, or for every function of the unit."""
    check_pins(Path(unit.profile['sdk'])/'VC98/Bin')
    unit.reset_outputs()
    folder.mkdir()

    reader = SlotTrace(select)
    debug_compile(reader, unit.game, unit.directory, unit.env, unit.args, folder/'trace.log')
    check(reader.current is None or reader.current['slots'] is None, 'Truncated frame observation')
    obj = folder/'unit.obj'
    unit.target.replace(obj)
    unit.pdb.replace(folder/'compiler.pdb')
    check(control(obj) == expected, 'Observed object differs from the ordinary build')
    return [renumber(f) for f in reader.functions], reader.total


def renumber(record):
    """Replace compiler addresses by positions in the final candidate list."""
    ids = {p: i for i, p in enumerate(record['order'])}
    symbols = {str(ids[p]): dict(row, conflicts=sorted(ids[c] for c in row['conflicts'])) for p, row in record['symbols'].items()}
    return dict(record, order=list(range(len(ids))), symbols=symbols, incoming=[(ids[p], n) for p, n in record['incoming']],
                slots=[dict(s, members=[ids[m] for m in s['members']]) for s in record['slots']],
                requests=[(ids.get(p, -1), role, line) for p, role, line in record['requests']])


def label(record, s):
    return record['symbols'][str(s)]['name']


def describe(record, result):
    lines = []
    for i, slot in enumerate(result['slots']):
        offsets = sorted({record['symbols'][str(m)]['offset'] for m in slot['members']})
        kind = 'parameter' if i < result['first'] else 'density %d' % density(slot)
        members = ', '.join('%s (%d refs)' % (label(record, m), record['symbols'][str(m)]['weight']) for m in slot['members'])
        lines.append('  %3d  offset %-6s size %-4d weight %-4d %-14s %s' % (
            i, '/'.join(map(str, offsets)), slot['size'], slot['weight'], kind, members))
    return lines


def report_retail(record, rows, where):
    """Print where retail keeps each local and, for a pure order difference, the reference counts which give its order."""
    where['frame_growth'] = frame_growth(rows)
    if where['frame_growth'] is None:
        print('Unknown frame size in retail. Register ESP gives no positions.')
    elif where['frame_growth']:
        print('The retail frame is', where['frame_growth'], 'bytes larger than ours')
    mixed = [x for x in where['locals'] if x['moved'] and not x['certain']]
    moved = [x for x in where['locals'] if x['moved'] and x['certain']]
    print('Retail positions for', len(where['locals']), 'of', len(record['order']), 'locals,', len(moved), 'differ')
    for x in moved:
        print('  %-28s size %-4d ours %-6d retail %s' % (x['name'], x['size'], x['ours'],
              ', '.join('%d (%d)' % tuple(v) for v in x['retail'])))
    for x in mixed:
        print('  Mixed votes, often swapped instructions: %s ours %d retail %s' % (x['name'], x['ours'],
              ', '.join('%d (%d)' % tuple(v) for v in x['retail'])))
    for title, side in (('Shared here, separate in retail:', 'split'), ('Separate here, shared in retail:', 'merged')):
        for x in where[side]:
            print(' ', title, ', '.join('%s (%s %d%s)' % (n, 'retail' if side == 'split' else 'ours', at, ', one access' if one else '')
                                        for n, at, one in x))
    result = dict(retail=where)
    if where['wanted'] and moved and not where['frame_growth'] and not where['split'] and not where['merged']:
        if where['tentative']:
            print(' ', len(where['tentative']), 'of', len(where['wanted']), 'order constraints rest on one access')
        answer = solve(record, where['wanted'])
        result['search'] = answer
        for row in answer['found'][:12]:
            print('  ' + ', '.join('%s %+d refs' % (label(record, s), n) for s, n in row['changes'].items()),
                  '' if row['same_sharing'] else '(slot sharing changes)')
        print(len(answer['found']), 'answers from', answer['tried'],
              'trials. A reference count is a lead, not source evidence.')
    return result


def main(argv):
    from vc6_lab import Unit
    parser = argparse.ArgumentParser(prog='ws slots', description=__doc__.splitlines()[0])
    parser.add_argument('game')
    parser.add_argument('module')
    parser.add_argument('function', nargs='?', help='exact native linkage. Omit to replay every function of the unit')
    parser.add_argument('--worker', required=True)
    parser.add_argument('--source', type=Path)
    parser.add_argument('--before', nargs=2, action='append', metavar=('A', 'B'), default=[],
                        help='search reference changes which put the slot of local A before the slot of local B')
    parser.add_argument('--diagnosis', help='diagnosis worker of the same function: locate its locals in retail and search their order')
    opts = parser.parse_args(argv)
    try:
        check(not opts.diagnosis or opts.function, 'Name the diagnosed function')
        detail = None
        if opts.diagnosis:
            path = child(ws_paths.worker_root(opts.diagnosis, opts.game), 'diagnose/detail.json')
            evidence = json.loads(child(path.parent, 'evidence.json').read_bytes())
            detail = json.loads(path.read_bytes())
            check(detail['target_name'] == opts.function, 'The diagnosis is for another function')
            check(control(child(path.parent, 'ordinary/unit.obj')) and evidence['unit']['module'] == opts.module.removeprefix('code/'),
                  'The diagnosis is for another module')
        check(not opts.before or opts.function, 'Name one function to search')
        with worker(opts, 'slots') as root:
            report = child(root, 'slots.json')
            check(not report.exists(), 'Choose a fresh worker')
            start = time.monotonic()
            unit = Unit(opts.game, opts.module, opts.source, root)
            ordinary = unit.ordinary(child(root, 'ordinary'))
            functions, events = observe(unit, child(root, 'trace'), control(child(root, 'ordinary/unit.obj')), opts.function)
            unit.verify()
            if detail:
                check(control(child(path.parent, 'ordinary/unit.obj')) == control(child(root, 'ordinary/unit.obj')),
                      'The diagnosed object differs from the current source')
            check(not opts.function or len(functions) == 1, 'Function has no packed locals, or its name is not exact')
            failed = []
            for f in functions:
                try:
                    f['replay'] = replay(f)
                except ValueError as error:
                    f['issue'] = str(error)
                    failed.append(f)
            result = dict(schema='vc6-slots.v1', unit=unit.metadata(), ordinary=ordinary, events=events, functions=functions,
                          replayed=len(functions)-len(failed), failed=[f['name'] for f in failed],
                          implementation=sha(Path(__file__)), seconds=round(time.monotonic()-start, 1))
            if opts.function and not failed:
                record = functions[0]
                print('\n'.join(describe(record, record['replay'])))
                print('Raw bytes', record['replay']['raw'], 'sorted by density' if record['replay']['sorted'] else 'in packing order')
                if detail:
                    result.update(report_retail(record, detail['rows'], compare(record, retail_offsets(record, detail['rows']))))
                elif opts.before:
                    def find(name):
                        hits = [s for s in record['order'] if label(record, s) == name]
                        check(len(hits) == 1, f'Expected one local named {name!r}, found {len(hits)}')
                        return hits[0]
                    answer = solve(record, [(find(a), find(b)) for a, b in opts.before])
                    result['search'] = dict(wanted=opts.before, **answer)
                    for row in answer['found'][:12]:
                        print('  ' + ', '.join('%s %+d refs' % (label(record, s), n) for s, n in row['changes'].items()),
                              '' if row['same_sharing'] else '(slot sharing changes)')
                    print(len(answer['found']), 'answers from', answer['tried'], 'trials. A reference count is a lead, not source evidence.')
            publish(report, result)
            print('Replayed', result['replayed'], 'of', len(functions), 'functions.', report)
            for f in failed[:10]:
                print('  ', f['name'], f['issue'])
            return 1 if failed else 0
    except (ValueError, KeyError, TypeError, OSError, IndexError, struct.error) as error:
        parser.error(str(error))
