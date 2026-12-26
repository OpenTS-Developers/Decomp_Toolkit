"""Explain the order in which VC6 schedules the instructions of a function.

C2 orders each region with a list scheduler for the Pentium's two pipes. One passive pass records the dependency graph, the priorities
and every pick. The picks are then replayed from the graph alone, so an order the rules do not give is reported and never guessed."""
import argparse
import ctypes
import os
from pathlib import Path
import re
import struct
import subprocess

from vc6_inline import BASE, compile_unit, debug_compile
from vc6_lab import Unit, check, control, publish, sha, worker


ENTRY, READY, PICK, DONE = 0x13615, 0x3ae8d, 0x3981f, 0x3ae98
SIGNATURES = {ENTRY: '83ec1453555657', READY: '8b0d40f27910e8', PICK: '8bcee8e7020000', DONE: '85ff0f85869d05'}
GRAPH, TAIL, MODEL, WEIGHTS, WIDTH, UNITS, COUNT = 0x9f240, 0x9f27c, 0x99218, 0x99204, 0x99250, 0x991d0, 0x99224
COSTS, PRESCHEDULE, TARGET, DIVIDE = 0x99278, 0x9f270, 0xac0b0, 0xac2d8
MNEMONICS, REGISTERS = 0xa5a88, 0xa9190
OPERATIONS = 0x144
FXCH, FDIV, PAREN = 0x5f, 0x46, 0x162
UNPAIRED = 0x300
CONSTANT, GLOBAL, FLAGS = 13, (3, 4), 66
ENDS = (0x1ae, 0x1af, 0x1b0, 0x1b1, 0x1b5, 0x1b6, 0x1b7)
# Edge kinds from the dependency builder. A breakable edge is an address the scheduler can rewrite when it moves the user first.
EDGES = ((1, 'uses its result'), (2, 'overwrites a register it reads'), (4, 'overwrites the same register'), (0x20, 'may read what it stores'),
         (0x40, 'may store over what it reads'), (0x80, 'may store to the same memory'), (0x2000, 'volatile access'), (0x80000, 'control order'))


def shifted(value, by):
    return value << by if by >= 0 else value >> -by


def paired(first, second):
    """Can the second instruction go down the V pipe beside the first?"""
    if first['float'] == 4:
        return first['pair'] == 0x102 and second['op'] == FXCH
    return first['pair'] in (0, 0x100) and second['pair'] in (0, 0x200)


class Region:
    """One region's replay. Only the graph, the priorities and the machine state at the region's start are used."""
    def __init__(self, region):
        self.nodes = {n['id']: n for n in region['nodes']}
        self.following = {n: [] for n in self.nodes}
        self.previous = {n: [] for n in self.nodes}
        for edge in region['edges']:
            self.following[edge['from']].append(edge)
            self.previous[edge['to']].append(edge)
        self.entry, self.exit = region['entry'], region['exit']
        self.order = [n['id'] for n in region['nodes']]
        self.successors = {n: len(e) for n, e in self.following.items()}
        self.added = []
        self.waiting = {n: v['waiting'] for n, v in self.nodes.items()}
        self.breakable = {n: v['breakable'] for n, v in self.nodes.items()}
        self.earliest = {n: v['earliest'] for n, v in self.nodes.items()}
        self.machine = region['machine']
        self.divide = region['divide']
        self.busy = [0]*self.machine['units']
        self.issued = {self.entry}
        self.ready = []
        self.last = region['previous']
        self.picks = []

    def add(self, node):
        self.ready.append(node)
        self.ready.sort(key=lambda n: (-self.nodes[n]['priority'], self.nodes[n]['index']))

    def release(self, edge):
        node = edge['to']
        before = self.waiting[node] == self.breakable[node]
        self.breakable[node] -= bool(edge['break'])
        self.waiting[node] -= 1
        if not before and self.waiting[node] == self.breakable[node]:
            self.add(node)

    def rewrite(self, node):
        """The node goes before an instruction whose address uses it. That address is corrected and the dependency disappears."""
        for edge in list(self.previous[node]):
            source = edge['from']
            if source in self.issued:
                continue
            self.following[source].remove(edge)
            self.previous[node].remove(edge)
            self.successors[source] -= 1
            if not self.successors[source]:
                self.tie(source)

    def tie(self, node):
        """An instruction that nothing needs any more still has to stay before the next barrier."""
        barrier = next((n for n in self.order[self.order.index(node)+1:] if self.nodes[n]['barrier']), None)
        check(barrier is not None, 'No barrier follows the instruction')
        edge = {'from': node, 'to': barrier, 'kind': 0x80000, 'latency': 0, 'break': 0}
        self.following[node].append(edge)
        self.previous[barrier].append(edge)
        self.successors[node] += 1
        self.waiting[barrier] += 1
        self.added.append(edge)

    def unit(self, node, slot, first):
        item = self.nodes[node]
        if item['op'] == FDIV and self.divide > 0:
            return None, 'a division is still running'
        limit = self.machine['limits']
        unit = item['unit']
        if unit >= self.machine['units']:
            free = all(b < l for b, l in zip(self.busy, limit))
            return (0, None) if free else (None, 'needs both pipes')
        if slot:
            return (unit+1, None) if paired(first, item) else (None, f"cannot pair with #{first['index']}")
        free = self.busy[unit] < limit[unit] and self.busy[unit+1] < limit[unit+1]
        return (unit, None) if free else (None, 'the pipe is busy')

    def refuse(self, node, slot, first, cycle):
        """The pipe for this node, or the reason why it has to wait."""
        unit, reason = self.unit(node, slot, first)
        if reason:
            return None, reason
        if self.waiting[node]:
            for edge in self.previous[node]:
                source = edge['from']
                if edge['break'] >= 0x10 and source not in self.issued and self.waiting[source] == self.breakable[source] \
                        and self.earliest[source] <= cycle+1:
                    return None, f"address stall on #{self.nodes[source]['index']}"
        if self.machine['target'] and FXCH in self.last[:1 + (self.last[0] == PAREN)] and self.nodes[node]['float'] in (1, 2, 3):
            if self.busy[2] <= 1 and any(self.nodes[n]['float'] == 4 and self.earliest[n] <= cycle+1 for n in self.ready):
                return None, 'floating point goes first after fxch'
        if self.earliest[node] > cycle+max(self.busy[unit], 0):
            return None, f'its operands are ready in cycle {self.earliest[node]}'
        return unit, None

    def run(self):
        for edge in self.following[self.entry]:
            node = edge['to']
            self.waiting[node] -= 1
            if self.waiting[node] == self.breakable[node]:
                self.add(node)
        cycle = 0
        while self.ready and self.ready[0] != self.exit:
            check(cycle < 100000, 'The replay does not end')
            chosen = []
            for slot in range(self.machine['width']):
                first = self.nodes[chosen[0][0]] if chosen else None
                passed = []
                for node in self.ready:
                    if node == self.exit:
                        node = None
                        break
                    unit, reason = self.refuse(node, slot, first, cycle)
                    if reason is None:
                        break
                    passed.append(dict(id=node, reason=reason))
                else:
                    node = None
                if node is None:
                    break
                others = [n for n in self.ready if n not in (node, self.exit) and n not in {p['id'] for p in passed}]
                self.picks.append(dict(id=node, cycle=cycle, slot=slot, unit=unit, passed=passed, over=others))
                self.ready.remove(node)
                self.issued.add(node)
                if self.waiting[node]:
                    self.rewrite(node)
                chosen.append((node, unit))
                start = cycle+max(self.busy[unit], 0)
                for edge in self.following[node]:
                    self.earliest[edge['to']] = max(self.earliest[edge['to']], start+edge['latency'])
                    self.release(edge)
            for node, unit in chosen:
                item = self.nodes[node]
                self.busy[unit & 7] = max(self.busy[unit & 7], 0)+item['cost']
                if item['op'] == FDIV:
                    self.divide = 2
                self.last = [item['op'], self.last[0]]
            self.busy = [b-1 for b in self.busy]
            self.divide -= 1
            cycle += 1
        return self.picks


def replay(region):
    """Predict every pick of a region and compare it with the compiler's."""
    own = Region(region)
    picks = own.run()
    region['added'] = own.added
    names = {n['id']: n['index'] for n in region['nodes']}
    for number, (mine, theirs) in enumerate(zip(picks, region['picks'])):
        same = all(mine[k] == theirs[k] for k in ('id', 'cycle', 'slot', 'unit'))
        check(same, f"Region {region['number']} pick {number}: predicted #{names[mine['id']]} in cycle {mine['cycle']} "
                    f"but observed #{names[theirs['id']]} in cycle {theirs['cycle']}")
    check(len(picks) == len(region['picks']), f"Region {region['number']}: predicted {len(picks)} picks but observed {len(region['picks'])}")
    return picks


def priority(node, weights):
    """The static priority. For the default target a memory read is worth eight steps of height."""
    branch, height, successors, critical, _, reads, store = weights
    return (shifted(node['rewritten'], branch)+shifted(node['height'], height)+shifted(node['successors'], successors) +
            shifted(node['critical'], critical)+shifted(node['reads'], reads)+(shifted(node['stores'], store) if node['float'] == 4 else 0))


def observe(unit, folder, function):
    from vc5il import tracealloc as trace

    class Schedule(trace.AllocationTrace):
        def __init__(self):
            super().__init__()
            self.points = tuple(BASE+k for k in SIGNATURES)
            self.active = False
            self.function = None
            self.total = 0
            self.rows = []
            self.region = None
            self.checked = set()
            self.names = {}

        def word(self, address):
            value = self.u32(address)
            check(value is not None, 'Unreadable scheduler field')
            return value

        def signed(self, address, count=1, form='i'):
            size = struct.calcsize(form)
            raw = self.read(BASE+address, count*size)
            check(raw is not None, 'Unreadable scheduler table')
            values = struct.unpack(f'<{count}{form}', raw)
            return values if count > 1 else values[0]

        def text(self, address):
            for size in (1024, 256, 64, 16):
                raw = self.read(address, size)
                if raw and b'\0' in raw:
                    return raw.partition(b'\0')[0].decode('latin1')
            return ''

        def raw(self, address, size):
            data = self.read(address, size)
            check(data is not None, 'Unreadable scheduler record')
            return data

        def symbol(self, pointer):
            """The source name when there is one, otherwise a numbered temporary."""
            kind = self.raw(pointer+4, 1)[0]
            owner = pointer if kind in GLOBAL else 0 if kind == CONSTANT else self.word(pointer)
            name = self.word(owner+0x18) if owner else 0
            return (self.text(name) if name else '') or f'temp{self.word(pointer+0x1c)}'

        def register(self, pointer):
            number = self.word(pointer+0x1c)
            if number not in self.names:
                self.names[number] = self.text(self.word(BASE+REGISTERS+4*number)) if 0 < number < FLAGS else ''
            return self.names[number]

        def operand(self, pointer):
            """Text of one operand, or nothing for the flags, clobbers and other operands a listing does not show."""
            raw = self.raw(pointer, 0x30)
            kind = raw[8]
            symbol, value, _, _, offset, base, index = struct.unpack_from('<4Ii2I', raw, 0x14)
            if kind == 1:
                return self.register(value)
            if kind == 2:
                return f'[{self.symbol(symbol)}]' if symbol else '[?]'
            if kind in (5, 6):
                scale = 1 << (raw[0x10] & 15)
                parts = [self.symbol(symbol)] if symbol else []
                parts += [self.operand(base)] if base else []
                parts += [self.operand(index)+(f'*{scale}' if scale > 1 else '')] if index else []
                parts += [hex(offset)] if offset or not parts else []
                return '['+'+'.join(parts).replace('+-', '-')+']'
            if kind in (3, 4):
                return self.symbol(symbol) if symbol else '?'
            return hex(struct.unpack('<i', struct.pack('<I', value))[0]) if kind == 7 else ''

        def operands(self, pointer):
            """An address lists its registers again behind itself."""
            result, address, count = [], '', 0
            while pointer:
                check(count < 64, 'Operand list too long')
                text = self.operand(pointer)
                if text and not (address and text in re.split(r'[][+*]', address)):
                    result.append(text)
                address = text if text.startswith('[') else address
                pointer, count = self.word(pointer), count+1
            return result

        def render(self, op, source, target):
            name = self.text(self.word(BASE+MNEMONICS+4*op)).lstrip('_') if 0 < op < OPERATIONS else ''
            if not name:
                return '(block end)' if op in ENDS else f'<{op:x}>'
            into, of = self.operands(target), self.operands(source)
            if into and into[0].startswith('['):
                of = [t for t in of if t not in re.split(r'[][+*]', into[0])] or of[:1]
            if name in ('push', 'epush', 'pop', 'call'):
                shown = [t for t in (into if name == 'pop' else of) if t != 'esp']
                return (name.lstrip('e')+' '+shown[0]) if shown else name
            if into and of and into[0] == of[0] and len(of) > 1:
                of = of[1:]
            if name in ('cmp', 'test', 'jcc'):
                into = []
            elif into and into == of and name != 'xor':
                of = []
            return (name+' '+', '.join(into[:1]+of[:2])).strip()

        def node(self, pointer):
            raw = self.raw(pointer, 0x3c)
            following, previous, succs, item = (struct.unpack_from('<I', raw, k)[0] for k in (0, 4, 0xc, 0x1c))
            waiting, successors, breakable = struct.unpack_from('<3H', raw, 0x20)
            value, = struct.unpack_from('<I', raw, 0x28)
            earliest, height, index = struct.unpack_from('<IHH', raw, 0x30)
            flags, more = raw[0x39], raw[0x3a]
            result = dict(id=pointer, index=index, waiting=waiting, successors=successors, breakable=breakable, priority=value, earliest=earliest,
                          height=height, unit=flags & 7, critical=flags >> 6 & 1, rewritten=flags >> 7, reads=more & 1, stores=more >> 1 & 1, barrier=more >> 3 & 1,
                          op=0, float=0, cost=0, pair=UNPAIRED, line=0, text='')
            if item:
                head = self.raw(item, 0x20)
                op, = struct.unpack_from('<I', head, 4)
                cost, pair = struct.unpack('<2I', self.raw(self.costs+12*op+4, 8)) if op < OPERATIONS else (0, UNPAIRED)
                result.update(tuple=item, op=op, float=struct.unpack_from('<H', head, 0xa)[0] >> 12, cost=cost, pair=pair,
                              line=struct.unpack_from('<H', head, 0x10)[0], text=self.render(op, *struct.unpack_from('<2I', head, 0x18)))
            return result, following, succs

        def graph(self):
            check(self.signed(PRESCHEDULE) == 0, 'Unexpected scheduling before allocation')
            model, width, units = (self.signed(k, form='h') for k in (MODEL, WIDTH, COUNT))
            # A Pentium Pro schedule follows other unit rules. No game uses it.
            check(model < 3 and width == 2, 'Only the default and /G5 target are supported')
            weights = struct.unpack('<7h', self.raw(self.word(BASE+WEIGHTS), 14))
            check(weights[4] < 0, 'Unexpected dynamic priorities')
            self.costs = self.word(BASE+COSTS)
            limits = [self.signed(UNITS+12*k, form='h') for k in range(units)]
            check(limits == [1]*units, 'Unexpected unit limits')
            graph = self.word(BASE+GRAPH)
            entry, exit = self.word(graph), self.word(graph+4)
            nodes, edges = [], []
            pointer = entry
            while pointer:
                check(len(nodes) < 1000, 'Region too long')
                node, following, edge = self.node(pointer)
                nodes.append(node)
                while edge:
                    raw = self.raw(edge, 0x18)
                    onward, _, source, target, kind, latency = struct.unpack_from('<5IH', raw)
                    check(source == pointer, 'Edge in the wrong list')
                    # A folded instruction would leave the region. None was seen in 27,800 regions, so its rule is not confirmed.
                    check(not raw[0x16] & 0x20, 'Unsupported folded instruction')
                    edges.append({'from': source, 'to': target, 'kind': kind, 'latency': latency, 'break': raw[0x16] & 0x1f})
                    edge = onward
                if pointer == exit:
                    break
                pointer = following
            tail = self.word(BASE+TAIL)
            return dict(number=len(self.rows), entry=entry, exit=exit, nodes=nodes, edges=edges, weights=weights, divide=self.signed(DIVIDE),
                        machine=dict(units=units, width=width, limits=limits, target=self.signed(TARGET), model=model),
                        previous=[self.word(tail+4), self.word(self.word(tail+0xc)+4) if self.word(tail+0xc) else 0], picks=[])

        def record(self, key, ctx):
            if key == READY:
                check(self.region is None, 'Region started twice')
                self.region = self.graph()
            elif key == PICK:
                check(self.region is not None, 'Pick outside a region')
                self.region['picks'].append(dict(id=ctx.Esi, cycle=ctx.Edi, slot=self.word(ctx.Esp+0x10), unit=ctx.Ebx))
            else:
                self.rows.append(self.region)
                self.region = None

        def hit(self, ctx, tid):
            key = ctx.Eip-BASE
            self.total += 1
            check(self.total < 1000000 and key in SIGNATURES, 'Unexpected compiler event')
            if key not in self.checked:
                pin = bytes.fromhex(SIGNATURES[key])
                check(self.read(ctx.Eip, 7) == pin, f'Unsupported compiler instruction at {key:x}')
                self.checked.add(key)
            if key == ENTRY:
                name = self.text(self.word(self.word(ctx.Ecx)+0x18))
                self.active = name == function
                if self.active:
                    check(self.function is None, 'Function optimized twice')
                    self.function = ctx.Ecx
            elif self.active:
                self.record(key, ctx)
            ctx.Dr6 = 0
            ctx.EFlags |= 0x10000
            ctx.ContextFlags = 0x10011
            self.check(self.k.Wow64SetThreadContext(self.threads[tid], ctypes.byref(ctx)), 'resume compiler')

    reader = Schedule()
    debug_compile(reader, unit.game, unit.directory, unit.env, unit.args, folder/'schedule.log')
    check(reader.function is not None, f'The optimizer never reached {function}')
    check(reader.region is None, 'A region never ended')
    return reader.rows


def steps(node):
    """Priority of a node in steps of height, with the bonus for a memory read."""
    return node['height']+8*node['reads']


def reason(edge):
    return next((text for bit, text in EDGES if edge['kind'] & bit), 'must stay in order')


class Account:
    """Reads one replayed region. An instruction is named by its place in the order before scheduling."""
    def __init__(self, region):
        self.region, self.picks = region, region['picks']
        self.nodes = {n['id']: n for n in region['nodes']}
        self.place = {p['id']: i for i, p in enumerate(self.picks)}
        self.number = {n['index']: n['id'] for n in region['nodes'] if n['id'] in self.place}
        self.previous, self.following = {}, {}
        for edge in region['edges']+region.get('added', []):
            self.previous.setdefault(edge['to'], []).append(edge)
            self.following.setdefault(edge['from'], []).append(edge)

    def name(self, node):
        return f"#{self.nodes[node]['index']}"

    def held(self, node, place):
        """The instructions a node still waits for at one pick."""
        return [e for e in self.previous.get(node, ()) if not e['break'] and self.place.get(e['from'], -1) >= place]

    def against(self, first, second):
        """Why the first was picked while the second was not issued yet."""
        place = self.place[first]
        waits = self.held(second, place)
        if waits:
            edge = min(waits, key=lambda e: self.place[e['from']])
            return f"{self.name(second)} waits for {self.name(edge['from'])}: it {reason(edge)}"
        passed = next((p['reason'] for p in self.picks[place]['passed'] if p['id'] == second), None)
        if passed:
            return f'{self.name(second)} goes first by priority, but {passed}'
        one, two = self.nodes[first], self.nodes[second]
        if one['priority'] == two['priority']:
            return f'equal priority with {self.name(second)}, the earlier one goes first'
        if steps(one) == steps(two):
            return f"more instructions depend on it than on {self.name(second)}: {one['successors']} against {two['successors']}"
        return f'{steps(one)} steps against {steps(two)} for {self.name(second)}'

    def note(self, place):
        """Only what is not plain: an earlier instruction was overtaken, or the choice hung on the original order."""
        node = self.picks[place]['id']
        later = [p['id'] for p in self.picks[place+1:]]
        earlier = [n for n in later if self.nodes[n]['index'] < self.nodes[node]['index']]
        if earlier:
            return self.against(node, min(earlier, key=lambda n: self.nodes[n]['index']))
        over = self.picks[place]['over']
        if over and self.nodes[over[0]]['priority'] == self.nodes[node]['priority']:
            return self.against(node, over[0])
        return ''

    def chain(self, node):
        """The dependencies that give a node its height, down to the end of the region."""
        result = []
        while node in self.following:
            edge = max(self.following[node], key=lambda e: self.nodes[e['to']]['height']+e['latency'])
            node = edge['to']
            if node not in self.place:
                break
            result.append(f"{self.nodes[node]['text']} ({self.name(node)}) {reason(edge)}")
        return result

    def lines(self):
        yield f"Region {self.region['number']}"
        for place, pick in enumerate(self.picks):
            node = self.nodes[pick['id']]
            memory = '+8' if node['reads'] else ''
            text = node['text'] if len(node['text']) < 58 else node['text'][:55]+'...'
            yield f"  {pick['cycle']:3}{'UV'[pick['slot']]} #{node['index']:<3} {node['line']:5}  {text:58} {node['height']:3}{memory:2}  {self.note(place)}".rstrip()

    def why(self, one, two):
        for number in (one, two):
            check(number in self.number, f"Region {self.region['number']} has no instruction #{number}")
        first, second = sorted((self.number[one], self.number[two]), key=self.place.get)
        yield f"{self.name(first)} {self.nodes[first]['text']}\ncomes before {self.name(second)} {self.nodes[second]['text']}\nbecause {self.against(first, second)}."
        for node in (first, second):
            item = self.nodes[node]
            yield (f"\n{self.name(node)} has {steps(item)} steps: height {item['height']}" + (' and 8 for reading memory' if item['reads'] else '') +
                   '. The height comes from:')
            chain = self.chain(node)
            yield from (f'  {text}' for text in chain[:6])
            if len(chain) > 6:
                yield f'  and {len(chain)-6} more'


def run(options, root):
    report, listing = root/'schedule.json', root/'schedule.txt'
    for old in (report, listing):
        old.unlink(missing_ok=True)
    unit = Unit(options.game, options.module, options.source, root)
    controls = {}
    for trial in ('before', 'schedule', 'after'):
        unit.reset_outputs()
        if trial == 'schedule':
            regions = observe(unit, root, options.function)
        else:
            compile_unit(unit.game, unit.directory, unit.env, unit.args, root/(trial+'.log'))
        saved = root/(trial+'.obj')
        unit.target.replace(saved)
        unit.pdb.unlink(missing_ok=True)
        signature = control(saved)
        if trial == 'before':
            expected = signature
        check(signature == expected, f'{trial} differs from the ordinary control. No validated trace')
        controls[trial] = sha(saved)
    unit.verify()
    accounts = []
    for region in regions:
        inner = [n for n in region['nodes'] if n['id'] not in (region['entry'], region['exit'])]
        check(all(priority(n, region['weights']) == n['priority'] for n in inner), f"Region {region['number']}: a priority does not follow the rule")
        region['picks'] = replay(region)
        accounts.append(Account(region))
    publish(report, dict(schema='vc6-schedule.v1', function=options.function, controls=controls, regions=regions, **unit.metadata()))
    listing.write_text('\n\n'.join('\n'.join(a.lines()) for a in accounts)+'\n', encoding='utf-8')
    print(f"{options.function}\n{len(regions)} regions, all {sum(len(r['picks']) for r in regions)} picks and priorities predicted from the graph")
    if options.why:
        number, one, two = options.why
        check(0 <= number < len(accounts), f'There is no region {number}')
        print('\n'+'\n'.join(accounts[number].why(one, two)))
    for account in accounts:
        if options.find and any(options.find in account.nodes[p['id']]['text'] for p in account.picks):
            print('\n'+'\n'.join(account.lines()))
    print(f'\nValidated against both ordinary controls. Diagnostic only. {listing}')


def main(argv):
    parser = argparse.ArgumentParser(prog='ws schedule', description=__doc__)
    parser.add_argument('game')
    parser.add_argument('module')
    parser.add_argument('function', help='full decorated name')
    parser.add_argument('--worker', required=True)
    parser.add_argument('--source', type=Path, help='private code directory to inspect')
    parser.add_argument('--find', metavar='TEXT', help='print the regions with an instruction that contains this text')
    parser.add_argument('--why', type=int, nargs=3, metavar=('REGION', 'A', 'B'), help='explain the order of instructions #A and #B')
    options = parser.parse_args(argv)
    if os.name != 'nt' or ctypes.sizeof(ctypes.c_void_p) != 8:
        parser.error('Requires 64-bit Windows Python')
    try:
        with worker(options, 'schedule') as root:
            run(options, root)
    except (ValueError, OSError, RuntimeError, subprocess.TimeoutExpired) as error:
        parser.error(str(error))
