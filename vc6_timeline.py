"""Passive optimizer entry, return and inline-gate chronology in one native VC6 compiler child."""
import ctypes
from pathlib import Path

from vc6_inline import BASE, ROOT, SITE, INSTRUCTIONS, debug_compile
from vc6_lab import check, check_pins, control, publish, sha

ENTRY, LEAVE = 0x13615, 0x683cc


def sequence(unit, folder, expected):
    from vc5il import tracealloc as trace
    check_pins(Path(unit.profile['sdk'])/'VC98/Bin')
    unit.reset_outputs()
    folder.mkdir()
    signatures = {ROOT: INSTRUCTIONS[ROOT], SITE: INSTRUCTIONS[SITE], ENTRY: '83ec1453555657', LEAVE: '8bce'}

    class Watch(trace.AllocationTrace):
        def __init__(self):
            super().__init__()
            self.points = tuple(BASE+k for k in signatures)
            self.rows = []
            self.current = None
            self.owner = None

        def identity(self, symbol):
            address = self.u32(symbol+24)
            raw = self.read(address, 1024) or self.read(address, 128) if address else None
            check(raw and b'\0' in raw and raw[0], 'Unresolved optimizer identity')
            return [self.u32(symbol+40), raw.partition(b'\0')[0].decode('latin1')]

        def hit(self, ctx, tid):
            key = ctx.Eip-BASE
            signature = bytes.fromhex(signatures[key])
            check(len(self.rows) < 250000 and self.read(ctx.Eip, len(signature)) == signature, 'Wrong event or limit')
            phase = self.u32(BASE+0x9f120)
            if key == ENTRY:
                check(not self.current, 'Overlapping optimizer passes')
                self.current = self.identity(self.u32(ctx.Ecx))
                item = dict(kind='begin', function=self.current)
            elif key == LEAVE:
                check(self.current, 'Optimizer return without entry')
                item = dict(kind='end', function=self.current)
                self.current = None
            elif key == ROOT:
                self.owner = self.identity(self.u32(ctx.Esi))
                item = dict(kind='root', function=self.owner, cost=ctypes.c_int32(ctx.Eax).value)
            else:
                check(self.owner, 'No root for gate')
                item = dict(kind='gate', function=self.owner, callee=self.identity(ctx.Edi), depth=ctx.Edx, limit=ctx.Eax,
                            remaining=self.u32(ctx.Esp+0x30), budget=ctypes.c_int32(self.u32(ctx.Esp+0x48)).value,
                            running=ctypes.c_int32(self.u32(BASE+0x9f234)).value, flags=self.u32(ctx.Edi+0x73),
                            args_ok=bool(ctx.Ecx))
            self.rows.append(dict(item, phase=phase))
            ctx.Dr6 = 0
            ctx.EFlags |= 0x10000
            ctx.ContextFlags = 0x10011
            self.check(self.k.Wow64SetThreadContext(self.threads[tid], ctypes.byref(ctx)), 'resume compiler')

    watch = Watch()
    debug_compile(watch, unit.game, unit.directory, unit.env, unit.args, folder/'trace.log')
    check(watch.rows and not watch.current, 'Truncated optimizer observation')
    obj = folder/'unit.obj'
    unit.target.replace(obj)
    unit.pdb.replace(folder/'compiler.pdb')
    check(control(obj) == expected, 'Timeline control differs')
    result = dict(object=sha(obj), pdb=sha(folder/'compiler.pdb'), events=watch.rows)
    publish(folder/'timeline.json', result)
    return result


def chronology(first, second, inline):
    """Match complete root and occurrence sequences. Do not join by object agreement alone."""
    check(first == second, 'Optimizer order changed')
    visits = []
    completed = set()
    order = []
    roots = []
    active = None
    roots_seen = set()
    for event in first:
        expected = 1 if completed or event['kind'] == 'end' else 0
        check(event['phase'] == expected, 'Unexpected optimizer phase transition')
        h, name = event['function']
        if event['kind'] == 'begin':
            check(not active and roots and roots[-1][:2] == [h, name] and (h, name) not in completed,
                  'Overlapping, repeated or detached optimizer entry')
            order.append(dict(function=name, handle=h, entry=event['phase']))
            active = (h, name)
        elif event['kind'] == 'end':
            check(active == (h, name), 'Unpaired optimizer end')
            order[-1]['exit'] = event['phase']
            completed.add(active)
            active = None
        elif event['kind'] == 'root':
            check(not active and h not in roots_seen, 'Unexpected root during optimization')
            roots_seen.add(h)
            roots.append([h, name, event['cost']])
            visits.append([])
        else:
            check(event['kind'] == 'gate' and roots and roots[-1][:2] == [h, name], 'Unpaired gate')
            check(not active and (h, name) not in completed, 'Late candidate gate')
            processed = tuple(event['callee']) in completed
            check(processed == bool(event['flags'] & 2), 'Prior optimizer event and observed gate flags disagree')
            visits[-1].append(dict(event, optimized_before=processed, prefix=len(order)))
    check(not active and order and roots == [[t['root_handle'], t['root'], t['cost']] for t in inline], 'Different roots')
    for trace, group in zip(inline, visits, strict=True):
        check(len(group) == len(trace['sites']), 'Missing candidate event')
        for site, observed in zip(trace['sites'], group):
            check([site['handle'], site['name']] == observed['callee'] and all(site[k] == observed[k] for k in
                  ('budget', 'remaining', 'running', 'depth', 'limit', 'flags', 'args_ok')), 'Different gate ordering')
            observed.update(parent=site['parent'], occurrence=site['occurrence'], decision=site['decision'], cost=site['cost'])
    return dict(order=order, visits=visits, roots=roots)
