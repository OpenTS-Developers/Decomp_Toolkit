"""Explain the order of stack reloads at one point: which allocator records they carry and where each number came from.

C2 inserts the reloads for one flow edge in ascending record number. A record takes the most recently retired number, or the next new one.
Two passive passes observe the numbers, the insertions and the instruction order on both sides of the scheduler. The numbers are then
replayed from retirements alone, so an unexplained number or order is reported and never guessed."""
import argparse
import ctypes
import os
from pathlib import Path
import struct
import subprocess

from vc6_inline import BASE, compile_unit, debug_compile
from vc6_lab import Unit, check, control, publish, sha, worker


ENTRY, TAKE, RETIRE, INSERT, PLACED, BEFORE, AFTER = 0x13615, 0x211fb, 0x21408, 0x212f9, 0x213ad, 0x686ff, 0x68704
SIGNATURES = {ENTRY: '83ec1453555657', TAKE: 'b9060000008976', RETIRE: 'b91100000033c0', INSERT: '53568bf18bda80', PLACED: '5f5e5bc204008b',
              BEFORE: 'e89726fdff6689', AFTER: '66893d60c37a10'}
PASSES = dict(numbers=(ENTRY, TAKE, RETIRE, INSERT), order=(ENTRY, PLACED, BEFORE, AFTER))
# Return addresses of the two calls that place reloads on a flow edge: before coloring and after a range was split.
EDGE = {0x21151: 'candidate', 0x21195: 'piece'}
CONSTANT = 13


def replay(events):
    """Predict every record number from the retirements alone. Returns the numbers with their origin."""
    free, following, taken, last = [], 1, [], {}
    for event in events:
        if event['event'] == 'retire':
            check(event['record'] not in free, 'Record retired twice')
            free.append(event['record'])
            last[event['record']] = event['symbol']
        elif event['event'] == 'take':
            reused = bool(free)
            number = free.pop() if reused else following
            following += not reused
            check(number == event['record'], f"Predicted record {number} but observed {event['record']}")
            taken.append(dict(record=number, symbol=event['symbol'], reused_from=last[number] if reused else None))
    return taken


def groups(events):
    """Collect the reloads of each flow edge. One call of the placer owns one frame and one edge at a time."""
    result = []
    live = {}
    taken = iter(replay(events))
    previous = None
    for event in events:
        if event['event'] == 'take':
            # A split range is retired only after its pieces took their numbers, so the oldest live record is the one that was split.
            parent = next((k for k, v in live.items() if v['identity'] == event['identity']), None)
            live[event['record']] = dict(identity=event['identity'], reused_from=next(taken)['reused_from'], split_from=parent)
        elif event['event'] == 'retire':
            live.pop(event['record'], None)
        if event['event'] != 'insert' or event['caller'] not in EDGE:
            previous = None if event['event'] != 'insert' else previous
            continue
        key = event['caller'], event['frame'], event['edge'], event['at']
        if key != previous:
            result.append(dict(stage=EDGE[event['caller']], reloads=[]))
            previous = key
        row = dict(symbol=event['symbol'], constant=event['constant'], record=event['record'], insertion=event['insertion'])
        if event['caller'] == 0x21195:
            check(live.get(event['record'], {}).get('identity') == event['identity'], 'Reload without a live record')
            row.update({k: live[event['record']][k] for k in ('reused_from', 'split_from')})
        result[-1]['reloads'].append(row)
    for group in result:
        numbers = [r['record'] for r in group['reloads']]
        group['ascending'] = numbers == sorted(numbers)
    return result


def survivors(group):
    return [r for r in group['reloads'] if r.get('live')]


def join(found, placed, before, after):
    """Attach the surviving instruction of each reload and test whether the scheduler kept the group order."""
    first = {t: i for i, t in enumerate(before)}
    second = {t: i for i, t in enumerate(after)}
    for group in found:
        for row in group['reloads']:
            row['tuple'] = placed.get(row['insertion'])
            row['live'] = row['tuple'] in first
        live = survivors(group)
        kept = [r for r in live if r['tuple'] in second]
        group['surviving'] = len(live)
        group['adjacent'] = len(live) > 1 and [first[r['tuple']] for r in live] == list(range(first[live[0]['tuple']], first[live[0]['tuple']]+len(live)))
        group['scheduled'] = [r['symbol'] for r in sorted(kept, key=lambda r: second[r['tuple']])]
        group['kept'] = len(kept) == len(live) and group['scheduled'] == [r['symbol'] for r in live]
    return found


def observe(unit, folder, function, axis):
    from vc5il import tracealloc as trace

    class Reloads(trace.AllocationTrace):
        def __init__(self):
            super().__init__()
            self.points = tuple(BASE+k for k in PASSES[axis])
            self.active = False
            self.function = None
            self.passes = 0
            self.total = 0
            self.rows = []
            self.dumps = {}
            self.checked = set()

        def word(self, address):
            value = self.u32(address)
            check(value is not None, 'Unreadable allocator field')
            return value

        def text(self, address):
            for size in (1024, 256, 64, 16):
                raw = self.read(address, size)
                if raw and b'\0' in raw:
                    return raw.partition(b'\0')[0].decode('latin1')
            return ''

        def symbol(self, pointer):
            """Source name when there is one, otherwise the symbol kind and number."""
            raw = self.read(pointer, 0x20)
            check(raw is not None, 'Unreadable symbol')
            front, kind, number = struct.unpack_from('<I', raw)[0], raw[4], struct.unpack_from('<I', raw, 0x1c)[0]
            name = self.word(front+0x18) if front and kind != CONSTANT else 0
            return (self.text(name) if name else '') or (f'<constant {pointer:x}>' if kind == CONSTANT else f'<{kind}:{number}>'), kind == CONSTANT

        def instructions(self, function):
            result = []
            block = self.word(self.word(function+8))
            blocks = set()
            while block:
                check(block not in blocks, 'Block cycle')
                blocks.add(block)
                item, end = self.word(block+0x1c), self.word(block+0x20)
                while item:
                    check(len(result) < 200000, 'Instruction list too long')
                    raw = self.read(item, 12)
                    check(raw is not None, 'Unreadable instruction')
                    if raw[9] & 1:
                        result.append(item)
                    if item == end:
                        break
                    item = struct.unpack_from('<I', raw)[0]
                block = self.word(block)
            return result

        def record(self, key, ctx):
            if key == TAKE:
                self.rows.append(dict(event='take', record=self.word(ctx.Esi+0x1c), symbol=self.symbol(ctx.Edi)[0], identity=ctx.Edi, caller=self.word(ctx.Esp+8)-BASE))
            elif key == RETIRE:
                self.rows.append(dict(event='retire', record=ctx.Edx, symbol=self.symbol(self.word(ctx.Esi))[0]))
            elif key == INSERT:
                caller = self.word(ctx.Esp)-BASE
                symbol, constant = self.symbol(ctx.Ecx)
                row = dict(event='insert', caller=caller, at=self.word(ctx.Esp+4), symbol=symbol, constant=constant,
                           insertion=sum(e['event'] == 'insert' for e in self.rows))
                if caller in EDGE:
                    row.update(frame=ctx.Esp+8, edge=self.word(ctx.Esp+0x30), identity=ctx.Ecx, record=self.word(ctx.Edx+0x1c) if caller == 0x21195 else ctx.Esi)
                self.rows.append(row)
            elif key == PLACED:
                self.rows.append(dict(event='placed', caller=self.word(ctx.Esp+12)-BASE, symbol=self.symbol(ctx.Esi)[0], tuple=ctx.Eax))
            else:
                check(ctx.Esi == self.function, 'Unexpected function in the pass driver')
                self.dumps[key] = self.instructions(ctx.Esi)
                self.passes += key == AFTER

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

    reader = Reloads()
    debug_compile(reader, unit.game, unit.directory, unit.env, unit.args, folder/(axis+'.log'))
    check(reader.function is not None, f'The optimizer never reached {function}')
    check(axis == 'numbers' or reader.passes == 1, 'Expected one scheduler pass')
    return dict(events=reader.rows, before=reader.dumps.get(BEFORE), after=reader.dumps.get(AFTER))


def combine(numbers, order):
    """The passes are separate compiles, so their insertions must agree one for one before addresses are used."""
    inserted = [e for e in numbers['events'] if e['event'] == 'insert' and not e['constant']]
    placed = order['events']
    check([(e['caller'], e['symbol']) for e in inserted] == [(e['caller'], e['symbol']) for e in placed], 'Insertions differ between observations')
    return join(groups(numbers['events']), {a['insertion']: b['tuple'] for a, b in zip(inserted, placed)}, order['before'], order['after'])


def run(options, root):
    report = root/'reloads.json'
    report.unlink(missing_ok=True)
    unit = Unit(options.game, options.module, options.source, root)
    observed, controls = {}, {}
    for trial in ('before', *PASSES, 'after'):
        unit.reset_outputs()
        if trial in PASSES:
            observed[trial] = observe(unit, root, options.function, trial)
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
    found = combine(observed['numbers'], observed['order'])
    taken = replay(observed['numbers']['events'])
    publish(report, dict(schema='vc6-reloads.v1', function=options.function, controls=controls, records=taken, groups=found,
                         events=observed['numbers']['events'], **unit.metadata()))
    several = [g for g in found if len(g['reloads']) > 1]
    print(f"{options.function}\n{len(taken)} record numbers, all predicted from retirements. {len(several)} edges with several reloads, "
          f"{sum(g['ascending'] for g in several)} in ascending record order")
    for group in found:
        if group['surviving'] < 2:
            continue
        print(f"\n{group['stage']} reloads" + (' side by side' if group['adjacent'] else '') +
              ('. The scheduler kept this order' if group['kept'] else '. The scheduler changed it to ' + ', '.join(group['scheduled'])))
        for row in group['reloads']:
            if row['constant']:
                continue
            detail = ''
            if group['stage'] == 'piece':
                detail = f"  split from {row['split_from']}, " + (f"number reused from {row['reused_from']}" if row['reused_from'] else 'new number')
            print(f"  {row['record']:4}  {row['symbol']}{detail}" + ('' if row in survivors(group) else '  (not in the final list)'))
    print(f'\nValidated against both ordinary controls. Diagnostic only. {report}')


def main(argv):
    parser = argparse.ArgumentParser(prog='ws reloads', description=__doc__)
    parser.add_argument('game')
    parser.add_argument('module')
    parser.add_argument('function', help='full decorated name')
    parser.add_argument('--worker', required=True)
    parser.add_argument('--source', type=Path, help='private code directory to inspect')
    options = parser.parse_args(argv)
    if os.name != 'nt' or ctypes.sizeof(ctypes.c_void_p) != 8:
        parser.error('Requires 64-bit Windows Python')
    try:
        with worker(options, 'reloads') as root:
            run(options, root)
    except (ValueError, OSError, RuntimeError, subprocess.TimeoutExpired) as error:
        parser.error(str(error))
