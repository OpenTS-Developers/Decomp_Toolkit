"""Passive register-choice evidence in a pinned compiler child."""
import ctypes
from pathlib import Path

from vc6_inline import BASE, debug_compile
from vc6_lab import check, check_pins, control, publish, sha

ENTRY, COLOR, REWRITE, REMOVE = 0x13615, 0x24748, 0x32526, 0x248c2
ROTATE, BIND, PRIOR, DELAY = 0x332d5, 0x3356b, 0x22d4c, 0x22d99
SIGNATURES = {ENTRY: '83ec1453555657', COLOR: '8d04fd00000000', REWRITE: 'e8fdd2feff8946', REMOVE: 'e838d1fdff833f',
              ROTATE: '8b3510d779108b', BIND: '568bf18914b5ec', PRIOR: '8bfe8b580c0faf', DELAY: '29700cebe88b7c'}
NEW, REUSE, READY, WALK, MARK, TEST = 0x211fb, 0x2125a, 0x2124e, 0x2e15d, 0x2e05c, 0x2e1a3
JOIN, SECOND, RELEASE, SPLIT = 0x2e1cd, 0x2e204, 0x2ce69, 0x24bb0
SIGNATURES.update({NEW: 'b9060000008976', REUSE: '8b462ca338e07a', READY: '8bc65f5ec38bf8',
                   WALK: '8a46058b6e2ca8', MARK: '8b451880480504', TEST: '85c075c08b430c', JOIN: 'e8953300008b56',
                   SECOND: '85c00f855bffff', RELEASE: '8b780c33d28bcf', SPLIT: '55568bf18beaf6'})
PAIRS = dict(color=(REWRITE, REMOVE), scratch=(ROTATE, BIND), priority=(PRIOR, DELAY))
DETAIL = dict(create=(NEW, REUSE), ready=(READY, MARK), walk=(WALK, TEST), join=(JOIN, SECOND), release=(RELEASE, SPLIT))


def observe(unit, folder, expected, axis, *, replay=None):
    from vc5il import tracealloc as trace

    if replay:
        args, reference, target, alternate, sham = replay
        check(axis == 'color' and args[-2].startswith('/d2il') and args[:-2]+args[-1:] == unit.args
              and unit.args[-1] == 'probe.cpp', 'Tie observation requires an isolated probe feed')
    else:
        args = unit.args

    class Allocation(trace.AllocationTrace):
        def __init__(self):
            super().__init__()
            self.points = tuple(BASE+k for k in (ENTRY, COLOR, *(PAIRS | DETAIL)[axis]))
            self.functions = []
            self.checked = set()
            self.total = 0
            self.matches = 0
            self.colors = 0

        def word(self, address):
            value = self.u32(address)
            check(value is not None, 'Unreadable allocator field')
            return value

        def signed(self, address):
            return ctypes.c_int32(self.word(address)).value

        def mask(self, pointer):
            # Candidate sets hold register indices 1 through 8 in the block beginning at zero.
            first = self.word(pointer)
            if not first:
                return 0
            check(not self.word(first), 'Unknown register mask block')
            return self.word(first+8)

        def contains(self, pointer, value):
            head = self.word(pointer)
            for _ in range(128):
                if not head or self.word(head) > (value & ~31):
                    return False
                if self.word(head) == (value & ~31):
                    return bool(self.word(head+8) & (1 << (value & 31)))
                head = self.word(head+4)
            raise ValueError('Unbounded conflict set')

        def order(self, cls):
            check(0 <= cls <= 8, 'Unrecognized register class')
            table = self.word(BASE+0xa0a14+4*cls)
            result = []
            for i in range(9):
                reg = self.word(table+4*i)
                if not reg:
                    return result
                check(reg not in result and 1 <= reg <= 8, 'Unrecognized register order')
                result.append(reg)
            raise ValueError('Register list not terminated')

        def color(self, ctx):
            ptr = ctx.Ebx
            order = self.order(self.word(ctx.Esp+16))
            bits = self.mask(self.word(ptr+32))
            prefs = []
            node = self.word(ptr+52)
            while node:
                check(len(prefs) < 128, 'Preference list too long')
                prefs.append([self.word(self.word(node+4)+28), self.signed(node+8)])
                node = self.word(node)
            return dict(group=self.word(ptr+28), priority=self.signed(ptr+12), weight=self.signed(ptr+60), mask=bits,
                        order=order, costs=[self.signed(BASE+0x9d868+4*k) for k in range(9)], chosen=ctx.Edi, preferences=prefs)

        def hit(self, ctx, tid):
            changed = False
            key = ctx.Eip-BASE
            self.total += 1
            check(self.total < 200000 and key in SIGNATURES, 'Unexpected allocation event')
            if key not in self.checked:
                check(self.read(ctx.Eip, 7) == bytes.fromhex(SIGNATURES[key]), 'Unsupported allocation instruction')
                self.checked.add(key)
            if key == ENTRY:
                symbol = self.word(ctx.Ecx)
                raw = self.read(self.word(symbol+24), 512)
                check(raw and b'\0' in raw, 'Missing optimizer symbol')
                name = raw.partition(b'\0')[0].decode('latin1')
                self.functions.append(dict(name=name, handle=self.word(symbol+40), events=[]))
            else:
                check(self.functions, 'Allocation before any known optimizer entry')
                if key == COLOR:
                    row = self.color(ctx)
                    if replay and self.colors == target:
                        from vc6_registers import choose
                        actual = self.functions[-1]
                        check(not self.matches and len(self.functions) == 1 and actual['name'] == reference['name']
                              and actual['handle'] == reference['handle'], 'Expected the first optimizer root')
                        n = len(actual['events'])
                        check(actual['events'] == reference['events'][:n] and dict(row, site=key) == reference['events'][n],
                              'Changed pass prefix or group identity')
                        ranking = choose(row)
                        check(alternate in ranking['tied'] and alternate != ctx.Edi and ranking['predicted'] == ctx.Edi,
                              'Alternative must be a measured minimum-cost tie')
                        self.matches += 1
                        if not sham:
                            row.update(natural=ctx.Edi, chosen=alternate)
                            ctx.Edi = alternate
                            changed = True
                    self.colors += 1
                elif key == NEW:
                    row = dict(group=self.word(ctx.Esi+28), source=self.word(ctx.Edi+28), kind=self.word(ctx.Edi+4) & 255)
                elif key == REUSE:
                    row = dict(group=self.word(ctx.Esi+28))
                elif key == READY:
                    row = dict(group=self.word(ctx.Esi+28), mask=self.mask(self.word(ctx.Esi+32)))
                elif key == MARK:
                    row = dict(group=self.word(self.word(ctx.Ebp+24)+28), op=self.word(ctx.Esi+4))
                elif key == WALK:
                    row = dict(group=self.word(ctx.Esi+28), marked=bool(self.word(ctx.Esi+4)&0x400))
                elif key in (TEST, SECOND):
                    row = dict(group=self.word(ctx.Esi+28), outcome=ctx.Eax)
                elif key == JOIN:
                    row = dict(group=self.word(ctx.Esi+28))
                elif key == RELEASE:
                    row = dict(group=self.word(self.word(ctx.Eax+12)+28), bucket=(ctx.Ebx-BASE-0x9d750)//4)
                elif key == SPLIT:
                    row = dict(group=self.word(ctx.Ecx+28), priority=self.signed(ctx.Ecx+12), weight=self.signed(ctx.Ecx+60))
                elif key == REWRITE:
                    row = dict(group=self.word(ctx.Edi+28), assigned=self.word(ctx.Ecx+28),
                               op=self.word(ctx.Ebx+4) & 65535, offset=ctx.Edx, member=self.word(self.word(ctx.Esi+20)+28))
                elif key == REMOVE:
                    row = dict(group=self.word(ctx.Esi+28), removed=ctx.Edx, mask=self.mask(ctx.Ecx))
                elif key == ROTATE:
                    pseudo = self.word(ctx.Esp+20)
                    cursor = self.word(BASE+0x9d710)
                    order = [self.word(BASE+0xadff4+4*i) for i in range(3)]
                    taken = [reg for reg in order if self.word(BASE+0x9d6ec+4*reg)]
                    conflicts = [reg for reg in order if self.contains(self.word(BASE+0x9d6c8+4*reg), pseudo)]
                    row = dict(pseudo=pseudo, order=order, cursor=self.word(cursor), occupied=taken, conflicts=conflicts)
                elif key == BIND:
                    row = dict(pseudo=self.word(ctx.Edx+28), assigned=ctx.Ecx, caller=self.word(ctx.Esp)-BASE)
                else:
                    row = dict(group=self.word(ctx.Eax+28), priority=self.signed(ctx.Eax+12), scale=self.signed(ctx.Eax+24),
                               delta=ctypes.c_int32(ctx.Esi).value)
                self.functions[-1]['events'].append(dict(site=key, **row))
            ctx.Dr6 = 0
            ctx.EFlags |= 0x10000
            ctx.ContextFlags = 0x10013 if changed else 0x10011
            self.check(self.k.Wow64SetThreadContext(self.threads[tid], ctypes.byref(ctx)), 'resume compiler')

    check_pins(Path(unit.profile['sdk'])/'VC98/Bin')
    unit.reset_outputs()
    folder.mkdir()
    reader = Allocation()
    debug_compile(reader, unit.game, unit.directory, unit.env, args, folder/'trace.log')
    check(not replay or reader.matches == 1, 'Expected exactly one tie selection')
    obj = folder/'unit.obj'
    unit.target.replace(obj)
    unit.pdb.replace(folder/'compiler.pdb')
    if not replay or sham:
        check(control(obj) == expected, 'Observed object differs')
    receipt = dict(axis=axis, functions=reader.functions, events=reader.total, object=sha(obj), pdb=sha(folder/'compiler.pdb'))
    if replay:
        receipt.update(selector_count=reader.matches, interventions=int(not sham), args=args)
    publish(folder/'allocation.json', receipt)
    return receipt
