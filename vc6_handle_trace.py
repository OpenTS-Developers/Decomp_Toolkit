"""Instrumentation for the pinned native VC6 compiler child during handle experiments."""
from pathlib import Path
import ctypes
import subprocess
from unittest.mock import patch

from vc6_inline import BASE, compile_unit
from vc6_lab import check, check_pins


DECODE = 0x1c992
ALT = 0x9670c
FUNCTION = 0x13615
BUCKET = 0x2c6fe
RELEASE = 0x2ce69
REUSE = 0x2125a
WALK = 0x2e15d
VETO = 0x2e05c
TEST = 0x2e1a3
SIGNATURES = {DECODE: 'c351ffd68b0d74', ALT: 'a174e27a10', FUNCTION: '83ec1453555657',
              BUCKET: '8b55f88b049550', RELEASE: '8b780c33d28bcf', REUSE: '8b462ca338e07a',
              WALK: '8a46058b6e2c', VETO: '8b451880480504', TEST: '85c075'}


def observe(unit, args, folder, *, allocation=False, expected=None, translation=None):
    """Trace a single compile. Changed decoder results are confined to checked /d2il replay."""
    from vc5il import tracealloc as trace

    check_pins(Path(unit.profile['sdk'])/'VC98/Bin')
    if translation is not None:
        check(expected and not allocation and args[-2].startswith('/d2il') and args[:-2]+args[-1:] == unit.args,
              'Translation requires a reference sequence and private replay')

    class Observation(trace.AllocationTrace):
        def __init__(self):
            super().__init__()
            points = (FUNCTION, WALK, VETO, TEST) if allocation == 'walk' else (FUNCTION, BUCKET, RELEASE, REUSE) if allocation else (DECODE, ALT)
            self.points = tuple(BASE+k for k in points)
            self.checked = set()
            self.rows = []
            self.functions = []
            self.changes = 0

        def word(self, address):
            value = self.u32(address)
            check(value is not None, 'Unreadable compiler field')
            return value

        def symbol(self, ptr):
            address = self.word(ptr+0x18)
            raw = (self.read(address, 256) or self.read(address, 64)) if address else None
            name = raw.partition(b'\0')[0].decode('latin1') if raw and b'\0' in raw else None
            return name, self.word(ptr+0x28)

        def allocator(self, key, ctx):
            if key == FUNCTION:
                name, handle = self.symbol(self.word(ctx.Ecx))
                self.functions.append(dict(name=name, handle=handle, buckets=[], released=[], reused=[], walked=[], veto=[], tests=[]))
                return
            check(self.functions, 'Missing optimizer entry')
            function = self.functions[-1]
            if key == WALK:
                function['walked'].append(self.word(ctx.Esi+28))
            elif key == VETO:
                function['veto'].append(self.word(self.word(ctx.Ebp+24)+28))
            elif key == TEST:
                function['tests'].append([self.word(ctx.Esi+28), ctx.Eax])
            elif key == BUCKET:
                operand = self.word(ctx.Ebp-16)
                kind = self.word(operand+8) & 255
                bucket = self.word(ctx.Ebp-8)
                name = None
                if kind == 7:
                    value = self.word(operand+24)
                else:
                    check(kind in (3, 4), 'Unknown address operand')
                    sym = self.word(operand+20)
                    if kind == 3:
                        sym = self.word(self.word(sym+8))
                    name, value = self.symbol(sym)
                check(bucket == value % 64, 'Unexpected bucket')
                function['buckets'].append([kind, name, value, bucket])
            elif key == RELEASE:
                slot = ctx.Ebx-(BASE+0x9d750)
                check(0 <= slot < 256 and not slot % 4, 'Invalid release bucket')
                function['released'].append([slot//4, self.word(self.word(ctx.Eax+12)+28)])
            else:
                function['reused'].append(self.word(ctx.Esi+28))

        def hit(self, ctx, tid):
            key = ctx.Eip-BASE
            check(ctx.Eip in self.points and key != ALT, 'Unexpected or alternate decoder path')
            if key not in self.checked:
                signature = bytes.fromhex(SIGNATURES[key])
                check(self.read(ctx.Eip, len(signature)) == signature, 'Wrong C2 instruction')
                self.checked.add(key)
            changed = False
            if key == DECODE:
                site, value = self.word(ctx.Esp)-BASE, ctx.Eax
                check(0 < site < 0x98000 and len(self.rows) < 500000, 'Invalid decoder site or trace limit')
                if expected is not None:
                    i = len(self.rows)
                    check(i < len(expected) and expected[i] == (site, value), f'Decoder input drift at {i}')
                self.rows.append((site, value))
                if translation is not None and site in translation['sites'] and value in translation['ids']:
                    ctx.Eax = translation['ids'][value]
                    self.changes += 1
                    changed = True
            else:
                self.allocator(key, ctx)
            ctx.Dr6 = 0
            ctx.EFlags |= 0x10000
            ctx.ContextFlags = 0x10013 if changed else 0x10011
            self.check(self.k.Wow64SetThreadContext(self.threads[tid], ctypes.byref(ctx)), 'resume compiler')

    observer = Observation()

    class Child(subprocess.Popen):
        def communicate(self, input=None, timeout=None):
            if not getattr(self, 'debugged', False):
                self.debugged = True
                try:
                    observer.loop(self, timeout)
                except BaseException:
                    self.kill()
                    observer.k.DebugActiveProcessStop(self.pid)
                    self.wait(timeout=10)
                    raise
            return super().communicate(input, timeout=10)

    with patch('subprocess.Popen', Child):
        compile_unit(unit.game, unit.directory, unit.env, args, folder/'trace.log', debug=True)
    check(observer.functions if allocation else observer.rows, 'No observations')
    check(expected is None or observer.rows == expected, 'Truncated or different input stream')
    unit.target.replace(folder/'trace.obj')
    unit.pdb.replace(folder/'trace.pdb')
    return observer
