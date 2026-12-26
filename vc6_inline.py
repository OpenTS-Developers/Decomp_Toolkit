"""Observe VC6 /Ob2 choices in one function of a private native build."""
import argparse
import ctypes
import os
from pathlib import Path
import struct
import subprocess
from unittest.mock import patch

import ws_toolchain

from vc6_lab import Unit, check, control, publish, sha, worker


# Offsets and register assignments apply only to the pinned x86 binaries.
BASE = 0x10700000
ROOT, SITE, FETCH, RETURN = 0x19962, 0x19f7c, 0x1a000, 0x1a10f
INSTRUCTIONS = {ROOT: 'a334f2791003c0', SITE: '3bd00f8f10fbff', FETCH: 'e86e1900008be8', RETURN: '8b4c24148b4104'}
DONE, FINISH = 0x19ead, 0x1998b
INSTRUCTIONS.update({DONE: '8b5424148b028b', FINISH: 'b9040000008bf8'})


def gate(site):
    """First failed gate visible at the depth check. Later decisions require separate evidence."""
    if site['depth'] > site['limit']:
        return 'depth'
    if not (site['flags'] & 0x2000):
        if site['cost'] > 40 and site['cost'] > site['budget']:
            return 'budget'
        if site['running'] > 35000:
            return 'running size'
    if not site['args_ok']:
        return 'argument count'
    return None


def classify(site):
    reason = gate(site)
    if 'after_charge' in site or 'after_children' in site:
        check(not reason, f'Fetch contradicts {reason} gate')
        check('after_charge' in site and 'after_children' in site, 'Incomplete expansion or unsupported veto')
        return 'expanded'
    return reason or 'unresolved'


def analyze(sites, size, terminals, finish):
    """Check both walks of the same tree, including zero-cost expansions and the last refusal."""
    check(sites and len(terminals) == len(sites), 'Missing candidate or terminal events')
    check(finish is not None, 'Missing root return')
    index, ended, running = 0, 0, size

    def visit(depth, parent, budget):
        nonlocal index, ended, running
        remaining = sites[index]['remaining']
        check(remaining > 0 and depth <= 255, 'Invalid candidate list')
        occurrences = {}
        while remaining:
            check(index < len(sites), 'Truncated candidate list')
            i = index
            site = sites[i]
            index += 1
            check((depth, remaining, budget, running) == (site['depth'], site['remaining'], site['budget'], site['running']),
                  f'Inconsistent depth, count, budget or running size at site {i}')
            site['parent'] = parent
            name = site['name']
            occurrences[name] = occurrences.get(name, 0) + 1
            site['occurrence'] = occurrences[name]
            site['decision'] = classify(site)
            if site['decision'] == 'expanded':
                forced = bool(site['flags'] & 0x2000)
                if not forced:
                    running += site['cost']
                    if site['cost'] > 40:
                        budget -= site['cost']
                check(site['after_charge'] == budget, f'Unexpected charge at site {i}')
                if index < len(sites) and sites[index]['depth'] > depth:
                    share = int(budget / remaining)
                    unused = visit(depth + 1, i, share)
                    if not forced:
                        budget -= share - unused
                        running += share - unused
                check(site['after_children'] == budget, f'Unexpected nested charge at site {i}')
            check(terminals[ended] == [depth, remaining, budget, running], f'Inconsistent terminal at site {i}')
            ended += 1
            remaining -= 1
        return budget

    initial = max(1000, min(35000, 2 * size))
    unused = visit(1, None, initial)
    check(index == len(sites), 'Unexpected extra events')
    check(finish == [initial - unused, running], 'Unexpected final spend or running size')


LIST = 0x19a35
INSTRUCTIONS[LIST] = '85c08944240875'


def collect(game, directory, env, args, query, log, audit, *, empty=False, retain=None):
    # Reuse the Windows debugger loop and COFF reader. Only observe the compiler child created by this invocation.
    from vc5il import tracealloc as trace

    if retain is not None:
        check(query and not empty and args[-2].startswith('/d2il') and '/Zi' in args, 'Retention requires a private captured replay')

    class InlineTrace(trace.AllocationTrace):
        def __init__(self):
            super().__init__()
            points = (ROOT, SITE, DONE, FINISH) if audit else (ROOT, SITE, FETCH, RETURN)
            if empty:
                points = (ROOT, SITE, LIST, FINISH)
            self.points = tuple(BASE + a for a in points)
            self.interventions = 0
            self.complete = []
            self.lists = []
            self.root_handle = None
            self.terminals = []
            self.finish = None
            self.roots = []
            self.sites = []
            self.active = False
            self.checked = set()
            self.pending = {}
            self.total = 0

        def flush(self):
            if self.roots:
                name, cost = self.roots.pop()
                self.complete.append(dict(root=name, root_handle=self.root_handle, cost=cost, sites=self.sites,
                                          lists=self.lists, terminals=self.terminals, finish=self.finish))
                self.lists, self.terminals, self.sites = [], [], []
                self.finish = None

        def name(self, symbol):
            address = self.u32(symbol + 0x18)
            if not address:
                return ''
            raw = self.read(address, 1024) or self.read(address, 256) or self.read(address, 64) or b''
            return raw.split(b'\0', 1)[0].decode('latin1') if b'\0' in raw else ''

        def hit(self, ctx, tid):
            changed = False
            key = ctx.Eip - BASE
            self.total += 1
            check(self.total <= 250000 and key in INSTRUCTIONS, 'Unexpected compiler event or event limit')
            if key not in self.checked:
                check(self.read(ctx.Eip, 7) == bytes.fromhex(INSTRUCTIONS[key]), 'Unexpected C2 instruction')
                self.checked.add(key)
            if key == ROOT:
                name = self.name(self.u32(ctx.Esi))
                if query is None:
                    self.flush()
                    self.active = True
                else:
                    self.active = query == name if query.startswith('?') else query in name
                if self.active:
                    self.root_handle = self.u32(self.u32(ctx.Esi) + 0x28)
                    self.roots.append((name, ctypes.c_int32(ctx.Eax).value))
                    self.pending.clear()
            elif self.active:
                # The recursive expander uses the same ESP and callee pointer at each observed point of one decision.
                frame = (tid, ctx.Esp)
                if key == FINISH:
                    self.finish = [ctypes.c_int32(ctx.Eax).value, ctypes.c_int32(self.u32(BASE + 0x9f234)).value]
                    self.active = False
                elif key == LIST:
                    self.lists.append(ctx.Eax)
                elif key == DONE:
                    self.terminals.append([self.u32(ctx.Esp + 0x34), self.u32(ctx.Esp + 0x30),
                                           ctypes.c_int32(self.u32(ctx.Esp + 0x48)).value,
                                           ctypes.c_int32(self.u32(BASE + 0x9f234)).value])
                elif key == SITE:
                    rec = dict(name=self.name(ctx.Edi), cost=struct.unpack('<h', self.read(ctx.Edi + 0x6d, 2))[0],
                               depth=ctx.Edx, limit=ctx.Eax, args_ok=bool(ctx.Ecx), flags=self.u32(ctx.Edi + 0x73),
                               remaining=self.u32(ctx.Esp + 0x30), budget=ctypes.c_int32(self.u32(ctx.Esp + 0x48)).value,
                               running=ctypes.c_int32(self.u32(BASE + 0x9f234)).value,
                               context_path=bool(self.read(ctx.Ebp + 0x12, 1)[0]), option23=self.u32(BASE + 0xac0b0),
                               handle=self.u32(ctx.Edi + 0x28))
                    if retain is not None and not self.interventions:
                        from vc6_retention import at_site
                        changed = at_site(retain, self.roots, self.root_handle, self.sites, rec, audit, self.terminals)
                        if changed:
                            # This register is consumed solely as the depth limit in the checked cmp at SITE.
                            if not retain[2]:
                                ctx.Eax = 0
                                rec.update(natural_limit=rec['limit'], limit=0)
                            self.interventions += 1
                    self.sites.append(rec)
                    self.pending[frame] = (ctx.Edi, rec)
                else:
                    check(frame in self.pending, 'No candidate for expansion')
                    symbol, rec = self.pending[frame]
                    field = 'after_charge' if key == FETCH else 'after_children'
                    check(symbol == ctx.Edi and field not in rec, 'Unpaired expansion event')
                    rec[field] = ctypes.c_int32(self.u32(ctx.Esp + 0x48)).value
            ctx.Dr6 = 0
            ctx.EFlags |= 0x10000  # Resume the instruction that raised the execution breakpoint.
            ctx.ContextFlags = 0x10013 if changed else 0x10011
            self.check(self.k.Wow64SetThreadContext(self.threads[tid], ctypes.byref(ctx)), 'resume compiler')

    observer = InlineTrace()
    debug_compile(observer, game, directory, env, args, log)
    if retain is not None:
        check(observer.interventions == 1, 'Expected one retained candidate in replay')
    if query is None:
        observer.flush()
        return dict(events=observer.total, roots=observer.complete)
    check(len(observer.roots) == 1, f'Expected one compiler root matching {query!r}, found {observer.roots}')
    name, size = observer.roots[0]
    return dict(root=name, root_handle=observer.root_handle, cost=size, sites=observer.sites, events=observer.total, lists=observer.lists,
                terminals=observer.terminals, finish=observer.finish)


def debug_compile(observer, game, directory, env, args, log, tool='cl'):
    """Run a bounded observation on the compiler child created by this invocation."""
    class DebugChild(subprocess.Popen):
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

    with patch('subprocess.Popen', DebugChild):
        compile_unit(game, directory, env, args, log, debug=True, tool=tool)


def compile_unit(game, directory, env, args, log, debug=False, tool='cl'):
    with log.open('wb') as stream:
        result = ws_toolchain.run(game, tool, args, cwd=directory, ambient=env, stdout=stream, stderr=subprocess.STDOUT,
                                  creationflags=subprocess.CREATE_NO_WINDOW | (2 if debug else 0), timeout=120)
    check(result.returncode == 0, f'{tool.upper()} exited {result.returncode}, see {log}')


def combine(result, audit):
    check((result['root'], result['cost']) == (audit['root'], audit['cost']), 'Root changed between observations')
    # Both traces must reach the same sites. The second uses its two remaining registers for terminal events.
    sites = [{k: v for k, v in rec.items() if k not in ('after_charge', 'after_children')} for rec in result['sites']]
    check(sites == audit['sites'], 'Candidate order or state changed between observations')
    result.update(terminals=audit['terminals'], finish=audit['finish'], audit_events=audit['events'])
    check(result.get('root_handle') == audit.get('root_handle'), 'Root handle changed')
    if not sites:
        check(audit.get('lists') == [0] and not audit['terminals'] and audit['finish'] == [0, result['cost']],
              'No independently observed empty enumeration')
        result.update(empty_enumeration=True, lists=audit['lists'])
        return
    analyze(result['sites'], result['cost'], result['terminals'], result['finish'])


def run(options):
    with worker(options, 'inline') as root:
        report = root / 'trace.json'
        report.unlink(missing_ok=True)
        unit = Unit(options.game, options.module, options.source, root)
        controls = {}
        for trial in ('before', 'observed', 'audit', 'after'):
            unit.reset_outputs()
            log = root / (trial + '.log')
            if trial in ('observed', 'audit'):
                observed = collect(unit.game, unit.directory, unit.env, unit.args, options.function, log, trial == 'audit',
                                   empty=trial == 'audit' and not result['sites'])
                publish(root / (trial + '.raw.json'), observed)
                if trial == 'observed':
                    result = observed
                else:
                    audit = observed
            else:
                compile_unit(unit.game, unit.directory, unit.env, unit.args, log)
            saved = root / (trial + '.obj')
            unit.target.replace(saved)
            unit.pdb.replace(root / (trial + '.pdb'))
            signature = control(saved)
            if trial == 'before':
                expected = signature
            check(signature == expected, f'{trial} differs from ordinary control. No validated trace')
            controls[trial] = sha(saved)
        unit.verify()
        combine(result, audit)
        result.update(schema='vc6-inline.v2', controls=controls, normalized_sha256=expected[0], **unit.metadata())
        if options.cost_window:
            from vc6_model import windows
            result['sensitivity'] = windows(result, options.cost_window, options.maximum)
        publish(report, result)
        if 'sensitivity' in result:
            print('Cost sensitivity under fixed eligibility and order. Indices', result['sensitivity']['indices'])
            for interval in result['sensitivity']['windows']:
                outcome = interval['outcome']
                print(interval['first'], 'through', interval['through'], 'changed', outcome['changed'], 'stop', outcome['stop'])
        print(f"{result['root']}  cost {result['cost']}  {len(result['sites'])} candidate checks")
        for i, site in enumerate(result['sites']):
            print(f"{i:4}  {site['depth']}/{site['limit']}  cost {site['cost']:5}  budget {site['budget']:5}  "
                  f"{site['decision']:12}  {'  ' * (site['depth'] - 1)}{site['name'] or '<unnamed>'}")
        print(f'Validated against both ordinary controls. Diagnostic only. {report}')


def main(argv):
    parser = argparse.ArgumentParser(prog='ws inline')
    parser.add_argument('game')
    parser.add_argument('module')
    parser.add_argument('function', help='unique name substring or full decorated C++ name starting with ?')
    parser.add_argument('--worker', required=True)
    parser.add_argument('--source', type=Path, help='private code directory to inspect')
    parser.add_argument('--cost-window', metavar='HELPER', help='vary one callee estimate at all observed sites with this name')
    parser.add_argument('--maximum', type=int, default=600, help='last integer cost to test, from 1 through 4096')
    args = parser.parse_args(argv)
    if os.name != 'nt' or ctypes.sizeof(ctypes.c_void_p) != 8:
        parser.error('Requires 64-bit Windows Python')
    try:
        run(args)
    except (ValueError, OSError, RuntimeError, subprocess.TimeoutExpired) as error:
        parser.error(str(error))
