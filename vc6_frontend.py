"""Observe GL records in the pinned C2 reader and compare with C1XX EX tuple costs."""
import argparse
import ctypes
import json
from pathlib import Path
import struct
import subprocess
import time

from vc6_capture import configure_probe, invoke, inventory, obj_identity, pdb_identity, same_capture
from vc6_inline import BASE, debug_compile, collect, combine
from vc6_callmap import associate
from vc6_lab import Unit, check, child, control, publish, sha, worker
from vc6_tuples import analyze, tables


def observe(unit, root):
    from vc5il import tracealloc as trace

    class Records(trace.AllocationTrace):
        def __init__(self):
            super().__init__()
            self.points = (BASE+0x1d25b,)
            self.rows = []

        def hit(self, ctx, tid):
            check(ctx.Eip == self.points[0] and len(self.rows) < 50000, 'Unexpected GL event or limit')
            if not self.rows:
                check(self.read(ctx.Eip, 7) == bytes.fromhex('6689456ba1d4c6'), 'Unsupported GL reader')
            # The name buffer is live before C2 finalizes the function symbol. The formal count is still in AX.
            raw = self.read(BASE+0x999a4, 2078)
            check(raw and b'\0' in raw, 'Truncated C2 function name')
            name = raw.partition(b'\0')[0].decode('latin1')
            base = ctx.Ebp
            self.rows.append(dict(handle=self.u32(base+0x28), name=name, ex=self.u32(base+0x4f), sy=self.u32(base+0x53),
                                  cost=struct.unpack('<h', self.read(base+0x6d, 2))[0], flags=self.u32(base+0x73),
                                  formals=ctypes.c_int16(ctx.Eax).value))
            ctx.Dr6 = 0
            ctx.EFlags |= 0x10000
            ctx.ContextFlags = 0x10011
            self.check(self.k.Wow64SetThreadContext(self.threads[tid], ctypes.byref(ctx)), 'resume compiler')

    unit.reset_outputs()
    reader = Records()
    debug_compile(reader, unit.game, unit.directory, unit.env, unit.args, root/'observation.log')
    unit.target.replace(root/'observed.obj')
    unit.pdb.replace(root/'observed.pdb')
    publish(root/'observed.json', reader.rows)
    return reader.rows


def observe_sites(unit, root, query, expected):
    whole = query is None
    runs = []
    for label in (('events', 'audit', 'lists') if whole else ('events', 'audit')):
        unit.reset_outputs()
        audit = label != 'events'
        data = collect(unit.game, unit.directory, unit.env, unit.args, query, child(root, label+'.log'), audit,
                       empty=(label == 'lists') if whole else audit and not runs[0]['sites'])
        publish(child(root, label+'.json'), data)
        obj = child(root, label+'.obj')
        unit.target.replace(obj)
        unit.pdb.replace(child(root, label+'.pdb'))
        check(control(obj) == expected, 'Candidate observation differs')
        data['object'] = sha(obj)
        data['pdb'] = sha(child(root, label+'.pdb'))
        runs.append(data)
    if whole:
        from vc6_unit_sites import combine_unit
        return combine_unit(runs)
    primary, secondary = runs
    combine(primary, secondary)
    primary['audit_object'] = secondary['object']
    primary['audit_pdb'] = secondary['pdb']
    return primary


def run(options, root):
    start = time.monotonic()
    report = child(root, 'tuples.json')
    attempt = child(root, 'attempt.json')
    check(not report.exists() and not attempt.exists(), 'Choose a fresh tuple worker')
    publish(attempt, dict(status='started'))
    try:
        unit = Unit(options.game, options.module, options.source, root)
        check(not options.sites or options.function, '--sites requires a unique caller')
        check(not options.retain or options.sites, '--retain needs a measured --sites caller')
        request = json.loads(options.retain.read_bytes()) if options.retain else None
        runs = {}
        if options.probe:
            data = options.probe.read_bytes()
            check(0 < len(data) <= 65536, 'Expected a standalone probe up to 64 KiB')
            child(root, 'probe.cpp').write_bytes(data)
            configure_probe(unit)
        else:
            runs['nmake'] = unit.ordinary(child(root, 'nmake'))
        runs['before'] = invoke(unit, child(root, 'before'))
        expected = control(root/'before/unit.obj')
        if not options.probe:
            check(control(root/'nmake/unit.obj') == expected, 'NMAKE control differs')
        records = observe(unit, root)
        check(control(root/'observed.obj') == expected, 'Observed object differs')
        for label in ('capture', 'repeat'):
            runs[label] = invoke(unit, child(root, label), capture=True)
        same_capture(root/'capture', root/'repeat')
        for label in ('capture', 'repeat'):
            case = child(root, label+'-feed')
            streams = runs[label]['streams']
            runs[label+'-feed'] = invoke(unit, case, source=root/label, hashes=streams)
            check(control(case/'unit.obj') == expected, 'Replay differs')
            check(obj_identity((case/'unit.obj').read_bytes()) == pdb_identity((root/label/'compiler.pdb').read_bytes()), 'Feed type server differs')
        if options.sites or options.unit_sites:
            trace = observe_sites(unit, root, None if options.unit_sites else options.function, expected)
        if options.timeline:
            from vc6_timeline import sequence, chronology
            observed = [sequence(unit, child(root, label), expected) for label in ('timeline', 'confirm')]
            timeline = chronology(observed[0]['events'], observed[1]['events'], trace['roots'])
        runs['after'] = invoke(unit, child(root, 'after'))
        check(control(root/'after/unit.obj') == expected, 'Closing control differs')
        unit.verify()
        front = Path(unit.profile['sdk'])/'VC98/Bin/C1XX.DLL'
        saved = root/'capture'
        result = analyze((saved/'ex').read_bytes(), (saved/'gl').read_bytes(), (saved/'sy').stat().st_size,
                         tables(front), records, unit.metadata(), options.function)
        if options.sites:
            result.update(association=associate(result, trace), inline=trace)
        if options.unit_sites:
            from vc6_unit_sites import index_unit
            result['index'] = index_unit(result, trace)
        check(inventory(saved) == runs['capture']['streams'], 'Capture changed')
        if options.probe:
            check(options.probe.read_bytes() == data, 'Probe input changed')
        result.update(schema='vc6-tuples.v1', query=options.function, unit=unit.metadata(), runs=runs,
                      observation=sha(root/'observed.json'), observed_object=sha(root/'observed.obj'), normalized=expected[0],
                      observed_pdb=sha(root/'observed.pdb'),
                      implementation={name: sha(Path(__file__).with_name(name)) for name in ('vc6_frontend.py', 'vc6_tuples.py', 'vc6_inline.py',
                                                                                             'vc6_callmap.py', 'vc6_unit_sites.py')},
                      seconds=round(time.monotonic()-start, 3))
        if options.timeline:
            result.update(timeline=timeline, timeline_controls=observed)
            result['implementation']['vc6_timeline.py'] = sha(Path(__file__).with_name('vc6_timeline.py'))
        if options.sites:
            from vc6_retention import selections
            result['retention_requests'] = selections(result)
        if options.retain:
            from vc6_retention import experiment
            result['implementation']['vc6_retention.py'] = sha(Path(__file__).with_name('vc6_retention.py'))
            result['intervention'] = experiment(unit, result, request, expected)
            unit.verify()
            check(request == json.loads(options.retain.read_bytes()), 'Retention request changed')
            check(control(root/'before/unit.obj') == control(root/'after/unit.obj') == expected, 'Ordinary controls changed')
            result['seconds'] = round(time.monotonic()-start, 3)
        publish(report, result)
    except BaseException as exc:
        publish(attempt, dict(status='failed', reason=str(exc), gl_failure=getattr(exc, 'detail', None), seconds=round(time.monotonic()-start, 3)))
        raise
    print('GL records', result['framing']['records'], 'embedded prefixes', len(result['framing']['embedded']))
    print(result['total'], 'EX bodies,', result['recorded'], 'checked against GL and C2,', result['unrecorded'], 'without observed definition')
    for item in result['bodies']:
        if 'tuples' in item:
            print(item['record']['name'], 'cost', item['count'], 'saved bit', item['record']['saved'],
                  'unassigned', item['costs'].get('unassigned', 0))
    if 'index' in result:
        print(len(result['index']['roots']), 'compiler roots', result['index']['counts'])
    if 'association' in result:
        sites = result['association']
        print('Candidate visits', sites['total'], 'aligned', sites['aligned'], 'with source hints', sites['located'])
    if 'intervention' in result:
        print('Forced diagnostic replay only. Same as ordinary', result['intervention']['same_as_ordinary'])
    print('Rebuilt source hints only.', report)


def main(argv):
    parser = argparse.ArgumentParser(prog='ws tuples', description=__doc__)
    parser.add_argument('game')
    parser.add_argument('module')
    parser.add_argument('function', nargs='?', help='include tuple and coordinate detail for one unique recorded body')
    parser.add_argument('--worker', required=True)
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument('--unit-sites', action='store_true', help='index visits and empty lists under every observed compiler root')
    actions.add_argument('--sites', action='store_true', help='join two independent inliner observations to this capture')
    parser.add_argument('--timeline', action='store_true', help='join two optimizer timelines to --unit-sites')
    parser.add_argument('--retain', type=Path, help='diagnostic replay retaining one verified expansion specified in a JSON file')
    parser.add_argument('--source', type=Path)
    parser.add_argument('--probe', type=Path, help='standalone C++ probe using module flags')
    options = parser.parse_args(argv)
    if options.timeline and not options.unit_sites:
        parser.error('--timeline requires --unit-sites')
    try:
        with worker(options, 'tuples') as root:
            run(options, root)
    except (ValueError, KeyError, TypeError, struct.error, OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
        parser.error(str(exc))
