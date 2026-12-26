"""Enumerate ordinary VC6 contexts on a standalone probe. Replay only unchanged streams."""
import argparse
import ctypes
import copy
from pathlib import Path
import struct
import subprocess
import time
from unittest.mock import patch

from vc6_capture import configure_probe, invoke
from vc6_diagnose import fingerprint
from vc6_inline import BASE, compile_unit
from vc6_lab import Unit, check, child, control, publish, sha, worker
from vc6_sites import coff_body

FIRST = 'extern "C" int prior(int n) { return n+1; }\n'
DEFAULT = Path(__file__).with_name('vc6') / 'context.cpp'


def prefixes(axis, samples):
    if axis == 'phase':
        return [('first', ''), ('later', FIRST), ('disabled', '#pragma optimize("g",off)\n'+FIRST+'#pragma optimize("g",on)\n')]
    check(2 <= samples <= 64, 'Expected 2 through 64 samples')
    return [(str(n), ''.join(f'typedef int DiagnosticType{k};\n' for k in range(n))) for n in range(samples)]


def phase_trace(unit, folder):
    from vc5il import tracealloc as trace

    class Phase(trace.AllocationTrace):
        def __init__(self):
            super().__init__()
            self.points = (BASE+0x13615, BASE+0x683cc)
            self.sequence = []

        def hit(self, ctx, tid):
            check(len(self.sequence) < 10000, 'Phase event limit')
            if ctx.Eip == self.points[0]:
                check(self.read(ctx.Eip, 7) == bytes.fromhex('83ec1453555657'), 'Unexpected optimizer driver')
                check(not self.sequence or 'exit' in self.sequence[-1], 'Missing optimizer return')
                symbol = self.u32(ctx.Ecx)
                raw = self.read(self.u32(symbol+0x18), 256)
                check(raw and b'\0' in raw, 'Unknown optimizer symbol')
                name = raw.partition(b'\0')[0].decode('latin1')
                self.sequence.append(dict(name=name, handle=self.u32(symbol+0x28), entry=self.u32(BASE+0x9f120)))
            else:
                check(ctx.Eip == self.points[1] and self.read(ctx.Eip, 2) == bytes.fromhex('8bce'), 'Unexpected optimizer return')
                check(self.sequence and 'exit' not in self.sequence[-1], 'Unexpected optimizer event')
                self.sequence[-1]['exit'] = self.u32(BASE+0x9f120)
            ctx.Dr6 = 0
            ctx.EFlags |= 0x10000
            ctx.ContextFlags = 0x10011
            self.check(self.k.Wow64SetThreadContext(self.threads[tid], ctypes.byref(ctx)), 'resume compiler')

    observer = Phase()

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
        compile_unit(unit.game, unit.directory, unit.env, unit.args, folder/'trace.log', debug=True)
    unit.target.replace(folder/'trace.obj')
    unit.pdb.replace(folder/'trace.pdb')
    check(observer.sequence and 'exit' in observer.sequence[-1], 'No complete optimizer observation')
    return observer.sequence


def inventory(path, shape):
    """Fingerprint every defined function with an auxiliary extent. Include all local non-code storage conservatively."""
    data = path.read_bytes()
    table, count = struct.unpack_from('<II', data, 8)
    storage = fingerprint([s for s in shape if not s[2] & 0x20])
    functions = {}
    i = 0
    while i < count:
        pos = table+18*i
        raw, value, section, kind, _, aux = struct.unpack_from('<8sIhHBB', data, pos)
        i += aux+1
        if section <= 0 or kind != 32:
            continue
        if raw.startswith(bytes(4)):
            start = table+count*18+int.from_bytes(raw[4:], 'little')
            raw = data[start:data.index(0, start)]
        name = raw.rstrip(b'\0').decode('latin1')
        check(aux and name not in functions, 'Unsupported missing extent or ambiguous function '+name)
        size = struct.unpack_from('<I', data, pos+22)[0]
        body, refs, info = coff_body(data, name, size, value)
        keys = sorted((x, r['name'], r['kind'], r['addend']) for x, r in refs.items())
        flags = struct.unpack_from('<I', data, 56+40*(section-1))[0]
        code = fingerprint([body.hex(), keys, flags])
        functions[name] = dict(code=code, assembly=fingerprint([code, storage]), bytes=size, offset=info['file_offset'], fields=keys)
    check(functions, 'No bounded functions')
    return functions, storage


def align_events(reference, current):
    def index(events):
        result = {event['name']: event['handle'] for event in events}
        check(len(result) == len(events), 'Ambiguous optimizer identity')
        return result

    before, after = index(reference), index(current)
    return dict(delta={key: after[key]-before[key] for key in sorted(before.keys() & after.keys())},
                added=sorted(after.keys()-before.keys()), removed=sorted(before.keys()-after.keys()))


def verify_fixture(cases, axis):
    """Check the predicted whole-unit outcome for the bundled input."""
    order = ['@show@4', '@later@4', '@stable@4', '@orders@4']
    for case in cases:
        state = case['state']
        events = case['events']
        expected = (['@prior@4'] if state == 'later' else []) + order
        check([e['name'] for e in events] == expected, 'Unexpected optimizer sequence')
        check(all((e['entry'], e['exit']) == (int(i != 0), 1) for i, e in enumerate(events)), 'Unexpected phase')
        check(set(case['functions']) == set(order + (['@prior@4'] if state in ('later', 'disabled') else [])), 'Unexpected probe bodies')
        if axis == 'phase':
            changed = {'@prior@4'} if state in ('later', 'disabled') else set()
            if state == 'later':
                changed.add('@show@4')
            check(set(case['changed']) == changed, 'Failed phase prediction')
            show, later = (case['functions'][key] for key in order[:2])
            check(show['bytes'] == (28 if state == 'later' else 27) and
                  (show['code'] == later['code']) == (state == 'later'), 'Unexpected first-function variant')
    if axis == 'phase':
        check(cases[1]['handles']['delta'] == cases[2]['handles']['delta'], 'Phase controls differ in common handles')


def classify(cases, field='assembly'):
    groups = {}
    for case in cases:
        for name, body in case['functions'].items():
            groups.setdefault(name, {}).setdefault(body[field], []).append(case['state'])
    return {name: dict(outputs=out, result='inconclusive' if sum(map(len, out.values())) != len(cases) else
                       'varies' if len(out) > 1 else 'unchanged in tested states') for name, out in groups.items()}


def measure(unit, root, state, text):
    start = time.monotonic()
    folder = child(root, state)
    folder.mkdir(exist_ok=True)
    archive = child(folder, 'probe.cpp')
    archive.write_bytes(text)
    child(root, 'probe.cpp').write_bytes(text)
    configure_probe(unit)
    runs = dict(before=invoke(unit, child(folder, 'before')))
    ordinary = folder/'before/unit.obj'
    expected = control(ordinary)
    events = phase_trace(unit, folder)
    check(expected == control(folder/'trace.obj'), 'Observation changed output')
    capture = child(folder, 'capture')
    runs['capture'] = invoke(unit, capture, capture=True)
    runs['feed'] = invoke(unit, child(folder, 'feed'), source=capture, hashes=runs['capture']['streams'])
    check(expected == control(folder/'feed/unit.obj'), 'Replay changed output')
    runs['after'] = invoke(unit, child(folder, 'after'))
    check(expected == control(folder/'after/unit.obj'), 'Repeated compile changed output')
    unit.verify()
    functions, storage = inventory(ordinary, expected[2])
    check(all(e['name'] in functions for e in events), 'Optimized function missing from object')
    record = dict(state=state, source=sha(archive), normalized=expected[0], events=events, runs=runs, functions=functions,
                  noncode=storage, profile=unit.metadata(), trace_object=sha(folder/'trace.obj'), seconds=round(time.monotonic()-start, 3))
    publish(child(folder, 'case.json'), record)
    return record


def shifted_fields(baseline, one):
    """Infer disjoint little-endian word increments. Byte predictions only, never input to CL."""
    check(len(baseline) == len(one), 'Stream length changed')
    positions = []
    pos = 0
    while pos < len(one):
        if baseline[pos] == one[pos]:
            pos += 1
            continue
        check(pos+2 <= len(one) and struct.unpack_from('<H', baseline, pos)[0]+1 == struct.unpack_from('<H', one, pos)[0],
              f'Non-unit or unsupported change at {pos}')
        positions.append(pos)
        pos += 2
    return positions


def check_prediction(baseline, positions, delta, observed):
    predicted = bytearray(baseline)
    for position in positions:
        value = struct.unpack_from('<H', baseline, position)[0]+delta
        check(value <= 65535, 'Overflow in shifted field')
        struct.pack_into('<H', predicted, position, value)
    check(predicted == observed, 'Stream prediction differs')


def check_offsets(root, cases):
    """Only compare with natural captures. Exclude the independently checked DB signature."""
    from vc6_capture import inventory as capture_inventory

    result = dict(validated=False, fields={}, tested=[])
    samples = [case for case in cases if case['state'] != 'repeat']
    if len(samples) < 3:
        return dict(result, reason='Need a third offset for testing')
    for case in cases:
        folder = child(root, case['state'])/'capture'
        check(capture_inventory(folder) == case['runs']['capture']['streams'], 'Changed stream during sweep')
    try:
        for name in ('in', 'sy', 'gl', 'ex'):
            start = (root/'0'/'capture'/name).read_bytes()
            result['fields'][name] = shifted_fields(start, (root/'1'/'capture'/name).read_bytes())
        db = (root/'0/capture/db').read_bytes()
        for case in cases:
            delta = 0 if case['state'] == 'repeat' else int(case['state'])
            folder = root/case['state']/'capture'
            for name, positions in result['fields'].items():
                check_prediction((root/'0'/'capture'/name).read_bytes(), positions, delta, (folder/name).read_bytes())
            other = (folder/'db').read_bytes()
            check(db[:14]+db[18:] == other[:14]+other[18:], 'DB changed beyond capture signature')
            if delta >= 2:
                result['tested'].append(delta)
    except ValueError as exc:
        return dict(result, reason=str(exc))
    return dict(result, validated=True)


def sweep(options, root):
    import psutil

    report = child(root, 'variants.json')
    report.unlink(missing_ok=True)
    start = time.monotonic()
    path = options.probe.resolve()
    text = path.read_bytes()
    check(len(text) <= 65536, 'Expected a small standalone probe')
    unit = Unit(options.game, options.module, None, root)
    states = prefixes(options.axis, options.samples)
    states.append(('repeat', states[0][1]))
    cases = []
    result = dict(schema='vc6-variants.v1', axis=options.axis, probe=str(path), sha256=sha(path), requested=[s for s, _ in states],
                  limits=dict(seconds=options.seconds, disk_mib=options.disk_mib, memory_mib=options.memory_mib),
                  donor=copy.deepcopy(unit.metadata()), cases=cases, complete=False, context='new source and unchanged stream replay',
                  handle_scope='function symbols entering the global optimizer', soft_limits='checked between cases, driver memory only')
    peak = 0
    process = psutil.Process()
    publish(report, result)
    try:
        for state, prefix in states:
            case = measure(unit, root, state, prefix.encode('ascii')+text)
            check(path.read_bytes() == text, 'Input probe changed')
            cases.append(case)
            case['changed'] = sorted(k for k in case['functions'].keys() | cases[0]['functions'].keys()
                                     if case['functions'].get(k, {}).get('assembly') != cases[0]['functions'].get(k, {}).get('assembly'))
            handles = case['handles'] = align_events(cases[0]['events'], case['events'])
            if options.axis == 'declarations':
                check(not handles['added'] and not handles['removed']
                      and set(handles['delta'].values()) == {0 if state == 'repeat' else int(state)}, 'Unexpected handle changes')
            result['seconds'] = round(time.monotonic()-start, 3)
            result['disk_bytes'] = sum(f.stat().st_size for c in cases for f in (root/c['state']).rglob('*') if f.is_file())
            peak = max(peak, process.memory_info().peak_wset)
            result['driver_peak_bytes'] = peak
            check(result['seconds'] <= options.seconds and peak <= options.memory_mib*2**20
                  and result['disk_bytes'] <= options.disk_mib*2**20, 'Trial budget exhausted')
            print(state, case['seconds'], 'seconds, changed', case['changed'], flush=True)
            publish(report, result)
        check(cases[-1]['normalized'] == cases[0]['normalized'] and cases[-1]['events'] == cases[0]['events'], 'Baseline drift')
        if options.axis == 'declarations':
            result['stream_prediction'] = check_offsets(root, cases)
        if path == DEFAULT.resolve():
            verify_fixture(cases, options.axis)
            result['fixture_verified'] = True
        result.update(complete=True, groups=classify(cases[:-1]), code_groups=classify(cases[:-1], 'code'))
    except BaseException as exc:
        result.update(failed=state, reason=str(exc))
        raise
    finally:
        publish(report, result)
    print('Ordinary source contexts, unchanged replay controls.', report)


def main(argv):
    parser = argparse.ArgumentParser(prog='ws variants', description=__doc__)
    parser.add_argument('game')
    parser.add_argument('module', help='C++ unit supplying compiler flags')
    parser.add_argument('--worker', required=True)
    parser.add_argument('--axis', choices=['phase', 'declarations'], required=True)
    parser.add_argument('--probe', type=Path, default=DEFAULT)
    parser.add_argument('--samples', type=int, default=4, help='declaration offsets starting at zero')
    parser.add_argument('--seconds', type=int, default=240)
    parser.add_argument('--disk-mib', type=int, default=128)
    parser.add_argument('--memory-mib', type=int, default=512, help='peak research driver working set')
    options = parser.parse_args(argv)
    try:
        with worker(options, 'variants-'+options.axis) as root:
            sweep(options, root)
    except (ValueError, KeyError, OSError, subprocess.TimeoutExpired) as exc:
        parser.error(str(exc))
