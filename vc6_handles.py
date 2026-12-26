"""Bounded declaration shifts at the native VC6 decoder, checked against ordinary source witnesses."""
import argparse
from collections import Counter, defaultdict
import hashlib
from pathlib import Path
import struct
import subprocess
import time

from vc6_capture import configure_probe, inventory, invoke, obj_identity, pdb_identity, same_capture, STREAMS
from vc6_lab import Unit, check, child, control, publish, sha, worker
from vc6_handle_trace import observe


def highwater(gl):
    check(len(gl) >= 11 and gl.startswith(bytes.fromhex('11860396ba3001')), 'Unknown GL header')
    value = struct.unpack_from('<I', gl, 7)[0]
    check(0 < value < 0x400000, 'Unsupported handle range')
    return value


ORDER_CHANGED = 'Decoder call order changed'
SHIFT = 'Use ws shift to test numbering on this unit: it compares ordinary builds and needs no uniform shift.'


def event(rows, index):
    return dict(site=hex(rows[index][0]), value=rows[index][1]) if index < len(rows) else None


def divergence(before, after, delta):
    """Locate where two decoder logs stop being a uniform shift. A reordered log has the same calls per site in another order."""
    def first(differs):
        found = next((i for i, (x, y) in enumerate(zip(before, after)) if differs(x, y)), None)
        return None if found is None else dict(index=found, before=event(before, found), after=event(after, found))

    def moved(x, y):
        return x[0] != y[0] or y[1] not in (x[1], x[1]+delta)

    value, order = first(moved), first(lambda x, y: x[0] != y[0])
    if value is None and len(before) != len(after):
        end = min(len(before), len(after))
        value = dict(index=end, before=event(before, end), after=event(after, end))
    return dict(events=[len(before), len(after)], first=value, first_order=order, nonuniform=sum(map(moved, before, after)),
                reordered=order is not None and Counter(s for s, _ in before) == Counter(s for s, _ in after))


def explain(reason, detail):
    """One plain sentence for a refused calibration, with the first event that breaks the uniform shift."""
    text = reason
    if first := detail['first']:
        old, new = (f'{x["site"]} value {x["value"]}' if x else 'no event' for x in (first['before'], first['after']))
        text += f'. First event that is not a uniform shift: {first["index"]} of {detail["events"][0]}, {old} became {new}'
    if detail['reordered']:
        text += (f'. The front end numbered generated symbols in another order ({detail["nonuniform"]} events), '
                 'so a declaration here does more than shift IDs and a replayed shift cannot stand for it')
    return text+'. '+SHIFT


def calibrate(before, after, high, delta):
    """Learn which sites and IDs move at this insertion point. Preserve fixed IDs at mixed sites."""
    check(before and len(before) == len(after) and delta > 0, 'Different decoder coverage')
    groups = defaultdict(list)
    for (site, value), (other, new) in zip(before, after):
        check(site == other, ORDER_CHANGED)
        groups[site].append((value, new))
    moving, fixed, sites = set(), set(), set()
    report = {}
    for site, pairs in groups.items():
        changed, unchanged = set(), set()
        for old, new in pairs:
            check(new == old or new == old+delta, f'Nonuniform values at {site:#x}')
            if old != new:
                check(0 < old < high, 'Unexpected shifted value')
                changed.add(old)
            else:
                unchanged.add(old)
        if changed:
            sites.add(site)
            moving.update(changed)
            fixed.update(unchanged)
        report[hex(site)] = dict(events=len(pairs), moving=len(changed), fixed=len(unchanged))
    check(moving and max(fixed, default=0) < min(moving), 'No consistent suffix of handles')
    result = dict(sites=sorted(sites), ids=sorted(moving), first=min(moving), last_fixed=max(fixed, default=0), coverage=report)
    check(translated(before, plan(result, high, delta)) == after, 'Calibration sequence mismatch')
    return result


def plan(calibration, high, offset, selected=None):
    """Selective destinations live above all original IDs and below the new high-water mark."""
    check(1 <= offset <= 63, 'Use a nonzero offset from 1 through 63')
    ids = set(calibration['ids'])
    if selected is not None:
        check(selected and set(selected) <= ids, 'Unknown or fixed handle')
        ids = set(selected)
        offset += ((high//65536)+1)*65536
    check(high+offset < 0x400000, 'New high-water mark out of range')
    return dict(sites=calibration['sites'], ids={v: v+offset for v in sorted(ids)}, high=high+offset)


def explicit(calibration, high, pairs):
    mapping = dict(pairs)
    check(mapping and len(mapping) == len(pairs) == len(set(mapping.values())), 'Duplicate handle or destination')
    check(mapping.keys() <= set(calibration['ids']), 'Unobserved or fixed handle')
    check(all(old != new and (new in mapping or high < new < high+262144) for old, new in pairs),
          'Destination collides with reserved handles or exceeds the experiment limit')
    limit = max(high, max(mapping.values())+1)
    check(limit < 0x400000, 'New high-water mark out of range')
    return dict(sites=calibration['sites'], ids=mapping, high=limit)


def translated(rows, translation):
    return [(s, translation['ids'].get(x, x) if s in translation['sites'] else x) for s, x in rows]


def record_trace(folder, rows):
    path = child(folder, 'decoder.bin')
    path.write_bytes(b''.join(struct.pack('<II', s, v) for s, v in rows))
    return dict(count=len(rows), sha256=sha(path))


def trace(unit, folder, args, **kwargs):
    folder.mkdir(exist_ok=True)
    unit.reset_outputs()
    observation = observe(unit, args, folder, **kwargs)
    obj = child(folder, 'trace.obj')
    record = dict(command=args, object=sha(obj), normalized=control(obj)[0], changes=observation.changes)
    if observation.rows:
        record['events'] = record_trace(folder, observation.rows)
    if observation.functions:
        record['allocator'] = observation.functions
    publish(child(folder, 'trace.json'), record)
    return observation


def replay(unit, folder, capture, streams, rows, translation=None):
    """Always use a new temporary copy. Only its GL table capacity may change."""
    check(inventory(capture) == streams, 'Stale capture')
    prefix = next((unit.temp/f'z{i:05d}' for i in range(1000) if not any(unit.temp.glob(f'z{i:05d}*'))), None)
    check(prefix, 'No private replay prefix available')
    copies = []
    for name in STREAMS:
        path = Path(str(prefix)+name)
        data = (capture/name).read_bytes()
        check(hashlib.sha256(data).hexdigest() == streams[name], 'Stream changed during copy')
        if name == 'gl' and translation:
            check(highwater(data) <= translation['high'], 'Invalid high-water increase')
            data = data[:7]+struct.pack('<I', translation['high'])+data[11:]
        with path.open('xb') as f:
            f.write(data)
        copies.append(path)
    args = unit.args[:-1]+['/d2il'+str(prefix), unit.args[-1]]
    obs = trace(unit, folder, args, expected=rows, translation=translation)
    if translation is not None:
        counts = defaultdict(int)
        for site, value in obs.rows:
            if site in translation['sites'] and value in translation['ids']:
                counts[value] += 1
        check(set(counts) == set(translation['ids']) and sum(counts.values()) == obs.changes, 'Incomplete handle replacement coverage')
        publish(child(folder, 'replacements.json'), dict(counts))
    check(obj_identity((folder/'trace.obj').read_bytes()) == pdb_identity((capture/'compiler.pdb').read_bytes()), 'Wrong replay type server')
    check(inventory(capture) == streams, 'Capture changed')
    for path in copies:
        path.unlink(missing_ok=True)
    return obs


def source_case(unit, text, count, line):
    prefix = b''.join(f'typedef int DiagnosticHandle{i}; '.encode('ascii') for i in range(count))
    if text is not None:
        lines = text.splitlines(keepends=True)
        check(1 <= line <= len(lines), 'Insertion line out of range')
        lines[line-1] = prefix + lines[line-1]
        child(unit.root, 'probe.cpp').write_bytes(b''.join(lines))
        configure_probe(unit)
    else:
        check(line == 1, 'Use --at only with standalone probes')
        header = child(unit.root, 'prefix.h')
        header.write_bytes(prefix)
        flag = '/FI'+str(header)
        if flag not in unit.args:
            unit.args.insert(-2, flag)
            unit.step = dict(unit.step, args=list(unit.step['args'])+[flag])
        unit.inputs = unit.current_inputs()
    volatile = (unit.root/('probe.cpp' if text is not None else 'prefix.h')).resolve()
    fixed = {k: v for k, v in unit.inputs.items() if Path(k).resolve() != volatile}
    check(getattr(unit, 'handle_dependencies', fixed) == fixed, 'Probe or game dependencies changed')
    unit.handle_dependencies = fixed


def natural(unit, name, text, count, line):
    folder = child(unit.root, name)
    folder.mkdir(exist_ok=True)
    source_case(unit, text, count, line)
    archive = 'probe.cpp' if text is not None else 'prefix.h'
    child(folder, archive).write_bytes((unit.root/archive).read_bytes())
    ordinary = invoke(unit, child(folder, 'ordinary'))
    expected = control(folder/'ordinary/unit.obj')
    observation = trace(unit, folder, unit.args)
    check(control(folder/'trace.obj') == expected, 'Decoder observation changed ordinary output')
    capture = child(folder, 'capture')
    entry = invoke(unit, capture, capture=True)
    upper = highwater((capture/'gl').read_bytes())
    feed = invoke(unit, child(folder, 'feed'), source=capture, hashes=entry['streams'])
    check(control(folder/'feed/unit.obj') == expected, 'Unchanged feed differs')
    check(obj_identity((folder/'feed/unit.obj').read_bytes()) == pdb_identity((capture/'compiler.pdb').read_bytes()), 'Feed type server mismatch')
    unit.verify()
    record = dict(profile=unit.metadata(), count=count, line=line, high=upper, ordinary=ordinary, capture=entry, feed=feed,
                  normalized=expected[0], source=sha(folder/archive))
    publish(child(folder, 'case.json'), record)
    print(name, 'decoder visits', len(observation.rows), 'high water', upper, 'COFF', expected[0][:12], flush=True)
    return observation.rows, upper, expected, entry['streams']


def allocator(unit, folder, expected):
    result = []
    for mode in ('buckets', 'walk'):
        dest = child(folder, mode)
        observed = trace(unit, dest, unit.args, allocation=mode)
        check(control(dest/'trace.obj') == expected, f'{mode} changed output')
        result.append(observed.functions)
    first, second = result
    check([(f['name'], f['handle']) for f in first] == [(f['name'], f['handle']) for f in second], 'Different optimizer sequences')
    for f, g in zip(first, second):
        for key in ('walked', 'veto', 'tests'):
            f[key] = g[key]
    return first


def selection(options, calibration, high, functions):
    addresses = {value for f in functions for kind, _, value, _ in f['buckets'] if kind != 7}
    ids = set(calibration['ids'])
    if options.select:
        check(addresses and addresses <= ids, 'Address set includes fixed or unknown IDs')
        chosen = addresses if options.select == 'addresses' else ids-addresses
        return plan(calibration, high, options.offset, chosen)
    if options.remap:
        pairs = []
        for expression in options.remap:
            left, right = expression.split('=')
            pairs.append((int(left, 0), int(right, 0)))
        return explicit(calibration, high, pairs)
    if options.only:
        return plan(calibration, high, options.offset, options.only)
    return None


def sweep(unit, options, report, result, text, rows, capture, streams):
    """Reuse the original capture at each offset. Every emitted variant needs its own ordinary witness."""
    import psutil
    from vc6_variants import inventory as bodies, classify

    start = time.monotonic()
    process = psutil.Process()
    folder = child(unit.root, 'sweep')
    folder.mkdir(exist_ok=True)
    records = []
    data = result['sweep'] = dict(samples=options.samples, cases=records, limits=dict(seconds=300, disk_mib=256, driver_mib=512))
    publish(report, result)
    for k in range(options.samples):
        case = child(folder, str(k))
        case.mkdir(exist_ok=True)
        data['current'] = k
        source_case(unit, text, 0, options.at)
        translation = plan(result['calibration'], result['high'], k) if k else None
        replay(unit, case, capture, streams, rows, translation)
        output = child(case, 'trace.obj')
        expected = control(output)
        source_case(unit, text, k, options.at)
        entry = invoke(unit, child(case, 'ordinary'))
        check(expected == control(case/'ordinary/unit.obj'), f'Whole-unit mismatch at offset {k}')
        functions, storage = bodies(output, expected[2])
        records.append(dict(state=k, normalized=expected[0], noncode=storage, functions=functions, ordinary=entry['object'],
                            replay=sha(output), source=sha(unit.root/'probe.cpp')))
        data.update(seconds=round(time.monotonic()-start, 3), driver_peak=process.memory_info().peak_wset,
                    disk=sum(f.stat().st_size for f in folder.rglob('*') if f.is_file()))
        check(data['seconds'] <= 300 and data['driver_peak'] <= 512*2**20 and data['disk'] <= 256*2**20, 'Sweep budget exhausted')
        publish(report, result)
    data['groups'] = classify(records)
    data['unit_groups'] = {}
    for case in records:
        data['unit_groups'].setdefault(case['normalized'], []).append(case['state'])
    print('Ordinary-verified unit variants', len(data['unit_groups']), 'over', options.samples, 'offsets')


class Refused(ValueError):
    """A calibration that ended with a recorded reason."""


def experiment(options, root):
    start = time.monotonic()
    report = child(root, 'handles.json')
    report.unlink(missing_ok=True)
    result = dict(schema='vc6-handles.v1', complete=False, offset=options.offset, line=options.at,
                  probe=str(options.probe.resolve()) if options.probe else None, reason='Still running, or stopped from outside before it finished')
    publish(report, result)
    try:
        text = options.probe.read_bytes() if options.probe else None
        check(text is None or 0 < len(text) <= 65536, 'Expected a small standalone probe')
        unit = Unit(options.game, options.module, None, root)
        calibration_delta = 13 if options.offset != 13 else 7
        rows, high, baseline, streams = natural(unit, 'base', text, 0, options.at)
        capture = child(root, 'base/capture')
        repeat = invoke(unit, child(root, 'repeat'), capture=True)
        same_capture(capture, root/'repeat')
        result.update(original=baseline[0], high=high, repeated_streams=repeat['streams'])
        replay(unit, child(root, 'inert'), capture, streams, rows)
        check(control(root/'inert/trace.obj') == baseline, 'Inert replay differs')
        trial, new_high, _, _ = natural(unit, 'calibration', text, calibration_delta, options.at)
        check(new_high == high+calibration_delta, 'Insertion did not advance GL by the predicted amount')
        try:
            calibration = result['calibration'] = calibrate(rows, trial, high, calibration_delta)
        except ValueError as exc:
            # The short reason stays as it is: ws sensitivity reproduces it from the saved logs.
            result.update(reason=str(exc), divergence=divergence(rows, trial, calibration_delta))
            result['explanation'] = explain(str(exc), result['divergence'])
            raise Refused(result['explanation']) from exc
        shift = result['translation'] = plan(calibration, high, options.offset)
        source_case(unit, text, 0, options.at)
        activity = options.allocator or options.select or options.only or options.remap
        if activity:
            result['allocator_before'] = allocator(unit, root/'base', baseline)
        publish(report, result)
        moved = replay(unit, child(root, 'shift'), capture, streams, rows, shift)
        after = control(root/'shift/trace.obj')
        result.update(translated=after[0], changes=moved.changes, differs=baseline != after)
        witness, limit, expected, _ = natural(unit, 'witness', text, options.offset, options.at)
        check(limit == shift['high'], 'Wrong predicted high-water mark')
        check(translated(rows, shift) == witness, 'Translated events differ from the ordinary witness')
        check(after == expected, 'Shift failed whole-unit comparison')
        result['ordinary_verified'] = True
        if activity:
            result['allocator_after'] = allocator(unit, root/'witness', expected)
            subset = selection(options, calibration, high, result['allocator_before'])
            if subset:
                source_case(unit, text, 0, options.at)
                result['forced'] = dict(translation=subset)
                publish(report, result)
                capacity = dict(sites=[], ids={}, high=subset['high'])
                replay(unit, child(root, 'capacity'), capture, streams, rows, capacity)
                check(control(root/'capacity/trace.obj') == baseline, 'Changing table capacity alone affected code or data')
                result['forced']['capacity_control'] = baseline[0]
                for name in ('selective', 'confirm'):
                    replay(unit, child(root, name), capture, streams, rows, subset)
                forced = control(root/'selective/trace.obj')
                check(forced == control(root/'confirm/trace.obj'), 'Forced replay changed between repeats')
                result['forced'].update(normalized=forced[0], equals_base=forced == baseline, equals_witness=forced == expected)
                print('Forced result equals baseline', forced == baseline, 'equals witness', forced == expected)
        if options.samples:
            sweep(unit, options, report, result, text, rows, capture, streams)
        source_case(unit, text, 0, options.at)
        invoke(unit, child(root, 'closing'))
        check(control(root/'closing/unit.obj') == baseline, 'Baseline drift')
        if text is not None:
            check(options.probe.read_bytes() == text, 'Input probe changed')
        unit.verify()
        result['complete'] = True
        del result['reason']
        print('Verified ordinary witness. Whole unit differs from baseline', baseline != expected, report)
    except Refused:
        raise
    except BaseException as exc:
        result.update(reason=str(exc) or type(exc).__name__)
        raise
    finally:
        result['seconds'] = round(time.monotonic()-start, 3)
        publish(report, result)


def main(argv):
    parser = argparse.ArgumentParser(prog='ws handles', description=__doc__)
    parser.add_argument('game')
    parser.add_argument('module', help='C++ unit or profile for a standalone probe')
    parser.add_argument('--worker', required=True)
    parser.add_argument('--probe', type=Path, help='standalone source copied into the worker')
    parser.add_argument('--at', type=int, default=1, help='insert before this probe source line (one-based)')
    parser.add_argument('--offset', type=int, default=33, help='shift the measured suffix by 1 through 63')
    parser.add_argument('--samples', type=int, help='also validate a standalone sweep over 0 through N-1, N from 2 through 64')
    parser.add_argument('--allocator', action='store_true', help='trace address buckets, record reuse and allocator walks')
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--select', choices=['addresses', 'complement'], help='additional forced replay over a measured subset')
    group.add_argument('--only', type=lambda x: int(x, 0), action='append', help='additional forced replay for these observed numeric handles')
    group.add_argument('--remap', action='append', metavar='OLD=NEW', help='force a permutation or move to fresh IDs above GL high water')
    options = parser.parse_args(argv)
    try:
        check(1 <= options.offset <= 63, 'Use an offset from 1 through 63')
        check(options.samples is None or (options.probe and 2 <= options.samples <= 64), 'Sweeps need a probe and 2 through 64 samples')
        with worker(options, 'handles') as root:
            experiment(options, root)
    except (ValueError, KeyError, OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
        parser.error(str(exc))
