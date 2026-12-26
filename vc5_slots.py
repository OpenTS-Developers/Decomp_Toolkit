"""Observe and replay how the pinned VC5 C2 assigns optimized locals to stack slots, and locate them in retail.

The reference counts, list order, packing and density sort are the VC6 rules in vc6_slots. The hooks, the flags which disable
parameter homes and the build are different: CL runs C2 as its own process, so the trace replays the captured IL.
"""
import argparse
import os
from pathlib import Path
import re
import shlex
import struct
import time

import vc5_site
import vc6_slots as slots
import ws
import ws_paths
import ws_toolchain
from vc5il.replay import flags_of
from vc6_inline import compile_unit, debug_compile
from vc6_lab import check, child, control, publish, sha
from vc6_pairs import private

GAME = 'dune2000'
PIN = '6d1406af5f62647347cfa7175cd7e108b838d6841a546396f29252198a14d73d'
WRAPPER = ws_paths.LOCAL/'scratch/vc5il/c2wrap.exe'
ALIGNED_ROWS = 50


class SlotTrace(slots.SlotTrace):
    """The same packer in C2.EXE, which always loads at its preferred base. Addresses are virtual addresses."""
    image = 0
    count, add, placed, end = 0x42be18, 0x42f215, 0x436b64, 0x42bc92
    signatures = {count: '83ec088b4108', add: '51555657', placed: '33f63bde', end: 'a110b34900'}
    callers = {0x42be67: 'src', 0x42beb9: 'dst', 0x46c365: 'src call', 0x46c3cb: 'dst call'}
    incoming, head, slot_count, table, conflicts = 0x49b308, 0x49b30c, 0x49b310, 0x49b314, 0x49b2f4
    context_at, fpo_at = 0x1c, 0x20
    aligned = 0x300040


def observe(source, command, folder, expected, select=None):
    """Capture the IL of the ordinary command, then trace C2 on that IL. Both objects must equal the ordinary one."""
    backend = ws_toolchain.module(GAME).tool_path('c2')
    check(sha(backend) == PIN, 'Unsupported C2.EXE')
    check(WRAPPER.is_file(), 'Build the capture front first: python -I toolkit/vc5il/mkwrap.py')
    folder.mkdir()
    temp = ws_paths.worker_temp('sl%d' % os.getpid())
    temp.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, TEMP=str(temp), TMP=str(temp), C2WRAP_DIR=str(folder), C2WRAP_REAL=str(backend))
    args = shlex.split(re.sub(r' /F[od]"[^"]*"(\.pdb)?', '', command), posix=False)[1:]
    args += ['/Fo'+str(folder/'capture.obj'), '/Fd'+str(folder/'capture.pdb'), '/B2'+str(WRAPPER)]
    try:
        compile_unit(GAME, source, env, args, folder/'capture.log')
        check(control(folder/'capture.obj') == expected, 'Captured object differs from the ordinary build')
        flags = flags_of(folder)
        prefix, = re.findall(r'-il (\S+)', flags)
        flags = flags.replace(prefix, str(folder/Path(prefix).name))
        flags = re.sub(r'-Fo\S+', lambda _: '-Fo'+str(folder/'unit.obj'), flags)
        reader = SlotTrace(select)
        debug_compile(reader, GAME, folder, dict(env, MSC_CMD_FLAGS=flags), [], folder/'trace.log', tool='c2')
    finally:
        ws_paths.reset(temp).rmdir()
    current = reader.current
    check(current is None or current['slots'] is None, 'Truncated frame observation')
    check(control(folder/'unit.obj') == expected, 'Observed object differs from the ordinary build')
    return [slots.renumber(f) for f in reader.functions], reader.unpacked+([current['name']] if current else []), reader.total


def replay(record):
    """The VC6 replay, and the direction in which C2 gives the final slots their offsets."""
    result = slots.replay(record)
    at = [[record['symbols'][str(m)]['offset'] for m in s['members']] for s in result['slots'][result['first']:]]
    check(all(max(a) < min(b) if record['fpo'] else min(a) > max(b) for a, b in zip(at, at[1:])), 'Slot offsets do not follow the slot order')
    return result


def defined(data):
    """{linkage name: source line of its .bf record, or None} for every function which the object defines."""
    table, count = struct.unpack_from('<II', data, 8)
    strings = table+18*count
    links, starts, i = {}, {}, 0
    while i < count:
        raw, _, section, kind, _, aux = struct.unpack_from('<8sIhHBB', data, table+18*i)
        if raw[:4] == bytes(4):
            start = strings+struct.unpack_from('<I', raw, 4)[0]
            raw = data[start:data.index(b'\0', start)]
        name = raw.rstrip(b'\0').decode('latin1')
        if section > 0 and kind == 32:
            links[name] = struct.unpack_from('<I', data, table+18*i+18)[0] if aux else None
        elif name == '.bf':
            starts[i] = struct.unpack_from('<H', data, table+18*i+22)[0]
        i += 1+aux
    return {name: starts.get(link) for name, link in links.items()}


def refused(record, rows, line):
    """Why the listing cannot locate locals, or None. Rows must correspond apart from stack displacements and registers."""
    if any(len({record['symbols'][str(m)]['offset'] for m in s['members']}) > 1 for s in record['slots'][record['first']:]):
        return 'Locals of different sizes share a slot at different offsets'
    if next((r['base_source_line'] for r in rows if r.get('base_source_line')), None) != line:
        return 'The listing does not start at the first line of the function'
    same = sum(bool(r.get('target') and r.get('base')) and len({slots.instruction(r[k].partition(': ')[2]) for k in ('target', 'base')}) == 1
               for r in rows)
    if 100*same < ALIGNED_ROWS*len(rows):
        return 'Only %d of %d rows correspond' % (same, len(rows))
    return None


def compare(record, rows):
    """Retail positions. A frame with EBP allocates its slots downwards, so the order of its offsets is reversed."""
    seen = []
    where = slots.compare(record, slots.retail_offsets(record, rows, seen))
    first = next(r['base_source_line'] for r in rows if r.get('base_source_line'))
    for x in where['locals']:
        x['lines'] = {at: sorted({first+line-1 for s, o, line in seen if (s, o) == (x['local'], at)}) for at, _ in x['retail']}
    if not record['fpo']:
        for key in ('wanted', 'tentative'):
            where[key] = [(b, a) for a, b in where[key]]
    return where


def retail_rows(root, spec, module, obj, function):
    """The unit scores and the instruction rows of one function against the retail image."""
    image = ws.image_path(spec)
    pin, = [b['sha256'] for b in spec['binaries'] if b['name'] == spec['image']]
    check(sha(image) == pin, 'Wrong retail image')
    project = ws.project_copy(spec, child(root, 'compare-project'))
    scores, snap, unit, coverage, (_, _, _, cmd) = vc5_site.compare_unit(root, spec, project, module, obj, image, pin)
    row = vc5_site.select_row(scores['symbols'], function)
    check(row.get('target_va'), 'The function has no retail counterpart')
    vc5_site.confirm(row, module, unit)
    return row, vc5_site.listing(root, 'listing', project, cmd, row, snap, obj, coverage, scores)[0]['rows']


def measure(opts, root):
    spec = ws_paths.game(GAME)
    module = ws_paths.project_module(opts.module, GAME)
    check(module and module['name'] == opts.module, 'Expected one exact module name')
    start = time.monotonic()
    source = opts.source.resolve() if opts.source else ws_paths.source(GAME)
    obj, build = vc5_site.build(root, opts, dict(spec, source=source), module)
    lines = defined(obj.read_bytes())
    check(not opts.function or opts.function in lines, 'The unit does not define this exact linkage name')
    functions, unpacked, events = observe(source, build['command'], child(root, 'slots'), control(obj), opts.function)
    check(vc5_site.hashes(build['inputs']) == build['inputs'] and sha(obj) == build['object'], 'Compiler inputs changed')
    seen = {f['name'] for f in functions}.union(unpacked)
    absent = [] if opts.function else sorted(set(lines)-seen)
    for f in functions:
        try:
            f['replay'] = replay(f)
        except ValueError as error:
            f['issue'] = str(error)
    wrong = {f['name']: f['issue'] for f in functions if 'issue' in f}
    result = dict(schema='vc5-slots.v1', module=opts.module, source=str(source), build=build, pin=PIN, events=events, functions=functions,
                  replayed=len(functions)-len(wrong), failed=wrong, unpacked=unpacked,
                  refused=dict.fromkeys(absent, 'C2 counted no references for it. Naked and unoptimized functions skip the frame pass'),
                  implementation=sha(Path(__file__)))
    if opts.function and functions and not wrong:
        record, = functions
        print('\n'.join(slots.describe(record, record['replay'])))
        print('Raw bytes', record['replay']['raw'], 'sorted by density' if record['replay']['sorted'] else 'in packing order')
        try:
            row, rows = retail_rows(root, spec, module, obj, opts.function)
            result['strict_percent'] = row['strict_percent']
            print('Strict score %.3f%%' % row['strict_percent'])
            issue = refused(record, rows, lines[opts.function])
        except ValueError as error:
            issue = str(error)
        result['retail_refused'] = issue
        if issue:
            print('Retail positions refused:', issue)
        else:
            print('Retail positions are inferred from corresponding instructions')
            result.update(slots.report_retail(record, rows, compare(record, rows)))
            for x in result['retail']['locals']:
                if not x['certain']:
                    print('  By source line:', x['name'], ', '.join('%d at %s' % (at, ' '.join(map(str, lines))) for at, lines in x['lines'].items()))
    result['seconds'] = round(time.monotonic()-start, 1)
    return result


def main(argv):
    parser = argparse.ArgumentParser(prog='ws slots', description=__doc__.splitlines()[0])
    parser.add_argument('game')
    parser.add_argument('module')
    parser.add_argument('function', nargs='?', help='exact native linkage: also locate its locals in retail. Omit to replay the unit')
    parser.add_argument('--worker', required=True)
    parser.add_argument('--source', type=Path, help='another checkout of the game repository, such as a private copy')
    opts = parser.parse_args(argv)
    try:
        root = private(ws_paths.LOCAL/'workers', ws_paths.worker_root(opts.worker, GAME))
        check(not root.exists(), 'Choose a fresh worker')
        root.mkdir(parents=True)
        result = measure(opts, root)
        report = root/'slots.json'
        publish(report, result)
        print('Replayed', result['replayed'], 'of', len(result['functions']), 'functions.', len(result['unpacked']), 'have no packed local.', report)
        for title in ('failed', 'refused'):
            for name, issue in list(result[title].items())[:10]:
                print('  ', title, name, issue)
        return 1 if result['failed'] else 0
    except (ValueError, KeyError, TypeError, OSError, IndexError, RuntimeError, struct.error) as error:
        parser.error(str(error))
