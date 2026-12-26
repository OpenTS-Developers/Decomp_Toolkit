"""Audit virtual stack locations in checked VC6 compiler artifacts."""
import argparse
import json
from pathlib import Path
import struct
import time

from vc6_codeview import load
from vc6_frame_model import observed_slots, direct_ranges, paired_cleanup, walk as refine
from vc6_flow import adjacent_reorders
from vc6_lab import check, child, publish, sha, worker
from vc6_pairs import private, source_inputs
from vc6_sites import decode, retail_body, code_span, csv_rows
import vc6_diagnose as diag
import ws_paths


def record(game, directory):
    import pefile
    receipt = child(directory, 'evidence.json')
    src = json.loads(receipt.read_bytes())
    unit = src['unit']
    config = ws_paths.game(game)
    check(unit['game'] == game and src['schema'] == 'vc6-diagnosis-v1', 'Wrong game or receipt')
    source_inputs(src)
    snap = diag.snapshot(config, Path(unit['source']))
    check(all(src['snapshot'][k] == v for k, v in snap.items() if k != 'implementation'), 'Stale diagnosis')
    reports = []
    for filename, run in zip(('scores.json', 'detail.json'), src['runs'], strict=True):
        p = child(directory, filename)
        check(run['status'] in (0, 1, 3) and sha(p) == run['report'], 'Missing or stale comparison')
        reports.append(json.loads(p.read_bytes()))
    report, detail = reports
    obj = child(directory, 'ordinary/unit.obj')
    digest = sha(obj)
    coverage = diag.validate_unit(report, ws_paths.project_module(unit['module'], game), snap, digest)
    row = diag.select_row(report['symbols'], detail['target_name'])
    check(row == src['row'] and row['name'] == row['base_name'] and row['pairing_rule'] == 'exact linkage name'
          and row['extent_confirmed'] and not row['mapping_causes'], 'Ambiguous procedure or extent')
    diag.validate_detail(detail, row, digest, snap, coverage)
    proc, rebuilt, refs = load(obj, child(directory, 'ordinary/compiler.pdb'), src['ordinary'], row['name'])
    check(proc['target']['ordinal'] == row['base_symbol_index'] and proc['target']['offset'] == detail['base_section_offset']
          and len(rebuilt) == row['base_bytes'], 'Wrong COFF definition')
    retail, targets, meta = retail_body(config['project'], Path(snap['image']), detail)
    check(not meta['issues'], 'Uncertain retail procedure')
    rows = detail['rows']
    def disassemble(side, blob, start, fields):
        measures = row.get('executable_measures') or {}
        size = code_span(rows, side, len(blob), measures.get(side+'_bytes'))
        subset = [r if r[side+'_offset'] is None or r[side+'_offset'] < size else {side+'_offset': None} for r in rows]
        selected = {k: v for k, v in fields.items() if k < size}
        instructions, issues = decode(blob[:size], start, selected, subset, side)
        check(not issues, 'Unresolved instruction coverage '+str(issues[:3]))
        return instructions
    left = disassemble('target', retail, row['target_va'], targets)
    right = disassemble('base', rebuilt, 0, refs)
    with pefile.PE(snap['image'], fast_load=True) as image:
        image_fields = {int(x['source'], 0) for x in csv_rows(config['project'], 'relocs')}
        cleanup = paired_cleanup(obj.read_bytes(), image, report['symbols'], targets, refs, image_fields)
    def verified_call(mapping, pos, name):
        ins = mapping.get(pos, {})
        transfer = ins.get('transfer', {})
        return (ins.get('op') == 'call' and ins['raw'].startswith('e8') and transfer.get('direct')
                and (transfer.get('target') or {}).get('name') == name)
    cleanup = [x for x in cleanup if verified_call(left, x['target'], x['name']) and verified_call(right, x['base'], x['name'])]
    def walk(mapping, key):
        state = refine(mapping, normal_returns={x[key]: x['popped'] for x in cleanup})
        return dict(stack=state['stack'], unresolved=state['unresolved'], open_ends=state['open_ends'],
                    ranges=direct_ranges(mapping, state))
    base = walk(right, 'base')
    base.update(observed_slots(proc, rebuilt, base.pop('stack')))
    check(sha(obj) == digest and sha(child(directory, 'ordinary/compiler.pdb')) == src['ordinary']['pdb'], 'Changed object or PDB')
    return dict(unit=unit, snapshot=snap, receipt=sha(receipt), ordinary=src['ordinary'], runs=src['runs'], issues=src['issues'],
                va=row['target_va'], procedure=proc, cleanup=cleanup, retail=walk(left, 'target'), rebuilt=base,
                reorders=adjacent_reorders(left, right))

def main(argv):
    from vc6_lab import Unit
    from vc6_probes import examine
    parser = argparse.ArgumentParser(prog='ws frames', description=__doc__)
    parser.add_argument('game')
    parser.add_argument('module')
    parser.add_argument('function', help='exact native linkage')
    parser.add_argument('--worker', required=True)
    choice = parser.add_mutually_exclusive_group(required=True)
    choice.add_argument('--diagnosis', help='existing checked diagnosis worker')
    choice.add_argument('--probe', type=Path)
    parser.add_argument('--z7', action='store_true', help='also test two private /Z7 probe compiles')
    opts = parser.parse_args(argv)
    try:
        private(ws_paths.LOCAL/'workers', ws_paths.LOCAL/'workers'/opts.game/opts.worker/'frames')
        with worker(opts, 'frames') as root:
            report = child(root, 'frames.json')
            attempt = child(root, 'attempt.json')
            check(not report.exists() and not attempt.exists(), 'Choose a fresh frame worker')
            start = time.monotonic()
            publish(attempt, dict(status='started', module=opts.module, function=opts.function))
            try:
                if opts.probe:
                    result = examine(Unit(opts.game, opts.module, None, root), opts)
                else:
                    check(not opts.z7, 'Sidecar experiments require a standalone probe')
                    path = private(ws_paths.LOCAL/'workers', ws_paths.LOCAL/'workers'/opts.game/opts.diagnosis/'diagnose')
                    with worker(argparse.Namespace(game=opts.game, worker=opts.diagnosis), 'diagnose') as source:
                        check(path == source, 'Unexpected source root')
                        result = record(opts.game, source)
                        check(opts.module.removeprefix('code/') == result['unit']['module']
                              and opts.function == result['procedure']['name'], 'Different diagnosis subject')
                result.update(schema='vc6-frames.v1', seconds=round(time.monotonic()-start, 3),
                              implementation={n: sha(Path(__file__).with_name(n)) for n in ('vc6_frames.py', 'vc6_frame_model.py',
                                              'vc6_codeview.py', 'vc6_probes.py', 'vc6_flow.py', 'vc6_sites.py')},
                              scope='Direct accesses under normal ABI returns. Coordinates alone do not identify source lifetimes.')
                publish(report, result)
            except BaseException as exc:
                publish(attempt, dict(status='failed', reason=str(exc), seconds=round(time.monotonic()-start, 3)))
                raise
            proc = result['procedure']
            print(proc['name'], len(proc['variables']), 'variable records, overlapping origins', proc['collisions'])
            print('Virtual frame base', result['rebuilt']['virtual_base'], 'checked call pairs', len(result.get('cleanup', [])))
            print('Rebuilt hints only.', report)
    except (ValueError, KeyError, TypeError, OSError, IndexError, struct.error) as error:
        parser.error(str(error))
