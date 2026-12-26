"""Keep compiler visits, rebuilt transfers and retail transfers separate until a path is verified."""
from collections import defaultdict
import json
from pathlib import Path

from vc6_diagnose import snapshot, validate_unit, validate_detail, select_row
from vc6_lab import check, child, control, sha
from vc6_pairs import private
from vc6_sites import inspect_site
import ws_paths


def summarize(trace, pairs):
    groups = defaultdict(lambda: dict(visits=[], retail=[], rebuilt=[]))
    unresolved = []
    for i, site in enumerate(trace['sites']):
        groups[site['name']]['visits'].append(dict(index=i, parent=site['parent'], occurrence=site['occurrence'],
                                                  decision=site['decision']))
    for pair in pairs:
        for side, label in [('target', 'retail'), ('base', 'rebuilt')]:
            ins = pair[side]
            if not ins or 'transfer' not in ins:
                continue
            t = ins['transfer']
            ref = t['target'] or {}
            item = dict(offset=ins['offset'], block=ins['block'], row=pair['row'], transfer=t, raw=ins['raw'],
                        before=ins['preceding_context'], after=ins['following'])
            if (not t['direct'] or t['kind'] != 'call' or not ref.get('verified') or ref.get('kind') != 'rel32'
                    or ref.get('shared_address') or ref.get('addend') != 0 or not ref.get('name')):
                unresolved.append(dict(side=label, **item))
                continue
            groups[ref['name']][label].append(item)
    for group in groups.values():
        if any(len({x['transfer']['target'].get(key) for x in group[label]}) > 1
               for label, key in [('retail', 'symbol_id'), ('rebuilt', 'symbol_index')]):
            group['review'] = 'conflicting symbol identities'
            continue
        sizes = [len(group[k]) for k in ('visits', 'retail', 'rebuilt')]
        group['review'] = ('repeated occurrences' if max(sizes) > 1 else 'no visit' if not sizes[0] else
                           'no direct evidence' if not sum(sizes[1:]) else 'verify receiver, arguments and path')
    return dict(by_name=dict(groups), unresolved=unresolved,
                scope='Counts only. Check aliases, shared tails, branch order and dead paths. No transfer alone proves an inliner decision.')


def join(case, record, directory):
    game = case['game']
    spec = case['diagnosis']
    name = spec['worker']
    check(set(spec) == {'worker', 'digest'} and name and Path(name).name == name and ':' not in name, 'Invalid diagnosis worker')
    root = private(ws_paths.LOCAL/'workers', ws_paths.LOCAL/'workers'/game/name/'diagnose')
    path = child(root, 'evidence.json')
    check(sha(path) == spec['digest'], 'Stale diagnosis')
    evidence = json.loads(path.read_bytes())
    unit = evidence['unit']
    check(all(unit[k] == record['unit'][k] for k in ('game', 'module', 'module_id', 'source', 'args', 'inputs', 'pins', 'preflight')),
          'Incompatible compiler evidence')
    config = ws_paths.game(game)
    snap = snapshot(config, Path(unit['source']))
    old = evidence['snapshot']
    # The original comparison can predate the current diagnostics. Re-decode both sides below.
    check({k: v for k, v in old.items() if k != 'implementation'} == {k: v for k, v in snap.items() if k != 'implementation'},
          'Stale comparison inputs')
    obj = child(root, 'ordinary/unit.obj')
    digest = sha(obj)
    check(digest == evidence['ordinary']['object'] and sha(child(root, 'ordinary/compiler.pdb')) == evidence['ordinary']['pdb']
          and control(obj) == control(child(directory, 'before/unit.obj')), 'Ordinary inputs differ')
    runs = evidence['runs']
    check(len(runs) == 2 and all(r['status'] in (0, 1, 3) for r in runs), 'Missing comparison or invalid status')
    reports = []
    for r, file in zip(runs, ('scores.json', 'detail.json')):
        source = child(root, file)
        check(sha(source) == r['report'], 'Stale comparison')
        reports.append(json.loads(source.read_bytes()))
    report, detail = reports
    coverage = validate_unit(report, ws_paths.project_module(unit['module'], game), snap, digest)
    row = select_row(report['symbols'], case['root'])
    check(row == evidence['row'] and row['name'] == case['root'] == row['base_name']
          and row['pairing_rule'] == 'exact linkage name' and row['extent_confirmed'],
          'Unconfirmed direct linkage or extent')
    validate_detail(detail, row, digest, snap, coverage)
    check(not any(detail['mask_binding'][side]['masked_bytes'] for side in ('target', 'base')), 'Masked transfer evidence')
    # Preserve all mapping warnings. These are independent raw-field inventories, never a row correspondence.
    site = inspect_site(config['project'], Path(snap['image']), obj, detail, row.get('executable_measures') or {})
    check(not site['issues'], 'Unresolved transfer bindings or boundaries')
    result = summarize(record['inline'], site['transfers'])
    result.update(va=row['target_va'], mapping_causes=row['mapping_causes'], status=[r['status'] for r in runs], issues=evidence['issues'], coverage=coverage,
                  reports=[r['report'] for r in runs], source_implementation=old['implementation'])
    return result
