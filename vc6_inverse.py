"""Occurrence-specific counterfactuals for verified, ordered VC6 candidate trees."""
from collections import defaultdict
from copy import deepcopy
from itertools import product
from math import prod

from vc6_inline import gate, analyze
from vc6_lab import check


def status(decision):
    if decision == 'expanded':
        return 'expand'
    if decision in ('depth', 'budget', 'running size', 'argument count'):
        return 'retain'
    return 'unknown'


class Tree:
    def __init__(self, trace):
        self.trace = trace
        self.sites = trace['sites']
        self.root = trace['root']
        check(self.sites and 0 <= trace['cost'] <= 32767, 'Expected a non-empty supported trace')
        sites = deepcopy(self.sites)
        analyze(sites, trace['cost'], trace['terminals'], trace['finish'])
        check(sites == self.sites, 'Inconsistent recorded decisions or ancestry')
        self.groups = defaultdict(list)
        self.names = defaultdict(list)
        self.paths = []
        costs = {}
        handles, names = {}, {}
        for i, site in enumerate(sites):
            parent = site['parent']
            name, cost = site['name'], site['cost']
            handle = site['handle']
            check(type(handle) is int and handle > 0 and handle != trace['root_handle']
                  and handles.setdefault(name, handle) == handle and names.setdefault(handle, name) == name,
                  'Ambiguous compiler identity')
            check(name and name != self.root and 0 <= cost <= 32767 and costs.setdefault(name, cost) == cost,
                  'Unnamed, recursive root or inconsistent cost')
            check(not (site['flags'] & 0x2000) and site['option23'] and status(site['decision']) != 'unknown',
                  'Unsupported gate or unresolved outcome')
            self.groups[parent].append(i)
            self.names[name].append(i)
            path = [] if parent is None else self.paths[parent]
            self.paths.append(path + [[name, site['occurrence']]])
        control = self.replay([])
        check(control['finish'] == trace['finish'] and not control['changed'] and all(
            (v['remaining'], v['budget'], v['running']) == (s['remaining'], s['budget'], s['running'])
            for v, s in zip(control['visits'], sites, strict=True)), 'Failed independent arithmetic control')

    def validate_axis(self, axis):
        """One shared definition applies at every observed expansion. Positions are zero based, before the named slot."""
        kind = axis['kind']
        keys = {'kind', 'name', 'values'}
        name, values = axis['name'], axis['values']
        check(isinstance(values, list) and 1 <= len(values) <= 4096 and all(type(v) is int for v in values)
              and len(set(values)) == len(values), 'Expected distinct bounded integer axis values')
        if kind in ('root', 'root_delta', 'cost', 'hidden'):
            check((name == self.root if kind.startswith('root') else name in self.names), 'No such definition')
            base = self.trace['cost'] if kind == 'root_delta' else 0
            check(values == [1] if kind == 'hidden' else min(values)+base > 0 and max(values)+base <= 32767, 'Invalid cost or visibility change')
            signature = name
        else:
            check(kind in ('remove', 'insert', 'wrap'), 'Unknown edit kind')
            owners = [None] if name == self.root else [i for i in self.names.get(name, ()) if self.sites[i]['decision'] == 'expanded']
            shapes = {tuple(self.sites[j]['name'] for j in self.groups[i]) for i in owners}
            check(len(shapes) == 1, 'Unseen owner or conflicting expansion lists')
            shape, = shapes
            check(0 <= min(values) and max(values) < len(shape)+int(kind == 'insert'), 'Position outside candidate list')
            signature = shape
            if kind in ('insert', 'wrap'):
                keys.add('leaf')
                leaf = axis['leaf']
                check(kind != 'wrap' or all(shape[i] != leaf for i in values), 'Recursive wrapper')
                examples = self.names.get(leaf, [])
                check(examples and leaf != name and all(
                    self.sites[i]['decision'] == 'expanded' and not self.groups[i] and self.sites[i]['args_ok']
                    and not self.sites[i]['context_path'] for i in examples), 'Expected a measured simple expanded leaf')
                check(len({self.sites[i]['limit'] for i in examples}) == 1, 'Conflicting leaf depth limits')
        check(set(axis) == keys, 'Unexpected axis fields')
        return signature

    def replay(self, edits):
        # Edits operate on original indices. Removed calls have no transfer claim. Hidden definitions retain a call.
        sites = self.sites
        costs = {e['name']: e['value'] for e in edits if e['kind'] in ('root', 'cost')}
        hidden = {e['name'] for e in edits if e['kind'] == 'hidden'}
        shape = {e['name']: e for e in edits if e['kind'] in ('insert', 'remove', 'wrap')}
        running = costs.get(self.root, self.trace['cost']) + sum(e['value'] for e in edits if e['kind'] == 'root_delta')
        decisions = {}
        visits = []
        stop = None

        def walk(parent, budget, depth):
            nonlocal running, stop
            owner = self.root if parent is None else sites[parent]['name']
            edit = shape.get(owner)
            children = self.groups[parent]
            items = [(i, i, None) for i in children]
            if edit:
                pos = edit['value']
                if edit['kind'] == 'remove':
                    decisions[children[pos]] = 'removed'
                    items.pop(pos)
                else:
                    leaf = self.names[edit['leaf']][0]
                    target = children[pos] if edit['kind'] == 'wrap' else None
                    items[pos:pos+int(target is not None)] = [(None, leaf, target)]
            active = []
            for key, i, target in items:
                if sites[i]['name'] in hidden:
                    if key is not None:
                        decisions[key] = 'hidden'
                else:
                    active.append((key, i, target))
            occurrences = defaultdict(int)
            for ordinal, (key, i, target) in enumerate(active):
                original = sites[i]
                name = original['name']
                occurrences[name] += 1
                cost = costs.get(name, original['cost'])
                remaining = len(active)-ordinal
                current = dict(cost=cost, budget=budget, running=running, depth=depth, remaining=remaining)
                reason = gate(dict(original, **current))
                decision = reason or 'expanded'
                if target is not None:
                    # An inserted wrapper can have the estimated cost of a measured leaf. Its children are unobserved.
                    if reason:
                        decisions[target] = 'skipped'
                    else:
                        decision = 'unknown'
                        stop = target
                elif not reason and original['decision'] != 'expanded':
                    decision = 'unknown'
                    stop = i
                visit = dict(index=key, template=i, name=name, decision=decision, parent=parent, ordinal=ordinal,
                             occurrence=occurrences[name], limit=original['limit'], slack=budget-cost if cost > 40 else None,
                             direct=0, children=0, **current)
                if key is None:
                    visit['edit'] = dict(kind=edit['kind'], owner=owner, slot=edit['value'], leaf=name)
                visits.append(visit)
                if key is not None:
                    decisions[key] = decision
                if stop is not None:
                    visit.update(direct=None, children=None)
                    break
                if reason:
                    continue
                running += cost
                if cost > 40:
                    visit['direct'] = cost
                    budget -= cost
                if key is not None and (self.groups[i] or name in shape):
                    share = int(budget/remaining)
                    visit['child_budget'] = share
                    unused = walk(i, share, depth+1)
                    if stop is not None:
                        visit['children'] = None
                        break
                    spent = share-unused
                    visit['children'] = spent
                    budget -= spent
                    running += spent
            return budget

        initial = max(1000, min(35000, 2*running))
        unused = walk(None, initial, 1)
        for i, site in enumerate(sites):
            if i in decisions:
                continue
            parent = site['parent']
            decisions[i] = ('skipped' if parent is not None and decisions[parent] not in ('expanded', 'unknown')
                            else 'unknown')
        changed = [i for i, s in enumerate(sites) if decisions[i] != 'unknown' and decisions[i] != s['decision']]
        return dict(decisions=decisions, changed=changed, visits=visits, stop=stop,
                    finish=None if stop is not None else [initial-unused, running])

def check_targets(tree, targets):
    check(isinstance(targets, list) and targets, 'Provide explicit occurrences')
    wanted = {}
    for item in targets:
        check('index' in item, 'Use --predict to query an inserted occurrence')
        i = item['index']
        check(set(item) == {'index', 'path', 'expect'} and type(i) is int and 0 <= i < len(tree.paths)
              and i not in wanted and isinstance(item['path'], list)
              and all(type(p) is list and len(p) == 2 and type(p[1]) is int for p in item['path'])
              and item['path'] == tree.paths[i], 'Contradictory candidate occurrence or ancestry')
        check(item['expect'] in ('expand', 'retain', 'skipped', 'removed', 'hidden'), 'Unsupported target')
        wanted[i] = item['expect']
    return wanted


def project(result, wanted):
    mismatches = []
    unresolved = []
    for i, intent in wanted.items():
        state = result['decisions'][i]
        actual = state if state in ('skipped', 'removed', 'hidden') else status(state)
        if actual == 'unknown':
            unresolved.append(i)
        elif intent != actual:
            mismatches.append(i)
    return dict(conflicts=mismatches, first_conflict=min(mismatches, default=None), unresolved=unresolved, changed=result['changed'], stop=result['stop'])


def validate_grid(inputs, axes):
    """Validate all axes together before projecting a single outcome."""
    check(1 <= len(inputs) <= 8 and 1 <= len(axes) <= 2, 'Expected one or two axes and one to eight traces')
    for axis in axes:
        shapes = [tree.validate_axis(axis) for tree, _ in inputs]
        check(all(s == shapes[0] for s in shapes), 'Incompatible sibling lists across traces')
    if len(axes) == 2:
        kinds = {a['kind'] for a in axes}
        root_changes = sum(a['kind'] in ('root', 'root_delta') for a in axes)
        if kinds == {'cost', 'insert'}:
            insertion = next(a for a in axes if a['kind'] == 'insert')
            check(axes[0]['name'] == axes[1]['name'] and len(insertion['values']) == 1,
                  'Joint insertion requires one slot and a cost on its own wrapper')
            templates = set()
            owners = set()
            for tree, _ in inputs:
                wrapper, leaf = insertion['name'], insertion['leaf']
                for i in tree.names[wrapper]:
                    site = tree.sites[i]
                    owners.add((site['cost'], site['flags'], site['limit'], site['args_ok'], site['context_path']))
                    check(all(n not in (wrapper, leaf) for n, _ in tree.paths[i][:-1]), 'Recursive insertion path')
                    if site['decision'] != 'expanded':
                        continue
                    check(not site['context_path'] and site['args_ok'], 'Ambiguous insertion context')
                    check(any(tree.sites[j]['name'] == leaf for j in tree.groups[i]), 'Expected a repeated direct leaf')
                for i in tree.names[leaf]:
                    row = tree.sites[i]
                    templates.add((row['limit'], row['flags'], row['option23'], row['cost']))
            check(len(owners) == 1, 'Inconsistent wrapper gates or cost')
            check(len(templates) == 1, 'Inconsistent inserted leaf gates or cost')
        else:
            check(root_changes == 1 or (kinds == {'cost'} and axes[0]['name'] != axes[1]['name']),
                  'Expected distinct costs, a root with another change, or a wrapper cost and leaf insertion')
    grid = prod(len(a['values']) for a in axes)
    check(grid <= 4096, 'Requested grid exceeds 4096')
    return grid


def search(inputs, axes, *, limit=250000):
    """Exhaust an explicit finite grid. A measured contradiction before an unknown suffix still rules out a fit."""
    grid = validate_grid(inputs, axes)
    targets = [check_targets(tree, wanted) for tree, wanted in inputs]
    evaluations = 0
    intervals = []
    examples = {}
    counts = dict(fit=0, conflict=0, unknown=0)
    for values in product(*(a['values'] for a in axes)):
        edits = [dict(kind=a['kind'], name=a['name'], value=v, **({'leaf': a['leaf']} if 'leaf' in a else {})) for a, v in zip(axes, values)]
        full = [tree.replay(edits) for tree, _ in inputs]
        evaluations += sum(max(len(x['visits']), len(x['decisions'])) for x in full)
        check(evaluations <= limit, 'Visit budget exceeded, reduce the explicit domain')
        outcomes = [project(x, wanted) for x, wanted in zip(full, targets)]
        conflict = any(x['conflicts'] for x in outcomes)
        partial = any(x['stop'] is not None or x['unresolved'] for x in outcomes)
        rating = 'conflict' if conflict else 'unknown' if partial else 'fit'
        counts[rating] += 1
        if rating not in examples:
            examples[rating] = dict(values=values, results=full)
        signature = dict(outcomes=outcomes, rating=rating, prefix=list(values[:-1]))
        if intervals and intervals[-1]['signature'] == signature and intervals[-1]['last']+1 == values[-1]:
            intervals[-1]['last'] += 1
        else:
            intervals.append(dict(signature=signature, first=values[-1], last=values[-1]))
    verdict = 'fits' if counts['fit'] else 'incomplete' if counts['unknown'] else 'bounded no-fit'
    return dict(verdict=verdict, counts=counts, visits=evaluations, grid=grid, intervals=intervals, examples=examples,
                scope='Specified occurrences only. Fixed eligibility except for explicit changes. Assumes measured leaf and gate behavior persists.')
