"""Bounded sensitivity analysis of a validated inliner trace. No compiler intervention."""
from collections import defaultdict

from vc6_lab import check


def simulate(trace, name, cost):
    """Reuse the observed candidate tree. Stop where acceptance would reveal an unseen subtree."""
    from vc6_inline import gate

    children = defaultdict(list)
    for i, site in enumerate(trace['sites']):
        children[site['parent']].append(i)
    predicted = {}
    changed = []
    running = trace['cost']
    unknown = None

    def visit(parent, budget):
        nonlocal running, unknown
        for i in children[parent]:
            site = trace['sites'][i]
            value = cost if site['name'] == name else site['cost']
            if site['flags'] & 0x2000 or not site['option23'] or site['decision'] == 'unresolved' or value < 0:
                unknown = i
                break
            decision = gate(dict(site, cost=value, budget=budget, running=running)) or 'expanded'
            predicted[i] = decision
            if decision != site['decision']:
                changed.append(i)
            if decision == 'expanded':
                running += value
                if value > 40:
                    budget -= value
                if site['decision'] != 'expanded':
                    predicted[i] = 'gates allow, outcome unknown'
                    unknown = i
                    break
                if children[i]:
                    share = int(budget / site['remaining'])
                    spent = share - visit(i, share)
                    if unknown is not None:
                        break
                    budget -= spent
                    running += spent
        return budget

    initial = max(1000, min(35000, 2 * running))
    remaining = visit(None, initial)
    return dict(predicted=predicted, changed=changed, unknown=unknown,
                finish=None if unknown is not None else [initial-remaining, running])


def windows(trace, query, maximum):
    """Partition a bounded integer range by observed-site decisions, including skipped and unsupported paths."""
    check(query and 1 <= maximum <= 4096, 'Provide a helper and a cost limit from 1 through 4096')
    hits = {s['name'] for s in trace['sites'] if query in s['name']}
    check(query in hits or len(hits) == 1, f'{len(hits)} matching helpers, use unique linkage')
    name = query if query in hits else hits.pop()
    indices = [i for i, site in enumerate(trace['sites']) if site['name'] == name]
    values = {trace['sites'][i]['cost'] for i in indices}
    check(len(values) == 1, 'Multiple observed costs for this linkage')
    actual = values.pop()
    control = simulate(trace, name, actual)
    check(control['finish'] == trace['finish'] and not control['changed'] and len(control['predicted']) == len(trace['sites']),
          'Unsupported observed gates or failed reproduction')
    intervals = []
    for value in range(1, maximum+1):
        outcome = simulate(trace, name, value)
        decisions = outcome['predicted']
        signature = dict(decisions=[decisions.get(i) for i in indices], changed=outcome['changed'],
                         skipped=[i for i in range(len(trace['sites'])) if i not in decisions and
                                  (outcome['unknown'] is None or i < outcome['unknown'])],
                         unexamined_from=outcome['unknown'])
        signature['stop'] = outcome['unknown']
        if intervals and intervals[-1]['outcome'] == signature:
            intervals[-1]['through'] = value
        else:
            intervals.append(dict(first=value, through=value, outcome=signature))
    return dict(helper=name, observed=actual, indices=indices, windows=intervals,
                assumptions='Fixed eligibility, candidate order, argument checks, depth limits and root cost. A new fetch ends the prediction.')
