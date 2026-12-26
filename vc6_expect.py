"""Evaluate declarative VC6 probe expectations against observed facts. No evaluation of user code."""
from vc6_lab import check


def evaluate(spec, facts):
    """Missing channels are unavailable evidence, never a successful negative expectation."""
    check(set(spec) == {'schema', 'checks'} and spec['schema'] == 'vc6-expect.v1', 'Unsupported expectation format')
    check(isinstance(spec['checks'], list) and spec['checks'], 'Expected at least one check')
    results = []
    for item in spec['checks']:
        subject, kind = item['subject'], item['kind']
        check(isinstance(subject, str) and subject and isinstance(kind, str), 'Expected a subject and kind')
        values = facts.get(subject, {})
        for key in ('key', 'other', 'reason'):
            if key in item:
                check(isinstance(item[key], str) and item[key].strip(), f'Missing {key}')
        if kind in ('same', 'different'):
            check(set(item) == {'subject', 'kind', 'other'}, 'Invalid comparison')
            actual = [values.get('body'), facts.get(item['other'], {}).get('body')]
            check(all(isinstance(x, str) and x for x in actual), 'Missing body identity')
            passed = (actual[0] == actual[1]) == (kind == 'same')
        elif kind in ('operation', 'cost'):
            check(set(item) == {'subject', 'kind', 'key', 'count'} and type(item['count']) is int
                  and item['count'] >= 0, 'Invalid count')
            channel = 'operations' if kind == 'operation' else 'costs'
            check(values.get(channel+'_complete') is True, f'Incomplete {channel}')
            if kind == 'operation':
                operations = values['operations']
                check(isinstance(operations, list) and all(isinstance(s, str) for s in operations), 'Invalid operation list')
                actual = operations.count(item['key'])
            else:
                actual = values['costs'].get(item['key'])
                check(type(actual) is int and actual >= 0, 'Missing statement cost')
            passed = actual == item['count']
        elif kind == 'abstain':
            check(set(item) == {'subject', 'kind', 'reason'} and item['reason'], 'Expected a reason')
            actual = values.get('abstention')
            passed = actual == item['reason']
        else:
            raise ValueError(f'Unsupported expectation {kind}')
        results.append(dict(expectation=item, actual=actual, passed=passed))
    return dict(schema='vc6-checks.v1', passed=all(r['passed'] for r in results), results=results)
