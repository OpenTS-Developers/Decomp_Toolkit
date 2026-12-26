import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vc6_schedule import Account, Region, priority, replay

WEIGHTS = [-1, 13, -5, -1, -2, 16, 16]
ENTER, LEAVE = 100, 200


def node(index, height, text='', reads=0, pair=0, op=1, cost=1, float=1, unit=0, earliest=0, barrier=0):
    item = dict(id=index, index=index, waiting=0, successors=1, breakable=0, earliest=earliest, height=height, unit=unit, critical=0, rewritten=0,
                reads=reads, stores=0, op=op, float=float, cost=cost, pair=pair, barrier=barrier, line=index, text=text or f'i{index}')
    return dict(item, priority=priority(item, WEIGHTS))


def region(nodes, edges=(), **changes):
    """A region with an entry before every instruction that nothing holds back and an exit after every leaf."""
    edges = [{'from': a, 'to': b, 'kind': kind, 'latency': latency, 'break': broken} for a, b, kind, latency, broken in edges]
    rows = [node(ENTER, 99), *nodes, node(LEAVE, 0, barrier=1)]
    plain = lambda a, b: {'from': a, 'to': b, 'kind': 0x80000, 'latency': 0, 'break': 0}
    edges += [plain(ENTER, n['id']) for n in nodes if not any(e['to'] == n['id'] and not e['break'] for e in edges)]
    edges += [plain(n['id'], LEAVE) for n in nodes if not any(e['from'] == n['id'] for e in edges)]
    for row in rows:
        row['waiting'] = sum(e['to'] == row['id'] for e in edges)
        row['breakable'] = sum(e['to'] == row['id'] and e['break'] > 0 for e in edges)
    machine = dict(units=4, width=2, limits=[1]*4, target=1, model=2)
    return dict(dict(number=0, entry=ENTER, exit=LEAVE, nodes=rows, edges=edges, weights=WEIGHTS, divide=0, machine=machine, previous=[1, 1], picks=[]), **changes)


def picks(data):
    return [(p['id'], p['cycle'], p['slot']) for p in Region(data).run()]


def account(data):
    data['picks'] = Region(data).run()
    return Account(data)


class ScheduleTests(unittest.TestCase):
    def test_height_goes_first(self):
        self.assertEqual(picks(region([node(1, 2), node(2, 5)])), [(2, 0, 0), (1, 0, 1)])

    def test_ties_keep_the_original_order(self):
        self.assertEqual([p[0] for p in picks(region([node(1, 3), node(2, 3), node(3, 3)]))], [1, 2, 3])

    def test_a_memory_read_is_worth_eight_steps(self):
        self.assertEqual([p[0] for p in picks(region([node(1, 9), node(2, 2, reads=1)]))], [2, 1])
        self.assertEqual([p[0] for p in picks(region([node(1, 10), node(2, 2, reads=1)]))], [1, 2])

    def test_a_result_is_awaited(self):
        self.assertEqual(picks(region([node(1, 4), node(2, 3)], [(1, 2, 1, 1, 0)])), [(1, 0, 0), (2, 1, 0)])

    def test_unpairable_instructions_go_alone(self):
        self.assertEqual(picks(region([node(1, 4, pair=0x300), node(2, 3)])), [(1, 0, 0), (2, 1, 0)])

    def test_v_only_instructions_need_a_partner(self):
        self.assertEqual(picks(region([node(1, 4), node(2, 3, pair=0x100), node(3, 2, pair=0x200)])), [(1, 0, 0), (3, 0, 1), (2, 1, 0)])

    def test_long_instruction_blocks_both_pipes(self):
        self.assertEqual(picks(region([node(1, 4, pair=0x300, cost=5), node(2, 3)])), [(1, 0, 0), (2, 5, 0)])

    def test_breakable_address_does_not_block_but_stalls(self):
        data = region([node(1, 2), node(2, 6)], [(1, 2, 1, 1, 0x11)])
        self.assertEqual([p[0] for p in picks(data)], [1, 2])
        data = region([node(1, 2), node(2, 6)], [(1, 2, 1, 1, 6)])
        self.assertEqual([p[0] for p in picks(data)], [2, 1])

    def test_overtaken_address_user_is_tied_to_the_branch(self):
        nodes = [node(1, 5, reads=1, cost=3), node(2, 2), node(3, 6), node(4, 1, pair=0x200, barrier=1)]
        data = region(nodes, [(1, 2, 1, 3, 0), (2, 3, 2, 0, 0x10), (3, 4, 1, 1, 0)])
        found = Region(data)
        self.assertEqual([p['id'] for p in found.run()], [1, 3, 2, 4])
        self.assertEqual([(e['from'], e['to']) for e in found.added], [(2, 4)])

    def test_replay_refuses_another_order(self):
        data = region([node(1, 2), node(2, 5)])
        data['picks'] = Region(data).run()
        self.assertEqual(replay(data), data['picks'])
        data['picks'][0], data['picks'][1] = data['picks'][1], data['picks'][0]
        with self.assertRaisesRegex(ValueError, 'predicted #2 in cycle 0 but observed #1'):
            replay(data)

    def test_replay_refuses_missing_picks(self):
        with self.assertRaisesRegex(ValueError, 'predicted 1 picks but observed 0'):
            replay(region([node(1, 2)]))

    def test_tie_is_explained(self):
        text = '\n'.join(account(region([node(1, 3), node(2, 3)])).why(2, 1))
        self.assertIn('because equal priority with #2, the earlier one goes first', text)

    def test_dependency_is_explained(self):
        found = account(region([node(1, 4, 'store'), node(2, 3, 'load', reads=1)], [(1, 2, 0x20, 1, 0)]))
        text = '\n'.join(found.why(1, 2))
        self.assertIn('#2 waits for #1: it may read what it stores', text)
        self.assertIn('#2 has 11 steps: height 3 and 8 for reading memory', text)

    def test_height_is_explained(self):
        found = account(region([node(1, 2), node(2, 5)]))
        self.assertEqual(found.note(0), '5 steps against 2 for #1')
        self.assertEqual(found.note(1), '')

    def test_unknown_instruction_is_refused(self):
        with self.assertRaisesRegex(ValueError, 'no instruction #7'):
            list(account(region([node(1, 2)])).why(1, 7))


if __name__ == '__main__':
    unittest.main()
