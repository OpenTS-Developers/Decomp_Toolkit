import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vc6_reloads import groups, join, replay


def take(record, symbol, identity=None):
    return dict(event='take', record=record, symbol=symbol, identity=identity or symbol, caller=0)


def retire(record, symbol):
    return dict(event='retire', record=record, symbol=symbol)


def insert(record, symbol, insertion, edge=5, caller=0x21195, constant=False):
    return dict(event='insert', record=record, symbol=symbol, identity=symbol, insertion=insertion, edge=edge, frame=1, at=9, caller=caller, constant=constant)


# The shape of the YR PlanMgr::AI loop end: two old ranges split after 1 and 4 were freed.
LOOP = [take(1, 'zero'), take(2, 'count'), take(3, 'index'), take(4, 'other'), retire(1, 'zero'), retire(4, 'other'),
        take(4, 'count'), take(1, 'index'), insert(1, 'index', 0), insert(4, 'count', 1), retire(2, 'count'), retire(3, 'index')]


class ReloadTests(unittest.TestCase):
    def test_numbers_come_back_newest_first(self):
        self.assertEqual([(r['record'], r['reused_from']) for r in replay(LOOP)][4:], [(4, 'other'), (1, 'zero')])

    def test_wrong_number_is_refused(self):
        with self.assertRaisesRegex(ValueError, 'Predicted record 2 but observed 1'):
            replay([take(1, 'a'), take(2, 'b'), retire(1, 'a'), retire(2, 'b'), take(1, 'c')])

    def test_double_retirement_is_refused(self):
        with self.assertRaisesRegex(ValueError, 'twice'):
            replay([take(1, 'a'), retire(1, 'a'), retire(1, 'a')])

    def test_group_names_the_split_range(self):
        found, = groups(LOOP)
        self.assertEqual([(r['record'], r['symbol'], r['split_from']) for r in found['reloads']], [(1, 'index', 3), (4, 'count', 2)])
        self.assertTrue(found['ascending'])

    def test_edges_are_separate(self):
        events = LOOP[:8]+[insert(4, 'count', 0), insert(1, 'index', 1, edge=6)]
        self.assertEqual([len(g['reloads']) for g in groups(events)], [1, 1])

    def test_descending_group_is_reported(self):
        self.assertFalse(groups(LOOP[:8]+[insert(4, 'count', 0), insert(1, 'index', 1)])[0]['ascending'])

    def test_reload_of_a_dead_record_is_refused(self):
        with self.assertRaisesRegex(ValueError, 'live record'):
            groups([take(1, 'a'), retire(1, 'a'), insert(1, 'a', 0)])

    def test_scheduler_kept_the_order(self):
        found, = join(groups(LOOP), {0: 70, 1: 80}, [60, 70, 80, 90], [70, 60, 80, 90])
        self.assertTrue(found['adjacent'] and found['kept'])

    def test_scheduler_changed_the_order(self):
        found, = join(groups(LOOP), {0: 70, 1: 80}, [70, 80], [80, 70])
        self.assertFalse(found['kept'])
        self.assertEqual(found['scheduled'], ['count', 'index'])

    def test_removed_reload_is_not_counted(self):
        found, = join(groups(LOOP), {0: 70, 1: 80}, [80], [80])
        self.assertEqual((found['surviving'], found['adjacent']), (1, False))


if __name__ == '__main__':
    unittest.main()
