import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vc6_callmap import assignment_order, calls


class Assignment(unittest.TestCase):
    def cleanup(self, *records):
        events = []
        def emit(op, *args):
            events.append((len(events), len(events)+1, op, None, list(args)))
        emit(0x46)
        emit(0x4c)
        for op, count, flag in records:
            if op == 0x5c:
                emit(0x26, count)
                emit(0x3e)
                emit(0x4c)
                emit(op, [67,4], flag)
            else:
                emit(op, count, flag)
        return calls(events, {1,2,3}, {})

    def test_argument_registration_preserves_guard(self):
        for n in (1,2):
            entries = [(0x5d,n,18)] + [(0x5c,2,18)]*n + [(0x5c,2,19), (0x5e,1,51)]
            result = self.cleanup((0x5c,1,17), *entries, *entries, (0x5e,1,49))
            self.assertEqual([x['handle'] for x in result], [2,2,1])
        self.assertIsNone(self.cleanup((0x5d,2,18), (0x5c,1,18)))
        self.assertIsNone(self.cleanup((0x5c,1,18)))
        self.assertIsNone(self.cleanup((0x5c,1,17), (0x5d,1,99)))

    def test_return_value_and_nested_scope(self):
        result = self.cleanup((0x5c,1,17), (0x5c,2,17), (0x5c,3,20), (0x5e,2,17), (0x5d,1,177),
                              (0x5c,3,20), (0x5e,1,17), (0x5d,1,177))
        self.assertEqual([x['handle'] for x in result], [2,1,1])
        self.assertEqual(self.cleanup((0x5c,1,17), (0x5c,2,17), (0x5d,2,17)), [])

    def test_temporary_across_local_and_parameter(self):
        result = self.cleanup((0x5c,1,25), (0x5c,2,19), (0x5c,3,17), (0x5e,1,51),
                              (0x5c,2,83), (0x5c,2,83), (0x5e,1,51), (0x5e,1,51),
                              (0x5e,2,17), (0x5e,2,17), (0x5d,2,177))
        self.assertEqual([x['handle'] for x in result], [2,2,2,3,1,3,1])
        self.assertIsNone(self.cleanup((0x5c,1,17), (0x5e,1,51)))

    def test_virtual_argument_before_arrow(self):
        prefix = [0x46,0x4c,0x26,0x26,0x30,0x99,0x3e,0x4c,0x30,0x30,0x9a,0x3e,0x26,0x26,0x30,0x99,0x3e,0x4c]
        for name, tail in [('??B',[]), ('??B',[0x33,0x77,0x2c]), ('??I',[0x55,0x33,0x55,0x33,0x55,0x33,0x55,0x26,0x2c,0x2c])]:
            events = [(i,i+1,op,None,[i]) for i,op in enumerate(prefix+tail+[0x55,0x4c,0x4b])]
            names = {2:'??CView',12:name+'View'}
            original = calls(events,names,{})
            self.assertEqual([x['handle'] for x in assignment_order(events,original,names)], [12,2,None])
            names[12] = '?ordinary'
            self.assertEqual(assignment_order(events,original,names), original)

    def test_implicit_conversion_before_division(self):
        ops = [0x46,0x4c,0x26,0x3e,0x26,0x26,0x30,0x30,0x99,0x3e,0x33,0x55,0x9b,0x2c,0x55,0x4c,0x55,
               0x26,0x9b,0x30,0x99,0x3e,0x33,0x55,0x4c,0x30,0x9b,0x2c,0x44,0x55,0x4c]
        names = {2:'?take@@',4:'??KValue@@',17:'??0Value@@'}
        for code, expected in [(ops,[17,4,2]), (ops[:25]+ops[29:],[4,17,2])]:
            events = [(i,i+1,op,None,[i]) for i,op in enumerate(code)]
            result = assignment_order(events, calls(events,names,{}), names)
            self.assertEqual([x['handle'] for x in result], expected)

    def test_virtual_argument_preserves_outer_address(self):
        ops = [0x46,0x4c,0x26,0x26,0x99,0x3e,0x9a,0x3e,0x4c,0x4c,0x99,0x3e,0x4c]
        events = [(i,i+1,op,None,[i]) for i,op in enumerate(ops)]
        self.assertEqual([x['handle'] for x in calls(events,{2,3},{})], [None,3,2])

    def test_cleanup_on_multiple_exits_and_temporary(self):
        events = []
        def emit(op,*args):
            events.append((len(events),len(events)+1,op,None,list(args)))
        emit(0x46)
        emit(0x4c)
        for handle in (1,2):
            emit(0x26,handle)
            emit(0x3e)
            emit(0x4c)
            emit(0x5c,[67,4],17 if handle == 1 else 19)
        emit(0x5e,1,51)
        emit(0x5e,1,17)
        emit(0x5e,1,17)
        emit(0x5d,1,177)
        self.assertEqual([(x['handle'],x['cleanup']) for x in calls(events,{1,2},{})], [(2,10),(1,11),(1,12)])
        events[-1] = (13,14,0x5e,None,[1,49])
        self.assertEqual([x['handle'] for x in calls(events,{1,2},{})], [2,1,1,1])
        self.assertEqual([x['handle'] for x in calls(events,{2},{})], [2,None])

    def test_constructed_addend_before_receiver(self):
        ops = [0x46,0x4c,0x26,0x26,0x99,0x3e,0x4c,0x33,0x27,0x30,0x99,0x3e,0x26,0x9b,0x30,0x99,0x3e,
               0x33,0x55,0x33,0x55,0x33,0x55,0x4c,0x33,0x77,0x2c,0x55,0x9b,0x2c,0x55,0x4c]
        names = {2:'??HPoint@@',3:'?Get@@',12:'??0Coord@@'}
        events = [(i,i+1,op,None,[i]) for i,op in enumerate(ops)]
        expressions = calls(events,names,{})
        self.assertEqual([x['handle'] for x in assignment_order(events,expressions,names)], [12,3,2])
        events[17] = (17,18,0x26,None,[7])
        self.assertEqual(assignment_order(events,expressions,names), expressions)

    def setUp(self):
        self.events = [(i, i+1, op, None, []) for i, op in enumerate(
            [0x26, 0x3e, 0x4c, 0x26, 0x9b, 0x30, 0x99, 0x3e, 0x26, 0x3e, 0x4c, 0x55, 0x26, 0x3e, 0x4c, 0x55,
             0x26, 0x3e, 0x4c, 0x55, 0x4c, 0x30, 0x32, 0x4b])]
        for i in [4, 21, 22]:
            self.events[i][4].append((8246 if i == 21 else 54, 3))
        self.calls = [dict(handle=i, nested=int(i in (1, 2, 3)), address=a, call=b, end=c)
                      for i, (a, b, c) in enumerate([(0,1,3), (8,9,11), (12,13,15), (16,17,19), (3,7,21)])]
        self.names = {0:'??AIndex@@',4:'??0Item@@'}

    def test_visit_order(self):
        calls = assignment_order(self.events, self.calls, self.names)
        self.assertEqual([x['handle'] for x in calls], [1,2,3,4,0])
        self.assertEqual(calls[-1]['address'], 0)
        self.assertNotIn('order', self.calls[0])

    def test_refuse_ambiguous_shape(self):
        for i, update in [(4, dict(address=2)), (2, dict(deferred=True)), (1, dict(handle=0)), (3, dict(nested=0))]:
            altered = self.calls[:]
            altered[i] = dict(altered[i], **update)
            self.assertEqual(assignment_order(self.events, altered, self.names), altered)
        self.assertEqual(assignment_order(self.events, self.calls, {0:'??AIndex@@'}), self.calls)
        self.events[22][4][0] = (70,4)
        self.assertEqual(assignment_order(self.events, self.calls, self.names), self.calls)

    def test_require_three_distinct_argument_spans(self):
        for i in [11, 15, 19]:
            changed = self.events[:]
            changed[i] = (i, i+1, 0x30, None, [])
            self.assertEqual(assignment_order(changed, self.calls, self.names), self.calls)
