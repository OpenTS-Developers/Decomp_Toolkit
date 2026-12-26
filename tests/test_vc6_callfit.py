"""Tests for guarded construction of inverse questions from verified transfers."""
from pathlib import Path
from types import SimpleNamespace
import struct
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import vc6_callfit as fit
from vc6_callmap import associate, unique_slots
from vc6_derive import derive
from vc6_infer import check_association


def visit(i, gate='expanded'):
    return dict(index=i,path=[['caller',i+1],['leaf',1]],gate=gate,ancestry=[dict(source='a.cpp',line=42)])


def group(visits, retail, rebuilt, unresolved=False, review=''):
    g = dict(name='leaf',visits=visits,review=review,retail=[dict(offset=i*5,row=i) for i in range(retail)],
             rebuilt=[dict(offset=i*5,row=i) for i in range(rebuilt)])
    g.update(fit.assess(visits,g,unresolved))
    return g


class CallFitTests(unittest.TestCase):
    def test_primary_coff_lines(self):
        obj = bytearray(100+18*8+4)
        struct.pack_into('<HHIIIH',obj,0,0x14c,1,0,100,8,0)
        struct.pack_into('<I2xH',obj,48,70,3)
        struct.pack_into('<IHIHIH',obj,70,2,0,12,1,16,7)
        def put(index,name,value,aux=0):
            struct.pack_into('<8sIhHBB',obj,100+18*index,name,value,1,32 if index==2 else 0,2,aux)
        put(0,b'.file',0,1)
        obj[118:136] = b'a.cpp'.ljust(18,b'\0')
        put(2,b'root',10,1)
        struct.pack_into('<III',obj,154,4,20,70)
        put(4,b'.bf',10,1)
        struct.pack_into('<H',obj,194,41)
        put(6,b'.lf',3)
        put(7,b'.ef',30)
        struct.pack_into('<I',obj,len(obj)-4,4)
        unit = dict(args=['a.cpp'],source='.',module='a')
        self.assertEqual(fit.source_lines(bytes(obj),'root',unit),{2:('a.cpp',42),6:('a.cpp',48)})
        self.assertFalse(fit.source_lines(bytes(obj),'root',dict(unit,args=['b.cpp'])))
        struct.pack_into('<I',obj,82,12)
        self.assertFalse(fit.source_lines(bytes(obj),'root',unit))

    def test_aligned_child_identifies_expanded_wrapper(self):
        def candidate(i, line, budget, parent=None):
            gate = 'expanded' if budget >= 43 else 'budget'
            ancestry = [dict(index=i,source='a.cpp',line=line)]
            if parent is not None:
                ancestry.insert(0,dict(index=parent,source='a.cpp',line=parent+10))
            return dict(visit(i,gate), ancestry=ancestry, budget=budget, cost=43)

        def transfer(row):
            return dict(row=row, offset=5*row, block=1, before=['push eax','lea ecx, [esp+4]'])

        wrapper = group([candidate(0,10,52),candidate(2,12,9),candidate(3,13,70)],2,1)
        wrapper.update(name='wrapper', retail=[transfer(4),transfer(6)], rebuilt=[transfer(6)])
        child = group([candidate(1,99,1,0),candidate(4,99,2,3)],1,2)
        child.update(retail=[transfer(1)], rebuilt=[transfer(1),transfer(4)])
        lines = {5:('a.cpp',13), 20:('a.cpp',10), 30:('a.cpp',12)}
        a,b = fit.repeated([wrapper,child],lines)
        self.assertEqual(a['forced'],[dict(index=0,expect='retain',reason='aligned transfer',budget_delta=-10)])
        self.assertEqual([x['index'] for x in a['aligned']], [0,2])
        self.assertEqual(a['aligned'][0]['rebuilt']['index'],1)
        self.assertEqual(b['skipped_by_parent'],[1])
        self.assertFalse(b['forced'])
        self.assertFalse(fit.template({},wrapper))
        # A different receiver or two indistinguishable outer lines destroys the binding.
        wrapper['retail'][0]['before'][-1] = 'lea ecx, [esp+8]'
        self.assertFalse(fit.repeated([wrapper,child],lines)[0]['forced'])
        wrapper['retail'][0] = transfer(4)
        child['visits'][1]['ancestry'][0]['line'] = 10
        lines[5] = ('a.cpp',10)
        ambiguous = fit.repeated([wrapper,child],lines)[0]
        self.assertFalse(ambiguous['forced'])
        self.assertEqual(ambiguous['leads'],[2,0,3])
        self.assertEqual([x['margin'] for x in ambiguous['visits']],[-34,9,27])

    def test_repeated_count_bounds_and_partial_guard(self):
        vs = [dict(visit(i,'budget'),cost=60,budget=50+i) for i in range(2)]
        g = group(vs,0,2)
        answer, = fit.repeated([g],{})
        self.assertEqual([v['budget_delta'] for v in answer['forced']],[10,9])
        parent = group([visit(2)],1,0)
        parent['name'] = 'caller'
        answer, = fit.repeated([g,parent],{})
        self.assertEqual(answer['possible_parent_skips'],[0,1])
        self.assertFalse(answer['forced'])
        self.assertEqual(answer['leads'],[0,1])
        partial = group([vs[0],dict(vs[1],ancestry=None)],0,2)
        answer, = fit.repeated([partial],{})
        self.assertFalse(answer['forced'])
        self.assertIsNone(answer['visits'][1]['line'])
        self.assertFalse(fit.repeated([group(vs,2,2)],{}))

    def test_partial_slots(self):
        self.assertEqual(unique_slots([1,2,3,4,5], [1,2,6,4,5]), [0,1,None,3,4])
        self.assertEqual(unique_slots([1,2,3,4], [1,2,2,4]), [0,None,None,3])
        self.assertEqual(unique_slots([1,2,2,3], [1,2,3]), [0,None,None,2])
        self.assertEqual(unique_slots([1,2,3,4], [1,3,2,4]), [0,None,None,3])

    def test_partial_paths_and_strict_consumers(self):
        def body(h, calls):
            return dict(handle=h, record=dict(name=str(h),cost=h), tuples=[],
                        calls=[dict(handle=c,line=1,source='a.cpp',call=i) for i,c in enumerate(calls)])

        sites = [dict(parent=p,handle=h,name=str(h),cost=h,occurrence=1,decision='expanded',budget=50,running=3)
                 for p,h in [(None,2),(None,3),(1,4),(None,5)]]
        trace = dict(root='1',root_handle=1,cost=1,sites=sites)
        record = dict(inline=trace,bodies=[body(1,[2,5]),body(2,[]),body(3,[4]),body(4,[]),body(5,[])])
        linked = record['association'] = associate(record,trace)
        self.assertEqual((linked['local'],linked['aligned']), (3,2))
        self.assertEqual(linked['placements'][1:3], [None,None])
        check_association(record,partial=True)
        with self.assertRaisesRegex(ValueError,'Incomplete or inconsistent'):
            check_association(record)
        with self.assertRaisesRegex(ValueError,'Incomplete ordered'):
            derive(dict(edit={},trace=trace,association=linked))

        transfers = fit.vc6_targets.summarize(trace,[])
        for name in ('2','4'):
            transfers['by_name'][name]['retail'].append(dict(offset=0))
        tree = SimpleNamespace(sites=sites,paths=[[[str(i+2),1]] for i in range(4)],
                               names={str(i+2):[i] for i in range(4)},transfers=transfers)
        good,bad = fit.inventory(tree,linked['placements'])
        self.assertIsNotNone(fit.template({},good))
        self.assertIsNone(fit.template({},bad))
        self.assertEqual(bad['stops'], ['unknown source placement'])
        self.assertFalse(bad['hypothetical_retained'])
        all_names = fit.evidence(tree,linked['placements'])['by_name']
        self.assertEqual(set(all_names),set('2345'))
        v, = all_names['4']['visits']
        self.assertEqual((v['placement'],v['cost'],v['budget'],v['decision']), (None,4,50,'expanded'))
        linked['placements'][1] = linked['placements'][0]
        with self.assertRaisesRegex(ValueError,'Incomplete or inconsistent'):
            check_association(record,partial=True)

    def test_unknown_sibling_blocks_review(self):
        g = group([visit(0),dict(visit(1),ancestry=None)],1,0)
        self.assertIsNone(fit.template({},g))
        self.assertFalse(g['hypothetical_retained'])
        with self.assertRaisesRegex(ValueError,'Stale or ambiguous'):
            fit.matrix({},[g],dict(anchor='unknown'),1,10)

    def test_retained_in_both_but_missing_transfer(self):
        g = group([visit(10,'budget'),visit(22,'budget')],2,1)
        self.assertIn('rebuilt calls disagree with retained visits',g['stops'])
        self.assertIsNone(fit.template({},g))
        self.assertEqual(g['hypothetical_retained'],[])

    def test_swapped_ordinal_is_not_evidence(self):
        g = group([visit(5),visit(8,'budget')],1,1)
        self.assertEqual(g['hypothetical_retained'],[[5],[8]])
        self.assertIsNone(fit.template({},g))
        g = group([visit(i) for i in range(10)],5,0)
        self.assertEqual(g['omitted'],252)
        self.assertFalse(g['hypothetical_retained'])

    def test_refusals(self):
        for g in [group([],1,0),group([visit(4)],0,0),group([visit(4)],2,0),group([visit(4)],1,0,True),
                  group([visit(4)],1,0,review='conflicting symbol identities'),
                  group([dict(visit(4),ancestry=[dict(source=None,line=None)])],1,0)]:
            self.assertTrue(g['stops'])
            self.assertIsNone(fit.template({},g))

    def test_review_is_pinned(self):
        case = dict(digest='pinned')
        g = group([visit(1)],1,0)
        r = fit.template(case,g)
        with self.assertRaises(ValueError):
            fit.matrix(case,[g],r,1,100)
        r.update(receiver='this',arguments='zero',branch='else',alternatives='unseen prefix')
        spec = fit.matrix(case,[g],r,1,100)
        self.assertEqual(spec['cases'][0]['targets'],[dict(index=1,path=visit(1)['path'],expect='retain')])
        self.assertEqual(fit.template(case,group([visit(1,'budget')],0,1))['expect'],'expand')
        for change in (dict(index=True),dict(path=visit(0)['path']),dict(retail=[1]),dict(expect='expand')):
            with self.assertRaises(ValueError):
                fit.matrix(case,[g],dict(r,**change),1,100)
        with self.assertRaises(ValueError):
            fit.matrix(dict(digest='changed'),[g],r,1,100)
        with self.assertRaises(ValueError):
            fit.matrix(case,[g],r,1,5000)
