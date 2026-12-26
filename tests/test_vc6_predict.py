import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vc6_inverse import Tree, search
from vc6_predict import predict
from vc6_inline import analyze


def fixture():
    sites = []
    for name, handle, depth, count, parent, budget, running, direct, after in [
            ('owner',1,1,2,None,1000,100,900,855), ('leaf',2,2,1,0,450,200,405,405),
            ('other',3,1,1,None,855,290,45,45)]:
        cost = budget-direct
        sites.append(dict(name=name, handle=handle, depth=depth, limit=8, cost=cost, budget=budget, remaining=count,
                          parent=parent, running=running, after_charge=direct, after_children=after,
                          flags=0, context_path=False, args_ok=True, option23=1))
    terms=[[2,1,405,245],[1,2,855,290],[1,1,45,1100]]
    analyze(sites,100,terms,[955,1100])
    return Tree(dict(root='root',root_handle=10,cost=100,sites=sites,terminals=terms,finish=[955,1100]))


class Predictions(unittest.TestCase):
    def setUp(self):
        self.t=fixture()
        self.cost=dict(kind='cost',name='owner',values=[100])
        self.add=dict(kind='insert',name='owner',leaf='leaf',values=[1])
        self.new=dict(parent=0,path=self.t.paths[0],slot=1,leaf='leaf',occurrence=2)
        self.old=dict(index=1,path=self.t.paths[1])
        self.inputs=[(self.t,[self.new,self.old,dict(index=2,path=self.t.paths[2])])]

    def test_exact_budget_and_later_loss(self):
        a=predict(self.inputs,[self.cost,self.add])
        self.assertEqual(a,predict(self.inputs,[self.add,self.cost]))
        row=a['trials'][0]['cases'][0]
        self.assertEqual(row['targets'][0]['budget'],405)
        self.assertEqual(row['targets'][0]['occurrence'],2)
        self.assertEqual(row['targets'][1]['occurrence'],1)
        self.assertEqual(row['targets'][2]['slack'],0)
        self.assertEqual(row['finish'],[1000,1190])
        b=predict(self.inputs,[dict(self.cost,values=[100,101]),self.add])
        self.assertEqual(b['summaries'][0][2]['decision'],'mixed')
        self.assertEqual(b['trials'][1]['cases'][0]['first_change']['index'],2)
        target=dict(self.old,expect='expand')
        self.assertEqual(search([(self.t,[target])],[self.add,self.cost])['counts']['fit'],1)

    def test_insert_before_duplicate(self):
        a=predict([(self.t,[dict(self.new,slot=0,occurrence=1),self.old])],[self.cost,dict(self.add,values=[0])])
        new,old=a['trials'][0]['cases'][0]['targets']
        self.assertEqual((new['occurrence'],new['index'],old['occurrence'],old['index']),(1,None,2,1))

    def test_exact_threshold_and_parent_skip(self):
        a=predict(self.inputs,[dict(self.cost,values=[820,821,1001]),self.add])
        rows=[trial['cases'][0]['targets'][0] for trial in a['trials']]
        self.assertEqual([x['decision'] for x in rows],['expanded','budget','skipped'])
        self.assertEqual([x['slack'] for x in rows[:2]],[0,-1])

    def test_bad_controls(self):
        for req in [dict(self.new,slot=0),dict(self.new,occurrence=True),dict(self.new,path=[['owner',True]]),
                    dict(self.old,expect='expand'),dict(self.new,leaf='other')]:
            with self.assertRaises(ValueError):
                predict([(self.t,[req])],[self.cost,self.add])
        for a,b in [(self.cost,self.cost),(self.cost,dict(self.add,values=[0,1])),
                    (self.add,dict(self.cost,name='other')),(self.cost,dict(self.add,leaf='owner')),
                    (dict(self.cost,values=list(range(1,4098))),self.add)]:
            with self.assertRaises(ValueError):
                predict(self.inputs,[a,b])
        with self.assertRaises(ValueError):
            predict(self.inputs,[self.cost,self.add],limit=3)
        self.t.sites[1]['context_path']=True
        with self.assertRaises(ValueError):
            predict(self.inputs,[self.cost,self.add])

    def test_inverse_occurrences_and_profiles(self):
        for request in [dict(self.old, path=[['owner',True],['leaf',1]]),dict(self.new)]:
            with self.assertRaises(ValueError):
                search([(self.t,[dict(request,expect='expand')])],[self.cost,self.add])
        other = fixture()
        other.sites[0]['cost'] += 1
        with self.assertRaisesRegex(ValueError, 'wrapper'):
            predict(self.inputs+[(other,[self.new])],[self.add,self.cost])
