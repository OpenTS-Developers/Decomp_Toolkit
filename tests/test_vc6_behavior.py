import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

"""Prelabelled synthetic i386 witness exercises, with explicit observable values."""
from vc6_behavior import evaluate


def state(x=1, y=2, **kwargs):
    return dict(dict(x=x, y=y, cf=0, p=4096, q=8192, volatile=[], memory={'4092':33, '4096':11, '4100':22, '8192':22}), **kwargs)


def program(hexcode, *refs):
    return dict(hex=hexcode, bindings=[dict(field=i, name=n, kind='rel32' if n in ('f','g') else 'dir32', addend=d) for i,n,d in refs])


def values(a, b):
    return lambda x: x['values']['eax'], [a, b]


def live():
    yield 'immediate', state(), program('89c883c005c3'), program('89c883c006c3'), values(6,7)
    yield 'signed', state(0xffffffff,0), program('31c039d10f9cc0c3'), program('31c039d10f92c0c3'), values(1,0)
    call = program('e800000000c3', (1,'f',0))
    yield 'arguments', state(), call, program('89c889d189c2e800000000c3', (7,'f',0)), values(5,4)
    yield 'target', state(), call, program('e800000000c3', (1,'g',0)), values(5,7)
    yield 'store', state(memory={'4096':0}), program('890d00000000c3',(2,'p',0)), program('891500000000c3',(2,'p',0)), (
        lambda x:x['effects'][0][2], [1,2])
    yield 'clobber', state(), program('83ec04890c24e8000000008b042483c404c3',(7,'f',0)), program('e80000000089c8c3',(1,'f',0)), values(1,0xdeadbeef)
    yield 'volatile', state(memory={'4096':7}, volatile=[4096]), program('a100000000c3',(1,'p',0)), program('a100000000a100000000c3',(1,'p',0),(6,'p',0)), (
        lambda x:len(x['effects']), [1,2])
    yield 'polarity', state(1,1), program('39d17506b801000000c3b802000000c3'), program('39d17406b801000000c3b802000000c3'), values(1,2)
    yield 'alias', state(4096,4096,memory={'4096':3}), program('c701070000008b02c3'), program('8b02c70107000000c3'), values(7,3)
    yield 'partial', state(0x12345678), program('89c8b001c3'), program('89c8b801000000c3'), values(0x12345601,1)
    yield 'carry', state(cf=1), program('89c801d0c3'), program('89c811d0c3'), values(3,4)
    yield 'fault', state(4096,8192,memory={}), program('8b018b12c3'), program('8b128b01c3'), (lambda x:x['effects'][0][1],[4096,8192])
    yield 'offset', state(), program('a100000000c3',(1,'p',0)), program('a104000000c3',(1,'p',4)), values(11,22)
    yield 'addend', state(), program('a1fcffffffc3',(1,'p',-4)), program('a104000000c3',(1,'p',4)), values(33,22)


def equivalent():
    # The entire input grid is crossed with both carry values. Keep all other registers and ordinary memory fixed.
    for name,left,right in [
        ('dead', '89c883c00589c8c3', '89c883c00689c8c3'),
        ('unreachable','39c97405b80100000089d0c3','39c97405b80200000089d0c3'),
        ('registers','89c801d0c3','89d001c8c3'),
        ('diamond','39d17507b801000000eb05b802000000c3','39d17407b802000000eb05b801000000c3'),
    ]:
        yield name,program(left),program(right)
    a='83ec08890c24895424048b0c248b54240483c408'
    b='83ec08894c24048914248b4c24048b142483c408'
    yield 'slots',program(a+'e800000000c3',(len(a)//2+1,'f',0)),program(b+'e800000000c3',(len(b)//2+1,'f',0))
    yield 'schedule',program('a1000000008b150000000001d0c3',(1,'p',0),(7,'q',0)),program('8b1500000000a10000000001d0c3',(2,'q',0),(7,'p',0))

class Observations(unittest.TestCase):
    def test_prelabelled_differences(self):
        for name, case, left, right, (get, oracle) in live():
            with self.subTest(name=name):
                result = evaluate(left, right, [case])
                self.assertEqual(result['status'], 'difference')
                self.assertEqual([get(side) for side in result['outcomes']], oracle)
                # Same mutations after a return cannot influence any selected observable.
                def dead(p):
                    return program('89c8c3'+p['hex'], *((x['field']+3,x['name'],x['addend']) for x in p['bindings']))
                self.assertEqual(evaluate(dead(left), dead(right), [case])['status'], 'agreement on listed states')

    def test_supported_permutations(self):
        values = [0, 1, 2, 3, 0x7fffffff, 0x80000000, 0xffffffff]
        domain = [state(x, y, cf=c) for x in values for y in values for c in (0, 1)]
        for name, a, b in equivalent():
            with self.subTest(name=name):
                r = evaluate(a, b, domain)
                self.assertEqual(r['status'], 'agreement on listed states')
                self.assertEqual(r['checked'], 98)
                if name == 'diamond':
                    self.assertEqual(r['observed_paths'], [2,2])

    def test_unsupported(self):
        positive, negative = program('d9eec3'), program('d9eed9e0c3')
        self.assertEqual(evaluate(positive, negative, [state()])['status'], 'unknown')
        for body in [program('e800000000c3'), program('ffd0c3'), program('ebfe'), program('c20400'),
                     program('a104000000c3',(1,'p',0)), program('c3', (0,'p',0))]:
            self.assertEqual(evaluate(body, body, [state()])['status'], 'unknown')

    def test_flags_and_contract(self):
        a,b = program('89c883c00189c8c3'), program('89c883c00289c8c3')
        self.assertEqual(evaluate(a,b,[state(0xfffffffe)],live=['cf'])['status'],'difference')
        call=program('e800000000c3',(1,'f',0))
        self.assertEqual(evaluate(call,call,[state()],live=['cf'])['status'],'unknown')

    def test_domain_boundaries(self):
        a,b = program('89c883c0018b02c3'), program('89c883c0028b02c3')
        m = state(0xfffffffe,4096,memory={})
        self.assertEqual(evaluate(a,b,[m],live=['cf'])['status'],'unknown')
        m['memory'] = {'4096':5}
        self.assertEqual(evaluate(a,b,[m],live=iter(['cf']))['status'],'difference')
        body = program('81ec00010000e80000000081c400010000c3', (7,'f',0))
        for bad in [body, program('f389c8c3'), program('c3e800000000'), program('c38b8100000000',(3,'p',0)),
                    program('c3a100000000'), dict(hex='c3',bindings={})]:
            self.assertEqual(evaluate(bad, bad, [state()])['status'],'unknown')
