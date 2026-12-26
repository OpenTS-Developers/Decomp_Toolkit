"""Regression tests for constructor rebinding, bounded storage and actual Windows limits."""
import json
import pathlib
import subprocess
import sys
import types
import unittest
from unittest.mock import patch

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import tracepicks as P

class CollectorTests(unittest.TestCase):
    def setUp(self):
        self.calls = []
        calls = self.calls
        class Base:
            def __init__(self, walk, function_filter):
                calls.append(function_filter); self.snapshots=[]; self.events=[]
        class Weights(Base):
            def sym(self, pointer): self.syms[pointer] = {}; return self.syms[pointer]
            def tuple_info(self, pointer): self.tuples[pointer] = {}; return self.tuples[pointer]
        self.base = Base
        self.allocator = types.SimpleNamespace(AllocationTrace=Base, POINTS=(0x41FC21,))
        self.weights = types.SimpleNamespace(WeightTrace=Weights)

    def test_saved_initializer_cannot_recurse_after_replacement(self):
        cls = P.make_collector(self.allocator, self.weights)
        self.allocator.AllocationTrace = cls
        obj = cls(function_filter="?SetValueBFAtEnd@")
        self.assertEqual(self.calls, ["?SetValueBFAtEnd@"])
        self.assertEqual(obj.snapshots, [])

    def test_replacement_restored_after_failure(self):
        self.allocator.trace = lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("controlled failure"))
        with self.assertRaisesRegex(RuntimeError, "controlled failure"):
            P.run_trace(self.allocator, self.weights, None, None, "?Target@@")
        self.assertIs(self.allocator.AllocationTrace, self.base)

    def test_broad_filter_refused(self):
        cls = P.make_collector(self.allocator, self.weights)
        for filt in [None, "", "?"]:
            with self.assertRaises(ValueError): cls(function_filter=filt)
        self.assertEqual(self.calls, [])

    def test_snapshot_storage_bounded(self):
        obj = P.make_collector(self.allocator, self.weights)(function_filter="Target")
        for i in range(P.MAX_SNAPSHOTS): obj.append_snapshot(dict(i=i))
        with self.assertRaises(P.TraceLimitError): obj.append_snapshot({})
        self.assertEqual(len(obj.snapshots), P.MAX_SNAPSHOTS)

    def test_symbol_cache_bounded_before_insert(self):
        obj = P.make_collector(self.allocator, self.weights)(function_filter="Target")
        for i in range(P.MAX_SYMBOLS): obj.sym(i)
        with self.assertRaises(P.TraceLimitError): obj.sym(P.MAX_SYMBOLS)
        self.assertEqual(len(obj.syms), P.MAX_SYMBOLS)
        obj.sym(0)

    def test_tuple_cache_bounded_before_insert(self):
        obj = P.make_collector(self.allocator, self.weights)(function_filter="Target")
        for i in range(P.MAX_TUPLES): obj.tuple_info(i)
        with self.assertRaises(P.TraceLimitError): obj.tuple_info(P.MAX_TUPLES)
        self.assertEqual(len(obj.tuples), P.MAX_TUPLES)
        obj.tuple_info(0)

class WindowsBudgetTests(unittest.TestCase):
    def child(self, code, timeout=10):
        setup = "import sys;sys.path.insert(0,"+repr(str(HERE))+");"
        return subprocess.run([sys.executable, "-B", "-c", setup+code],capture_output=True,text=True,timeout=timeout)

    @unittest.skipUnless(sys.platform == "win32", "Windows job test")
    def test_os_refuses_oversized_allocation(self):
        r = self.child("\n".join([
            "from process_budget import ProcessBudget", "import json", "g=ProcessBudget(64,96,8)",
            "try:", " x=bytearray(256*1024*1024)", " raise SystemExit(8)",
            "except MemoryError:", " print(json.dumps(g.receipt()),flush=True)", "finally:", " g.finish()"
        ]))
        self.assertEqual(r.returncode,0,r.stdout+r.stderr)
        d=json.loads(r.stdout);self.assertLessEqual(d['peak_process_commit_bytes'],64*1024*1024)
        self.assertEqual(d['enforcement'],'Windows Job Object')

    @unittest.skipUnless(sys.platform == "win32", "Windows job test")
    def test_memory_budget_is_inherited_by_child(self):
        child_code = "\n".join([
            "try:", " x=bytearray(256*1024*1024)", " raise SystemExit(8)",
            "except MemoryError:", " print('child allocation refused',flush=True)"
        ])
        code = "\n".join([
            "from process_budget import ProcessBudget", "import subprocess,sys,json",
            "g=ProcessBudget(64,96,8)",
            "r=subprocess.run([sys.executable,'-B','-c',"+repr(child_code)+"],capture_output=True,text=True,timeout=5)",
            "print(r.stdout,flush=True)", "print(json.dumps(g.receipt()),flush=True)",
            "g.finish()", "raise SystemExit(r.returncode)"
        ])
        r=self.child(code)
        self.assertEqual(r.returncode,0,r.stdout+r.stderr)
        self.assertIn('child allocation refused',r.stdout)
        receipt=json.loads(r.stdout.strip().splitlines()[-1])
        self.assertLessEqual(receipt['peak_job_commit_bytes'],96*1024*1024)

    @unittest.skipUnless(sys.platform == "win32", "Windows job test")
    def test_wall_guard_terminates_process(self):
        r = self.child("from process_budget import ProcessBudget;import time;g=ProcessBudget(64,96,1);time.sleep(8)")
        self.assertEqual(r.returncode,124,r.stdout+r.stderr)

if __name__ == "__main__":
    unittest.main(verbosity=2)
