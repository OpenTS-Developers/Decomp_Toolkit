"""Read-only outer tuple-graph observations in pinned VC5 C2.
Hardware breakpoints only. Requires a fresh output directory and an untraced
control from exactly these IL inputs. Counts do not imply operand/variable absence.
"""
import argparse
import pathlib
import sys
import json
import struct
import collections
import hashlib
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import tracealloc

class GraphTrace(tracealloc.AllocationTrace):
 def __init__(self,*args,**kwargs):
  super().__init__(*args,**kwargs)
  self.stages={0x42d251:'pass36_entry',0x43d16c:'pass38_entry',0x40292b:'pass39_entry',0x43d4f4:'pass40_entry'}
  self.points=tuple(self.stages);self.hit_counts={hex(x):0 for x in self.points};self.names=set()
 def graph(self,function):
  descriptor=self.u32(function+8);block=self.u32(descriptor);blocks=set();count=0;live=0;ops=collections.Counter();kinds=collections.Counter()
  while block:
   if block in blocks or len(blocks)>10000:raise RuntimeError('Invalid block chain')
   blocks.add(block);end=self.u32(block+28);node=self.u32(block+32);seen=set()
   while node!=end:
    if not node or node in seen:raise RuntimeError('Invalid tuple chain')
    seen.add(node);raw=self.read(node,40)
    if raw is None:raise RuntimeError('Unreadable tuple')
    count+=1
    if count>50000:raise RuntimeError('Tuple budget exceeded')
    ops[struct.unpack_from('<I',raw,4)[0]]+=1;kinds[raw[8]]+=1;live+=bool(raw[9]&1);node=struct.unpack_from('<I',raw,12)[0]
   block=self.u32(block)
  return dict(blocks=len(blocks),tuples=count,live_tuples=live,opcode_counts=dict(ops),tuple_kind_counts=dict(kinds),operands_traversed=False)
 def hit(self,ctx,tid):
  address=ctx.Eip
  if address not in self.stages:raise RuntimeError('Unexpected hardware breakpoint')
  self.hit_counts[hex(address)]+=1
  if sum(self.hit_counts.values())>50000:raise RuntimeError('Trace hit budget exceeded')
  self.function=self.describe_function(ctx.Ecx)
  if self.selected():
   self.names.add(self.function['name'])
   if len(self.names)!=1:raise RuntimeError('Ambiguous function selection')
   self.snapshots.append(dict(phase=self.stages[address],function=self.function,late_rewrite_guard=self.u32(0x4970c0),branch_rewrites_enabled=not bool(self.u32(0x4970c0)),**self.graph(ctx.Ecx)))
  ctx.Dr6=0;ctx.EFlags|=0x10000;ctx.ContextFlags=0x10011
  self.check(self.k.Wow64SetThreadContext(self.threads[tid],tracealloc.C.byref(ctx)),'Resume graph observation')
def observe(capture,output,control,function):
 capture,output,control=(pathlib.Path(p).resolve() for p in (capture,output,control))
 expected=tracealloc.object_shape(control)
 if not expected:raise ValueError('Empty untraced control object')
 def factory(*args,**kwargs):return GraphTrace(*args,**kwargs)
 with patch.object(tracealloc,'AllocationTrace',factory):result=tracealloc.trace(capture,output,function_filter=function)
 actual=tracealloc.object_shape(output/'traced.obj');assert actual==expected
 receipt=dict(backend_sha256=result['backend_sha256'],scope_script_sha256=hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),debugger_script_sha256=hashlib.sha256(pathlib.Path(tracealloc.__file__).read_bytes()).hexdigest(),control_sha256=hashlib.sha256(control.read_bytes()).hexdigest(),trace_sha256=hashlib.sha256((output/'traced.obj').read_bytes()).hexdigest(),nondebug_sections_and_relocations_equal=True,instruction_patches=0,scope='Outer tuple graph counts only; no operand traversal or variable-absence inference',snapshots=result['snapshots'])
 (output/'graph-control.json').write_text(json.dumps(receipt,indent=2))
 return [dict(phase=r['phase'],branch_rewrites_enabled=r['branch_rewrites_enabled'],blocks=r['blocks'],tuples=r['tuples'],live_tuples=r['live_tuples']) for r in result['snapshots']]

if __name__ == "__main__":
 parser=argparse.ArgumentParser(description=__doc__)
 parser.add_argument("capture",type=pathlib.Path)
 parser.add_argument("output",type=pathlib.Path)
 parser.add_argument("--control",type=pathlib.Path,required=True)
 parser.add_argument("--function",required=True)
 args=parser.parse_args()
 rows=observe(args.capture,args.output,args.control,args.function)
 print(json.dumps(dict(unchanged_output=True,scope="outer tuple graph only",snapshots=rows),indent=2))
