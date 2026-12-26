"""Observe pinned VC5 operand-sort keys with hardware breakpoints and same-input output controls."""
import pathlib,json,struct,hashlib
from unittest.mock import patch
import tracealloc,tracegraph
START=0x40F391
BOUND=0x40C726
ENTRY=0x40AD4B
RETURN=0x407F54
CALLERS={'recursive':(RETURN,'Ebx'),'nonrecursive':(0x409F38,'Ebp')}
CMP=0x4046CC
class SortTrace(tracegraph.GraphTrace):
 def __init__(self,*args,caller='recursive',**kwargs):
  if caller not in CALLERS:raise ValueError('Unsupported canonical-sort caller: '+str(caller))
  self.caller=caller;self.return_address,self.parent_register=CALLERS[caller]
  super().__init__(*args,**kwargs)
  self.points=(START,BOUND,ENTRY,self.return_address);self.hit_counts={hex(p):0 for p in self.points}
  self.pending=None;self.active=False;self.window=None
 def arm(self,tid):
  super().arm(tid)
  ctx=self.context(tid);ctx.Dr7=0x405;ctx.ContextFlags=0x10010
  self.check(self.k.Wow64SetThreadContext(self.threads[tid],tracealloc.C.byref(ctx)),'Arm function boundaries')
 def nodes(self,head):
  rows=[];seen=set()
  while head:
   if head in seen or len(seen)>256:raise RuntimeError('Invalid sort list')
   seen.add(head);key=self.u32(head+12)
   if key is None:raise RuntimeError('Unreadable key')
   rows.append(dict(pointer=head,key=key));head=self.u32(head)
   if head is None:raise RuntimeError('Unreadable next link')
  return rows
 def tree(self,p,depth=0,path=frozenset()):
  if not p:return None
  if depth>14 or p in path:return dict(pointer=p,truncated=True)
  raw=self.read(p,24)
  if raw is None:return dict(pointer=p,unreadable=True)
  k=raw[8];r=dict(pointer=p,kind=k,tag=struct.unpack_from('<I',raw,4)[0],packed_type=struct.unpack_from('<H',raw,10)[0],key=struct.unpack_from('<I',raw,12)[0],flags=list(raw[16:18]))
  path=path|{p}
  if k in (1,2,3):
   s=self.u32(p+20)
   if s:
    r.update(self.symbol_info(s))
    expanded=self.u32(s+20)
    if k in (1,2) and expanded:r['expanded']=self.tree(expanded,depth+1,path)
  elif k==4:
   s=self.u32(p+20)
   if s:r.update(frontend_id=self.u32(s+40),name=self.string(self.u32(s+24)))
  elif k in (5,6):
   r['displacement']=self.u32(p+32);r['base']=self.tree(self.u32(p+36),depth+1,path);r['index']=self.tree(self.u32(p+40),depth+1,path)
  elif k==7:r['immediate']=[self.u32(p+24),self.u32(p+28)]
  elif 11<=k<=20:
   r['sources']=[self.tree(n['pointer'],depth+1,path) for n in self.nodes(self.u32(p+24))]
   r['destinations']=[self.tree(n['pointer'],depth+1,path) for n in self.nodes(self.u32(p+28))]
   if k==17:r['builtin']=self.u32(p+32)
  return r
 def hit(self,ctx,tid):
  at=ctx.Eip
  if at not in self.points:raise RuntimeError('Unexpected sort breakpoint')
  self.hit_counts[hex(at)]+=1
  if sum(self.hit_counts.values())>50000:raise RuntimeError('Sort hit budget')
  if at in (START,BOUND):
   if self.pending is not None:raise RuntimeError('Pending sort at function boundary')
   self.function=self.describe_function(ctx.Ecx);self.active=self.selected();self.window='pass05_and_later' if at==START else 'pass08_and_later'
   if self.active:
    self.names.add(self.function['name'])
    if len(self.names)!=1:raise RuntimeError('Ambiguous function')
    self.snapshots.append(dict(phase='boundary',function=self.function,window=self.window))
   ctx.Dr7=0x455 if self.active else 0x405
  elif at==ENTRY:
   ret=self.u32(ctx.Esp)
   if ret==self.return_address:
    if not self.active or self.pending is not None:raise RuntimeError('Unexpected canonical-sort caller')
    parent=getattr(ctx,self.parent_register)
    if ctx.Edx!=CMP or self.u32(parent+24)!=ctx.Ecx:raise RuntimeError('Unexpected sort ABI/node/list')
    nodes=self.nodes(ctx.Ecx)
    self.pending=dict(phase='sort',function=self.function,window=self.window,node=parent,caller=self.caller,parent_register=self.parent_register,stack=ctx.Esp,return_address=ret,comparator=ctx.Edx,tag=self.u32(parent+4),kind=(self.read(parent+8,1) or b'\0')[0],before=[dict(x,tree=self.tree(x['pointer'])) for x in nodes])
  else:
   if not self.active or self.pending is None:raise RuntimeError('Unmatched canonical-sort return')
   p=self.pending;self.pending=None
   if ctx.Esp!=p['stack']+4 or getattr(ctx,self.parent_register)!=p['node']:raise RuntimeError('Unexpected sort return state')
   after=self.nodes(ctx.Eax);before=p['before']
   if len(after)!=len(before) or {x['pointer'] for x in after}!={x['pointer'] for x in before}:raise RuntimeError('Sort changed operands')
   if [x['key'] for x in after]!=sorted([x['key'] for x in before],reverse=True):raise RuntimeError('Unexpected key ordering')
   for key in {x['key'] for x in before}:
    if [x['pointer'] for x in before if x['key']==key]!=[x['pointer'] for x in after if x['key']==key]:raise RuntimeError('Unstable equal-key order')
   p['after']=after;p['stable_descending_sort_verified']=True
   self.snapshots.append(p)
  ctx.Dr6=0;ctx.EFlags|=0x10000;ctx.ContextFlags=0x10011
  self.check(self.k.Wow64SetThreadContext(self.threads[tid],tracealloc.C.byref(ctx)),'Resume sort observation')
def features(tree):
 offsets=set();ids=set();names=set();constants=set()
 def walk(x):
  if isinstance(x,dict):
   if x.get('kind') in (5,6):offsets.add(x.get('displacement'))
   if x.get('kind')==7 and x.get('immediate'):constants.add(tuple(x['immediate']))
   if x.get('frontend_id') is not None:ids.add(x['frontend_id'])
   if x.get('name'):names.add(x['name'])
   for v in x.values():
    if isinstance(v,(dict,list)):walk(v)
  elif isinstance(x,list):
   for v in x:walk(v)
 walk(tree)
 return dict(offsets=sorted(x for x in offsets if x is not None),ids=sorted(ids),names=sorted(names),constant_words=sorted(constants))
def observe(capture,output,control,function,selection_ids=(),*,caller='recursive'):
 if caller not in CALLERS:raise ValueError('Unsupported canonical-sort caller: '+str(caller))
 capture,output,control=map(pathlib.Path,(capture,output,control))
 expected=tracealloc.object_shape(control)
 if not expected:raise ValueError('Missing same-input ordinary control')
 def factory(*args,**kwargs):return SortTrace(*args,caller=caller,**kwargs)
 with patch.object(tracealloc,'AllocationTrace',factory):result=tracealloc.trace(capture,output,function_filter=function)
 if tracealloc.object_shape(output/'traced.obj')!=expected:raise RuntimeError('Traced output differs from same-input control')
 sorts=[x for x in result['snapshots'] if x['phase']=='sort']
 for x in sorts:x['features']=features(x['before'])
 selected=[x for x in sorts if set(selection_ids).issubset(set(x['features']['ids']))]
 digest=lambda p:hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()
 receipt=dict(backend_sha256=result['backend_sha256'],scope_script_sha256=digest(__file__),debugger_script_sha256=digest(tracealloc.__file__),control_sha256=digest(control),nondebug_sections_and_full_relocations_equal=True,instruction_patches=0,caller=caller,return_address=hex(CALLERS[caller][0]),parent_register=CALLERS[caller][1],scope='Selected caller only; other recursive/nonrecursive/child-list callers are not inferred absent. Canonical merge-sort entry/return in selected pass05/pass08 windows. Comparator, parent/list, return stack, operand identity and stable descending keys validated. Tree decoding is partial; raw memory displacements do not identify constants nested in address expressions.',selection_ids=list(selection_ids),sort_count=len(sorts),selected_count=len(selected),snapshots=result['snapshots'])
 (output/'sort-key-control.json').write_text(json.dumps(receipt,indent=2))
 return dict(sort_count=len(sorts),selected_count=len(selected),unchanged_output=True,selected=[dict(tag=x['tag'],kind=x['kind'],keys_before=[hex(n['key']) for n in x['before']],order_after=[n['pointer'] for n in x['after']],features=x['features']) for x in selected])
if __name__=='__main__':
 import argparse
 ap=argparse.ArgumentParser(description=__doc__)
 ap.add_argument('capture',type=pathlib.Path);ap.add_argument('output',type=pathlib.Path)
 ap.add_argument('--control',type=pathlib.Path,required=True);ap.add_argument('--function',required=True)
 ap.add_argument('--caller',choices=tuple(CALLERS),default='recursive',help='Validated sort caller; default preserves the historical recursive scope')
 ap.add_argument('--symbol-id',action='append',type=lambda v:int(v,0),default=[])
 args=ap.parse_args()
 print(json.dumps(observe(args.capture,args.output,args.control,args.function,args.symbol_id,caller=args.caller),indent=2))
