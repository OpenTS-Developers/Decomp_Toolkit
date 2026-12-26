"""Check that the pinned compiler child failed on the missing IN seed before processing an edited program."""
import ctypes
from pathlib import Path
import re
import subprocess
from unittest.mock import patch

from vc6_lab import check, check_pins
from vc6_capture import invoke
from vc6_inline import BASE
import ws_toolchain


def check_seed(log, temp, events):
    check(len(events)==2 and events[0]['event']=='open' and events[1]==dict(event='return', result=0),
          'Expected one failed IL open')
    path=Path(events[0]['path'])
    check(path.parent==temp and re.fullmatch(r'a[0-9]+in',path.name) and not path.exists(), 'Wrong missing seed')
    expected=f"fatal error C1083: Cannot open compiler intermediate file: '{path}': No such file or directory"
    lines=[line for line in log.splitlines() if line.strip()]
    check(lines and lines[-1]==expected and sum('C1083' in s for s in lines)==1, 'Seed failure message differs')


def capture(unit, directory):
    from vc5il import tracealloc as trace

    class Seed(trace.AllocationTrace):
        def __init__(self):
            super().__init__()
            self.points=tuple(BASE+x for x in (0x67ccf,0x67cd5,0x1ce35,0x19962))
            self.opens=[]
            self.open_tid=None
            self.armed=[]
            owner=self

            class Threads(dict):
                def __setitem__(self, tid, handle):
                    super().__setitem__(tid,handle)
                    if owner.startup_breaks:
                        owner.arm(tid)

            self.threads=Threads()

        def arm(self,tid):
            for thread in self.threads:
                if thread not in self.armed or thread==tid:
                    super().arm(thread)
                    self.armed.append(thread)

        def hit(self,ctx,tid):
            check(ctx.Eip in self.points[:2], 'Unexpected GL dispatch or optimizer entry')
            if ctx.Eip==self.points[0]:
                check(not self.opens and self.read(ctx.Eip,6)==bytes.fromhex('ff1558007a10'), 'Unexpected IL open')
                check(self.u32(ctx.Esp+4)==BASE+0xa0406 and self.read(BASE+0xa0406,3)==b'rb\0','Unexpected stream mode')
                check(self.u32(ctx.Esp+268)==BASE+0x69169,'Unexpected seed call site')
                path=self.read(self.u32(ctx.Esp),260).split(b'\0')[0].decode('mbcs')
                self.open_tid=tid
                self.opens.append(dict(event='open',path=path))
            else:
                check(tid==self.open_tid, 'Thread changed during open')
                check(self.read(ctx.Eip,5)==bytes.fromhex('83c40885c0') and not ctx.Eax,'Compiler read an input stream')
                self.before_error=len(self.events)
                self.opens.append(dict(event='return',result=int(ctx.Eax)))
            ctx.Dr6=0
            ctx.EFlags|=0x10000
            ctx.ContextFlags=0x10011
            self.check(self.k.Wow64SetThreadContext(self.threads[tid],ctypes.byref(ctx)),'resume compiler')

    check_pins(Path(unit.profile['sdk'])/'VC98/Bin')
    observer=Seed()
    launch=ws_toolchain.run
    class Child(subprocess.Popen):
        def communicate(self,input=None,timeout=None):
            if not getattr(self,'debugged',False):
                self.debugged=True
                try:
                    observer.loop(self,timeout)
                except BaseException:
                    self.kill()
                    observer.k.DebugActiveProcessStop(self.pid)
                    self.wait(timeout=10)
                    raise
            return super().communicate(input=input,timeout=10)
    def watch(game,tool,args,**kw):
        check(tool=='cl' and args[-2].startswith('/d1il'),'Unexpected observer request')
        kw['creationflags']=subprocess.CREATE_NO_WINDOW|2
        with patch.object(subprocess,'Popen',Child):
            return launch(game,tool,args,**kw)
    check(not any(unit.temp.iterdir()), 'Private TEMP is not empty')
    with patch.object(ws_toolchain,'run',watch):
        entry=invoke(unit,directory,capture=True)
    check(not any(unit.temp.iterdir()), 'Unexpected output in compiler TEMP')
    check_seed(entry['log'],unit.temp,observer.opens)
    events=observer.events
    check(observer.open_tid in observer.armed and len(events) in (3,4)
          and all(e['phase']=='loader_breakpoint' for e in events[:-2])
          and observer.before_error==len(events)-2 and events[-2]['phase']=='exception'
          and events[-2]['code']=='0xe0005032' and events[-2]['first_chance']==1
          and events[-1]==dict(phase='exit',code=2),'Unverified capture chronology')
    entry['monitor']=dict(threads=observer.armed,open_return_thread=observer.open_tid,events=observer.events)
    entry['seed']=observer.opens
    return entry
