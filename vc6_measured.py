"""Private, phased collection for VC6 measured inlining. The prediction side uses exported evidence only."""
import argparse
import json
from pathlib import Path
import shutil
import threading
import time
import tomllib
from unittest.mock import patch

from vc6_capture import (invoke, inventory, same_capture, validate_invocation, pdb_identity, obj_identity)
from vc6_lab import Unit, check, child, control, publish, sha, worker
from vc6_manifest import relative, fields, label, digest, edit_range, render, directives
from vc6_pairs import private, source_inputs
from vc6_measure_front import read_front, fingerprint
import vc6_diagnose as diag
import vc6_hypotheses as h
import ws_paths
import ws_toolchain


def read(path):
    def unique(pairs):
        row = dict(pairs)
        check(len(row) == len(pairs), 'Duplicate JSON keys')
        return row
    return json.loads(path.read_bytes(), object_pairs_hook=unique)


def seal(directory):
    return {f.relative_to(directory).as_posix(): sha(f) for f in h.tree_files(directory)}


def implementation():
    names = ['vc6_seed', 'vc6_helpers', 'vc6_measured', 'vc6_measure_front', 'vc6_derive', 'vc6_frontend', 'vc6_inline', 'vc6_infer', 'vc6_inverse',
             'vc6_predict', 'vc6_tuples', 'vc6_callmap', 'vc6_capture', 'vc6_manifest', 'vc6_lab', 'vc6_pairs', 'vc6_build',
             'vc6_diagnose', 'vc6_hypotheses', 'vc6_sites', 'vc6_targets', 'ws', 'ws_toolchain', 'normalized_objects']
    result={s:sha(Path(__file__).with_name(s+'.py')) for s in names}
    result['vc5il/tracealloc']=sha(Path(__file__).parent/'vc5il/tracealloc.py')
    return result


def validate(spec):
    fields(spec,'schema game units edit limits probe scope')
    check(spec['schema']=='vc6-measure.v1' and spec['game'] in ('ra2','yr','tibsun'), 'Unsupported measurement')
    check(isinstance(spec['scope'],str) and spec['scope'].strip(), 'Describe excluded consumers and review scope')
    limits = spec['limits']
    fields(limits,'passes seconds disk_mib memory_mib')
    for k,bound in [('passes',256),('seconds',3600),('disk_mib',8192),('memory_mib',8192)]:
        check(type(limits[k]) is int and 0 < limits[k] <= bound, 'Invalid '+k)
    units=spec['units']
    check(type(units) is list and 1 <= len(units) <= 4, 'Expected one to four explicit units')
    seen=set()
    for u in units:
        fields(u,'module roots protected va')
        key=relative(u['module'])
        check(key.parts[0]=='code' and len(key.parts)>1 and u['module'].lower() not in seen, 'Unknown or duplicate module')
        seen.add(u['module'].lower())
        check(isinstance(u['roots'],list) and isinstance(u['protected'],list) and 1 <= len(u['roots']) <= 5, 'List named roots')
        names=u['roots']+u['protected']
        check(all(isinstance(n,str) and n and n.isascii() for n in names) and len(names)==len(set(names)), 'Use unique native names')
        check(u['va'] is None if spec['probe'] else type(u['va']) is int and u['va']>0, 'Expected first root VA for real unit')
    e=spec['edit']
    fields(e,'file find replace source_sha256 review')
    check(isinstance(e['review'],str) and e['review'].strip(), 'Missing receiver, conversions, macros, side effects and path review')
    relative(e['file'])
    if spec['probe'] is not None:
        check(len(units)==1 and e['file']=='probe.cpp' and spec['probe'], 'Only a single standalone probe is supported')
        private(ws_paths.LOCAL/'scratch', Path(spec['probe']))


class Meter:
    """Charge each launch, including /E. NMAKE builds a single selected target. Sample RSS with children."""
    def __init__(self, spec, root, stage):
        import psutil
        self.proc=psutil.Process()
        self.limits=spec['limits']
        self.root=root
        self.game=spec['game']
        self.log=stage/'meter.json'
        self.calls=[]
        self.started=time.monotonic()
        self.peak=0
        self.done=threading.Event()
        self.issue=None
        self.prior=[read(p) for p in (child(root, x+'/meter.json') for x in ('baseline','trace','capture','verify')) if p.exists()]
        self.launch=ws_toolchain.run
        self.action=stage.name

    def sample(self):
        import psutil
        try:
            while not self.done.is_set():
                rss=0
                for proc in [self.proc]+self.proc.children(recursive=True):
                    try:
                        rss+=proc.memory_info().rss
                    except psutil.NoSuchProcess:
                        pass
                self.peak=max(rss,self.peak)
                self.done.wait(.2)
        except Exception as exc:
            self.issue=str(exc)

    def guard(self):
        count=sum(len(x['calls']) for x in self.prior)+len(self.calls)
        elapsed=sum(x['seconds'] for x in self.prior)+time.monotonic()-self.started
        size=h.usage(self.root)
        check(not self.issue and self.peak<=self.limits['memory_mib']*1048576, 'Memory limit or sampling error')
        check(size<=self.limits['disk_mib']*1048576 and elapsed<=self.limits['seconds'], 'Disk or time limit')
        check(count<=self.limits['passes'], 'Launch limit')
        return count,elapsed

    def run(self,game,tool,args,**kw):
        count,elapsed=self.guard()
        check(count<self.limits['passes'] and game==self.game and tool in ('cl','nmake'), 'Launch outside plan')
        cmd=list(map(str,args))
        if self.action=='capture':
            check(tool=='cl' and ('/E' in cmd or cmd[-2].startswith('/d1il'))
                  and all(not x.lower().startswith('/d2') for x in cmd), 'No edited back end before sealing')
        record=dict(tool=tool,args=cmd,started=time.time_ns(),observation=bool(kw.get('creationflags',0)&2))
        self.calls.append(record)
        kw['timeout']=min(kw.get('timeout',120),max(1,self.limits['seconds']-elapsed))
        result=self.launch(game,tool,args,**kw)
        record.update(exit=result.returncode,ended=time.time_ns())
        return result

    def execute(self,fn):
        thread=threading.Thread(target=self.sample,daemon=True)
        thread.start()
        try:
            with patch.object(ws_toolchain,'run',self.run):
                value=fn()
            self.guard()
            return value
        finally:
            self.done.set()
            thread.join()
            publish(self.log,dict(calls=self.calls,seconds=time.monotonic()-self.started,peak_sampled=self.peak,bytes=h.usage(self.root),
                                  sampling_error=self.issue))


def sample_spec(spec,root):
    game=spec['game']
    src=ws_paths.source(game)
    recipe=src.parent/'build.vc6.toml'
    files,closures,units={},[],[]
    for i,desc in enumerate(spec['units']):
        where=child(root,'deps'+str(i))
        where.mkdir()
        unit=Unit(game,desc['module'],None,where)
        deps=source_inputs(dict(unit=unit.metadata()))
        closures.append(deps)
        files.update({k:v for k,v in deps.items() if not Path(k).is_absolute()})
        file=unit.name+'.cpp'
        check(file in deps, 'Unbound module input')
        units.append(dict(module=desc['module'],file=file,function=desc['roots'][0],protected=desc['roots'][1:]+desc['protected']))
    for k in tomllib.loads(recipe.read_text()).get('import_libraries',[]):
        files[k]=sha(child(src,k))
    profile=dict(files=files,units=units,description=sha(recipe),profile=unit.profile['fingerprint'],
                 project=diag.project_hash(ws_paths.game(game)['project']))
    return dict(kind='sample',profiles={game:profile},closures=closures)


def files_for(spec,base):
    if spec['probe']:
        f=private(ws_paths.LOCAL/'scratch',Path(spec['probe']))
        check(0<f.stat().st_size<=65536,'Invalid probe length')
        return {'probe.cpp':f.read_bytes()}
    game=spec['game']
    hashes=base['profiles'][game]['files']
    files={k:child(ws_paths.source(game),relative(k)).read_bytes() for k in hashes}
    check({k:digest(v) for k,v in files.items()}==hashes,'Source inventory changed')
    return files


def anchor(spec,files):
    edit=spec['edit']
    key=edit['file']
    check(key in files and digest(files[key])==edit['source_sha256'],'Stale edit source')
    op={k:edit[k] for k in ('file','find','replace')}
    _,start,end,_=edit_range(files,op)
    check(not directives(edit['find'].encode('latin1')) and not directives(edit['replace'].encode('latin1')), 'No directive edits')
    return dict(**op,first=files[key].count(b'\n',0,start)+1,last=files[key].count(b'\n',0,end-1)+1,offset=start)


def checkout(spec,base,folder,edited):
    files=files_for(spec,base)
    e=anchor(spec,files)
    op={k:e[k] for k in ('file','find','replace')}
    choices=['trial'] if edited else []
    if spec['probe']:
        out=child(folder,'code')
        out.mkdir()
        src=render(files,[op] if edited else [])['probe.cpp']
        with child(out,'probe.cpp').open('xb') as f:
            f.write(src)
        return out, {'probe.cpp':digest(src)}
    game=spec['game']
    trial=dict(base,alternatives={'trial':dict(edits={game:[op]})})
    return h.checkout(trial,game,choices,files,folder)


def make_unit(spec,src,folder,desc):
    from vc6_capture import configure_probe
    unit=Unit(spec['game'],desc['module'],None if spec['probe'] else src,folder)
    if spec['probe']:
        f=child(folder,'probe.cpp')
        with f.open('xb') as out:
            out.write((src/'probe.cpp').read_bytes())
        configure_probe(unit)
        check(list(unit.inputs)==[str(f)],'Probe must be self-contained')
    return unit


def ordinary(spec,base,src,folder):
    observations=[]
    game=spec['game']
    for i,desc in enumerate(spec['units']):
        loc=child(folder,'unit'+str(i))
        if not spec['probe']:
            profile=base['profiles'][game]
            row=h.observe('sample',game,profile,profile['units'][i],src,loc)
            h.verify(loc,row)
            evidence=read(loc/'evidence.json')
            check(evidence['row']['target_va']==desc['va'] and evidence['row']['pairing_rule']=='exact linkage name'
                  and evidence['row']['base_name']==desc['roots'][0], 'Unit linkage or VA drift')
            check(not row['unknown'] or desc['roots'][0] not in row['unknown'], 'Unbound primary definition')
        else:
            loc.mkdir()
            u=make_unit(spec,src,loc,desc)
            a=invoke(u,loc/'ordinary')
            b=invoke(u,loc/'repeat')
            u.verify()
            check(control(loc/'ordinary/unit.obj')==control(loc/'repeat/unit.obj'),'Probe repeat mismatch')
            row=dict(unit=u.metadata(),ordinary=a,repeat=b,normalized=control(loc/'ordinary/unit.obj')[0],issues=[],unknown={})
        for label in ('ordinary','repeat'):
            check(obj_identity((loc/label/'unit.obj').read_bytes())==pdb_identity((loc/label/'compiler.pdb').read_bytes()),
                  'Stale ordinary PDB')
        observations.append(row)
    return observations


def signatures(folder):
    """Report every native definition including helpers absent from comparison rows."""
    import struct
    obj=child(folder,'ordinary/unit.obj')
    blob=obj.read_bytes()
    table,n=struct.unpack_from('<II',blob,8)
    names=[]
    i=0
    while i<n:
        raw,value,section,kind,storage,aux=struct.unpack_from('<8sIhHBB',blob,table+18*i)
        i+=aux+1
        if section>0 and kind==32:
            if not any(raw[:4]):
                begin=table+18*n+int.from_bytes(raw[4:],'little')
                raw=blob[begin:blob.index(0,begin)]
            names.append(raw.rstrip(b'\0').decode('latin1'))
    defs={}
    for name in names:
        try:
            defs[name]=h.bounded(blob,name)
        except ValueError as exc:
            defs[name]=dict(unknown=str(exc))
    shape=control(obj)[2]
    return dict(code=defs,storage=fingerprint([sec for sec in shape if not sec[2]&0x20]),
                sections=[dict(name=tag,size=size,flags=flags,data=fingerprint(data),bindings=fingerprint(refs))
                          for tag,size,flags,data,refs in shape])


def export_a(spec,base,root,folder):
    src,hashes=checkout(spec,base,folder,False)
    layout=ordinary(spec,base,src,folder)
    packet=child(folder,'packet')
    packet.mkdir()
    source=files_for(spec,base)
    edit=anchor(spec,source)
    shutil.copytree(src,packet/'code')
    publish(packet/'question.json',spec)
    for i,row in enumerate(layout):
        loc=folder/f'unit{i}'
        dest=packet/f'unit{i}'
        dest.mkdir()
        if not spec['probe']:
            check(base['closures'][i]==row['inputs'],'Private baseline has different dependencies')
            for n in ('detail.json','scores.json','evidence.json'):
                shutil.copyfile(loc/n,dest/n)
        shutil.copyfile(loc/'ordinary/unit.obj',dest/'unit.obj')
        publish(dest/'controls.json',row)
        publish(dest/'inventory.json',signatures(loc))
    return dict(profile=base,hashes=hashes,edit=edit,observations=layout)


def checked_inputs(spec,unit,src,desc,expected,new=False):
    check(unit['game']==spec['game'] and 'code/'+unit['module']==desc['module'], 'Wrong trace subject')
    check(unit['args']==expected['unit']['args'] and unit['preflight']==expected['unit']['preflight'], 'Compiler profile changed')
    if spec['probe']:
        check(list(unit['inputs'].values())==[sha(src/'probe.cpp')], 'Different standalone input')
    else:
        check(Path(unit['source'])==src, 'Foreign trace checkout')
        inputs=source_inputs(dict(unit=unit))
        wanted=dict(expected['inputs'])
        key=spec['edit']['file']
        if new and key in wanted:
            wanted[key]=sha(child(src,key))
        check(inputs==wanted,'Changed dependency closure or undeclared input')


def traces(spec,src,collection,folder,public,ordinary_base=None):
    import vc6_frontend as frontend
    from vc6_inline import combine
    from vc6_callmap import associate
    from vc6_targets import summarize

    rows=[]
    for i,(desc,unit) in enumerate(zip(spec['units'],collection['observations'],strict=True)):
        ordinary_root=(ordinary_base or src.parent)/f'unit{i}'
        expected=control(ordinary_root/'ordinary/unit.obj')
        info=signatures(ordinary_root)['code']
        for j,name in enumerate(desc['roots']):
            loc=child(folder,f'r{i}_{j}')
            loc.mkdir()
            opts=argparse.Namespace(game=spec['game'],module=desc['module'],source=None if spec['probe'] else src,
                                    probe=src/'probe.cpp' if spec['probe'] else None,sites=True,unit_sites=False,timeline=False,
                                    function=name[1:] if name.startswith('@') else name,retain=None)
            frontend.run(opts,loc)
            r=read(loc/'tuples.json')
            t=r['inline']
            check(t['root']==name and t['sites'] is not None, 'No exact measured root')
            checked_inputs(spec,r['unit'],src,desc,unit)
            check(all(control(loc/n)==expected for n in ['before/unit.obj','after/unit.obj','observed.obj',
                                                         'events.obj','audit.obj','capture-feed/unit.obj','repeat-feed/unit.obj']),
                  'Ordinary and traced unit differ')
            events=read(loc/'events.json')
            combine(events,read(loc/'audit.json'))
            check(all(t[k]==v for k,v in events.items()),'Trace changed')
            check(associate(r,t)==r['association'],'Unstable placement')
            record=dict(unit=i,root=name,trace=t,association=r['association'],producer=sha(loc/'tuples.json'),
                        original=unit['normalized'],signature=info.get(name),issues=unit['issues'])
            if public:
                front=read_front(loc/'capture',r['unit'],r['runs']['capture']['streams'],probe=bool(spec['probe']))
                record.update(front=front,edit=collection['edit'],controls=r['runs'],profile=r['unit'],raw=[read(loc/'events.json'),read(loc/'audit.json')])
                if not spec['probe'] and not j:
                    ev=read(ordinary_root/'evidence.json')
                    record['transfers']=summarize(t,ev['site']['transfers'])
            rows.append(record)
    return rows


def validate_front(record):
    fields(record,'schema streams framing bodies total unobserved prelude')
    check(record['schema']=='vc6-front.v1','Unknown front-end evidence')
    fields(record['streams'],'in ex gl sy')
    fields(record['framing'],'records kinds embedded observed')
    check(record['framing']['observed'] is False,'Expected isolated C1 evidence')
    check(record['total']==len(record['bodies'])+record['unobserved'],'Inconsistent C1 totals')
    for item in record['framing']['embedded']:
        fields(item,'offset handle start end tag owner')
    for b in record['bodies']:
        fields(b,'name handle unique cost formals flags ex count sy sy_hash ops opcodes calls lines')
        for c in b['calls'] or []:
            fields(c,'name line file signature address call end nested')


    def number(x):
        return type(x) is int
    def hash_value(x):
        import re
        return isinstance(x,str) and re.fullmatch('[a-f0-9]{64}',x)
    check(all(hash_value(v) for v in [*record['streams'].values(),record['prelude']]),'Invalid stream identities')
    kinds=record['framing']['kinds']
    check(type(kinds) is dict and all(str(k) in '1 2 4 8 9 10 11 14 16 18'.split() and number(v) and v>0
                                    for k,v in kinds.items()) and sum(kinds.values())==record['framing']['records'], 'Invalid kind counts')
    check(number(record['total']) and number(record['unobserved']) and record['unobserved']>=0, 'Invalid body totals')
    for item in record['framing']['embedded']:
        check(all(number(v) or (k=='owner' and v is None) for k,v in item.items()),'Invalid embedded prefix')
    for b in record['bodies']:
        check(all(hash_value(b[k]) for k in ('sy_hash','ops','opcodes')) and isinstance(b['name'],str)
              and type(b['unique']) is bool and all(number(b[k]) for k in ('count','cost','handle','formals','flags')), 'Invalid definition fields')
        for k in ('ex','sy'):
            x=b[k]
            check(type(x) is list and len(x)==2 and all(number(n) for n in x) and 0<=x[0]<x[1],'Invalid span')
        for pair in b['lines']:
            check(type(pair) is list and len(pair)==2 and number(pair[1]) and isinstance(pair[0],str), 'Invalid coordinate')
        check(b['calls'] is None or type(b['calls']) is list, 'Invalid call list')
        for c in b['calls'] or []:
            check(all(isinstance(c[k],str) or c[k] is None for k in ('file','name')) and
                  all(number(c[k]) or c[k] is None for k in ('address','line','call','end','nested')), 'Unexpected call data')
            a=c['signature']
            check(type(a) is list and len(a)==2 and number(a[1]) and type(a[0]) is list and len(a[0])==2
                  and all(number(x) for x in a[0]), 'Invalid call signature')


def decoration_sources(source, baseline, current):
    """Match the import-library sources generated by vc6_build.prepare from the selected build description."""
    description = source.parent / 'build.vc6.toml'
    libraries = tomllib.loads(description.read_text()).get('import_libraries', [])
    check(type(libraries) is list, 'Unexpected import-library list')
    names = []
    for path in libraries:
        definition = relative(path)
        check(definition.suffix.lower() == '.def', 'Unexpected import-library definition')
        names.append(definition.stem + '_decoration.c')
    check(len(set(n.lower() for n in names)) == len(names), 'Duplicate decoration source')
    for folder in (baseline, current):
        actual = {f.name for f in folder.glob('*_decoration.c')}
        check(actual == set(names), 'Import source inventory disagrees with recipe')
    for name in names:
        check(sha(child(baseline, name)) == sha(child(current, name)), 'Import source changed')
    return names


def clean_capture(folder,src,hashes,spec,project=None):
    """Allow only artifacts explicitly produced by the capture operation."""
    allowed={'attempt.json','seal.json'}
    if not spec['probe']:
        allowed.add('build.vc6.toml')
        check(diag.project_hash(folder/'project')==diag.project_hash(ws_paths.game(spec['game'])['project']),
              'Unexpected comparison project change')
        check(project is not None and seal(folder/'project')==project,'C1 comparison project inventory changed')
        allowed.update('project/'+key for key in project)
    allowed.update('code/'+k for k in hashes)
    check(seal(src)==hashes, 'C1 checkout drift')
    for i in range(len(spec['units'])):
        prefix=f'c1_{i}/'
        location=folder/f'c1_{i}'
        expected=ws_paths.source(spec['game']) if spec['probe'] else src
        check((location/'source').is_junction() and (location/'source').resolve()==expected.resolve(), 'Changed source link')
        names = ['build.nmk', 'link.rsp', 'linker.json']
        names.extend(decoration_sources(expected, folder.parent / 'baseline' / f'unit{i}', location))
        if spec['probe']:
            names.append('probe.cpp')
        allowed.update(prefix+key for key in names)
        for sub in ('capture','repeat'):
            allowed.update(prefix+sub+'/'+key for key in ('in','ex','gl','sy','db','compiler.pdb','invocation.json'))
    check(not (folder/'result.json').exists() and set(artifacts(folder))==allowed, 'Unexpected file in C1-only stage')


def front_only(spec,base,folder,baseline):
    from vc6_seed import capture
    # This branch must never call ordinary(), frontend.run(), a feed or the probe forecast driver.
    src,hashes=checkout(spec,base,folder,True)
    project=None if spec['probe'] else seal(folder/'project')
    check({k for k in hashes if hashes[k]!=baseline['hashes'][k]}=={spec['edit']['file']},'Wrong edit set')
    rows=[]
    for i,desc in enumerate(spec['units']):
        where=child(folder,f'c1_{i}')
        where.mkdir()
        unit=make_unit(spec,src,where,desc)
        checked_inputs(spec,unit.metadata(),src,desc,baseline['observations'][i],True)
        receipts=[]
        for key in ('capture','repeat'):
            check(not unit.target.exists() and not unit.pdb.exists() and not list(unit.temp.glob('a*in')), 'Stale back-end seed or output')
            opened=time.time_ns()
            item=capture(unit,where/key)
            validate_invocation(item,unit,'/d1il')
            check(not unit.target.exists() and not list(unit.temp.glob('a*in')), 'Edited compiler output or seed')
            check('Cannot open compiler intermediate file' in item['log'] and 'No such file or directory' in item['log'], 'Unverified C1 failure')
            stream=inventory(where/key)
            check(stream==item['streams'] and set(seal(where/key))=={'in','ex','gl','sy','db','compiler.pdb','invocation.json'},
                  'Unexpected file in front-end capture')
            check(stream['pdb']==sha(where/key/'compiler.pdb') and pdb_identity((where/key/'compiler.pdb').read_bytes()),'Invalid capture PDB')
            receipts.append(dict(start=opened,end=time.time_ns(),invocation=item))
        same_capture(where/'capture',where/'repeat')
        unit.verify()
        front=read_front(where/'capture',unit.metadata(),receipts[0]['invocation']['streams'],probe=bool(spec['probe']))
        rows.append(dict(front=front,receipts=receipts,profile=unit.metadata()))
    clean_capture(folder,src,hashes,spec,project)
    return dict(hashes=hashes,units=rows)


def assess(spec,root,folder,baseline,capture):
    src=child(root,'capture/code')
    base=baseline['profile']
    check(seal(src)==capture['hashes'],'Edited source changed')
    actual=ordinary(spec,base,src,folder)
    changes=[]
    for i,(before,after) in enumerate(zip(baseline['observations'],actual,strict=True)):
        check(before['unit']['args']==after['unit']['args'] and before['unit']['preflight']==after['unit']['preflight'],
              'Different compiler settings')
        checked_inputs(spec,after['unit'],src,spec['units'][i],before,True)
        old=root/'baseline'/f'unit{i}'
        new=folder/f'unit{i}'
        left,right=signatures(old),signatures(new)
        a,b=left['code'],right['code']
        changed={}
        moved=[]
        unknown=[]
        declared=set(spec['units'][i]['roots']+spec['units'][i]['protected'])
        for name in sorted(a.keys() | b.keys() | declared):
            if name not in a and name not in b:
                unknown.append(name)
            elif name not in a or name not in b:
                changed[name]=['added' if name in b else 'removed']
            elif 'unknown' in a[name] or 'unknown' in b[name]:
                unknown.append(name)
            else:
                if a[name]['placement']!=b[name]['placement']:
                    moved.append(name)
                diff=[k for k in a[name] if k!='placement' and a[name][k]!=b[name][k]]
                if diff:
                    changed[name]=diff
        row=dict(changed=changed,placements=moved,unknown=unknown,storage=left['storage']!=right['storage'],
                 before=left,after=right,same_normalized=before['normalized']==after['normalized'])
        if not spec['probe']:
            row['report']=h.delta(before,after,base['profiles'][spec['game']]['units'][i],old,new)
            prior=read(old/'evidence.json')
            current=read(new/'evidence.json')
            check(all(prior['snapshot'][k]==v for k,v in current['snapshot'].items() if k!='description')
                  and all(prior['coverage'][k]==current['coverage'][k] for k in ('settings','project_digest')), 'Comparator drift')
        changes.append(row)
    observation=dict(observations=actual)
    sites=traces(spec,src,observation,folder,False,ordinary_base=folder)
    for row in sites:
        i=row['unit']
        j=spec['units'][i]['roots'].index(row['root'])
        trace=read(folder/f'r{i}_{j}'/'tuples.json')
        streams=capture['units'][i]['front']['streams']
        check(all(trace['runs']['capture']['streams'][s]==v for s,v in streams.items()), 'Post-seal C1 streams changed')
    return dict(units=actual,changes=changes,sites=sites)


def packet_result(packet,refined=None):
    """Pure offline computation. No paths from an export are opened."""
    from vc6_derive import forecast
    check(packet['schema']=='vc6-b.v1' and set(packet)=={'schema','roots','prior','game'},'Unexpected baseline packet')
    check(packet['roots'],'No measured roots')
    if refined is not None:
        check(set(refined)=={'schema','prior','game','front'} and refined['schema']=='vc6-c.v1' and refined['game']==packet['game']
              and refined['prior']==fingerprint(packet), 'Mismatched or contaminated C1 packet')
        check(len(refined['front'])==len({r['unit'] for r in packet['roots']}),'Wrong C1 unit coverage')
        for f in refined['front']:
            validate_front(f)
    results=[]
    for row in packet['roots']:
        validate_front(row['front'])
        later=refined['front'][row['unit']] if refined is not None else None
        results.append(dict(root=row['root'],unit=row['unit'],forecast=forecast(row,later)))
    return dict(schema='vc6-machine.v1',step='B' if refined is None else 'C',roots=results,baseline=fingerprint(packet),
                refinement=fingerprint(refined) if refined else None)


def compute(args,root):
    check(not (root/'prediction.json').exists() and not (root/'attempt.json').exists(),'Choose a new prediction worker')
    publish(root/'attempt.json',dict(started=time.time_ns()))
    check(sha(args.input)==args.digest,'Missing or stale baseline digest')
    packet=read(args.input)
    check(packet['game']==args.game,'Wrong game packet')
    refined=None
    if args.refinement:
        check(sha(args.refinement)==args.refinement_digest,'Stale C1 packet')
        refined=read(args.refinement)
    result=packet_result(packet,refined)
    check(sha(args.input)==args.digest and (refined is None or sha(args.refinement)==args.refinement_digest),'Packet changed during prediction')
    result.update(packet=args.digest,edited=args.refinement_digest,producer=implementation(),finished=time.time_ns())
    publish(root/'prediction.json',result)
    for row in result['roots']:
        item=row['forecast']
        if 'reason' in item:
            print(row['root'],'unknown',item['reason'])
        else:
            report=item['result']
            print(row['root'],item['owner'],item['rule']['form'],item['domain'],report['verdict'],report['counts'])
            example=report['trials'][0]['cases'][0]
            print('First scenario: earliest change',example['first_change'],'stop',example['stop'])
    print('Prediction',sha(root/'prediction.json'),root/'prediction.json')


STAGES=('baseline','trace','capture','verify')


def artifacts(directory):
    """Fingerprint ordinary artifacts, skipping only the workspace compiler source junction."""
    result={}
    def walk(folder):
        for f in folder.iterdir():
            if f.is_junction():
                check(f.name=='source' and len(f.relative_to(directory).parts)==2 and
                      f.parent.name.startswith(('unit','deps','r','c1_')), 'Unexpected junction in measurement')
                continue
            check(not f.is_symlink(),'Unexpected symbolic link')
            if f.is_dir():
                walk(f)
            elif f != directory/'result.json':
                result[f.relative_to(directory).as_posix()]=sha(f)
    walk(directory)
    return result


def prior_runs(args,root,spec):
    old={}
    for step in STAGES[:STAGES.index(args.action)]:
        folder=child(root,step)
        receipt=child(folder,'result.json')
        record=read(receipt)
        check(record['spec']==spec and record['implementation']==implementation(),'Changed question or measurement tool')
        check(record['artifacts']==artifacts(folder),'Prior artifacts changed')
        check(record['previous']=={key:v['digest'] for key,v in old.items()},'Broken stage chain')
        old[step]=dict(digest=sha(receipt),record=record['result'])
    if old:
        check(args.previous==old[STAGES[len(old)-1]]['digest'],'Expected the previous result digest')
        base=old['baseline']['record']
        check(anchor(spec,files_for(spec,base['profile']))==base['edit'],'Baseline edit changed')
        if not spec['probe']:
            for i,rec in enumerate(base['observations']):
                h.verify(root/'baseline'/f'unit{i}',rec)
    return old


def authorization(args,root,folder,old):
    if args.action not in ('capture','verify'):
        return None
    check(args.answers and sha(args.answers)==args.answers_digest,'Seal the answers before advancing')
    answers=read(args.answers)
    fields(answers,'previous forecasts prediction')
    check(answers['previous']==args.previous and type(answers['forecasts']) is list and
          1<=len(answers['forecasts'])<=2 and all(isinstance(s,str) and s.strip() for s in answers['forecasts']), 'Missing reader answers')
    machine=answers['prediction']
    b=root/'trace/packet.json'
    c=root/'capture/packet.json' if args.action=='verify' else None
    check(machine['packet']==sha(b) and machine['edited']==(sha(c) if c else None) and machine['producer']==implementation(),
          'Prediction packet or producer changed')
    expected=packet_result(read(b),read(c) if c else None)
    check(set(machine)==set(expected)|{'packet','edited','producer','finished'}
          and fingerprint({k:machine[k] for k in expected})==fingerprint(expected),'Machine output changed')
    check(sha(args.answers)==args.answers_digest,'Answer file changed')
    publish(folder/'seal.json',dict(utc_ns=time.time_ns(),digest=args.answers_digest,answers=answers))
    return sha(folder/'seal.json')


def collect(args,root):
    spec=read(args.input)
    validate(spec)
    check(sha(args.input)==args.digest and spec['game']==args.game,'Stale or foreign question')
    folder=child(root,args.action)
    folder.mkdir()
    publish(folder/'attempt.json',dict(start=time.time_ns(),manifest=args.digest))
    producer=implementation()
    meter=Meter(spec,root,folder)
    def action():
        old=prior_runs(args,root,spec)
        auth=authorization(args,root,folder,old)
        if args.action=='baseline':
            base={} if spec['probe'] else sample_spec(spec,folder)
            outcome=export_a(spec,base,root,folder)
        else:
            baseline=old['baseline']['record']
            if args.action=='trace':
                rows=traces(spec,root/'baseline/code',baseline,folder,True)
                publish(folder/'packet.json',dict(schema='vc6-b.v1',game=spec['game'],prior=args.previous,roots=rows))
                outcome=dict(packet=sha(folder/'packet.json'))
            elif args.action=='capture':
                outcome=front_only(spec,baseline['profile'],folder,baseline)
                publish(folder/'packet.json',dict(schema='vc6-c.v1',game=spec['game'],prior=fingerprint(read(root/'trace/packet.json')),
                                                   front=[r['front'] for r in outcome['units']]))
                outcome['packet']=sha(folder/'packet.json')
            else:
                outcome=assess(spec,root,folder,baseline,old['capture']['record'])
        if auth:
            check(auth==sha(folder/'seal.json'),'Seal changed')
        return outcome,{k:v['digest'] for k,v in old.items()}
    try:
        outcome,previous=meter.execute(action)
        check(implementation()==producer and sha(args.input)==args.digest and read(args.input)==spec,'Question or code changed')
        check({k:v['digest'] for k,v in prior_runs(args,root,spec).items()}==previous,'Inputs changed during collection')
        meter.guard()
        exclude=child(folder,'result.json')
        record=dict(schema='vc6-measurement.v1',spec=spec,previous=previous,result=outcome,implementation=producer,
                    artifacts=artifacts(folder),end=time.time_ns())
        publish(exclude,record)
    except BaseException as exc:
        publish(folder/'failure.json',dict(reason=str(exc),end=time.time_ns()))
        raise
    print(args.action,sha(exclude),'launches',len(meter.calls),'seconds',round(time.monotonic()-meter.started,2),'at',exclude)
    if 'packet' in outcome:
        print('Packet',outcome['packet'])


def main(argv):
    parser=argparse.ArgumentParser(prog='ws measured',description=__doc__)
    parser.add_argument('action',choices=[*STAGES,'predict'])
    parser.add_argument('game')
    parser.add_argument('input',type=Path)
    parser.add_argument('--digest',required=True)
    parser.add_argument('--worker',required=True)
    parser.add_argument('--previous')
    parser.add_argument('--answers',type=Path)
    parser.add_argument('--answers-digest')
    parser.add_argument('--refinement',type=Path)
    parser.add_argument('--refinement-digest')
    args=parser.parse_args(argv)
    try:
        label(args.worker)
        check(args.game in ('ra2','tibsun','yr'),'Expected a supported game')
        check(bool(args.refinement)==bool(args.refinement_digest) and (not args.refinement or args.action=='predict'),'Unexpected C1 input')
        phase='offline' if args.action=='predict' else 'measured'
        private(ws_paths.LOCAL/'workers',ws_paths.LOCAL/'workers'/args.game/args.worker/phase)
        with worker(args,phase) as root:
            if args.action=='predict':
                compute(args,root)
            else:
                collect(args,root)
    except (ValueError,TypeError,KeyError,OSError,IndexError) as exc:
        parser.error(str(exc))
    return 0
