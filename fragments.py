"""Index and query a small pack of native C++ units. All outputs are review leads."""
import argparse
import hashlib
import json
from pathlib import Path
import time

import fragment_extract as extract
import helper_search as S
import helper_tree as H
from vc6_lab import check, publish, sha
from vc6_manifest import label, relative
from vc6_pairs import private
import ws_paths
import ws_toolchain


def implementation():
    return {n:sha(Path(__file__).with_name(n+'.py')) for n in
            ('helper_tree','helper_search','fragment_extract','fragments','vc6_helpers','dune_build','vc6_build','ws_toolchain','dune_nmake','ws_paths','vc6_lab','ws')}


def locate(packet):
    functions = []
    lookup = {}
    locations = {}
    for unit in packet['units']:
        for row in unit['functions']:
            values = dict(row)
            spans = iter(values.pop('spans'))
            def convert(raw, path):
                span = next(spans)
                node = (raw[0],raw[1],*(convert(x,path+(i,)) for i,x in enumerate(raw[2:])))
                locations[id(node)] = (span,path)
                return node
            values['body'] = convert(values['body'], ())
            check(next(spans,None) is None, 'Trailing source locations')
            function = H.Function(**values)
            functions.append(function)
            lookup[function.key] = unit
    return functions, lookup, locations


def query(packet, helper=None, at=None):
    functions, units, locations = locate(packet)
    def excerpt(f, seq):
        unit = units[f.key]
        a, path = locations[id(seq[0])]
        b, _ = locations[id(seq[-1])]
        start, end = a[0], b[1]
        source = unit['source']
        check(0 <= start < end <= len(source), 'Invalid hit span')
        raw = source[start:end].encode('latin1')
        warnings = []
        if unit['diagnostics'] or unit['extra']:
            warnings.append('partial parse or different include set')
        if any(a[2] <= i <= b[3] for i in unit['different']):
            warnings.append('native line differs or expansion origin unavailable')
        if any(t[0] == 'property' or 'volatile' in t[1] for n in seq for t in S.walk(n)):
            warnings.append('property or volatile access')
        return dict(owner=f.key, name=f.name, signature=f.display, clang_name=f.mangled, file=f.file,
                    path=path, span=[start,end], lines=[a[2],b[3]], snippet=raw[:768].decode('mbcs','replace'),
                    clipped=len(raw)>768, digest=hashlib.sha256(raw).hexdigest(), warnings=warnings)

    subject = None
    if helper:
        selected = [f for f in functions if f.name == helper and (not at or at == f'{f.file}:{f.line}')]
        check(len(selected)==1, 'Expected one definition. Check coverage or specify --at code/file.cpp:LINE')
        f, = selected
        subject = excerpt(f,[f.body])
        subject.update(parameters=f.params, result=f.result)
        leads, skipped = S.known(functions,f.key)
        # Separate exploratory lane. Only a single implicit return conversion may be omitted.
        if len(f.body)==3 and f.body[2][0]=='return' and len(f.body[2])==3:
            node=f.body[2][2]
            if node[0]=='read' and len(node)==3 and node[2][0] not in ('p','l','g','type'):
                original=f.body
                try:
                    f.body=('{}','',('return','',node[2]))
                    loose, omitted=S.known(functions,f.key)
                finally:
                    f.body=original
                for hit in loose:
                    hit.caution='Omitted implicit return layer: '+node[1]
                skipped.update({'exploratory '+k:v for k,v in omitted.items()})
                leads.extend(loose)
    else:
        leads, skipped=S.discover(functions)
    # Never use the presentation renderer as a binding or owner identity.
    explicit = []
    if helper:
        for fn in functions:
            for n in S.walk(fn.body):
                if n[0] == 'call' and n[1].split('|')[0] == selected[0].key.split(':',2)[-1]:
                    explicit.append(excerpt(fn,[n]))
    results=[]
    for hit in leads:
        sites=[]
        for f,group,env in hit.sites:
            row=excerpt(f,group)
            row['values']=env
            row['bindings']={k:H.render(v) for k,v in sorted(env.items())}
            sites.append(row)
        sites.sort(key=lambda r:(r['file'],r['span'],r['path']))
        issues={warning for site in sites for warning in site['warnings']}
        if hit.caution:
            issues.add(hit.caution)
        if subject:
            issues.update(subject['warnings'])
        owners=len({r['owner'] for r in sites})
        pattern=hashlib.sha256(json.dumps(hit.pattern,separators=(',',':')).encode()).hexdigest()
        results.append(dict(kind=hit.form, sites=sites, size=hit.size, owners=owners, warnings=sorted(issues),
                            pattern=pattern, lane='exploratory' if issues else 'ordered'))
    results.sort(key=lambda r:(bool(r['warnings']),-r['size'],-r['owners'],r['sites'][0]['file'],
                               r['sites'][0]['span'],r['pattern']))
    unique={}
    explained=[]
    for r in results:
        if r['kind']=='explained':
            explained.append(r)
            continue
        key=tuple((s['owner'],*s['span']) for s in r['sites'])
        unique.setdefault(key,r)
    unknown = {}
    for fn in functions:
        gaps = [locations[id(n)][0] for n in S.walk(fn.body) if n[0]=='?']
        if gaps:
            unknown[fn.key] = gaps
    coverage=[dict(module=u['module'],definitions=len(u['functions']),rejected=u['rejected'],diagnostics=u['diagnostics'],
                   extra=u['extra'],nodes=u['nodes'],unconfirmed_lines=len(u['different'])) for u in packet['units']]
    return dict(schema='fragment-results.v1', game=packet['game'], subject=subject, explicit=explicit, unknown=unknown, results=list(unique.values()),
                explained=explained, duplicates=len(results)-len(unique)-len(explained), skipped=skipped, coverage=coverage,
                scope='Ordered syntax only. Verify macro origin, evaluation count, types, ownership and ordinary caller effects. '
                      'A different receiver, conversion or operand order can refute the hypothesis.')


def verify_parser(packet):
    check(sha(Path(packet['library']))==packet['llvm']==extract.LLVM,'Parser changed')
    binding=Path(packet['binding_dir'])/'clang/cindex.py'
    check(sha(binding)==packet['binding']==extract.BINDINGS['cindex.py'],'Binding changed')


def main(argv):
    p=argparse.ArgumentParser(prog='ws fragments',description=__doc__)
    p.add_argument('game',choices=['ra2','dune2000'])
    p.add_argument('--worker',required=True,type=label)
    p.add_argument('--module',action='append')
    p.add_argument('--library',type=Path)
    p.add_argument('--binding',type=Path)
    p.add_argument('--from-worker',type=label)
    p.add_argument('--digest')
    p.add_argument('--at')
    mode=p.add_mutually_exclusive_group(required=True)
    mode.add_argument('--helper')
    mode.add_argument('--clusters',action='store_true')
    mode.add_argument('--index',action='store_true')
    a=p.parse_args(argv)
    try:
        def folder(name):
            relative(name)
            return private(ws_paths.LOCAL/'workers',ws_paths.worker_root(name,a.game)/'fragments')
        started=time.time_ns()
        producer=implementation()
        out=folder(a.worker)
        out.mkdir(parents=True,exist_ok=False)
        publish(out/'attempt.json',dict(start=started,argv=argv))
        check(not a.at or a.helper,'--at requires --helper')
        if a.from_worker:
            check(a.digest and not (a.module or a.library or a.binding or a.index),'Expected a pinned prior index')
            src=folder(a.from_worker)/'index.json'
            check(sha(src)==a.digest,'Unverified index')
            packet=json.loads(src.read_bytes())
            check(packet['schema']=='fragment-index.v1' and packet['game']==a.game and packet['implementation']==producer,
                  'Wrong profile or changed producer')
            verify_parser(packet)
            for unit in packet['units']:
                check(ws_toolchain.preflight(a.game,tool='cl')['fingerprint']==unit['native']['profile'],'Native profile changed')
                extract.check_files(unit['native'])
        else:
            check(not a.digest and a.module and 1<=len(a.module)<=2 and len(set(a.module))==len(a.module),
                  'Choose one or two distinct modules')
            check(a.binding and a.library,'Provide --binding DIR and --library ABSOLUTE_DLL')
            ci,index=extract.load_parser(a.binding,a.library)
            packet=dict(schema='fragment-index.v1',game=a.game,implementation=producer,library=str(a.library),
                        binding_dir=str(a.binding.resolve()),llvm=extract.LLVM,binding=extract.BINDINGS['cindex.py'],units=[])
            for i,module in enumerate(a.module):
                native=extract.native(a.game,module,out/str(i))
                result=extract.extract(ci,index,native)
                packet['units'].append(dict(result,module=module,native=native))
            src=out/'index.json'
            S.validate(locate(packet)[0])
            verify_parser(packet)
            for unit in packet['units']:
                extract.check_files(unit['native'])
            publish(src,packet)
        digest=sha(src)
        print('Index',digest,src)
        if not a.index:
            result=query(packet,a.helper,a.at)
            check(sha(src)==digest and producer==implementation(),'Changed evidence during search')
            result.update(index=digest,implementation=producer,started=started,ended=time.time_ns())
            publish(out/'results.json',result)
            print('Leads',len(result['results']),'explained',len(result['explained']),sha(out/'results.json'))
            for i,lead in enumerate(result['results'][:5],1):
                site=lead['sites'][0]
                print(i,lead['lane'],lead['owners'],site['file'],site['lines'],ascii(site['signature']))
            print('Unknown regions',sum(map(len,result['unknown'].values())), 'See coverage and warnings before interpretation')
        return 0
    except (ValueError,TypeError,KeyError,StopIteration,IndexError,OSError) as exc:
        p.error(str(exc))
