"""Read-only scoped definition inventory; no sorting, rewriting or compiler invocation.

This bounded lexical recognizer retains conditional branches, unsupported groups,
missing identities and unmatched compiler emissions. It is not a C++ preprocessor.
"""
import argparse,ast,collections,csv,hashlib,json,pathlib,re,sys,tomllib
import ws_paths
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ws_paths.TOOLKIT))
from dune_source_layout import dsp_sources,source_memberships


def stripping_pattern():
    # Reuse the fold audit grammar without importing its audit orchestration.
    tree=ast.parse((ws_paths.TOOLKIT/'dune_fold_audit.py').read_text())
    fn=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='classify_ledger_provider')
    for n in ast.walk(fn):
        if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='pattern' for t in n.targets):return ast.literal_eval(n.value)
    raise ValueError('Shared stripping grammar unavailable')

PATTERN=stripping_pattern()
TOKEN=re.compile(r'[A-Za-z_$][\w$]*|0[xX][\da-fA-F]+|\d+|::|\.\.\.|->|[^\s]')
VA=re.compile(r'(?m)^[ 	]*//[ 	]*(?:Original VA:\s*)?(?:0x)?([\da-fA-F]{6,8})\b[^\n]*$')


def mask(text):
    def blank(m):return ''.join('\n' if c=='\n' else ' ' for c in m.group())
    clean=re.sub(PATTERN,blank,text)
    return re.sub(r'(?m)^[ \t]*#(?:[^\n]*\\\n)*[^\n]*',blank,clean)


def signature(tokens,scope):
    values=[t[0] for t in tokens]
    for i,v in enumerate(values):
        if v in ('public','private','protected') and values[i+1:i+2]==[':']:
            tokens=tokens[i+2:];values=values[i+2:];break
    for marker in ('END_COM_MAP','END_CONNECTION_POINT_MAP','END_MSG_MAP'):
        if marker in values:
            i=values.index(marker)+1
            if values[i:i+2]==['(',')']:i+=2
            tokens=tokens[i:];values=values[i:]
    if values and values[0] in ('STDMETHOD','STDMETHOD_'):
        i=values.index('(');depth=1;j=i+1
        while j<len(values) and depth:
            depth+=(values[j]=='(')-(values[j]==')');j+=1
        inner=values[i+1:j-1];name=inner[-1] if inner else ''
        if j<len(values) and values[j]=='(':return ('::'.join(scope+[name]),j,tokens,True)
    depth=0
    for i,v in enumerate(values):
        if v=='=' and depth==0 and 'operator' not in values[:i]:return None
        if v=='(' and depth==0:
            if i==0:return None
            prev=values[i-1]
            if prev in ('__declspec','throw','sizeof','__attribute__'):
                depth=1;continue
            if 'operator' in values[:i]:
                op=values.index('operator');name='operator'+''.join(values[op+1:i]);prefix=values[:op]
                start=op
                while start>=2 and values[start-1]=='::':name=values[start-2]+'::'+name;start-=2
                prefix=values[:start]
                if values[i:i+3]==['(',')','(']:name+='()';i+=2
            else:
                if not re.fullmatch(r'[A-Za-z_$][\w$]*',prev):return None
                name=prev;start=i-1
                if start and values[start-1]=='~':name='~'+name;start-=1
                while start>=2 and values[start-1]=='::':name=values[start-2]+'::'+name;start-=2
                prefix=values[:start]
            if name in ('if','for','while','switch','catch','offsetof','static_cast','reinterpret_cast','assert'):return None
            if any(v in prefix for v in ('typedef','return','new')):return None
            if not prefix and not scope and '::' not in name:return None
            if '::' not in name and scope:name='::'.join(scope+[name])
            return (name,i,tokens,False)
        if v=='(':depth+=1
        elif v==')':depth-=1
    return None


def inventory(text,path='fixture.cpp'):
    clean=mask(text);tokens=[(m.group(),m.start(),m.end()) for m in TOKEN.finditer(clean)]
    pairs={};stack=[];issues=[]
    for i,t in enumerate(tokens):
        if t[0] in ('{','(','['):stack.append(i)
        elif t[0] in ('}',')',']'):
            if not stack or tokens[stack[-1]][0]!={'}':'{',')':'(',']':'['}[t[0]]:
                issues.append({'line':text[:t[1]].count('\n')+1,'reason':'unbalanced delimiter','token':t[0]});continue
            a=stack.pop();pairs[a]=i
    for i in stack:issues.append({'line':text[:tokens[i][1]].count('\n')+1,'reason':'unclosed delimiter','token':tokens[i][0]})
    definitions=[];variables=[];groups=[];declarations=[];anchors=list(VA.finditer(text))
    directives=[(m.start(),m.group().strip()) for m in re.finditer(r'(?m)^[ \t]*#\s*(?:if\w*|else|elif|endif)\b[^\n]*',text)]
    def conditions(at):
        branch=[]
        for pos,d in directives:
            if pos>=at:break
            if re.match(r'#\s*endif',d):
                if branch:branch.pop()
            elif re.match(r'#\s*(else|elif)',d):
                if branch:branch[-1]=d
            else:branch.append(d)
        return branch
    def row(a,b,boundary):
        start=tokens[a][1];end=tokens[b][2]
        candidates=[m for m in anchors if boundary<=m.start()<start]
        return {'source':path,'line':text[:start].count('\n')+1,'end_line':text[:end].count('\n')+1,
            'start':start,'end':end,'comment_start':boundary,'span_sha256':hashlib.sha256(text[boundary:end].encode('latin1')).hexdigest(),
            'va_comments':[hex(int(m.group(1),16)) for m in candidates],'conditional':conditions(start)}
    def walk(lo,hi,scope,kind):
        a=lo;i=lo;boundary=tokens[lo-1][2] if lo else 0
        while i<hi:
            v=tokens[i][0]
            if v in ('(','[') and i in pairs:i=pairs[i]+1;continue
            if v=='{' and i in pairs:
                end=pairs[i];head=tokens[a:i];vals=[t[0] for t in head];sig=signature(head,scope)
                container=next((x for x in ('namespace','class','struct','union') if x in vals),None)
                if container and '(' in vals:container=None
                if container:
                    r=row(a,end,boundary);r.update(category='scope-header',head=' '.join(vals)[:240]);declarations.append(r)
                    at=vals.index(container);name=vals[at+1] if at+1<len(vals) and re.match(r'\w',vals[at+1]) else ''
                    walk(i+1,end,scope+([name] if name else []),container)
                elif vals==['extern']:
                    walk(i+1,end,scope,kind)
                elif sig:
                    name,param,st,macro=sig;tail=[t[0] for t in st[param:]]
                    if ':' in tail and vals and vals[-1] not in (')','const','volatile'):
                        i=end+1;continue
                    a=next(j for j in range(a,i) if tokens[j][1]==st[0][1])
                    depth=0;parts=0;has_arg=False
                    for value,_,_ in st[param+1:]:
                        if value==')' and depth==0:break
                        if value in ('(','['):depth+=1
                        elif value in (')',']'):depth-=1
                        elif value==',' and depth==0:parts+=1
                        elif value!='void':has_arg=True
                    argc=parts+1 if has_arg else 0
                    r=row(a,end,boundary);r.update(argument_count=argc,identifier=name,scope=scope,inline_class=kind in ('class',
                        'struct','union'),method_macro=macro,
                        declared_inline=any(t[0] in ('inline','__inline','__forceinline') for t in st),body_start=tokens[i][1],
                            body_end=tokens[end][2]);definitions.append(r)
                else:
                    r=row(a,end,boundary);r.update(nested_braces=sum(t[0]=='{' for t in tokens[i+1:end]),reason='retained non-function brace group',
                        category='enum' if 'enum' in vals else 'data-initializer' if '=' in vals else 'unsupported-brace-group',head=' '.join(vals)[:240]);groups.append(r)
                i=end+1;a=i;boundary=tokens[end][2];continue
            if v==';':
                vals=[t[0] for t in tokens[a:i]]
                if vals:
                    declaration=row(a,i,boundary)
                    declaration.update(category='prototype' if signature(tokens[a:i],scope) else 'extern-data' if 'extern' in vals else 'typedef' if 'typedef' in vals else 'declaration',
                        head=' '.join(vals)[:240])
                    declarations.append(declaration)
                if vals and not any(x in vals for x in ('extern','typedef','using')):
                    if '=' in vals:
                        eq=vals.index('=');prefix=vals[:eq];category='variable-initializer'
                    elif '(' not in vals:prefix=vals;category='variable-declaration'
                    else:
                        prefix=[];category='prototype-or-unparsed-declaration'
                        r=row(a,i,boundary);r.update(category=category,head=' '.join(vals)[:240]);declarations.append(r)
                    if '[' in prefix:prefix=prefix[:prefix.index('[')]
                    names=[x for x in prefix if re.fullmatch(r'[A-Za-z_$][\w$]*',x)]
                    if len(names)>=2:
                        r=row(a,i,boundary);r.update(identifier=names[-1],scope=scope,category=category);variables.append(r)
                i+=1;a=i;boundary=tokens[i-1][2];continue
            i+=1
    walk(0,len(tokens),[],'file')
    covered=[(r['comment_start'],r['end']) for r in definitions+variables+groups+declarations]
    orphan=[{'line':text[:m.start()].count('\n')+1,'va':hex(int(m.group(1),16)),
        'reason':'VA comment not attached to a recognized declaration'} for m in anchors if not any(a<=m.start()<b for a,b in covered)]
    return {'definitions':definitions,'variables':variables,'declarations':declarations,'brace_groups':groups,
        'syntax_issues':issues,'orphan_va_comments':orphan}


def csv_rows(folder,pattern):
    return [r for p in sorted(folder.glob(pattern)) for r in csv.DictReader(p.open(encoding='utf-8-sig',newline=''))]


def linkage_identifier(name):
    if name.startswith(('??0','??1')):
        cls=name[3:].split('@')[0];return cls+'::'+('~' if name[2]=='1' else '')+cls
    if name.startswith('?') and not name.startswith('??'):
        parts=name[1:].split('@@')[0].split('@');return '::'.join(list(reversed(parts[1:]))+[parts[0]])
    if name.startswith('_'):return name[1:].split('@')[0]
    return None


def order_pairs(rows):
    inversions=[];ties=[];branches=collections.defaultdict(list)
    for r in rows:
        if r.get('va') is not None:branches[tuple(r['conditional'])].append(r)
    for branch,entries in branches.items():
        for left,right in zip(entries,entries[1:]):
            pair={'before':left['identifier'],'before_line':left['line'],'before_va':hex(left['va']),
                'after':right['identifier'],'after_line':right['line'],'after_va':hex(right['va']),'conditional':list(branch)}
            if right['va']<left['va']:inversions.append(pair)
            elif right['va']==left['va']:ties.append(pair)
    return inversions,ties


def resolve_effective_order(definitions):
    """Keep annotation diagnostics independent of verified compiler/native ordering."""
    for d in definitions:
        mapped=[r for r in d['native_coff_candidates'] if r['provider_owner_correspondence']]
        values={int(r['va'],0) for r in mapped}
        variants=sum(x['identifier']==d['identifier'] and x['source']==d['source'] for x in definitions)
        exact=len(values)==1 and len(d['captured_coff_bindings'])==1 and variants==1
        ledger_mapped=[r for r in mapped if r['id'] in d['native_ids'] and int(r['va'],0)==d['va']
            and r['name'] in d.get('compiler_bindings',[])]
        ledger_exact=len(ledger_mapped)==1
        if not exact and ledger_exact:
            mapped=ledger_mapped;values={int(mapped[0]['va'],0)};exact=True
        d['order_va']=next(iter(values)) if exact else d['va']
        d['order_va_basis']='explicit ledger/native ID plus captured compiler binding' if ledger_exact else 'unique captured compiler/native owner binding' if exact else 'VA comment/name ledger'
        d['effective_native_ids']=[r['id'] for r in mapped] if exact else d['native_ids']
        d['annotation_conflict_with_native_binding']=bool(exact and d['va_comments'] and any(int(v,0)!=d['order_va'] for v in d['va_comments']))
        d['logical_scope']=d['identifier'].rsplit('::',1)[0] if '::' in d['identifier'] else ''
        if exact and d['category']=='cross-owner-identity-unresolved':
            d['annotation_owner_conflict']=True
            d['category']='physical-definition'
            d['placement_status']='native-original-body-known; Source annotation refers to another owner'
            d['original_definition_va']=d['order_va']


def physical_order_rows(definitions):
    return [{**d,'va':d['order_va']} for d in definitions if d['category'] in ('physical-definition','inline-class','header-definition')]


def audit(args):
    project=args.project;reference=args.reference
    native_paths=[project/'project.toml']+[p for family in ('modules','symbols','contribs','fold-groups','fold-members',
        'fold-emissions','comparison-units') for p in (project/family).glob('*') if p.is_file()]
    native_hashes={p:hashlib.sha256(p.read_bytes()).hexdigest() for p in native_paths}
    modules=[tomllib.loads(p.read_text()) for p in sorted((project/'modules').glob('*.toml'))]
    memberships=source_memberships(modules);module_names={m['id']:m['name'] for m in modules}
    native=csv_rows(project/'symbols','*.csv');contrib={r['id']:r for r in csv_rows(project/'contribs','*.csv')}
    native_fold_groups={r['id']:r for r in csv_rows(project/'fold-groups','*.csv')}
    native_fold_members=collections.defaultdict(list)
    for member in csv_rows(project/'fold-members','*.csv'):native_fold_members[member['name']].append(member)
    by_id={r['id']:r for r in native};by_native_name=collections.defaultdict(list)
    for r in native:by_native_name[r['name']].append(r)
    by_va=collections.defaultdict(list)
    base=tomllib.loads((project/'project.toml').read_text())['image']['image_base']
    for r in native:
        if r.get('rva'):by_va[base+int(r['rva'],0)].append(r)
    ledger=json.loads(args.ledger.read_text())['records'] if args.ledger else [];build=json.loads(args.build.read_text());builds={r['source']:r for r in build['results']}
    ref_by_name=collections.defaultdict(list)
    for r in csv_rows(reference,'symbols*.csv'):ref_by_name[r['name']].append(r)
    _,providers=dsp_sources();sources=args.sources or sorted(set(providers)|set(builds))
    paths={args.source_root/s for s in sources};owned_root=args.source_root/'code';include_edges=[];queue=list(paths);missing_includes=[]
    while queue:
        p=queue.pop()
        for inc in re.findall(r'(?m)^\s*#\s*include\s*"([^"\n]+)"',p.read_text(encoding='latin1')):
            target=(p.parent/inc.replace('\\','/')).resolve()
            if not target.is_file():target=(owned_root/inc.replace('\\','/')).resolve()
            if not target.is_file():missing_includes.append({'source':p.relative_to(args.source_root).as_posix(),'include':inc})
            if target.is_file() and target.is_relative_to(owned_root):
                include_edges.append((p,target))
                if target not in paths:paths.add(target);queue.append(target)
    initializer_bindings=[r for path in args.initializer_bindings if path.is_file() for r in json.loads(path.read_text())]
    files=[];all_defs=[];all_vars=[];joins=[]
    facts=json.loads(args.fold_facts.read_text()) if args.fold_facts and args.fold_facts.is_file() else {'groups':[]}
    folded_names={m['name']:g for g in facts['groups'] if g.get('reviewed') for m in g['members']}
    includers=collections.defaultdict(set)
    for source in sources:
        reachable={args.source_root/source};changed=True
        while changed:
            old=len(reachable);reachable|={t for p,t in include_edges if p in reachable};changed=len(reachable)>old
        for path in reachable:includers[path].add(source)
    source_hashes={p:hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}
    for p in sorted(paths):
        source=p.relative_to(args.source_root).as_posix();text=p.read_text(encoding='latin1');parsed=inventory(text,source)
        sha=hashlib.sha256(p.read_bytes()).hexdigest();br=builds.get(source);owners=memberships.get(source,set())
        local_ledger=[r for r in ledger if r['source'].replace('\\','/')==source]
        for d in parsed['definitions']:
            records=[r for r in local_ledger if r.get('kind','function')=='function' and r['identifier']==d['identifier'] and (r.get('argument_count') is None or r['argument_count']==d['argument_count'])]
            cvs=[int(v,0) for v in d['va_comments']]
            if len(set(cvs))==1:records=[r for r in records if int(r['va'],16)==cvs[0]] or records
            values=set(cvs)|{int(r['va'],16) for r in records};d['va']=next(iter(values)) if len(values)==1 else None
            d['va_status']='resolved' if len(values)==1 else ('ambiguous' if values else 'missing')
            ids={i for r in records for i in r.get('native_ids',[])};matches=[by_id[i] for i in ids if i in by_id]
            if not matches and d['va'] is not None:matches=[r for r in by_va[d['va']] if r['kind']=='function']
            d['native_ids']=[r['id'] for r in matches];d['native_modules']=sorted({contrib.get(r['contribution'],{}).get('module','') for r in matches})
            d['owned_modules']=sorted(owners);d['ledger_records']=len(records)
            names={n for r in records for n in r.get('raw_linkage_names',[])}
            names|={r['name'] for r in matches if linkage_identifier(r['name'])==d['identifier']}
            d['compiler_bindings']=sorted(names)
            d['captured_coff_bindings']=sorted({f['name'] for tu in includers[p] for f in builds.get(tu,{}).get('coff',
                {}).get('functions',[]) if f['name'] in names or linkage_identifier(f['name'])==d['identifier']})
            names.update(d['captured_coff_bindings'])
            provider_owners=set(owners)|{mid for tu in includers[p] for mid in memberships.get(tu,set())}
            d['native_coff_candidates']=[{'id':r['id'],'name':name,'va':hex(base+int(r['rva'],0)),
                'module':contrib.get(r['contribution'],{}).get('module'),'provider_owner_correspondence':contrib.get(r['contribution'],
                    {}).get('module') in provider_owners}
                for name in d['captured_coff_bindings'] for r in by_native_name[name] if r['kind']=='function' and r.get('rva')]
            cross=bool(matches and owners and not owners.intersection(d['native_modules']))
            folded=any(n in native_fold_members or n in folded_names for n in names) or any(r.get('folded_body') for r in records) or any(r.get('group') for n in names for r in ref_by_name[n])
            d['native_fold_members']=[{'id':m['id'],'group':m['group'],'name':m['name'],'declaration':m['declaration'],
                'body':native_fold_groups.get(m['group'],{}).get('body')} for n in names for m in native_fold_members[n]]
            d['fold_evidence']=[{'body':folded_names[n]['body'],'name':n,'shared_body_va':hex(base+int(folded_names[n]['start']))} for n in names if n in folded_names]
            d['category']='folded-logical-cross-owner' if cross and folded else 'cross-owner-identity-unresolved' if cross else 'folded-logical' if folded else 'inline-class' if d['inline_class'] else 'header-definition' if p.suffix.lower() not in ('.cpp',
                '.c') else 'physical-definition'
            d['original_definition_va']=d['va'] if d['category']=='physical-definition' else None
            d['placement_status']='original-body-va-known' if d['category']=='physical-definition' and d['va_status']=='resolved' else 'shared-body-va-not-logical-placement' if folded else 'unresolved-original-placement'
            all_defs.append(d)
        for r in local_ledger:
            if r.get('kind','function')=='function' and r.get('name_status')!='compiler-generated' and not any(d['identifier']==r['identifier'] and (d['va'] is None or d['va']==int(r['va'],
                16)) for d in parsed['definitions']):
                kinds={by_id[i]['kind'] for i in r.get('native_ids',[]) if i in by_id}
                bindings=[d['identifier'] for d in parsed['definitions'] if set(r.get('raw_linkage_names',[])).intersection(d['captured_coff_bindings'])]
                joins.append({'source':source,'identifier':r['identifier'],'va':r['va'],'native_kinds':sorted(kinds),'captured_binding_candidates':bindings,
                    'reason':'ledger kind omitted but native identity is data' if kinds=={'data'} else 'ledger identifier disagrees with actual definition' if bindings else 'ledger function has no recognized definition in its recorded file'})
        inv,ties=order_pairs([d for d in parsed['definitions'] if d['category']=='physical-definition'])
        logical,logical_ties=order_pairs([d for d in parsed['definitions'] if d['category'].startswith('folded')])
        files.append({'source':source,'sha256':sha,'captured_build_source_current':sha==br.get('source_sha256') if br else None,
            'owned_modules':sorted(owners),'definition_count':len(parsed['definitions']),'physical_inversions':inv,'shared_va_ties':ties,
            'declarations':parsed['declarations'],'logical_inversions':logical,'logical_shared_va_ties':logical_ties,'brace_groups':parsed['brace_groups'],
            'syntax_issues':parsed['syntax_issues'],'orphan_va_comments':parsed['orphan_va_comments']});all_vars.extend(parsed['variables'])
    resolve_effective_order(all_defs)
    for f in files:
        own=[d for d in all_defs if d['source']==f['source']]
        ordinary=physical_order_rows(own)
        f['effective_definition_order']=[{'identifier':d['identifier'],'line':d['line'],'scope':d['logical_scope'],
            'effective_va':hex(d['order_va']) if d['order_va'] is not None else None,'category':d['category'],
            'annotation_status':d['va_status'],'binding_basis':d['order_va_basis'],'native_ids':d['effective_native_ids'],
            'compiler_linkage':d['captured_coff_bindings'],'conditional':d['conditional']} for d in own]
        f['ordinary_out_of_class_inversions']=f['physical_inversions']
        f['physical_inversions'],f['shared_va_ties']=order_pairs(ordinary)
        scopes=collections.defaultdict(list)
        for d in ordinary:scopes[d['logical_scope']].append(d)
        f['logical_scope_inversions']=[{**r,'scope':scope} for scope,defs in scopes.items() for r in order_pairs(defs)[0]]
        branches=collections.defaultdict(list)
        for d in ordinary:
            if d['va'] is not None:branches[tuple(d['conditional'])].append(d)
        constraints=[]
        for entries in branches.values():
            for i,left in enumerate(entries):
                for right in entries[i+1:]:
                    if right['va']<left['va']:
                        constraints.append({'before':left['identifier'],'before_line':left['line'],'before_va':hex(left['va']),
                            'before_category':left['category'],'after':right['identifier'],'after_line':right['line'],
                            'after_va':hex(right['va']),'after_category':right['category']})
        f['all_definition_order_constraints']=constraints
    coff=[];generated=[]
    for source,b in builds.items():
        if source not in sources:continue
        reachable={args.source_root/source};change=True
        while change:
            old=len(reachable);reachable|={t for p,t in include_edges if p in reachable};change=len(reachable)>old
        reachable_sources={p.relative_to(args.source_root).as_posix() for p in reachable};defs=[d for d in all_defs if d['source'] in reachable_sources]
        for f in b['coff']['functions']:
            name=f['name'];ident=linkage_identifier(name);matches=[d for d in defs if name in d['compiler_bindings'] or ident==d['identifier']];mapped=[r for r in ref_by_name.get(name,
                []) if r.get('module') in memberships.get(source,set())]
            row={'source':source,'name':name,'reference_ids':sorted({r['id'] for r in mapped}),'definition_spans':[{'source':d['source'],
                'line':d['line']} for d in matches]}
            if name.startswith(('??__E','??__F')) or re.fullmatch(r'_\$E\d+',name):
                row['category']='generated-initializer' if not name.startswith('??__F') else 'generated-terminator';target=name[5:].split('@')[0] if not name.startswith('_$E') else None;row['variable']=target
                var=[v for v in all_vars if v['source']==source and v['identifier']==target];row['variable_spans']=[{'line':v['line'],
                    'start':v['start'],'end':v['end']} for v in var]
                vas={base+int(r['rva'],0) for r in mapped if r.get('rva')};row['va']=next(iter(vas)) if len(vas)==1 else None
                row['placement_status']='unresolved-variable-or-reference' if not var or len(vas)!=1 else 'resolved'
                explicit=[(binding,g) for binding in initializer_bindings for g in binding['generated']
                    if pathlib.Path(binding['source']).relative_to(args.source_root).as_posix()==source and g['name']==name]
                if len(explicit)==1:
                    binding,g=explicit[0];target=binding['variable'];row['variable']=target
                    var=[v for v in all_vars if v['source']==source and v['identifier']==target]
                    row['binding_evidence']=binding['proof_paths'];row['native_id']=g['id'];row['va']=int(g['va'],0);vas={row['va']}
                    current_hash=hashlib.sha256((args.source_root/source).read_bytes()).hexdigest()
                    accepted_hashes={binding['source_sha256']}|{binding[k]['source_sha256'] for k in ('before','after') if k in binding}
                    declaration_lines=(args.source_root/source).read_text(encoding='latin1').splitlines()
                    valid=bool(len(var)==1 and current_hash in accepted_hashes and declaration_lines[var[0]['line']-1].strip()==binding['declaration_text'])
                    native_id=by_id.get(g['id'],{})
                    row['native_identity_validated']=native_id.get('kind')=='function' and native_id.get('rva') and base+int(native_id['rva'],0)==row['va']
                    row['placement_status']='resolved-explicit-receipt' if valid and row['native_identity_validated'] else 'stale-or-ambiguous-explicit-receipt'
                    row['variable_spans']=[{'line':v['line'],'start':v['start'],'end':v['end']} for v in var]
                    row['captured_object_receipt_sha_match']=any(binding[k]['sha256']==b['object_sha256'] for k in ('before','after') if k in binding)
                    row['receipt_coff_orders']={}
                    for stage in ('before','after'):
                        if stage not in binding:continue
                        records={r['symbol']['name']:r['symbol'] for r in binding[stage]['bindings'] if 'symbol' in r}
                        if name not in records:continue
                        position=(records[name]['section'],records[name]['value']);conflicts=[]
                        for d in defs:
                            if d['source']!=source or d['va'] is None or d['category']!='physical-definition':continue
                            for n in d['captured_coff_bindings']:
                                if n in records:
                                    dp=(records[n]['section'],records[n]['value'])
                                    if (dp<position and d['va']>row['va']) or (dp>position and d['va']<row['va']):conflicts.append(d['identifier'])
                        row['receipt_coff_orders'][stage]={'conflicts':conflicts,'object_sha256':binding[stage]['sha256']}
                if row['placement_status'].startswith('stale'):var=[]
                if var and len(vas)==1:
                    positioned=var[0];va=next(iter(vas));bad=[]
                    for d in defs:
                        if d['source']!=source or d['category']!='physical-definition' or d['va'] is None:continue
                        if (d['start']<positioned['start'] and d['va']>va) or (d['start']>positioned['start'] and d['va']<va):bad.append({'identifier':d['identifier'],
                            'line':d['line'],'va':hex(d['va'])})
                    row['placement_conflicts']=bad
                generated.append(row)
            elif name in folded_names and not matches:
                row['category']='sdk-macro-fold-emission';row['fold_body_id']=folded_names[name]['body']
            elif name.startswith(('??_','__','?__')):row['category']='compiler-generated-thunk-or-runtime'
            elif matches:row['category']='source-definition' if len(matches)==1 else 'ambiguous-source-definition'
            elif mapped and ('@ATL@@' in name or name.startswith('?Atl')):row['category']='sdk-header-provider-coff-mapped'
            elif mapped:row['category']='mapped-header-macro-or-unparsed-provider'
            elif '@ATL@@' in name or name.startswith('?Atl'):row['category']='sdk-abi-coff-emission-native-unresolved'
            else:row['category']='unresolved-coff-provider'
            coff.append(row)
    if any(hashlib.sha256(path.read_bytes()).hexdigest()!=digest for path,digest in native_hashes.items()):
        raise RuntimeError('Native metadata changed during inventory; rerun against a frozen capture')
    if any(hashlib.sha256(path.read_bytes()).hexdigest()!=digest for path,digest in source_hashes.items()):
        raise RuntimeError('Source changed during inventory; rerun after source freeze')
    triage=[]
    for d in all_defs:
        if d['va_status']=='resolved' and d['category']!='cross-owner-identity-unresolved':continue
        mapped=[r for r in d['native_coff_candidates'] if r['provider_owner_correspondence']]
        source_overloads=sum(x['identifier']==d['identifier'] and x['source']==d['source'] for x in all_defs)
        vas={r['va'] for r in mapped}
        classification='known-mapped-out-of-line-binding-missing-or-conflicting-annotation' if len(vas)==1 and len(d['captured_coff_bindings'])==1 and source_overloads==1 else 'source-inline-definition-original-emission-unestablished' if d['inline_class'] or d['declared_inline'] else 'unresolved-source-body-identity'
        if d['category'].startswith('folded'):classification='folded-logical-original-placement-unestablished'
        elif d['category']=='cross-owner-identity-unresolved':classification='cross-owner-correspondence-original-placement-unestablished'
        triage.append({'source':d['source'],'line':d['line'],'identifier':d['identifier'],'category':d['category'],
            'classification':classification,'va_status':d['va_status'],'annotation_values':d['va_comments'],'effective_va':hex(d['order_va']) if d['order_va'] is not None else None,'effective_native_ids':d['effective_native_ids'],
            'source_signature_variants':source_overloads,'native_candidates':d['native_coff_candidates'],'native_fold_members':d['native_fold_members'],
                'shared_body_evidence':d['fold_evidence'],'captured_coff_bindings':d['captured_coff_bindings']})
    generated_triage=[]
    for r in generated:
        if r['placement_status'].startswith('resolved'):continue
        candidates=[{'identifier':v['identifier'],'line':v['line'],'category':v['category']} for v in all_vars if v['source']==r['source'] and not v['scope']]
        generated_triage.append({'source':r['source'],'identifier':r['name'],'line':r['variable_spans'][0]['line'] if r['variable_spans'] else None,
            'category':r['category'],'classification':r['placement_status'],'native_ids':r.get('reference_ids',[]),'emitter_variable':r['variable'],
            'unproved_global_variable_candidates':candidates,'binding_evidence':r.get('binding_evidence',[])})
    counts={'translation_units':len(sources),
        'tu_families':dict(collections.Counter('VQA' if '/vqalib/' in s else 'Movie' if '/moviecode/' in s else 'Network' if '/networkcode/' in s else 'engine' for s in sources)),
                    'tu_suffixes':dict(collections.Counter(pathlib.Path(s).suffix for s in sources)),'source_files_and_owned_includes':len(files),
            'definitions':len(all_defs),'triage_categories':dict(collections.Counter(r['classification'] for r in triage)),
        'categories':dict(collections.Counter(d['category'] for d in all_defs)),'va_status':dict(collections.Counter(d['va_status'] for d in all_defs)),
        'function_VA_unresolved_by_category':dict(collections.Counter(d['category'] for d in all_defs if d['va_status']!='resolved')),
        'physical_definitions_known_va':sum(d['category']=='physical-definition' and d['va_status']=='resolved' for d in all_defs),
        'ordinary_out_of_class_adjacent_inversions':sum(len(f['ordinary_out_of_class_inversions']) for f in files),
        'all_definition_order_constraints':sum(len(f['all_definition_order_constraints']) for f in files),
        'known_va_inline_class_definitions':sum(d['category']=='inline-class' and d['order_va'] is not None for d in all_defs),
        'known_va_header_definitions':sum(d['category']=='header-definition' and d['order_va'] is not None for d in all_defs),
        'annotation_other_owner_conflicts':sum(d.get('annotation_owner_conflict',False) for d in all_defs),
        'effective_known_physical_definitions':sum(d['order_va'] is not None for d in physical_order_rows(all_defs)),
        'annotation_native_binding_conflicts':sum(d['annotation_conflict_with_native_binding'] for d in all_defs),
        'header_scope_inversions':sum(len(f['logical_scope_inversions']) for f in files if f['source'].endswith(('.h','.hpp'))),
        'physical_adjacent_inversions':sum(len(f['physical_inversions']) for f in files),'logical_adjacent_inversions':sum(len(f['logical_inversions']) for f in files),
                    'variable_declaration_statements':len(all_vars),'declarations':sum(len(f['declarations']) for f in files),
            'captured_compiler_function_records':len(coff),'coff_categories':dict(collections.Counter(r['category'] for r in coff)),
        'generated_initializer_unresolved':sum(not r['placement_status'].startswith('resolved') for r in generated),
        'generated_initializer_placement_conflicts':sum(bool(r.get('placement_conflicts')) for r in generated),'ledger_without_definition':len(joins),
        'brace_groups':sum(len(f['brace_groups']) for f in files),'annotation_conflict_sources':dict(collections.Counter(d['source'] for d in all_defs if d['annotation_conflict_with_native_binding'])),
        'unsupported_brace_groups':sum(g['category']=='unsupported-brace-group' for f in files for g in f['brace_groups']),
            'syntax_issues':sum(len(f['syntax_issues']) for f in files),
        'orphan_va_comments':sum(len(f['orphan_va_comments']) for f in files),'unresolved_quoted_include_paths':len({x['include'] for x in missing_includes}),
            'stale_captured_TUs':sum(f['captured_build_source_current'] is False for f in files)}
    return {'schema':1,'read_only':True,'complete_order_claim':False,'inputs':{'project':str(project),'reference':str(reference),
        'build':str(args.build),'ledger':str(args.ledger),'source_root':str(args.source_root),'fold_facts':str(args.fold_facts),
        'initializer_bindings':[str(p) for p in args.initializer_bindings],
            'native_catalog_file_digest':hashlib.sha256(json.dumps({str(p.relative_to(project)):h for p,h in native_hashes.items()},
                sort_keys=True).encode()).hexdigest(),
            'input_sha256':{str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in [args.build,args.ledger,
                args.fold_facts,*args.initializer_bindings] if p and p.is_file()}},'counts':counts,
        'limitations':['All conditional branches retained; no preprocessor configuration guessed. Branches ordered separately; cross-branch constraints unresolved.',
                        'Brace initializer groups retained; macro expansion and SDK source bodies not invented.',
            'COFF records are emissions, not source function counts. Captured bindings may be stale.',
            'Variable inventory counts recognized declaration statements (including fields), not individual declarators or original data objects.',
            'Physical order includes known original-body class/header definitions and cross-scope seams, using unique compiler/native bindings even without a VA annotation.',
            'Folded/shared/cross-owner canonical VAs do not establish independent logical Source placement.',
            'Generated placement requires explicit source/hash/operand/CRT binding receipts; bare compiler-local _$E names never establish a variable emitter.',
            'Unresolved quoted includes may be SDK includes or absent capture files; no ownership or source body is inferred.',
            'Zero known-VA inversions is not a complete-order verdict when missing VAs, unsupported groups or unresolved emissions remain.'],
        'unresolved_quoted_includes':missing_includes,'triage':triage,'generated_triage':generated_triage,'files':files,
            'definitions':all_defs,'variables':all_vars,'ledger_without_definition':joins,'coff_providers':coff,'generated':generated,'module_names':module_names}


def markdown(report):
    lines=['# Source order audit','','Read-only lexical inventory; no source/native/selector changes.','','```json',
        json.dumps(report['counts'],indent=2),'```','','## Physical inversions']
    for f in report['files']:
        for p in f['physical_inversions']:lines.append(f"- {f['source']}: {p['before']} ({p['before_line']}, {p['before_va']}) before {p['after']} ({p['after_line']}, {p['after_va']}).")
    lines+=['','## Logical/shared bodies','', 'Shared-body address decreases are diagnostics, not independent logical placement violations.']
    for f in report['files']:
        for pair in f['logical_inversions']:lines.append(f"- {f['source']}: {pair['before']} {pair['before_va']} / {pair['after']} {pair['after_va']}; no independent placement inferred.")
    lines+=['','## Generated placement']
    for r in report['generated']:
        if r.get('placement_conflicts') or r['placement_status']!='resolved':lines.append(f"- {r['source']}: {r['name']}: {r['placement_status']}; {len(r.get('placement_conflicts',
            []))} conflicts.")
    lines+=['','## Scope and limitations']+['- '+s for s in report['limitations']]
    lines+=['','Spans, identities, unmatched ledger rows, retained brace groups and COFF classifications are in the sibling JSON.']
    return '\n'.join(lines)+'\n'


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source-root',type=pathlib.Path,default=ws_paths.source(),help='Live source or an immutable code/ capture')
    p.add_argument('--project',type=pathlib.Path,default=ws_paths.project())
    p.add_argument('--reference',type=pathlib.Path,default=ws_paths.reference_root())
    p.add_argument('--build',type=pathlib.Path,default=ws_paths.build_root()/'build-summary.json')
    p.add_argument('--ledger',type=pathlib.Path,help='Optional name ledger JSON ({"records": [...]}) to cross-check definitions')
    p.add_argument('--initializer-bindings',type=pathlib.Path,nargs='*',default=[],
        help='Reviewed initializer binding JSON files (optional)')
    p.add_argument('--fold-facts',type=pathlib.Path,help='Reviewed fold facts JSON (optional)')
    p.add_argument('--sources',nargs='*',help='Source-root-relative paths; default all TUs')
    p.add_argument('--output',type=pathlib.Path,required=True,help='JSON path; concise .md written alongside')
    args=p.parse_args()
    for name in ('source_root','project','reference','build','ledger','output'):
        if getattr(args,name):setattr(args,name,getattr(args,name).resolve())
    report=audit(args);args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8');args.output.with_suffix('.md').write_text(markdown(report),encoding='utf-8')
    triage_path=args.output.with_name(args.output.stem+'-triage.json')
    triage_path.write_text(json.dumps({'counts':report['counts']['triage_categories'],'definitions':report['triage'],'generated':report['generated_triage'],
        'unsupported_groups':[{'source':f['source'],'line':g['line'],'head':g['head'],'nested_braces':g['nested_braces'],
            'body_status':'prototype-only SDK interface form' if g['nested_braces']==0 and g['head'].startswith(('interface ',
                'DECLARE_INTERFACE_')) else 'unparsed body possibility retained'} for f in report['files'] for g in f['brace_groups'] if g['category']=='unsupported-brace-group']},
                indent=2)+'\n',encoding='utf-8')
    print(json.dumps(report['counts'],indent=2))

if __name__=='__main__':main()
