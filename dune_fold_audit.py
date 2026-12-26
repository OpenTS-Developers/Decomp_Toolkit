"""Compare each required reviewed emission by its actual compiler name."""
import csv,json,pathlib,subprocess,re,hashlib

def classify_ledger_provider(record,source_text,source_current=True,function_identifier=None):
    """Exclude only evidenced placeholders; acceptance and fuzzy score are not inputs."""
    evidence=' '.join(str(record.get(k,'')) for k in ('owner_evidence','missing_behavior'))
    result={'classification':'ambiguous-counted','exclude':False,'owner_evidence':record.get('owner_evidence','')}
    # Explicit delivery provenance also protects reconstructed original no-ops/constants.
    delivered=bool(re.search(r'\breal\b|candidate body checkpointed',
        record.get('owner_evidence',''),re.I))
    original_noop=bool(re.search(r'confirmed original (?:no-op|noop|constant-return)',evidence,re.I))
    if not source_current:
        result['reason']='live definition differs from captured build; source shape is not used for exclusion'
        if delivered or original_noop:result['classification']='delivered-without-acceptance'
        return result
    anchors=list(re.finditer(r'(?m)^\s*//\s*(?:Original VA:\s*)?(?:0x)?([0-9a-fA-F]{6,8})\b[^\n]*$',source_text))
    matches=[(i,a) for i,a in enumerate(anchors) if int(a.group(1),16)==int(record['va'],16)]
    if len(matches)!=1:
        result['reason']='missing or ambiguous original-VA definition anchor'
        if delivered or original_noop:result['classification']='delivered-without-acceptance'
        return result
    i,anchor=matches[0];end=anchors[i+1].start() if i+1<len(anchors) else len(source_text)
    fragment=source_text[anchor.end():end]
    # Preserve positions while removing comments and literals before balancing braces.
    pattern=r'//[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\''
    clean=re.sub(pattern,lambda m:(' ' if m.group().startswith('/') else '_')*len(m.group()),fragment)
    start=clean.find('{');name=(function_identifier or record['identifier']).split('::')[-1]
    if start<0 or not re.search(r'(?<!\w)'+re.escape(name)+r'(?!\w)',clean[:start]):
        result['reason']='VA anchor does not identify the recorded function definition'
        if delivered or original_noop:result['classification']='delivered-without-acceptance'
        return result
    depth=1;stop=start+1
    while stop<len(clean) and depth:
        if clean[stop]=='{':depth+=1
        elif clean[stop]=='}':depth-=1
        stop+=1
    if depth:
        result['reason']='unbalanced source definition; no exclusion inferred'
        return result
    body=clean[start+1:stop-1].strip()
    constant=r'(?:[-+]?\s*(?:0[xX][0-9a-fA-F]+|\d+)(?:[uUlL]*)|false|true|NULL|S_OK|E_NOTIMPL)'
    trivial=not body or bool(re.fullmatch(r'return\s*(?:'+constant+r')?\s*;',body))
    placeholder=bool(re.search(r'placeholder|\bstub\b|original effects missing|original behavior is not implemented|starter body omits',
        evidence,re.I)) or 'INCOMPLETE' in fragment[:stop]
    result.update(definition_line=source_text[:anchor.end()+start].count('\n')+1,
        definition_sha256=hashlib.sha256(fragment[:stop].encode()).hexdigest(),trivial_definition=trivial)
    if delivered or original_noop:
        result.update(classification='delivered-without-acceptance',reason='explicit reconstructed-body/original-no-op provenance')
    elif not trivial:
        result.update(classification='delivered-without-acceptance',reason='current VA-identified definition has a non-placeholder body')
    elif placeholder:
        result.update(classification='placeholder',exclude=True,reason='empty/constant-return definition plus explicit placeholder provenance')
    else:
        result['reason']='empty/constant-return definition without placeholder proof; may be an original no-op'
    return result

def excluded_provider_keys(records):
    # New manifests can contain counted evidence rows; legacy exclusion rows have no flag.
    return {(s['source'],s['symbol']) for s in records if s.get('exclude',True)}

def zero_placeholder_rows(physical_rows,excluded_ids):
    for row in physical_rows:
        row['placeholder']=row['id'] in excluded_ids
        if row['placeholder']:row.update(paired=False,fuzzy_match_percent=0.0,rebuilt_symbol=None)
from dune_fold_coverage import fold_coverage
ROOT=pathlib.Path(__file__).resolve().parents[1]
import ws_paths
from dune_comparison_tools import select_consumer,verify_data_view_context,require_verified_views,package_info
def rows(root,family):
    return [r for p in sorted((root/family).glob('*.csv')) for r in csv.DictReader(p.open(encoding='utf-8'))]
def package_rows(root,family):
    return [r for p in sorted(root.glob(family+'*.csv')) for r in csv.DictReader(p.open(encoding='utf-8'))]
def apply_fold_audit(project,export,run,out,physical_rows,stub_exclusions,tool_profile=None,view_context=None):
    CLI=select_consumer(export,tool_profile)
    if view_context is None:view_context=verify_data_view_context(project,export,ws_paths.image(),tool_profile)
    require_verified_views(view_context,export)
    groups=rows(project,'fold-groups')
    if not groups:return None
    members=rows(project,'fold-members');emissions=rows(project,'fold-emissions');units=rows(project,'comparison-units')
    by_member={m['id']:m for m in members};by_unit={u['id']:u for u in units}
    exported={u['id']:u for u in package_rows(export,'units')}
    build=json.loads((run/'build-summary.json').read_text())
    sources={r['source']:r for r in build['results']}
    excluded=excluded_provider_keys(stub_exclusions)
    origins={s['emission']:s for s in package_rows(export,'symbols') if s.get('emission')}
    comparisons={};reports={};diagnostics=[];provider_rows=[]
    for emission in sorted(emissions,key=lambda r:r['id']):
        if emission['enabled']!='true' or emission['required']!='true':continue
        member=by_member[emission['member']];unit=by_unit[emission['unit']]
        source=(emission['source_view'] or unit['source_view'] or unit['translation_unit']).removeprefix('Dune-2000/')
        result={'present':False,'complete':False,'score':0.0}
        provider_rows.append({'emission':emission['id'],'member':member['id'],'name':member['name'],'unit':unit['id'],'source':source})
        if member['declaration']!='verified' or source not in sources or unit['id'] not in exported:
            diagnostics.append({'emission':emission['id'],'reason':'unverified declaration, missing source or missing exported unit'})
            comparisons[emission['id']]=result;continue
        candidates=[f for f in sources[source]['coff']['functions'] if f['name']==member['name']]
        if len(candidates)!=1:
            diagnostics.append({'emission':emission['id'],'reason':'missing or ambiguous actual-name provider','providers':len(candidates)})
            comparisons[emission['id']]=result;continue
        key=(unit['id'],source)
        if key not in reports:
            destination=out/'fold-diffs'/(unit['id']+'-'+str(len(reports))+'.json')
            destination.parent.mkdir(parents=True,exist_ok=True)
            command=[str(CLI),'diff','-1',str(export/exported[unit['id']]['object_path']),
                '-2',str(ROOT/sources[source]['object']),'-o',str(destination),'--format','json']
            completed=subprocess.run(command,capture_output=True,text=True,timeout=120)
            destination.with_suffix('.log').write_text(completed.stdout+completed.stderr)
            if completed.returncode:raise RuntimeError('Required emission comparison failed: '+completed.stderr[:1500])
            reports[key]=json.loads(destination.read_text())
        report=reports[key]
        left=[s for s in report['left']['symbols'] if s['name']==member['name'] and s.get('kind')=='SYMBOL_FUNCTION']
        if len(left)!=1 or emission['id'] not in origins:
            raise ValueError('Required reference definition is absent or ambiguous: '+emission['id'])
        reference=left[0];right=None
        if 'target_symbol' in reference:right=report['right']['symbols'][reference['target_symbol']]
        if right is not None and right['name']==member['name'] and int(right.get('size','0'))>0:
            result.update(present=True,complete=(source,member['name']) not in excluded,
                score=float(reference.get('match_percent',0)))
            result['reference_size']=int(reference['size']);result['provider_size']=int(right['size'])
        comparisons[emission['id']]=result
    physical={r['id']:r for r in physical_rows};group_results=[];logical=[];provisional=[]
    for group in groups:
        own_members=[m for m in members if m['group']==group['id']]
        own_emissions=[{**e,'enabled':e['enabled']=='true','required':e['required']=='true'} for e in emissions if e['member'] in {m['id'] for m in own_members}]
        coverage=fold_coverage({**group,'size':int(group['size'],0),'verification_current':bool(group['verification_digest'])},
            own_members,own_emissions,comparisons)
        row=physical[group['body']]
        row.update(reference_size=coverage['physical_bytes'],fuzzy_match_percent=coverage['score'],
            paired=bool(coverage['required_emissions']) and all(e['present'] and e['complete'] and e['established'] for e in coverage['required_emissions']),
            fold_group=group['id'],required_emissions=len(coverage['required_emissions']))
        group_results.append({'group':group['id'],'body':group['body'],**coverage})
        logical.extend({'group':group['id'],**m} for m in coverage['logical_declarations'])
        provisional.extend({'group':group['id'],'member':mid,'reason':'declaration or group remains provisional'} for mid in coverage['provisional_declarations'])
    for name,value in [('fold-groups',group_results),('fold-logical-declarations',logical),
                       ('fold-required-emissions',provider_rows),('fold-comparisons',comparisons),
                       ('fold-exceptions',diagnostics),('provisional-fold-identities',provisional)]:
        (out/(name+'.json')).write_text(json.dumps(value,indent=2)+'\n')
    return {'groups':len(group_results),'physical_bytes':sum(g['physical_bytes'] for g in group_results),
        'verified_declarations':len(logical),'available_declarations':sum(m['available'] for m in logical),
        'required_emissions':len(provider_rows),'provisional_declarations':len(provisional),
        'policy':'One physical span per group; minimum across all required emissions; missing/incomplete providers zero; declaration counted once.'}
