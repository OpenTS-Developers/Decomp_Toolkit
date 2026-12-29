"""Checked MASM listing-derived function auxiliaries for comparison copies only.

The PUBLIC C listing Length and numeric PROC/ENDP markers establish procedure storage.
No reference, native mapping, function-name exception or section-end inference is used.
Unsupported source/listing/COFF forms refuse the opted-in capture.
"""
from pathlib import Path
import hashlib
import json
import re
import struct
import time
from dune_binary_providers import Coff, Refusal
import dune_build
import dune_binary_providers

NAME = r'[A-Za-z_?@$][\w?@$]*'

class ContractError(ValueError):
    def __init__(self, code, detail):
        self.code = code
        super().__init__(code + ': ' + detail)

def need(value, code, detail):
    if not value:
        raise ContractError(code, detail)

def digest(data):
    return hashlib.sha256(data).hexdigest()

def file_pin(path):
    path = Path(path).resolve()
    return {'path': str(path), 'sha256': digest(path.read_bytes())}

def path_key(path):
    return str(Path(path).resolve()).casefold()

def load_inputs(receipt):
    blobs = {}
    for key, pin in receipt['pins'].items():
        path = Path(pin['path'])
        need(path.is_absolute() and path.is_file(), 'pin-path', key)
        blobs[key] = path.read_bytes()
    validate_pins(receipt, blobs)
    return blobs

def command_paths(receipt):
    command = receipt['command']
    need(len(command) == 10 and command[1:5] == ['/nologo', '/coff', '/Cp', '/X'] and command[5].startswith('/DDUNE_PATCH='),
         'producer', 'Unsupported actual MASM command')
    need(command[6].startswith('/Fo') and command[7].startswith('/Fl') and command[8] == '/c',
         'producer', 'Actual command requires exactly /Fo, /Fl and one source')
    cwd = Path(receipt['cwd'])
    resolve = lambda value: (cwd / value).resolve()
    need(path_key(command[0]) == path_key(receipt['pins']['assembler']['path']), 'producer', 'Wrong assembler')
    need(path_key(resolve(command[9])) == path_key(receipt['pins'][receipt['main_source']]['path']),
         'producer', 'Actual source argument differs')
    return resolve(command[6][3:]), resolve(command[7][3:])

def validate_pins(receipt, blobs):
    need(receipt.get('version') == 1 and receipt.get('producer') == 'pinned-masm-public-c-listing-v1',
         'schema', 'Unsupported producer contract')
    need(set(blobs) == set(receipt['pins']), 'pin-set', 'Exact captured input set required')
    roles = {'ordinary', 'listing', 'assembler', 'helper', 'parser'}
    roles |= set(receipt['source_keys']) | set(receipt['dependency_keys']) | set(receipt['context_keys'])
    need(set(blobs) == roles and receipt['main_source'] in receipt['source_keys'], 'pin-set', 'Unknown or missing pin role')
    need(len(receipt['source_keys']) <= 32 and len(blobs) <= 64, 'budget', 'Too many producer inputs')
    for key, data in blobs.items():
        need(digest(data) == receipt['pins'][key]['sha256'], 'stale-hash', key)
        if key != 'assembler':
            need(len(data) <= 16 * 1024 * 1024, 'budget', 'Input too large')
    need(len(blobs['listing']) <= 2 * 1024 * 1024, 'budget', 'Listing too large')
    need(receipt['pins']['helper']['sha256'] == digest(Path(__file__).read_bytes()), 'stale-helper', 'Helper changed')
    need(receipt['pins']['parser']['sha256'] == digest(Path(dune_binary_providers.__file__).read_bytes()),
         'stale-parser', 'COFF parser changed')
    expected = digest(json.dumps({'command': receipt['command'], 'cwd': receipt['cwd']},
                                sort_keys=True, separators=(',', ':')).encode())
    need(expected == receipt['command_sha256'], 'stale-command', 'Captured command/cwd changed')
    ordinary, listing = command_paths(receipt)
    need(path_key(ordinary) == path_key(receipt['pins']['ordinary']['path'])
         and path_key(listing) == path_key(receipt['pins']['listing']['path']), 'producer', 'Wrong captured outputs')

def output_signature(path):
    path = Path(path)
    if not path.exists():
        return None
    st = path.stat()
    return [st.st_mtime_ns, st.st_ctime_ns, st.st_size]

def capture_before(source_root, source, native_object):
    """Capture producer inputs before NMAKE; no tool execution or output mutation."""
    from vc5_environment import optional_tool, pin_path, tool_path
    root = Path(source_root).resolve()
    main = (root / source).resolve()
    # The VQA library's sources lie outside the game repository.
    roots = (root, dune_build.VQA.parent)
    need(any(main.is_relative_to(r) for r in roots) and main.suffix.lower() == '.asm', 'source', 'Source must be inside its captured root')
    config = optional_tool('ml')
    pins = {'assembler': file_pin(tool_path('ml')), 'helper': file_pin(__file__),
            'parser': file_pin(dune_binary_providers.__file__), 'recipe': file_pin(root / 'build.vc5.toml')}
    need(pins['assembler']['sha256'] == config['sha256'], 'producer', 'Pinned MASM differs')
    dependency_keys = []
    for i, item in enumerate(config['dependencies']):
        key = 'dependency' + str(i)
        pins[key] = file_pin(pin_path(item['path']))
        need(pins[key]['sha256'] == item['sha256'], 'producer', 'Pinned assembler runtime differs')
        dependency_keys.append(key)
    source_keys = []
    seen = set()
    def visit(path):
        path = path.resolve()
        need(any(path.is_relative_to(r) for r in roots) and path_key(path) not in seen, 'source', 'Escaping/repeated/cyclic include')
        seen.add(path_key(path))
        key = 'source' + str(len(source_keys))
        source_keys.append(key)
        pins[key] = file_pin(path)
        need(len(source_keys) <= 32, 'budget', 'Too many includes')
        for line in path.read_text(encoding='utf-8').splitlines():
            text = line.split(';', 1)[0].strip()
            if re.match(r'INCLUDE\b', text, re.I):
                match = re.fullmatch(r'INCLUDE\s+([^\s"<>]+)', text, re.I)
                need(match is not None, 'source-unsupported', 'Unsupported include syntax')
                visit(path.parent / match[1])
    visit(main)
    native = Path(native_object).resolve()
    listing = native.with_suffix('.lst')
    return {'version': 1, 'producer': 'pinned-masm-public-c-listing-v1', 'pins': pins,
            'source_keys': source_keys, 'main_source': source_keys[0], 'dependency_keys': dependency_keys,
            'context_keys': ['recipe'], 'assembler_version': config['file_version'], 'cwd': str(root),
            'native_object': str(native), 'listing': str(listing), 'started_ns': time.time_ns(),
            'outputs_before': {'ordinary': output_signature(native), 'listing': output_signature(listing)}}

def capture_after(before, command):
    """Seal successful actual-command outputs; unchanged old listings refuse."""
    receipt = json.loads(json.dumps(before))
    for key, pin in receipt['pins'].items():
        need(file_pin(pin['path'])['sha256'] == pin['sha256'], 'stale-hash', key)
    receipt['command'] = list(command)
    receipt['command_sha256'] = digest(json.dumps({'command': receipt['command'], 'cwd': receipt['cwd']},
                                               sort_keys=True, separators=(',', ':')).encode())
    # Check output/source routing before reading any claimed producer output.
    routed = dict(receipt)
    routed['pins'] = dict(receipt['pins'], ordinary={'path': receipt['native_object']}, listing={'path': receipt['listing']})
    ordinary, listing = command_paths(routed)
    need(path_key(ordinary) == path_key(receipt['native_object']) and path_key(listing) == path_key(receipt['listing']),
         'producer', 'Actual command redirected producer outputs')
    for key, path in [('ordinary', ordinary), ('listing', listing)]:
        signature = output_signature(path)
        need(signature is not None and signature != receipt['outputs_before'][key], 'stale-output', key)
        need(signature[0] >= receipt['started_ns'], 'stale-output', 'Output predates capture: ' + key)
        receipt['pins'][key] = file_pin(path)
    validate_pins(receipt, load_inputs(receipt))
    return receipt

def inspect_coff(data):
    try:c=Coff(data)
    except (Refusal,struct.error,UnicodeError) as e:raise ContractError('coff',str(e)) from e
    h=struct.unpack_from('<HHIIIHH',data)
    need(h[1]<=16 and h[4]<=4096 and not h[5],'coff','Unsupported COFF header limits')
    raw_refs=[]
    for i,section in enumerate(c.sections):
        q=20+40*i
        lineptr,nline=struct.unpack_from('<I',data,q+28)[0],struct.unpack_from('<H',data,q+34)[0]
        need(lineptr==0 and nline==0,'index-record','COFF line records unsupported')
        need(not section.flags&0x1000,'aux-kind','COMDAT/associative section auxiliary unsupported')
        relptr=struct.unpack_from('<I',data,q+24)[0]
        for j,r in enumerate(section.relocations):
            need(r.kind in (6,20),'relocation-kind','Unsupported relocation')
            raw_refs.append((relptr+10*j+4,r.symbol_index))
        if section.name.startswith('.debug'):
            need(section.name=='.debug$S' and not section.relocations,'index-record','Unknown debug index-bearing records')
            debug_records(section.payload)
    for s in c.symbols.values():
        need(s.storage in (2,3,6),'primary-kind','Unhandled storage class '+str(s.storage))
        need(s.type in (0,32),'primary-kind','Unhandled derived type')
        if s.storage==6:need(s.type==0 and not s.aux,'primary-kind','Unhandled label record')
        if not s.aux:continue
        need(len(s.aux)==1,'aux-kind','Exactly one supported auxiliary required')
        if s.storage==3 and s.type==0 and s.section>0 and s.value==0 and s.name==c.sections[s.section-1].name:
            length,nrel,nline,checksum,number,selection,reserved,high=struct.unpack('<IHHIhBBH',s.aux[0])
            need(nline==number==selection==reserved==high==0,'aux-kind','Unsupported section auxiliary association/line metadata')
        elif s.storage==2 and s.type==32 and s.section>0:
            tag,size,line,next_index,tv=struct.unpack('<IIIIH',s.aux[0])
            need(tag==line==tv==0,'aux-index','Unsupported function tag/line/TV index')
            need(size>0,'aux-kind','Zero function extent')
            if next_index:
                t=c.symbols.get(next_index)
                need(t is not None and t.storage==2 and t.type==32 and t.section>0,'aux-index','NextFunction must name an actual function primary')
        else:raise ContractError('aux-kind','Unhandled/index-bearing auxiliary')
    return c,h,raw_refs

def debug_records(data):
    need(len(data)>=4 and struct.unpack_from('<I',data)[0]==4,'debug','Only C13 debug supported')
    at=4;result=[]
    while at<len(data):
        need(at+8<=len(data),'debug','Truncated subsection')
        kind,size=struct.unpack_from('<II',data,at);end=at+8+size
        need(kind==0xf1 and end<=len(data),'debug','Unknown subsection')
        q=at+8
        while q<end:
            need(q+4<=end,'debug','Truncated record')
            n,tag=struct.unpack_from('<HH',data,q)
            need(n>=2 and q+n+2<=end and tag in (0x1101,0x113c),'debug','Unhandled possibly index-bearing debug symbol')
            result.append((tag,data[q+4:q+2+n]));q+=n+2
        need(q==end,'debug','Record boundary mismatch');at=(end+3)&~3
    need(at==len(data),'debug','Subsection alignment mismatch')
    return result

def named_bindings(c):
    result=[]
    for i,s in enumerate(c.sections):
        for r in s.relocations:
            t=c.symbols[r.symbol_index]
            result.append((i+1,s.name,r.offset,r.kind,t.name,t.value,t.section,t.type,t.storage,
                int.from_bytes(s.payload[r.offset:r.offset+4],'little',signed=True)))
    return sorted(result)

def source_contract(receipt,blobs):
    main=receipt['main_source'];path_to_key={str(Path(receipt['pins'][k]['path']).resolve()):k for k in receipt['source_keys']}
    need(len(path_to_key)==len(receipt['source_keys']),'source','Ambiguous source paths')
    visited=set();procedures={};public=set();current=None;code_seen=False;model=False
    forbidden=re.compile(r'\b(?:MACRO|ENDM|IRP|IRPC|REPT|REPEAT|FOR|FORC|WHILE|IF|IFE|IFDEF|IFNDEF|IFIDN|IFDIF|ELSE|ELSEIF|ENDIF|EXITM|PURGE|TEXTEQU|CATSTR|SUBSTR|INCBIN|ORG|SEGMENT|OPTION|COMMENT|INVOKE|PROTO)\b',re.I)
    def parse(key):
        nonlocal current,code_seen,model
        need(key not in visited,'source','Repeated/cyclic include');visited.add(key)
        lines=blobs[key].decode('utf8').splitlines()
        for n,line in enumerate(lines,1):
            text=line.split(';',1)[0].strip()
            if not text:continue
            need(not forbidden.search(text),'source-unsupported','Unsupported macro/conditional/segment construct at '+key+':'+str(n))
            need(not text.startswith('%'),'source-unsupported','Expansion directive')
            if text.startswith('.'):
                directive=text.split()[0].upper()
                need(directive in ('.386P','.MODEL','.DATA','.CODE'),'source-unsupported','Unknown directive '+directive)
                if directive=='.MODEL':
                    need(key==main and not model and re.fullmatch(r'\.MODEL\s+FLAT\s*,\s*C',text,re.I),'source','Only one FLAT,C model supported');model=True
                if directive=='.DATA':need(current is None and not code_seen,'source-segment','Data switch inside/after code')
                if directive=='.CODE':
                    need(key==main and text.upper()=='.CODE' and not code_seen and current is None,'source-segment','Unknown/multiple code segments');code_seen=True
            m=re.fullmatch(r'INCLUDE\s+([^\s"<>]+)',text,re.I)
            if m:
                need(current is None and not code_seen,'source','Includes inside code unsupported')
                resolved=str((Path(receipt['pins'][key]['path']).parent/m[1]).resolve())
                need(resolved in path_to_key,'source','Uncaptured include');parse(path_to_key[resolved]);continue
            m=re.fullmatch(r'PUBLIC\s+('+NAME+r')',text,re.I)
            if m:need(m[1] not in public,'source','Duplicate PUBLIC');public.add(m[1])
            m=re.match(r'^('+NAME+r')\s+(PROC|ENDP)\b',text,re.I)
            if m:
                need(key==main and code_seen,'source','Procedure outside the sole source code segment')
                if m[2].upper()=='PROC':
                    need(current is None and m[1] not in procedures,'source','Nested/duplicate procedure')
                    need(re.fullmatch(NAME+r'\s+PROC\s+NEAR\s*\\?',text,re.I),'source-unsupported','Unsupported PROC declaration')
                    current=m[1];procedures[current]=dict(proc_line=n,dd=[])
                else:
                    need(current==m[1] and re.fullmatch(NAME+r'\s+ENDP',text,re.I),'source','Unmatched/unknown ENDP')
                    procedures[current]['endp_line']=n;current=None
            if current:
                m=re.fullmatch(r'(?:('+NAME+r')\s+)?DD\s+('+NAME+r')',text,re.I)
                if m:procedures[current]['dd'].append(dict(source_line=n,label=m[1],target=m[2]))
                elif re.search(r'\b(?:DB|DW|DD|DQ|DT)\b',text,re.I):raise ContractError('source-unsupported','Unsupported procedure data directive')
    parse(main)
    need(visited==set(receipt['source_keys']) and current is None and model and code_seen,'source','Incomplete source graph')
    need(set(procedures)==public and 0<len(procedures)<=64,'source','Unknown/nonpublic procedure set')
    return procedures

def listing_contract(receipt,blobs,c):
    declarations=source_contract(receipt,blobs)
    lines=blobs['listing'].decode('utf8').split('\n')
    need(lines[0].startswith('Microsoft (R) Macro Assembler Version '+receipt['assembler_version']),'listing','Unexpected producer version')
    summary={};markers={name:{} for name in declarations};data=[];in_procedures=False
    for n,line in enumerate(lines,1):
        if line.strip()=='Procedures, parameters, and locals:':
            need(not in_procedures,'listing','Repeated procedure section');in_procedures=True
        if line.strip()=='Symbols:':in_procedures=False
        if in_procedures and ('Length=' in line or re.search(r'\bP\s+(Near|Far)\b',line)):
            m=re.fullmatch(r'('+NAME+r')\s+.*?\bP\s+Near\s+([0-9A-F]{8})\s+(\S+)\s+Length=\s*([0-9A-F]{8})\s+Public\s+C\s*',line)
            need(m is not None,'listing-unsupported','Unknown procedure-summary form at '+str(n))
            need(m[1] in declarations and m[1] not in summary,'listing-ambiguous','Unknown/duplicate procedure')
            summary[m[1]]=dict(name=m[1],start=int(m[2],16),segment=m[3],length=int(m[4],16),summary_line=n)
        m=re.match(r'^\s*([0-9A-F]{8})\s+('+NAME+r')\s+(PROC|ENDP)\b',line)
        if m:
            need(m[2] in markers and m[3] not in markers[m[2]],'listing-ambiguous','Unknown/duplicate marker')
            markers[m[2]][m[3]]=dict(offset=int(m[1],16),line=n)
        m=re.fullmatch(r'\s*([0-9A-F]{8})\s+([0-9A-F]{8})\s+R\s+(?:('+NAME+r')\s+)?DD\s+('+NAME+r')\s*',line)
        if m:data.append(dict(offset=int(m[1],16),encoded=int(m[2],16),label=m[3],target=m[4],line=n))
    need(set(summary)==set(declarations),'listing-missing','Every actual PROC needs an explicit summary')
    for name,row in summary.items():
        m=markers[name]
        need(set(m)=={'PROC','ENDP'},'listing-missing','Numeric PROC and ENDP required')
        need(row['segment']=='_TEXT','listing-segment','Unsupported source/listing segment')
        need(0<row['length']<=65536 and row['start']==m['PROC']['offset'] and row['start']+row['length']==m['ENDP']['offset'],'listing-conflict','Length/PROC/ENDP conflict')
        need(m['PROC']['line']<m['ENDP']['line'],'listing-conflict','Reversed markers')
        row.update(end=m['ENDP']['offset'],markers=m,declaration=declarations[name])
    ordered=sorted(summary.values(),key=lambda r:r['start'])
    need(all(a['end']<=b['start'] for a,b in zip(ordered,ordered[1:])),'overlap','Producer procedures overlap')
    raw_functions=[s for s in c.symbols.values() if s.storage==2 and s.type==32 and s.section>0]
    need(len(raw_functions)==len(summary),'function-set','Unknown/unmatched actual COFF function')
    for row in ordered:
        # This is the pinned MASM FLAT,C decoration rule, applied uniformly to all procedures.
        candidates=[s for s in raw_functions if s.name=='_'+row['name']]
        need(len(candidates)==1,'function-ambiguous','Actual raw linkage must be unique')
        s=candidates[0];section=c.sections[s.section-1]
        need(s.value==row['start'],'function-start','Listing start differs from raw function')
        need(section.flags&0x20000020==0x20000020 and row['end']<=section.size,'extent','Function leaves executable allocation')
        row.update(index=s.index,raw_name=s.name,section=s.section)
        if s.aux:need(struct.unpack_from('<I',s.aux[0],4)[0]==row['length'],'aux-conflict','Existing auxiliary contradicts producer')
        dd=[r for r in data if row['markers']['PROC']['line']<r['line']<row['markers']['ENDP']['line']]
        need([(r['label'],r['target']) for r in dd]==[(r['label'],r['target']) for r in row['declaration']['dd']],'table-contract','Listed DD/source declaration mismatch')
        row['dd']=dd
        for r in dd:
            need(row['start']<=r['offset'] and r['offset']+4<=row['end'],'table-extent','Table entry leaves producer owner')
            fields=[f for f in section.relocations if f.offset==r['offset']]
            need(len(fields)==1 and fields[0].kind==6,'table-binding','One DIR32 per DD required')
            target=c.symbols[fields[0].symbol_index];addend=struct.unpack_from('<i',section.payload,r['offset'])[0]
            need(target.name==r['target'] and target.section==s.section and (target.value+addend)&0xffffffff==r['encoded'],'table-binding','Listed destination differs from raw binding')
            need(row['start']<=target.value+addend<row['end'],'table-target','Local table destination escapes owner')
            if r['label']:
                labels=[t for t in c.symbols.values() if t.name==r['label']]
                need(len(labels)==1 and labels[0].section==s.section and labels[0].value==r['offset'],'table-label','Actual table label differs')
    need(len({r['section'] for r in ordered})==1,'listing-segment','Single .CODE section contract required')
    for i,section in enumerate(c.sections,1):
        owners=[r for r in ordered if r['section']==i]
        if not owners:continue
        for field in section.relocations:
            containing=[r for r in owners if r['start']<=field.offset and field.offset+4<=r['end']]
            need(len(containing)==1,'relocation-escape','Field crosses/leaves a producer function')
            r=containing[0];target=c.symbols[field.symbol_index]
            if target.storage==6:
                addend=struct.unpack_from('<i',section.payload,field.offset)[0]
                need(target.section==i and r['start']<=target.value+addend<r['end'],'relocation-escape','Local case target leaves actual owner')
    return ordered

def parity(a,b):
    need(len(a.sections)==len(b.sections),'parity','Section count')
    for x,y in zip(a.sections,b.sections):
        need((x.name,x.size,x.flags)==(y.name,y.size,y.flags),'parity','Section geometry/flags changed')
        need(x.payload==y.payload,'parity','Raw section bytes changed')
    need(named_bindings(a)==named_bindings(b),'parity','Full named bindings changed')

def derive(receipt,blobs):
    validate_pins(receipt,blobs)
    ordinary,h,refs=inspect_coff(blobs['ordinary'])
    debug = [s for s in ordinary.sections if s.name == '.debug$S']
    need(len(debug) == 1, 'producer-debug', 'One producer object-name/compile subsection required')
    records = debug_records(debug[0].payload)
    need([r[0] for r in records] == [0x1101, 0x113c], 'producer-debug', 'Unsupported producer debug records')
    object_name = records[0][1][4:].split(b'\0')[0].decode('utf-8')
    need(path_key(object_name) == path_key(receipt['pins']['ordinary']['path']),
         'producer-debug', 'Actual S_OBJNAME differs from captured /Fo')
    rows=listing_contract(receipt,blobs,ordinary)
    by_index={r['index']:r for r in rows};old_count=h[4];new_indices={};cursor=0
    for s in ordinary.symbols.values():
        new_indices[s.index]=cursor;cursor+=1+(1 if s.index in by_index else len(s.aux))
    need(cursor<=8192,'budget','Derived symbol count')
    raw=blobs['ordinary'];prefix=bytearray(raw[:h[3]]);table=bytearray();functions=[s for s in ordinary.symbols.values() if s.index in by_index]
    for s in ordinary.symbols.values():
        primary=bytearray(raw[h[3]+18*s.index:h[3]+18*(s.index+1)])
        if s.index in by_index:
            row=by_index[s.index];primary[17]=1;table+=primary
            if s.aux:
                tag,size,line,next_index,tv=struct.unpack('<IIIIH',s.aux[0]);next_index=new_indices[next_index] if next_index else 0
            else:
                pos=functions.index(s);next_index=new_indices[functions[pos+1].index] if pos+1<len(functions) else 0
                tag=line=tv=0;size=row['length']
            table+=struct.pack('<IIIIH',tag,size,line,next_index,tv)
        else:table+=primary+b''.join(s.aux)
    for offset,old_index in refs:struct.pack_into('<I',prefix,offset,new_indices[old_index])
    struct.pack_into('<I',prefix,12,cursor)
    result=bytes(prefix)+bytes(table)+raw[h[3]+18*old_count:]
    derived,dh,drefs=inspect_coff(result)
    need(dh[3]==h[3] and dh[4]==cursor,'serialization','Header mismatch')
    parity(ordinary,derived)
    need(len(derived.symbols)==len(ordinary.symbols),'serialization','Primary count changed')
    for old,new in zip(ordinary.symbols.values(),derived.symbols.values()):
        need((old.name,old.value,old.section,old.type,old.storage)==(new.name,new.value,new.section,new.type,new.storage),'serialization','Primary geometry changed')
        before=raw[h[3]+18*old.index:h[3]+18*(old.index+1)]
        after=result[dh[3]+18*new.index:dh[3]+18*(new.index+1)]
        need(before[:17]==after[:17],'serialization','Primary raw fields changed')
        if old.index in by_index:need(len(new.aux)==1 and struct.unpack_from('<I',new.aux[0],4)[0]==by_index[old.index]['length'],'serialization','Producer auxiliary missing')
        else:need(old.aux==new.aux,'serialization','Existing auxiliary changed')
    return result,dict(procedures=rows,old_raw_symbol_count=old_count,new_raw_symbol_count=cursor,
        raw_primary_index_map={str(k):v for k,v in new_indices.items()},all_section_bytes_equal=True,
        all_named_bindings_equal=True,raw_relocation_index_fields_remapped=len(refs),
        extent_basis='Explicit pinned MASM PUBLIC C Length corroborated by PROC/ENDP and actual raw starts')


def enrich_coff(source, destination, producer_contract):
    """Write only a new comparison object and receipt; retain the native input."""
    source, destination = Path(source).resolve(), Path(destination).resolve()
    need(source != destination, 'destination', 'Comparison output cannot replace native input')
    receipt_path = destination.with_suffix('.masm-function-extents.json')
    need(not destination.exists() and not receipt_path.exists(), 'destination', 'Comparison output must be new')
    need(path_key(source) == path_key(producer_contract['pins']['ordinary']['path']), 'producer', 'Contract is for another object')
    blobs = load_inputs(producer_contract)
    derived, proof = derive(producer_contract, blobs)
    native_sha = digest(blobs['ordinary'])
    need(digest(source.read_bytes()) == native_sha, 'stale-hash', 'Native input changed during conversion')
    conversion = {'masm_function_extent_version': 1, 'source': str(source), 'source_sha256': native_sha, 'format': 'i386 COFF',
                  'coff': str(destination), 'coff_sha256': digest(derived),
                  'conversion': 'checked MASM PUBLIC C listing function auxiliaries; native input retained',
                  'producer_contract': producer_contract, 'proof': proof,
                  'receipt': str(receipt_path), 'link_archive_input': str(source)}
    destination.parent.mkdir(parents=True, exist_ok=True)
    # Captures have unique private destinations; never overwrite an existing artifact.
    with receipt_path.open('x', encoding='utf-8') as stream:
        json.dump(conversion, stream, indent=2)
        stream.write('\n')
    with destination.open('xb') as stream:
        stream.write(derived)
    return destination, conversion
