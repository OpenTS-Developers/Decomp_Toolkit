"""Stable module/provider identities: the maintained sources that provide each diffzilla module (config module_layout)."""
import json,pathlib,functools
import ws_paths
from dune_source_language import SOURCE_SUFFIXES
ROOT=pathlib.Path(__file__).resolve().parents[1]
LAYOUT_PATH=ws_paths.config('module_layout')

@functools.lru_cache(maxsize=1)
def layout():
    return json.loads(LAYOUT_PATH.read_text(encoding='utf-8')) if LAYOUT_PATH.exists() else {}

def source_path(source):
    '''A provider source as a source-root-relative POSIX path (code/x.cpp, asm/x.asm).'''
    return source.replace('\\','/') if source else None

canonical_source=source_path

def record(unit):
    return layout().get('modules',{}).get(unit.get('module',unit['id']),{})

def build_sources():
    from dune_nmake import inventory
    exact={};by_source={}
    for provider in inventory():
        relative=provider['source'];obj=provider['object']
        key=pathlib.PurePosixPath(obj).with_suffix('').as_posix().lower()
        if key.startswith(('code/moviecode/','code/networkcode/','code/vqalib/','code/vqm/')):key=key[5:]
        match={'source':relative,'expected_object':(ws_paths.native_root()/'objects'/obj).relative_to(ROOT).as_posix(),
               'basis':'build.vc5.toml provider inventory'}
        if key in exact:raise ValueError('Ambiguous NMAKE provider: '+key)
        exact[key]=match;by_source[match['source']]=match
    return exact,by_source

# Compatibility for immutable audit scripts; no DSP is read.
dsp_sources=build_sources

def reviewed_secondary_providers(by_source,mapping=None):
    mapping=mapping or ws_paths.source_map()
    if not mapping.exists():return []
    rows=json.loads(mapping.read_text(encoding='utf-8'))
    if not isinstance(rows,list):raise ValueError('Expected reviewed CodeData provider rows')
    result=[];seen=set();known=layout().get('modules',{})
    for row in rows:
        if not isinstance(row,dict) or type(row.get('primary')) is not bool:
            raise ValueError('Invalid reviewed provider record')
        if row['primary']:continue
        mid=row.get('module_id');module=row.get('module');raw=row.get('source')
        if mid not in known or module not in known[mid].get('historical_names',[]):
            raise ValueError('Unknown or mismatched reviewed secondary native module')
        if row.get('canonical_module')!=module:
            raise ValueError('Mismatched reviewed secondary canonical module')
        if not isinstance(raw,str) or not raw or '\x00' in raw or ':' in raw:
            raise ValueError('Unsafe reviewed secondary source path')
        normalized=raw.replace('\\','/');parts=normalized.split('/')
        if any(part in ('','.','..') for part in parts) or normalized.startswith('/'):
            raise ValueError('Unsafe reviewed secondary source path')
        source=source_path(normalized);key=(mid,source)
        if key in seen:raise ValueError('Duplicate reviewed secondary provider')
        seen.add(key)
        expected=by_source.get(source,{}).get('expected_object')
        if source not in by_source or row.get('expected_object')!=expected:
            raise ValueError('Secondary provider lacks exact live NMAKE/object correspondence')
        result.append((mid,module,source))
    return result

def providers(unit,previous,by_source,exact):
    info=record(unit)
    if 'providers' in info:
        candidates=[source_path(p) for p in info['providers']]
    else:
        candidates=[s for mid,s in previous if mid==unit['id'] and s]
        if unit['name'] in exact:candidates.append(exact[unit['name']]['source'])
    # Data-only secondary TUs retain this native unit's immutable reference object.
    for mid,module,source in reviewed_secondary_providers(by_source):
        if mid==unit.get('module',unit['id']) and ('providers' not in info or source in candidates):
            if module!=unit['name']:raise ValueError('Secondary provider native unit mismatch')
            candidates.append(source)
    return list(dict.fromkeys(s for s in candidates if s in by_source))

def source_memberships(modules):
    units=list(modules.values()) if isinstance(modules,dict) else modules
    exact,by_source=dsp_sources();result={}
    for unit in units:
        info=record(unit)
        sources=info.get('providers')
        if sources is None:sources=[exact[unit['name']]['source']] if unit['name'] in exact else []
        for source in sources:result.setdefault(canonical_source(source),set()).add(unit['id'])
    return result

def primary_provider(unit,candidates,previous):
    candidates=list(dict.fromkeys(source_path(s) for s in candidates if s))
    preferred=source_path(record(unit).get('primary_provider'))
    if preferred in candidates:return preferred
    for (mid,provider),entry in previous.items():
        if mid==unit['id'] and ' :: ' not in entry.get('name','') and provider in candidates:return provider
    return candidates[0] if candidates else None
