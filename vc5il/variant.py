"""Compile source variants of one module in a private mirror and score selected functions.
usage (as module): try_variants(module, [(label, [(old, new), ...]), ...], funcs=[substr,...])"""
import sys, os, json, shutil, pathlib, subprocess, tempfile
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from dune_il import DUNE, ROOT, REFOBJ, run_tool, source_flags, source_rel, ws_paths
LAB = pathlib.Path(__file__).resolve().parents[2] / 'local' / 'scratch' / 'vc5il'
CR, LF = chr(13), chr(10)

def apply_edits(text, edits):
    crlf = (CR + LF) in text
    for old, new in edits:
        if crlf:
            old = old.replace(CR + LF, LF).replace(LF, CR + LF)
            new = new.replace(CR + LF, LF).replace(LF, CR + LF)
        if old not in text: raise RuntimeError('edit anchor not found: %r' % old[:80])
        text = text.replace(old, new, 1)
    return text

def build(module, edits, tag, files=None, flags=()):
    """edits apply to module.cpp; files: {relpath: edits} for other files (headers)."""
    d = LAB / 'variants' / (tag if DUNE.resolve() == ws_paths.source().resolve() or tag.endswith('@' + DUNE.name) else tag + '@' + DUNE.name)
    if d.exists(): shutil.rmtree(d)
    shutil.copytree(DUNE / 'code', d / 'code'); shutil.copytree(DUNE / 'sdk', d / 'sdk')
    for rel, ed in [(source_rel(module), edits)] + list((files or {}).items()):
        p = d / rel
        p.write_bytes(apply_edits(p.read_bytes().decode('latin-1'), ed).encode('latin-1'))
    obj = d / 'out.obj'
    drop = {f[1:] for f in flags if f.startswith('!')}  # '!/Zi' removes a base flag
    flags = [f for f in source_flags(source_rel(module)) if f not in drop] + [f for f in flags if not f.startswith('!')] + \
            ['/c', '/Fo' + str(obj), '/Fd' + str(d / 'out.pdb'), source_rel(module)]
    r = run_tool('cl', flags, cwd=str(d), capture_output=True, text=True, errors='replace')
    if r.returncode: raise RuntimeError(r.stdout[-2000:])
    return obj

def score(module, obj):
    import objscore
    return objscore.score(REFOBJ / (module + '.obj'), obj)

def try_variants(module, variants, funcs=(), tag='v'):
    """variants: [(label, edits)] or [(label, edits, files)]"""
    base = score(module, build(module, [], tag + '_base'))
    tot0 = sum(p * s for p, s in base.values()) / 100
    rows = []
    for v in variants:
        label, edits = v[0], v[1]; files = v[2] if len(v) > 2 else None
        try:
            s = score(module, build(module, edits, tag + '_x', files))
        except Exception as e:
            print('%-30s ERROR %s' % (label, str(e)[:300])); continue
        tot = sum(p * s2 for p, s2 in s.values()) / 100
        sel = {k[:50]: (base.get(k, (None,))[0], v2[0]) for k, v2 in s.items() if any(f in k for f in funcs)}
        changed = {k[:40]: (base[k][0], v2[0]) for k, v2 in s.items() if k in base and abs(base[k][0] - v2[0]) > 1e-9}
        print('%-30s TU %+7.2f  %s  changed=%s' % (label, tot - tot0, sel, changed), flush=True)
        rows.append((label, tot - tot0, sel, changed))
    return rows
