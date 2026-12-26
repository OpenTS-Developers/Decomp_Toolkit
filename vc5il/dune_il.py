"""Dune module IL capture, front-end ID remapping and scored C2 replay (diagnostic only; never writes the repository).

Mod(module).capture()   -> compile a base and a +SHIFT-typedef copy through the C2 wrapper, infer ID fields from their capture differences
mod.replay(remap=None)  -> object built by the real C2 from (remapped) IL
mod.score(obj)          -> {function: (percent, size)} against the reference export (objscore.py; ranks variants, not the diffzilla score)
A remap is a function id -> new id. IL facts used here (VC5 C1XX 11.00 -> C2 11.00):
  * IDs are 15-bit varints: v < 0x8000 -> one LE word; else (0x8000 | v & 0x7FFF, v >> 15).
  * gl header bytes 7..10: raw 32-bit next-free-ID.
  * gl carries paired 0x80-tagged 32-bit EX body and SY block offsets (recomputed when widths change).
  * Some records carry length bytes and other offsets; width-changing remaps are refused in such modules.
"""
import sys, os, re, json, shutil, pathlib, subprocess, tempfile, bisect, hashlib
LAB = pathlib.Path(__file__).resolve().parents[2] / 'local' / 'scratch' / 'vc5il'
ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1])); sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import ws_paths
# Source tree under test; VC5IL_DUNE selects another checkout (e.g. a git worktree) without touching the shared one.
DUNE = pathlib.Path(os.environ.get('VC5IL_DUNE', str(ws_paths.source())))
from vc5_environment import run_tool
from replay import flags_of
_SELECTION = json.load(open(ws_paths.config('reference_selector')))
REFOBJ = ROOT / _SELECTION['export_path'] / 'objects'
WRAP = LAB / 'c2wrap.exe'
WORK = LAB / 'dune'
SHIFT = 3000
FSTART = bytes.fromhex('4f1f800008a0004f2008')
OTHER = []

def _mirror(dst, source_root, rel, prefix):
    if dst.exists(): shutil.rmtree(dst)
    shutil.copytree(source_root / 'code', dst / 'code'); shutil.copytree(source_root / 'sdk', dst / 'sdk')
    p = dst / rel
    p.write_bytes(prefix.encode('latin-1') + p.read_bytes())

def source_flags(rel, source_root=None):
    """The compiler flags of the ordinary build for one game source, read from build.vc5.toml."""
    from dune_nmake import description, directx_include, dplay_include
    spec = description(pathlib.Path(source_root or DUNE))
    places = dict(vqalib=ws_paths.ROOT / 'libs/vqalib/code', dplay=dplay_include(LAB), directx=str(directx_include()))
    rel = pathlib.PurePath(rel).as_posix()
    return [f.format(**places) for f in spec['game_flags']] + spec.get('sources', {}).get(rel, {}).get('flags', [])

def _compile(root, rel, ildir, extra=()):
    ildir.mkdir(parents=True, exist_ok=True)
    for x in ildir.iterdir(): x.unlink()
    env = dict(os.environ); env['C2WRAP_DIR'] = str(ildir)
    obj = ildir / 'base.obj'
    flags = [*source_flags(rel), *extra, '/B2' + str(WRAP), '/c', '/Fo' + str(obj), '/Fd' + str(ildir / 'base.pdb'), str(rel)]
    r = run_tool('cl', flags, ambient=env, cwd=str(root), capture_output=True, text=True, errors='replace')
    if r.returncode: raise RuntimeError(r.stdout[-3000:] + r.stderr[-2000:])
    return obj

def _files(d):
    stem = pathlib.PureWindowsPath(re.search(r'-il (\S+)', flags_of(d)).group(1)).name
    return stem, {p.name[len(stem):]: p.read_bytes() for p in pathlib.Path(d).iterdir() if p.name.startswith(stem)}

def dec(b, i):
    w = b[i] | b[i+1] << 8
    if w & 0x8000:
        w2 = b[i+2] | b[i+3] << 8
        return (w & 0x7FFF) | (w2 << 15), 4
    return w, 2

def enc(v):
    if not 0 < v < (1 << 30): raise ValueError(v)
    if v < 0x8000: return bytes((v & 0xFF, v >> 8))
    w = 0x8000 | (v & 0x7FFF); w2 = v >> 15
    return bytes((w & 0xFF, w >> 8, w2 & 0xFF, w2 >> 8))

def walk(a, b, shift, name=''):
    """Aligned walk of base/shifted streams; returns [(offset, encoded_len, id)] for every ID field in a."""
    i = j = 0; out = []
    while i < len(a) and j < len(b):
        if a[i] == b[j]: i += 1; j += 1; continue
        if i + 1 < len(a) and j + 1 < len(b):
            va, na = dec(a, i) if i + 3 < len(a) or not (a[i+1] & 0x80) else (None, 0)
            vb, nb = dec(b, j) if j + 3 < len(b) or not (b[j+1] & 0x80) else (None, 0)
            if va is not None and vb is not None and va + shift == vb:
                out.append((i, na, va)); i += na; j += nb; continue
        # non-ID data (stream offset or record length): record it and resynchronise
        if a[i-1:i] == b'\x80' and b[j-1:j] == b'\x80' and a[i+3:i+4] == b[j+3:j+4] == b'\x00':
            OTHER.append((name, i, a[i:i+4].hex(), b[j:j+4].hex())); i += 4; j += 4; continue
        OTHER.append((name, i, a[i:i+1].hex(), b[j:j+1].hex())); i += 1; j += 1
    if len(a) - i != len(b) - j: raise RuntimeError('tail mismatch in ' + name)
    return out

def source_rel(module):
    """Module name -> source path relative to Dune-2000 (modules outside code/ live under code/)."""
    for cand in (module + '.cpp', 'code/' + module + '.cpp', module + '.c', 'code/' + module + '.c'):
        if (DUNE / cand).exists(): return cand
    raise FileNotFoundError(module)

def insert_at(threshold, k):
    """Model inserting k declarations at the point where IDs reach `threshold`."""
    return lambda v: v + k if v >= threshold else v

class Mod:
    def __init__(self, module, tag=None, source_root=DUNE, extra=()):
        self.module = module; self.tag = tag or module.replace('/', '_')
        self.rel = pathlib.Path(source_rel(module)); self.extra = extra; self.source_root = pathlib.Path(source_root)
        if self.source_root.resolve() != ws_paths.source().resolve() and not self.tag.endswith('@' + self.source_root.name):
            # captures of another checkout (VC5IL_DUNE) live in their own namespace, never mixed with the shared tree's
            self.tag += '@' + self.source_root.name
        self.dir = WORK / self.tag
    def capture(self):
        a = self.dir / 'mA'; b = self.dir / 'mB'
        _mirror(a, self.source_root, self.rel, '\n')
        _mirror(b, self.source_root, self.rel, ''.join('typedef int ilpad%d;' % i for i in range(SHIFT)) + '\n')
        self.base_obj = _compile(a, self.rel, self.dir / 'ilA', self.extra)
        _compile(b, self.rel, self.dir / 'ilB', self.extra)
        return self.load()
    def load(self):
        del OTHER[:]
        sa, fa = _files(self.dir / 'ilA'); sb, fb = _files(self.dir / 'ilB')
        self.stem, self.fa = sa, fa
        pos = {}
        for k, x in fa.items():
            if k == 'db': pos[k] = []; continue
            if k == 'gl':  # raw 32-bit next-ID header at 7..10
                n0 = len(OTHER)
                pos[k] = [(o + 11, n, v) for (o, n, v) in walk(x[11:], fb[k][11:], SHIFT, k)]
                OTHER[n0:] = [(nm, o + 11, a2, b2) for (nm, o, a2, b2) in OTHER[n0:]]
                pos[k].insert(0, (7, -4, int.from_bytes(x[7:11], 'little')))
            else:
                pos[k] = walk(x, fb[k], SHIFT, k)
        self.pos = pos
        self.ids = sorted({v for k in pos for (_, _, v) in pos[k]})
        self.flags = flags_of(self.dir / 'ilA')
        starts = set(); i = fa['ex'].find(FSTART)
        while i >= 0: starts.add(i); i = fa['ex'].find(FSTART, i + 1)
        self.gl_offsets = []; self.len_fields = []; unknown = []
        others = list(OTHER); idx = 0
        while idx < len(others):
            n, o, a2, b2 = others[idx]
            if n == 'gl' and len(a2) == 8:
                v = int.from_bytes(fa['gl'][o:o+4], 'little')
                self.gl_offsets.append((o, 'ex' if v in starts else 'sy'))
            elif len(a2) == 2 and idx + 1 < len(others) and others[idx+1][0] == n and others[idx+1][1] == o + 1                     and others[idx+1][2] == a2 and fa[n][o-2:o] == b'O':
                self.len_fields.append((n, o)); idx += 1
            else:
                unknown.append(others[idx])
            idx += 1
        # Recover the tagged SY partners even when the training shift left SY lengths unchanged.
        # Procedure records put the SY pointer immediately after their EX pointer.
        for offset, target in list(self.gl_offsets):
            sy_field = offset + 5
            if target == 'ex' and fa['gl'][offset+4:offset+5] == b'\x80':
                sy_offset = int.from_bytes(fa['gl'][sy_field:sy_field+4], 'little')
                if sy_offset >= len(fa['sy']):
                    raise ValueError('GL procedure SY pointer exceeds the captured stream')
                if (sy_field, 'sy') not in self.gl_offsets:
                    self.gl_offsets.append((sy_field, 'sy'))
        self.other_fields = others; self.unknown_fields = unknown
        # This means no unmodelled differences in the training pair, not a complete IL-format proof.
        self.width_safe = not unknown
        del OTHER[:]
        return self
    def patched(self, remap):
        if not remap: return dict(self.fa)
        maps = {}
        def mkmap(deltas):
            cum = []; c = 0
            for (i, dlt) in deltas: c += dlt; cum.append((i, c))
            keys = [i for i, _ in cum]
            def f(off):
                j = bisect.bisect_left(keys, off) - 1
                return off + (cum[j][1] if j >= 0 else 0)
            return f, keys, cum
        lens = {}
        for (n, o) in self.len_fields: lens.setdefault(n, []).append(o)
        out = {}
        for k in ['ex', 'sy', 'in'] + [x for x in self.fa if x not in ('ex', 'sy', 'in')]:
            data = bytearray(self.fa[k])
            if k == 'gl':
                for (o, tgt) in self.gl_offsets:
                    if tgt in maps:
                        v = int.from_bytes(data[o:o+4], 'little'); data[o:o+4] = maps[tgt][0](v).to_bytes(4, 'little')
            # first pass: compute new encodings and width deltas
            edits = []; deltas = []
            for (i, n, v) in self.pos.get(k, []):
                nv = remap(v)
                if nv == v: continue
                if n == -4:
                    e = nv.to_bytes(4, 'little'); n = 4
                else:
                    if (nv < 0x8000) != (v < 0x8000) and not self.width_safe:
                        raise ValueError('ID width change in a module with unmodelled length/offset fields')
                    e = enc(nv)
                edits.append((i, n, e))
                if len(e) != n: deltas.append((i, len(e) - n))
            # length fields: add the width growth of IDs inside the record
            for o in lens.get(k, []):
                L = data[o]; lo, hi = o + 2, o + 2 + L - 1
                g = sum(d for (i, d) in deltas if lo <= i < hi)
                if g:
                    if not 0 < L + g < 256: raise ValueError('record length overflow')
                    data[o] = data[o+1] = L + g
            parts, last = [], 0
            for (i, n, e) in edits:
                parts.append(bytes(data[last:i])); parts.append(e); last = i + n
            parts.append(bytes(data[last:])); out[k] = b''.join(parts)
            maps[k] = mkmap(deltas)
        return out
    def replay(self, remap=None, *, generated_seed=None, keep_failed=False):
        """Replay IL; keep_failed retains inputs and logs on a nonzero C2 exit."""
        files = self.patched(remap)
        if generated_seed is not None:
            required = int.from_bytes(files['gl'][7:11], 'little')
            if type(generated_seed) is not int or not required <= generated_seed < (1 << 30):
                raise ValueError('Generated seed must reserve every declared symbol ID')
            gl = bytearray(files['gl'])
            gl[7:11] = generated_seed.to_bytes(4, 'little')
            files['gl'] = bytes(gl)
        tmp = pathlib.Path(tempfile.mkdtemp(prefix='c2', dir=str(self.dir)))
        for k, data in files.items(): (tmp / (self.stem + k)).write_bytes(data)
        obj = tmp / 'out.obj'
        f = self.flags.replace(re.search(r'-il (\S+)', self.flags).group(1), str(tmp / self.stem))
        f = re.sub(r'-Fo\S+', lambda m: '-Fo' + str(obj), f)
        f = re.sub(r'-Fa \S+', '', f)
        f = re.sub(r'-FAa?s?c?', '', f)
        env = dict(os.environ); env['MSC_CMD_FLAGS'] = f
        try:
            r = run_tool('c2', [], ambient=env, cwd=str(tmp), capture_output=True, text=True, errors='replace', timeout=120)
        except subprocess.TimeoutExpired:
            shutil.rmtree(tmp, ignore_errors=True); raise ValueError('c2 timed out on remapped IL')
        if r.returncode:
            detail = (r.stdout + r.stderr)[-3000:]
            location = ''
            if keep_failed:
                failure = dict(returncode=r.returncode, flags=f, stdout=r.stdout, stderr=r.stderr,
                               stream_sha256={k: hashlib.sha256(data).hexdigest() for k, data in files.items()})
                (tmp / 'replay-failure.json').write_text(json.dumps(failure, indent=2) + '\n', encoding='utf8')
                location = ' [retained replay: %s]' % tmp
            else:
                shutil.rmtree(tmp, ignore_errors=True)
            raise RuntimeError('c2 %d%s %s' % (r.returncode, location, detail))
        return obj
    def score(self, obj, cleanup=True):
        import objscore
        result = objscore.score(REFOBJ / (self.module + '.obj'), obj)
        if cleanup and pathlib.Path(obj).name == 'out.obj' and pathlib.Path(obj).parent.parent == self.dir:
            shutil.rmtree(pathlib.Path(obj).parent, ignore_errors=True)
        return result


def functions(m):
    """Segment ex into function bodies -> list of dict(name, fid, start, end, ids)."""
    ex = m.fa['ex']; gl = m.fa['gl']
    starts = []; i = ex.find(FSTART)
    while i >= 0: starts.append(i); i = ex.find(FSTART, i + 1)
    names = {}
    for (o, n, v) in m.pos['gl']:
        if n < 0: continue
        j = o + n
        if gl[j:j+1] == b'\x00' and gl[j+1:j+2] == b'?':
            e = gl.index(b'\x00', j + 1); names[v] = gl[j+1:e].decode('latin-1')
    out = []
    for a, b in zip(starts, starts[1:] + [len(ex)]):
        ids = [v for (o, n, v) in m.pos['ex'] if a <= o < b]
        k = ex.find(b'\x53\x53\x26', a, b)
        fid = dec(ex, k + 3)[0] if k >= 0 else None
        out.append(dict(name=names.get(fid, hex(fid or 0)), fid=fid, start=a, end=b, ids=ids))
    return out

def search(m, func_sub, kmax=48, kmin=1, verbose=True, slots=None):
    """Insertion search for one function: shift every ID >= slot threshold by k; report best scores."""
    fs = [f for f in functions(m) if func_sub in f['name']]
    if len(fs) != 1: raise RuntimeError('function match: %r' % [f['name'] for f in fs])
    f = fs[0]
    used = sorted(set(f['ids']))
    base = m.score(m.replay())
    key = [k for k in base if func_sub in k][0]
    b0 = base[key][0]
    results = []
    for t in (slots or used):
        for k in range(kmin, kmax + 1):
            try:
                obj = m.replay(insert_at(t, k))
            except ValueError:
                continue
            s = m.score(obj)
            pct = s[key][0]
            tot = sum(v[0] * v[1] for v in s.values()) / 100.0
            results.append((pct, t, k, tot))
            if verbose and pct != b0: print('  t=%x k=%d -> %.4f (TU weighted %.1f)' % (t, k, pct, tot), flush=True)
            if pct == 100.0: return key, b0, results
    return key, b0, results

def id_names(m):
    """Best-effort ID -> name map from sy/gl records (an ID field followed by 00 <name> 00 or 00 '?mangled')."""
    names = {}
    for k in ('sy', 'gl'):
        data = m.fa[k]
        for (o, n, v) in m.pos[k]:
            if n < 0: continue
            j = o + n
            if data[j:j+1] == b'\x00':
                e = data.find(b'\x00', j + 1)
                s = data[j+1:e]
                if 0 < len(s) < 200 and all(32 < c < 127 for c in s): names.setdefault(v, s.decode())
    return names
