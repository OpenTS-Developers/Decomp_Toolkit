"""Read-only, profile-specific C++ source analysis. Clang describes syntax, never a native build."""
from collections import defaultdict
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import time

from vc6_lab import Unit, check, sha
from vc6_manifest import relative
import ws_paths
import ws_toolchain

# Optional Python-only LLVM binding. Load only these reviewed sources, never a module from the game checkout.
BINDINGS = {
    '__init__.py': '961d8ad419dc7aa10d8d7b75e5fcd624cc681403a55ce99ad14ae4fe4a7be749',
    'cindex.py': '860d73e9d67ec04aefce1f486d808c15e63195515f1554d4f15869ead63701b5',
}
LLVM = '42aa0fa3afed2640a617388f80212d2065befd8990b31e7436c4bcbb8e27dc4a'


def load_parser(binding, library):
    import types
    check(library.is_absolute() and sha(library) == LLVM, 'Unverified LLVM analysis library')
    raw = (binding / 'clang/cindex.py').read_bytes()
    check(hashlib.sha256(raw).hexdigest() == BINDINGS['cindex.py'], 'Unverified Python binding')
    # cindex is self-contained. Avoid running __init__ or loading ambient Python packages.
    name = '_workspace_clang_cindex'
    ci = types.ModuleType(name)
    ci.__file__ = str(binding / 'clang/cindex.py')
    sys.modules[name] = ci
    exec(compile(raw, ci.__file__, 'exec'), ci.__dict__)
    ci.Config.set_library_file(str(library))
    return ci, ci.Index.create()


def options(game, args, cwd, includes):
    flags = ['-x', 'c++', '-std=c++98', '-target', 'i686-pc-windows-msvc', '-fms-compatibility', '-fms-extensions',
             '-fms-compatibility-version=' + ('12.00' if game == 'ra2' else '11.00'), '-Xclang', '-fno-wchar',
             '-fno-builtin', '-ferror-limit=0', '-Wno-everything', '-fno-delayed-template-parsing', '-nostdinc']
    for arg in args:
        if arg.startswith('/I'):
            flags.append('-I' + str(cwd / arg[2:]))
        elif arg.startswith(('/D', '/U')):
            flags.append('-' + arg[1:])
        elif arg == '/Gr':
            flags.extend(['-Xclang', '-fdefault-calling-conv=fastcall'])
        elif arg == '/MT':
            flags.append('-D_MT')
        else:
            check(arg in ('/nologo','/W3','/GR','/GX','/Zi','/Ot','/Og','/Oi','/Oy','/Ob2','/Gf','/FD','/O2'),
                  'Unsupported native option ' + arg)
    if '/GX' not in args:
        flags.append('-fno-exceptions')
    if '/GR' not in args:
        flags.append('-fno-rtti')
    return flags + ['-I' + f for f in includes]


def vc5_temp(worker):
    # Units in one fragments invocation are serial. Keep the whole worker identity.
    name = 'hs' + worker
    if len(str(ws_paths.temp_base().resolve() / name)) > ws_paths.TEMP_BUDGET:
        raise ValueError('VC5 TEMP path too long. Choose a shorter --worker or configure a short TEMP base')
    return ws_paths.worker_temp(name)


def native(game, module, folder):
    """Use the ordinary recipe. Retain the ordered stream in addition to per-file dependency digests."""
    import dune_build
    import dune_nmake
    check(game in ('ra2', 'dune2000'), 'Unsupported game')
    path = relative(module)
    check(len(path.parts) == 2 and path.parts[0] == 'code' and not path.suffix, 'Expected code/module')
    preflight = ws_toolchain.preflight(game, tool='cl')
    env = ws_toolchain.module(game).environment(tool='cl')
    source = ws_paths.source(game)
    folder.mkdir()
    if game == 'ra2':
        unit = Unit(game, module, None, folder)
        cwd, args, temp = unit.directory, unit.args, unit.temp
        src = source / (path.name + '.cpp')
        recipe = source.parent / 'build.vc6.toml'
    else:
        cwd = source
        recipe = source / 'build.vc5.toml'
        src = cwd / path.with_suffix('.cpp')
        _, steps, _ = dune_build.prepare(cwd, folder)
        step, = [v for v in steps.values() if Path(v['argument']).as_posix() == module + '.cpp']
        argv = dune_nmake.argv(step['command'])
        check(argv[0] == 'cl.exe', 'Only VC5 game modules are supported')
        args = argv[1:]
        temp = vc5_temp(folder.parent.parent.name)
        temp.mkdir(exist_ok=True, parents=True)
    check((cwd / args[-1]).resolve() == src.resolve(), 'Wrong native source')
    flags = [a for a in args[:-1] if a.lower() != '/c' and not a.startswith(('/Fo','/Fd'))]
    includes = env['INCLUDE'].split(os.pathsep)
    clang = options(game, flags, cwd, includes)
    # VC5 writes vc50.pdb and vc50.idb even on /E with /Zi. Never leave them in the source cwd.
    command = ['/E', '/Fd' + str(folder.resolve() / 'parser.pdb'), *flags, args[-1]]
    source_hash = sha(src)
    recipe_hash = sha(recipe)
    calls = []
    deps = {}
    stream = folder / 'source.i'
    for attempt in range(2):
        started = time.time_ns()
        result = ws_toolchain.run(game, 'cl', command, cwd=cwd, ambient=dict(os.environ, TEMP=str(temp), TMP=str(temp)),
                                  capture_output=True, timeout=100)
        calls.append(dict(start=started, end=time.time_ns(), code=result.returncode, log=result.stderr.decode('mbcs', 'replace')))
        check(result.returncode == 0 and 0 < len(result.stdout) <= 64 * 1024**2, 'Native preprocessing failed or too large')
        if not attempt:
            stream.write_bytes(result.stdout)
            for name in re.findall(rb'^#line\s+\d+\s+"([^"]+)"', result.stdout, re.M):
                file = (cwd / name.decode('mbcs').replace('\\\\','\\')).resolve()
                if str(file) not in deps:
                    deps[str(file)] = sha(file)
        else:
            check(stream.read_bytes() == result.stdout, 'Native stream changed')
    check(deps.get(str(src.resolve())) == source_hash, 'Source missing or changed')
    deps[str(recipe)] = recipe_hash
    # A new earlier header can change lookup even if all old dependencies remain intact.
    dirs = {Path(k).parent for k in deps}
    dirs.update(Path(f[2:]) for f in clang if f.startswith('-I'))
    return dict(module=module, src=str(src), files=deps, flags=args, command=command, clang=clang, calls=calls,
                lookup=directory_keys(dirs), cwd=str(cwd), profile=preflight['fingerprint'], stream=str(stream), digest=sha(stream))


def directory_keys(dirs):
    def names(folder):
        # Hash names only. Do not follow links or include transient compiler outputs.
        if not folder.is_dir():
            return None
        values = sorted(x.name for x in folder.iterdir()
                        if x.suffix.lower() not in ('.pdb','.obj','.log','.idb','.tmp','.json','.i'))
        return hashlib.sha256(json.dumps(values).encode()).hexdigest()
    return {str(p):names(p) for p in sorted(dirs)}


def check_files(receipt):
    check(directory_keys(map(Path,receipt['lookup'])) == receipt['lookup'], 'Include lookup changed')
    check(sha(Path(receipt['stream'])) == receipt['digest'], 'Changed ordered stream')
    check(all(sha(Path(p)) == d for p,d in receipt['files'].items()), 'Changed input closure')


def native_lines(receipt):
    """Keep ambiguous inclusions explicit. Source coordinates alone cannot establish macro provenance."""
    text = Path(receipt['stream']).read_bytes().decode('mbcs')
    cwd = Path(receipt['cwd'])
    file = Path(receipt['src']).resolve()
    selected = False
    rows = defaultdict(list)
    for line in text.splitlines():
        if line.startswith('#line '):
            match = re.fullmatch(r'#line\s+(\d+)\s+"([^"]+)"\s*', line)
            check(match, 'Unrecognized line directive')
            selected = (cwd / match[2].replace('\\\\','\\')).resolve() == file
            number = int(match[1])
        elif selected:
            rows[number].append(line)
            number += 1
    return rows

def extract(ci, index, receipt):
    """Emit ordered records with byte spans. Limit the first adapter to definitions in the primary file."""
    import helper_tree as H
    import helper_search as S
    from vc6_helpers import terms
    check_files(receipt)
    src = Path(receipt['src'])
    text = src.read_bytes()
    check(len(text) <= 4 * 1024**2, 'Source too large')
    native_text = native_lines(receipt)
    lines = text.splitlines()
    def aligned(number):
        candidates = native_text.get(number, [])
        if len(candidates) != 1 or not 1 <= number <= len(lines):
            return False
        return terms(lines[number-1].decode('mbcs')) == terms(candidates[0])
    different = {i for i in range(1,len(lines)+1) if not aligned(i)}
    u = index.parse(str(src), args=receipt['clang'])
    diagnostics = [d for d in u.diagnostics if d.severity >= ci.Diagnostic.Error]
    check(not any(d.severity == ci.Diagnostic.Fatal or not d.location.file for d in diagnostics), 'Fatal or unlocated parse error')
    local_errors = {d.location.line for d in diagnostics if Path(d.location.file.name) == src}
    inputs = {Path(h.include.name).resolve() for h in u.get_includes()}
    extra = sorted(str(h) for h in inputs if str(h) not in receipt['files'])
    check(not extra, 'Clang requires files outside native closure')
    K = ci.CursorKind
    functions, rejected = [], []
    total = 0

    def build(n, depth):
        nonlocal total
        total += 1
        check(depth <= S.MAX_DEPTH and total <= 80000, 'Parser tree limit')
        a, b = n.extent.start, n.extent.end
        kind = n.kind
        typ = n.type.get_canonical().spelling
        tag, attr = kind.name, n.spelling
        kids = list(n.get_children())
        args = []
        if not (a.file and b.file and Path(a.file.name) == src == Path(b.file.name) and 0 <= a.offset < b.offset <= len(text)):
            tag, attr = '?', 'unlocated'
        else:
            args = [build(k, depth+1) for k in kids]
            if kind == K.COMPOUND_STMT:
                tag, attr = '{}', ''
            elif kind in (K.RETURN_STMT,K.IF_STMT):
                tag, attr = ('return' if kind == K.RETURN_STMT else 'if'), ''
            elif kind == K.PAREN_EXPR and len(args) == 1:
                return args[0]
            elif kind == K.UNEXPOSED_EXPR and len(args) == 1:
                tag, attr = 'read', typ
            elif kind == K.DECL_REF_EXPR:
                ref = n.referenced
                if ref is None or args:
                    tag, attr = '?', 'reference'
                elif ref.kind == K.VAR_DECL and ref.storage_class in (ci.StorageClass.STATIC, ci.StorageClass.EXTERN):
                    tag, attr = 'g', ref.get_usr()
                    if not attr:
                        tag = '?'
                elif ref.kind == K.PARM_DECL or (ref.kind == K.VAR_DECL and ref.semantic_parent.kind in
                                                 (K.CXX_METHOD,K.FUNCTION_DECL,K.CONSTRUCTOR,K.DESTRUCTOR)):
                    name = ref.get_usr() or str(ref.location.offset)
                    leaf = 'p' if ref.kind == K.PARM_DECL else 'l'
                    tag, attr = 'type', typ
                    args = [((leaf,name), [[a.offset,b.offset,a.line,b.line]])]
                else:
                    tag, attr = 'g', ref.get_usr()
                    if not attr:
                        tag = '?'
            elif kind in (K.MEMBER_REF_EXPR, K.CALL_EXPR):
                tag = '.' if kind == K.MEMBER_REF_EXPR else 'call'
                ref = n.referenced
                attr = ref.get_usr() if ref is not None else ''
                if not attr:
                    if kind == K.MEMBER_REF_EXPR and typ == '<pseudo-object type>':
                        tag, attr = 'property', text[a.offset:b.offset].decode('mbcs')
                    else:
                        tag, attr = '?', 'unresolved callee or member'
                if not args and tag == '.':
                    receiver = f.semantic_parent.type.get_canonical().spelling
                    if f.kind == K.CXX_METHOD and f.is_const_method():
                        receiver += ' const'
                    if receiver:
                        args = [(('type','receiver:'+receiver,H.THIS_OBJ), [[a.offset,b.offset,a.line,b.line]]*3)]
                    else:
                        tag, attr = '?', 'unknown receiver'
            elif kind in (K.INTEGER_LITERAL,K.FLOATING_LITERAL,K.STRING_LITERAL,K.CHARACTER_LITERAL,K.CXX_BOOL_LITERAL_EXPR):
                tag, attr = 'i', text[a.offset:b.offset].decode('mbcs')
            elif kind in (K.UNARY_OPERATOR,K.BINARY_OPERATOR,K.COMPOUND_ASSIGNMENT_OPERATOR):
                tag = 'operator'
                if not attr and len(kids) == 1:
                    attr = text[a.offset:kids[0].extent.start.offset].strip().decode('mbcs')
                    if not attr:
                        attr = 'post' + text[kids[0].extent.end.offset:b.offset].strip().decode('mbcs')
                if not attr and len(kids) == 2:
                    attr = text[kids[0].extent.end.offset:kids[1].extent.start.offset].strip().decode('mbcs')
                if not attr or len(attr)>12:
                    tag, attr = '?', 'operator'
            elif kind in (K.UNEXPOSED_EXPR,K.UNEXPOSED_STMT,K.ASM_STMT,K.MS_ASM_STMT):
                tag = '?'
            if tag not in ('{}','return','if','type','read','?'):
                attr += '|' + typ
        return (tag, attr, *(x[0] for x in args)), [[a.offset,b.offset,a.line,b.line]] + [p for _,spans in args for p in spans]

    kinds = (K.FUNCTION_DECL,K.CXX_METHOD,K.CONSTRUCTOR,K.DESTRUCTOR,K.CONVERSION_FUNCTION)
    for f in u.cursor.get_children():
        if not (f.location.file and Path(f.location.file.name) == src and f.kind in kinds and f.is_definition()):
            continue
        a, b = f.extent.start, f.extent.end
        block = next((k for k in f.get_children() if k.kind == K.COMPOUND_STMT),None)
        if block is None or any(a.line <= n <= b.line for n in local_errors):
            rejected.append([f.spelling,a.line,'diagnostic or no body'])
            continue
        body, spans = build(block,1)
        functions.append(dict(name=f.spelling, display=f.displayname, mangled=f.mangled_name, file=receipt['module']+'.cpp',
                              line=a.line, end=b.line, kind=f.kind.name, method=f.kind == K.CXX_METHOD, in_class=False, static=f.is_static_method(),
                              params=[k.type.spelling for k in f.get_arguments()], result=f.result_type.spelling, body=body,
                              identity=f"{receipt['module']}:{a.offset}:{f.get_usr()}", spans=spans))
    check_files(receipt)
    check(functions, 'No usable source definitions')
    total = sum(len(row['spans']) for row in functions)
    check(total <= 80000, 'Serialized tree limit')
    return dict(functions=functions, rejected=rejected, diagnostics=[str(d) for d in diagnostics], extra=extra,
                different=sorted(different), source=text.decode('latin1'), nodes=total)
