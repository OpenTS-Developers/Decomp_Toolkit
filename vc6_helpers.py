"""Small, conservative expression index for selected native-preprocessed C++ files."""
from collections import defaultdict
import re

from vc6_lab import check


TOKEN = re.compile(r'''(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[A-Za-z_]\w*|0[xX][0-9a-fA-F]+[uUlL]*|\d+[uUlL]*|'''
                   r'''::|->|\+\+|--|!=|==|>=|<=|&&|\|\||<<|>>|[-+*/%&|^]=|[^\s])''')
IDENT = re.compile(r'[A-Za-z_]\w*')
BINARY = {op: i for i, operators in enumerate(('||', '&&', '|', '^', '&', '== !=', '< > >= <=', '<< >>', '+ -', '* / %'), 1)
          for op in operators.split()}


def terms(text):
    return TOKEN.findall(text)


def parens(tokens):
    stack = []
    pairs = {}
    for i, token in enumerate(tokens):
        if token in ('(', '{', '['):
            stack.append(i)
        elif token in (')', '}', ']'):
            check(stack and tokens[stack[-1]] == {')': '(', '}': '{', ']': '['}[token], 'Unbalanced selected source')
            left = stack.pop()
            pairs[left] = i
            pairs[i] = left
    check(not stack, 'Incomplete selected span')
    return pairs


def expression(tokens, parameters):
    """Match only parenthesized integer expressions with parameter leaves. Keep operand order and literal spelling."""
    check(0 < len(tokens) <= 128 and len(set(parameters)) == len(parameters), 'Empty or unsupported expression')
    pos = 0

    def read(minimum):
        nonlocal pos
        check(pos < len(tokens), 'Missing operand')
        token = tokens[pos]
        pos += 1
        if token in ('+', '-', '!', '~'):
            lhs = ('unary', token, read(11))
        elif token == '(':
            lhs = read(1)
            check(pos < len(tokens) and tokens[pos] == ')', 'Incomplete group')
            pos += 1
        elif token in parameters:
            lhs = ('parameter', parameters.index(token))
        elif token[0].isdigit():
            lhs = ('literal', token)
        else:
            raise ValueError('Unresolved name or effect '+token)
        while pos < len(tokens):
            op = tokens[pos]
            level = BINARY.get(op, 0)
            if level < minimum:
                break
            pos += 1
            lhs = (op, lhs, read(level+1))
        return lhs

    result = read(1)
    check(pos == len(tokens), 'Call, cast, side effect or unsupported expression')
    return result


def scalar_arguments(args):
    """Refuse references, macros left as types, implicit arguments, templates and non-scalar overloads."""
    groups = [[]]
    for token in args:
        if token == ',':
            groups.append([])
        else:
            groups[-1].append(token)
    result = []
    for part in groups:
        check(len(part) >= 2 and IDENT.fullmatch(part[-1]), 'Missing named scalar parameter')
        signature = tuple(part[:-1])
        check(signature in (('unsigned',), ('unsigned', 'int'), ('int',), ('signed', 'int')), 'Non-scalar or defaulted parameter')
        result.append((signature, part[-1]))
    return result


def return_type(prefix):
    tokens = list(prefix)
    if tokens[:2] == ['extern', '"C"']:
        tokens = tokens[2:]
    if tokens[:1] == ['static']:
        tokens = tokens[1:]
    if tokens[:1] == ['inline']:
        tokens = tokens[1:]
    value = tuple(tokens)
    check(value in (('unsigned',), ('unsigned', 'int'), ('int',), ('signed', 'int')), 'Unknown return type or scope')
    return value


def index(lines, path):
    tokens, numbers = [], []
    for line, text in lines:
        items = terms(text)
        tokens.extend(items)
        numbers.extend([line]*len(items))
    check(len(tokens) <= 250000, 'Selected file too large')
    pairs = parens(tokens)
    declarations, calls, unresolved = [], [], []
    boundary = depth = copied = 0
    for i, token in enumerate(tokens):
        if token in ('{', '}', ';'):
            boundary = i+1
            depth += int(token == '{')-int(token == '}')
        if token != '(' or i == 0:
            continue
        j = i-1
        if j and tokens[j-1] == 'operator':
            j -= 1
        elif not IDENT.fullmatch(tokens[j]) or tokens[j] in ('if', 'while', 'for', 'return', 'switch', 'sizeof', 'catch'):
            continue
        name = ''.join(tokens[j:i])
        end = pairs[i]
        after = end+1
        if tokens[after:after+1] == ['const']:
            after += 1
        trailer = tokens[after:after+1]
        copied += end-i+max(0, j-boundary)
        check(copied <= 1000000 and len(calls)+len(declarations)+len(unresolved) < 12000, 'Expression index exceeds bound')
        args = tokens[i+1:end]
        before = tokens[j-1] if j else ''
        row = dict(file=path, name=name, line=numbers[j], args=args, position=j)
        if trailer == [';'] and (before in ('int', 'unsigned', 'short', 'bool', 'void', 'long', 'char', 'double', 'float')
                                  or (depth == 0 and IDENT.fullmatch(before))):
            declarations.append(dict(row, kind='possible declaration'))
        elif trailer == ['{'] and before not in ('.', '->'):
            stop = pairs[after]
            if before in (',', ':'):
                unresolved.append(dict(row, limitation='Possible constructor initializer'))
                continue
            copied += stop-after
            check(copied <= 1000000, 'Body index exceeds bound')
            body = tokens[after+1:stop]
            row.update(kind='definition', end=numbers[stop], first=after, last=stop, body=body)
            try:
                check(depth == 0, 'Member or nested scope')
                result_type = return_type(tokens[boundary:j])
                check(body[:1] == ['return'] and body[-1:] == [';'] and body.count(';') == 1, 'Multiple statements')
                params = scalar_arguments(args)
                row['types'] = (result_type, tuple(x[0] for x in params))
                row['expression'] = expression(body[1:-1], [x[1] for x in params])
            except ValueError as exc:
                row['limitation'] = str(exc)
            declarations.append(row)
        else:
            row.update(kind='possible call', receiver=before if before in ('.', '->', '::') else None)
            calls.append(row)
    check(len(calls)*len(declarations) <= 4000000, 'Too many owner relationships')
    for call in calls:
        owners = [d for d in declarations if d.get('first', 0) < call['position'] < d.get('last', 0)]
        call['owner'] = owners[-1]['name'] if owners else None
    return declarations, calls, unresolved


def candidates(files, selected):
    declared, calls, failed, unresolved = [], [], [], []
    for path, lines in files.items():
        try:
            d, c, u = index(lines, path)
        except ValueError as exc:
            failed.append(dict(file=path, reason=str(exc)))
            continue
        declared.extend(d)
        calls.extend(c)
        unresolved.extend(u)
    repeated = defaultdict(list)
    for d in declared:
        if d['kind'] != 'definition':
            continue
        statements = tuple(d['body'])
        if len(statements) >= 6 and statements.count(';') > 1:
            repeated[statements].append([d['file'], d['line'], d['name']])
    definitions = [d for d in declared if d['name'] == selected and d['kind'] == 'definition']
    matches = []
    if len(definitions) == 1 and 'expression' in definitions[0]:
        base = definitions[0]
        for item in declared:
            if (item is not base and item.get('types') == base['types'] and item.get('expression') == base['expression']):
                matches.append(dict(file=item['file'], line=item['line'], name=item['name']))
    return dict(schema='vc6-source-index.v1', query=selected, declarations=declared, calls=calls, failed=failed, matches=matches,
                definitions=len(definitions), unresolved=unresolved, parsed=sum('expression' in d for d in declared),
                repeated=[group for group in repeated.values() if len(group) > 1],
                scope='Preprocessed spelling candidates only. Resolve ownership, overloads, aliases, side effects and visibility by independent evidence.')

def attributed(unit, text, paths):
    from pathlib import Path
    known = {Path(p).resolve(): name for name, p in paths.items()}
    check(len(known) == len(paths) and known.keys() <= {Path(k).resolve() for k in unit.inputs}, 'Unmeasured or duplicate source')
    lines = defaultdict(list)
    current = None
    line = 0
    for raw in text.splitlines():
        if raw.startswith('#line '):
            ref = re.fullmatch(r'#line\s+(\d+)\s+"([^"]+)"\s*', raw)
            current = None
            if ref:
                line = int(ref[1])
                p = Path(ref[2].replace('\\\\', '\\'))
                q = p if p.is_absolute() else unit.root/p
                if q.is_file():
                    current = known.get(q.resolve())
            continue
        if current and raw.strip() and not raw.lstrip().startswith('#'):
            lines[current].append([line, raw])
        line += 1
    return dict(lines)


def main(argv):
    import argparse
    from pathlib import Path
    import hashlib
    import time
    import ws_paths
    import ws_toolchain
    from vc6_lab import Unit, child, publish, sha, worker
    from vc6_manifest import relative
    from vc6_capture import configure_probe
    from vc6_pairs import private

    parser = argparse.ArgumentParser(prog='ws helpers', description=__doc__)
    parser.add_argument('game')
    parser.add_argument('module')
    parser.add_argument('name', help='source spelling without whitespace, e.g. operator>=')
    parser.add_argument('--worker', required=True)
    parser.add_argument('--file', action='append', default=[], help='explicit code-relative source or header')
    parser.add_argument('--probe', type=Path, help='standalone file to preprocess in place of the specified unit')
    options = parser.parse_args(argv)
    try:
        private(ws_paths.LOCAL/'workers', ws_paths.LOCAL/'workers'/options.game/options.worker/'helpers')
        with worker(options, 'helpers') as root:
            out = child(root, 'index.json')
            attempt = child(root, 'attempt.json')
            check(not out.exists() and not attempt.exists(), 'Choose a fresh worker')
            start = time.monotonic()
            publish(attempt, dict(status='started'))
            try:
                unit = Unit(options.game, options.module, None, root)
                if options.probe:
                    data = options.probe.read_bytes()
                    check(not options.file and 0 < len(data) <= 65536, 'Expected one standalone probe')
                    path = child(root, 'probe.cpp')
                    path.write_bytes(data)
                    configure_probe(unit)
                    paths = {'probe.cpp': path}
                else:
                    check(1 <= len(options.file) <= 8 and len(set(options.file)) == len(options.file), 'Choose one to eight distinct files')
                    paths = {p: child(unit.source, relative(p)) for p in options.file}
                step = unit.step
                args = ['/nologo', '/E', *step['args'], str(step['argument'])]
                proc = ws_toolchain.run(unit.game, 'cl', args, cwd=unit.directory, ambient=unit.env, capture_output=True, timeout=120)
                errors = proc.stderr.decode('mbcs', errors='replace')
                publish(child(root, 'command.json'), dict(command=proc.args, status=proc.returncode, log=errors))
                check(not proc.returncode and len(proc.stdout) <= 64*1024**2, 'Preprocessing failed or exceeded bound')
                selected = attributed(unit, proc.stdout.decode('mbcs'), paths)
                unit.verify()
                if options.probe:
                    check(data == options.probe.read_bytes(), 'Probe changed')
                result = candidates(selected, options.name)
                result.update(unit=unit.metadata(), files={n: sha(p) for n, p in paths.items()}, missing=sorted(paths.keys()-selected.keys()),
                              preprocessed=hashlib.sha256(proc.stdout).hexdigest(), invocation=sha(root/'command.json'),
                              implementation=sha(Path(__file__)), seconds=round(time.monotonic()-start, 3))
                publish(out, result)
            except BaseException as exc:
                publish(attempt, dict(status='failed', reason=str(exc)))
                raise
            print('Source definitions', result['definitions'], 'expression candidates', len(result['matches']),
                  'failed selections', len(result['failed'])+len(result['missing']))
            print('Source hints only.', out)
    except (ValueError, KeyError, TypeError, OSError) as exc:
        parser.error(str(exc))
