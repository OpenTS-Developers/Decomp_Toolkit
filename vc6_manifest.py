"""Validate and render explicit, reviewed VC6 source alternatives without touching the input tree."""
from pathlib import Path, PureWindowsPath
import ntpath
import hashlib
import re

from vc6_lab import check, child
from vc6_pairs import private
import ws_paths


def fields(obj, names):
    check(type(obj) is dict and set(obj) == set(names.split()), 'Unexpected or missing fields: '+names)


def label(name):
    check(isinstance(name, str) and re.fullmatch('[a-z][a-z0-9_-]{0,47}', name), 'Invalid label')
    return name


def reserved(part):
    if hasattr(ntpath, 'isreserved'):
        return ntpath.isreserved(part)
    return PureWindowsPath(part).is_reserved()


def relative(raw):
    check(isinstance(raw, str) and re.fullmatch('[a-zA-Z0-9_./-]{1,160}', raw), 'Invalid relative path')
    path = PureWindowsPath(raw)
    check(not path.anchor and raw == path.as_posix() and path.parts and all(
        part not in ('.', '..') and not part.endswith('.') and not reserved(part) for part in path.parts),
        'Unsafe or non-canonical path')
    return Path(raw)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read_inputs(profile):
    root = private(ws_paths.LOCAL/'scratch', Path(profile['source']))
    check(root.is_dir() and root.name == 'code', 'Expected a private code directory')
    files = profile['files']
    check(type(files) is dict and 1 <= len(files) <= 1500 and len({name.lower() for name in files}) == len(files), 'Invalid file inventory')
    result = {}
    total = 0
    for name in sorted(files):
        path = child(root, relative(name))
        total += path.stat().st_size
        check(total <= 64*1024**2 and path.is_file(), 'Invalid file or inventory size')
        data = path.read_bytes()
        check(digest(data) == files[name], 'Stale dependency '+name)
        result[name] = data
    return result


def edit_range(files, edit):
    fields(edit, 'file find replace')
    key = edit['file']
    check(relative(key).suffix.lower() in ('.cpp', '.h', '.inl', '.hpp') and key in files, 'Edit outside frozen source')
    data = files[key]
    ending = b'\r\n' if b'\r\n' in data else b'\n'
    check(b'\r' not in data.replace(ending, b'') and b'\n' not in data.replace(ending, b''), 'Mixed line endings')
    def encode(text):
        check(isinstance(text, str) and len(text) <= 65536 and '\r' not in text and '\0' not in text, 'Expected LF-delimited text')
        return text.encode('latin1').replace(b'\n', ending)
    old, new = encode(edit['find']), encode(edit['replace'])
    check(old and old != new and data.find(old) >= 0 and data.find(old) == data.rfind(old), 'Missing, duplicate or unchanged anchor')
    start = data.index(old)
    return key, start, start+len(old), new


def directives(data):
    # Discard comments only after joining physical lines. Preserve literals and line boundaries.
    data = re.sub(rb'\\[ \t]*\r?\n', b'', data)
    pattern = rb'''(?s)"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|//[^\n]*|/\*.*?\*/'''
    def replace(m):
        text = m.group()
        return b' '+b'\n'*text.count(b'\n') if text.startswith(b'/') else text
    code = re.sub(pattern, replace, data)
    return [s.strip() for s in code.split(b'\n') if s.lstrip().startswith((b'#', b'%:', b'??='))]


def check_directives(files, key, output):
    """Only add a quoted include in the frozen tree or drop simple complete #ifdef wrappers."""
    original = files[key]
    revised = output[key]
    old = directives(original)
    new = directives(revised)
    for token in (b'__pragma', b'_Pragma', b'??/', b'%:', b'??='):
        check(revised.count(token) <= original.count(token), 'Unexpected compiler directive')
    if new == old:
        return
    index = 0
    for s in new:
        if index < len(old) and s == old[index]:
            index += 1
            continue
        match = re.fullmatch(rb'#[ \t]*include[ \t]*"([^"]+)"', s)
        if not match:
            break
        name = relative(match[1].decode('ascii'))
        target = relative(key).parent/name
        check(target.as_posix() in files, 'New include outside frozen inventory')
        content = output[target.as_posix()]
        check(target.suffix.lower() in ('.h', '.hpp', '.inl') and not directives(content) and b'__pragma' not in content
              and b'_Pragma' not in content, 'New include must be a reviewed directive-free header')
        if len(new) == len(old) and index < len(old):
            prior = re.fullmatch(rb'#[ \t]*include[ \t]*"([^"]+)"', old[index])
            check(prior, 'Only another local include can be replaced')
            before = relative(key).parent/relative(prior[1].decode('ascii'))
            check(before.as_posix() in files, 'Previous include outside frozen inventory')
            index += 1
    else:
        if index == len(old):
            return
    # Reject deletion around a nested branch or include. An intentionally exposed ordinary declaration is supported.
    stripped = []
    i = 0
    for s in old:
        if i < len(new) and new[i] == s:
            check(not stripped, 'Conditional contains other directives')
            i += 1
        elif not stripped and re.fullmatch(rb'#[ \t]*ifdef[ \t]+[A-Za-z_][A-Za-z_0-9]*', s):
            stripped.append(s)
        elif stripped and re.fullmatch(rb'#[ \t]*endif', s):
            stripped.pop()
        else:
            raise ValueError('Unreviewed directive change')
    check(not stripped and i == len(new), 'Unbalanced or inserted directive')


def render(files, edits):
    """Apply non-overlapping byte spans in the original coordinates."""
    output = dict(files)
    ends = {}
    for key, start, stop, new in sorted((edit_range(files, e) for e in edits), reverse=True):
        check(stop <= ends.get(key, len(files[key])), 'Overlapping reviewed edits')
        ends[key] = start
        output[key] = output[key][:start]+new+output[key][stop:]
    for key in ends:
        check_directives(files, key, output)
    return output


def validate(spec):
    fields(spec, 'schema kind profiles alternatives trials limits')
    check(spec['schema'] == 'vc6-hypotheses.v1' and spec['kind'] in ('fixture', 'sample'), 'Unknown experiment schema')
    profiles = spec['profiles']
    check(type(profiles) is dict and profiles and profiles.keys() <= {'tibsun', 'ra2', 'yr'}, 'Expected named VC6 profiles')
    limits = spec['limits']
    fields(limits, 'passes seconds disk_mib')
    for key, maximum in [('passes', 256), ('seconds', 3600), ('disk_mib', 8192)]:
        check(type(limits[key]) is int and 0 < limits[key] <= maximum, 'Invalid limit '+key)
    for game, profile in profiles.items():
        fields(profile, 'source files units excluded profile description project')
        check(bool(profile['project']) == (spec['kind'] == 'sample'), 'Wrong project policy')
        units = profile['units']
        check(isinstance(units, list) and 1 <= len(units) <= 12, 'Expected explicit units')
        names = set()
        for u in units:
            fields(u, 'module file function protected')
            check(type(u['protected']) is list and all(type(n) is str and n for n in [u['function'], *u['protected']]),
                  'Expected linkage names')
            check(relative(u['file']).suffix == '.cpp' and u['file'] in profile['files']
                  and u['module'] == 'code/'+u['file'][:-4] and u['file'] not in names, 'Unexpected or repeated unit')
            names.add(u['file'])
        unknown = profile['excluded']
        check(type(unknown) is list and all(isinstance(s, str) and s.strip() for s in unknown), 'Expected exclusion reasons')
        if spec['kind'] == 'fixture':
            check(not unknown and names == {k for k in profile['files'] if k.lower().endswith('.cpp')}, 'Incomplete fixture inventory')
        else:
            check(unknown, 'Samples require explicit coverage limits')
    choices = spec['alternatives']
    check(type(choices) is dict and 1 <= len(choices) <= 32, 'Expected alternatives')
    for name, option in choices.items():
        label(name)
        fields(option, 'edits requires excludes review')
        check(set(option['edits']) == set(profiles), 'Missing corresponding game edit')
        check(all(isinstance(v, list) and 1 <= len(v) <= 16 for v in option['edits'].values()), 'Invalid edit list')
        check(isinstance(option['review'], str) and option['review'].strip(), 'Missing source review')
        for k in ('requires', 'excludes'):
            check(type(option[k]) is list and set(option[k]) <= set(choices)-{name}, 'Unknown choice dependency')
    trials = spec['trials']
    check(type(trials) is list and 1 <= len(trials) <= 16, 'Expected one to sixteen reviewed trials')
    seen = {'baseline'}
    used = set()
    for trial in trials:
        fields(trial, 'name choose prediction disproof')
        name = label(trial['name'])
        check(name not in seen and all(isinstance(trial[k], str) and trial[k].strip() for k in ('prediction', 'disproof')), 'Missing forecast or repeated trial')
        seen.add(name)
        items = trial['choose']
        check(isinstance(items, list) and 1 <= len(items) <= 3 and len(set(items)) == len(items) and set(items) <= choices.keys(), 'Unexpected choices')
        for item in items:
            check(set(choices[item]['requires']) <= set(items) and not set(choices[item]['excludes']).intersection(items), 'Incompatible choices')
        used.update(items)
    check(used == set(choices), 'Unscheduled choices')
    return trials


def materialize(spec, game, choice, source, directory):
    edits = [e for name in choice for e in spec['alternatives'][name]['edits'][game]]
    files = render(source, edits)
    directory.mkdir(parents=True)
    for key, data in files.items():
        dest = child(directory, relative(key))
        dest.parent.mkdir(parents=True, exist_ok=True)
        with dest.open('xb') as f:
            f.write(data)
    return {k: digest(v) for k, v in files.items()}
