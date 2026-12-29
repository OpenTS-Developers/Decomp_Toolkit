"""Name suffixes that put VC6's .bss in the retail order.

VC6 orders the uninitialized variables of an object by a hash of their names, so a name we do not know lands in another place.
`ws suffixes GAME` writes one list of suffixes with a fitting hash. A game whose build.vc6.toml names that list (bss_suffixes) compiles
each file with its own part of it (/DName=Name_zzAB), and the build then takes the suffixes out of the object again: the
linker, the map and the comparison see the plain names. A forced header would do the same, but every included file moves the
compiler's numbering and with it a few functions; options do not.

The command reads the last build and comparison of the game. Run it again after changing variables, then build. A variable
without a user has no name in the object: its entry is written by hand, and the command keeps it while the source names it.
"""
import argparse
import collections
import functools
import itertools
import json
import re
import struct
import sys
import tomllib
from pathlib import Path

import ws_paths

MARK = '_zz'
LETTERS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'
SUFFIX = re.compile(rb'_zz[A-Za-z0-9]{2,3}(?=[@\0])')
BUCKETS = 1024
# Header constants whose retail position rules out our name. The others keep their buckets.
WRONG_CONSTANTS = {'CELL_CENTER_COORD', 'LEPTONS_PER_PIXEL_DIAG', 'CELL_LEPTON_DIAG', 'ISO_TILE_SIZE', 'LEVEL_PIXEL_H_1'}


def strip_object(path):
    """Take the suffixes out of one object's symbol names. Running it twice changes nothing more."""
    data = bytearray(path.read_bytes())
    table, count = struct.unpack_from('<II', data, 8)
    strings = table + 18 * count
    index = changed = 0
    while index < count:
        entry = table + 18 * index
        if data[entry:entry + 4] == b'\0\0\0\0':
            start = strings + struct.unpack_from('<I', data, entry + 4)[0]
            end = data.index(b'\0', start) + 1
        else:
            start, end = entry, entry + 8
        name = bytes(data[start:end])
        plain = SUFFIX.sub(b'', name if name.endswith(b'\0') else name + b'\0')[:len(name)]
        if plain.rstrip(b'\0') != name.rstrip(b'\0'):
            data[start:end] = plain.ljust(len(name), b'\0')
            changed += 1
        index += 1 + data[entry + 17]
    if changed:
        path.write_bytes(data)
    return changed


def bss_symbols(path):
    """The named variables of the object's shared .bss section in address order. COMDATs are placed by the linker."""
    data = path.read_bytes()
    sections, _, table, count = struct.unpack_from('<HIII', data, 2)
    strings = table + 18 * count
    wanted = set()
    for number in range(sections):
        header = 20 + 40 * number
        if data[header:header + 8].rstrip(b'\0') == b'.bss' and not struct.unpack_from('<I', data, header + 36)[0] & 0x1000:
            wanted.add(number + 1)
    found = []
    index = 0
    while index < count:
        entry = table + 18 * index
        if struct.unpack_from('<h', data, entry + 12)[0] in wanted:
            if data[entry:entry + 4] == b'\0\0\0\0':
                start = strings + struct.unpack_from('<I', data, entry + 4)[0]
                name = data[start:data.index(b'\0', start)].decode('latin1')
            else:
                name = data[entry:entry + 8].rstrip(b'\0').decode('latin1')
            if name != '.bss':
                found.append((struct.unpack_from('<I', data, entry + 8)[0], name))
        index += 1 + data[entry + 17]
    return [name for _, name in sorted(set(found))]


def class_names(path, names):
    """Those of the names that also name a class in the object's type descriptors. A suffix would change that text as well."""
    descriptors = b'\0'.join(re.findall(rb'\?\?_R0([^\0]+)', path.read_bytes())).decode('latin1')
    return {name for name in set(names) if re.search(r'(?:[UVT@]|W4|\?\$)' + re.escape(name) + '@', descriptors)}


def hashed_name(symbol):
    """What VC6 hashes: the plain name at file level, the decorated name for class members and function-local statics."""
    match = re.match(r'^\?([A-Za-z_]\w*)@(?:\w+@)*@3', symbol)
    if match:
        return match[1]
    return symbol[1:] if symbol.startswith('_') else symbol


def identifier(symbol):
    match = re.match(r'^(?:_\?|\?)(\$?\w+)@', symbol)
    return match[1] if match else symbol[1:]


def step(value, text):
    for char in text:
        value = (ord(char) + (value >> 4) + (value << 2)) & 0xFFFFFFFF
    return value


def bucket(text):
    value = step(0, text)
    return (value ^ (value >> 16)) & (BUCKETS - 1)


def best_run(buckets, weights, positions, total):
    """Indexes of the heaviest run with rising buckets that leaves a bucket for every variable between its members.
    positions: each member's place among the total variables that need one."""
    score, previous = [], []
    for i, value in enumerate(buckets):
        if value < positions[i] or BUCKETS - 1 - value < total - 1 - positions[i]:
            score.append(float('-inf'))
            previous.append(-1)
            continue
        before = max((j for j in range(i) if value - buckets[j] >= max(1, positions[i] - positions[j]) and score[j] > 0),
                     key=lambda j: score[j], default=-1)
        score.append(weights[i] + (score[before] if before >= 0 else 0))
        previous.append(before)
    i = max(range(len(score)), key=score.__getitem__, default=-1)
    if i >= 0 and score[i] < 0:
        i = -1
    run = set()
    while i >= 0:
        run.add(i)
        i = previous[i]
    return run


def place(count, fixed):
    """Spread the free positions over the buckets between the fixed ones: index -> (first, last), or None without room."""
    ranges = {}
    index, low = -1, -1
    for stop in sorted(fixed) + [count]:
        high = fixed.get(stop, BUCKETS)
        number, room = stop - index - 1, high - low - 1
        for j in range(number):
            first = low + 1 + -(-j * room // number)
            last = low + 1 + -(-(j + 1) * room // number) - 1
            ranges[index + 1 + j] = (first, last) if room >= number else None
        index, low = stop, high
    return ranges


@functools.cache
def candidates():
    import numpy
    return {length: numpy.array(list(itertools.product(LETTERS.encode(), repeat=length)), dtype=numpy.uint32) for length in (2, 3)}


def find(name, wanted):
    """A suffixed name that puts every (symbol, (first, last)) in its range, or None."""
    import numpy
    if any(first > last for _, (first, last) in wanted):
        return None
    for letters in candidates().values():
        fits = numpy.ones(len(letters), bool)
        for symbol, (first, last) in wanted:
            before, after = hashed_name(symbol).split(name, 1)
            value = numpy.full(len(letters), step(0, before + name + MARK), dtype=numpy.uint32)
            for column in letters.T:
                value = column + (value >> 4) + (value << 2)  # wraps at 32 bits, as in step
            for char in after:
                value = ord(char) + (value >> 4) + (value << 2)
            spot = (value ^ (value >> 16)) & (BUCKETS - 1)
            fits &= (spot >= first) & (spot <= last)
        if fits.any():
            suffixed = name + MARK + bytes(letters[fits.argmax()].astype(numpy.uint8)).decode()
            assert all(a <= bucket(hashed_name(s).replace(name, suffixed, 1)) <= b for s, (a, b) in wanted), name
            return suffixed
    return None


def nameless(entries, symbols, source):
    """Entries to keep for variables whose last user is gone: VC6 keeps their room but drops their names from the object."""
    present = {identifier(symbol) for symbol in symbols}
    return {name: suffix for name, suffix in entries.items() if name not in present and re.search(rf'\b{re.escape(name)}\b', source)}


def retail_addresses(game):
    scores = json.loads((ws_paths.LOCAL / 'reports' / game / 'compare/scores.json').read_text(encoding='utf-8'))
    units = {u['id']: u for u in scores['units']}
    found = collections.defaultdict(dict)
    for row in scores['symbols']:
        unit = units[row['unit_id']]
        if (row['kind'] == 'data' and row.get('target_va') and not unit.get('library')
                and row['state'] not in ('base-only', 'omitted', 'discarded-duplicate')):
            found[unit['name']][row.get('base_name') or row['name']] = row['target_va']
    return found


def read_header(path):
    if not path.is_file():
        return {}
    return dict(re.findall(r'^#define (\S+) (\S+)$', path.read_text(encoding='latin1'), re.M))


def list_path(game):
    """The game's suffix list, or None when its build does not use one."""
    target = ws_paths.game(game)
    folder = target['source'].parent
    name = tomllib.loads((folder / 'build.vc6.toml').read_text(encoding='utf-8')).get('bss_suffixes')
    return target['path'].parent / name if name else None


def read_list(path):
    return tomllib.loads(path.read_text(encoding='utf-8')) if path else {}


def unit_suffixes(suffixes, unit):
    """name -> suffix for one object: its own part and the shared header constants."""
    return {**suffixes.get('*', {}), **suffixes.get(unit, {})}


def options(suffixes, unit):
    return [f'/D{name}={name}{suffix}' for name, suffix in sorted(unit_suffixes(suffixes, unit).items())]


def solve(names, constants, classes=()):
    """Suffixes for one object's hashed variables, given in retail order; also the ones that stay out of place."""
    # The compiler numbers its own $S variables, and a class of the same name would get the suffix too.
    movable = [identifier(n)[0] != '$' and identifier(n) not in classes for n in names]
    renamed = set()
    positions = list(itertools.accumulate(movable, initial=0))
    while True:
        values = [constants.get(n, bucket(hashed_name(n))) for n in names]
        held = [i for i, n in enumerate(names) if n in constants or identifier(n) not in renamed]
        run = best_run([values[i] for i in held], [1000 if names[i] in constants else 1 for i in held],
                       [positions[i] for i in held], positions[-1])
        keep = {held[i] for i in run}
        left = [i for i in range(len(names)) if movable[i] or i in keep]
        rooms = {names[left[j]]: room for j, room in
                 place(len(left), {j: values[i] for j, i in enumerate(left) if i in keep}).items()}
        new = {identifier(n) for n in rooms} - renamed
        if not new:
            break
        renamed |= new
    found = {}
    missed = [n for n in names if n not in [names[i] for i in left]] + [n for n, room in rooms.items() if not room]
    for name in sorted(renamed):
        uses = [(n, room) for n, room in rooms.items() if room and identifier(n) == name]
        suffixed = find(name, uses) if uses else None
        if suffixed:
            found[name] = suffixed[len(name):]
        else:
            missed.extend(n for n, _ in uses)
    return found, missed


def make(game, output):
    current = list_path(game)
    built = ws_paths.native_root(game) / 'deps.json'
    if current and current.is_file() and not (built.is_file() and built.stat().st_mtime >= current.stat().st_mtime):
        raise SystemExit(f'{current.name} is newer than the build: run ws build and ws compare first')
    used = read_list(current if current and current.is_file() else None)
    units, classes, held = {}, {}, {}
    for unit, addresses in sorted(retail_addresses(game).items()):
        path = ws_paths.native_root(game) / 'objects' / (unit + '.obj')
        if not path.is_file():
            continue
        # Explicitly zeroed variables follow the hashed ones in declaration order. No name moves them.
        hashed, last, mine = [], -1, unit_suffixes(used, unit)
        symbols = bss_symbols(path)
        source = ws_paths.source(game) / (unit + '.cpp')
        if used.get(unit) and source.is_file():
            held[unit] = nameless(used[unit], symbols, source.read_text(encoding='latin1'))
        for symbol in (n for n in symbols if n in addresses):
            name = identifier(symbol)
            now = bucket(hashed_name(symbol).replace(name, name + mine.get(name, ''), 1))
            if now < last:
                break
            hashed.append(symbol)
            last = now
        units[unit] = sorted(hashed, key=addresses.get)
        classes[unit] = class_names(path, map(identifier, hashed))

    seen = collections.Counter(n for names in units.values() for n in names if n[0] == '_' and n[1] != '?')
    shared = {n for n, times in seen.items() if times >= 100}
    order = [n for n in max(units.values(), key=lambda names: sum(n in shared for n in names), default=[]) if n in shared]
    kept = {i: bucket(n[1:]) for i, n in enumerate(order) if n[1:] not in WRONG_CONSTANTS}
    if list(kept.values()) != sorted(set(kept.values())):
        raise SystemExit('The shared header constants do not fit retail: check WRONG_CONSTANTS')
    constants = {order[i]: value for i, value in kept.items()}
    parts = {'*': {}}
    for i, room in place(len(order), kept).items():
        middle, name = sum(room) // 2, order[i][1:]
        parts['*'][name] = find(name, [(order[i], (middle, middle))])[len(name):]
        constants[order[i]] = middle

    missed = 0
    for unit, names in units.items():
        parts[unit], left = solve(names, constants, classes[unit])
        parts[unit] = {**held.get(unit, {}), **parts[unit]}
        missed += len(left)
        if left:
            print(f'{unit}: {len(left)} not placed: {", ".join(left[:4])}{" ..." if len(left) > 4 else ""}')
    lines = ['# Generated by toolkit/vc6_suffix.py. VC6 orders uninitialized variables by a hash of their names: these suffixes give',
             '# the retail order. The build takes them out of the objects again. "*" holds the constants every file has.']
    for unit, part in parts.items():
        if part:
            lines += ['', f'["{unit}"]', *(f'"{name}" = "{suffix}"' for name, suffix in sorted(part.items()))]
    output.write_text('\n'.join(lines) + '\n', encoding='utf-8')
    print(f'{output}: {sum(map(len, parts.values()))} suffixes, {missed} variables not placed')


def main(argv=None):
    parser = argparse.ArgumentParser(prog='ws suffixes', description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('game')
    parser.add_argument('--output', type=Path,
                        help='file to write (default: the list build.vc6.toml names, or bss_suffixes.toml, beside the target game.toml)')
    args = parser.parse_args(argv)
    make(args.game, args.output or list_path(args.game) or ws_paths.game(args.game)['path'].parent / 'bss_suffixes.toml')


if __name__ == '__main__':
    # The build's own step: vc6_suffix.py strip OBJECT
    if sys.argv[1:2] == ['strip']:
        strip_object(Path(sys.argv[2]))
    else:
        main()
