"""Prepare VC6 retail-export link inputs. Source builds use their ordinary default libraries."""
import struct
from pathlib import PureWindowsPath

from dune_binary_providers import parse_archive


def restore_runtime(game, toolchains, objects):
    """Replace staged CRT slices with complete members before applying the harness layout."""
    names = game.get('relink', {}).get('libcmt_members', [])
    if not names:
        return
    archive = toolchains / game['toolchain']['comparison_library_dir'] / 'libcmt.lib'
    replacements = {}
    for member in parse_archive(archive.read_bytes()):
        name = PureWindowsPath(member.label).name.lower()
        if name not in names:
            continue
        path = 'objects/runtime/libcmt/' + name
        if path not in objects or path in replacements:
            raise ValueError(f'Expected one exported object and one LIBCMT member for {name}')
        replacements[path] = bytearray(member.payload)
    if len(replacements) != len(names):
        raise ValueError(f'Cannot resolve requested LIBCMT members in {archive}: {names}')
    objects.update(replacements)


def undefined(data, *, strip_iat=True):
    """Yield the external symbol table index and spelling of each ordinary undefined symbol."""
    offset, count = struct.unpack_from('<II', data, 8)
    strings = offset + count * 18
    index = 0
    while index < count:
        name, value, section, _, storage, aux = struct.unpack_from('<8sIhHBB', data, offset + index * 18)
        if storage == 2 and section == 0 and not value and not aux:
            if name.startswith(bytes(4)):
                start = strings + int.from_bytes(name[4:], 'little')
                name = data[start:data.index(b'\0', start)]
            name = bytes(name).rstrip(b'\0')
            yield index, name.removeprefix(b'__imp_') if strip_iat else name
        index += 1 + aux


def section_imports(data, imports):
    """For separate retail function sections, visit new imports in reverse order of first use within each function."""
    names = {i: name for i, name in undefined(data) if name in imports}
    seen = set()
    for section in range(struct.unpack_from('<H', data, 2)[0]):
        pos, _, count = struct.unpack_from('<IIH', data, 44 + 40 * section)
        new = []
        for field in range(pos + 4, pos + count * 10, 10):
            name = names.get(struct.unpack_from('<I', data, field)[0])
            if name is not None and name not in seen:
                new.append(name)
                seen.add(name)
        yield from reversed(new)


def reorder_imports(data, order, imports):
    """Restore the donor's relative order in existing import slots, preserving each relocation's target.

    Both a jump and a dllimport pointer request the same import library member. Leave all unknown
    symbols in place. The export has no line records or auxiliary references to these externals.
    """
    ranks = {}
    for index, name in enumerate(order):
        ranks.setdefault(name, index)
    slots = {i: ranks[name] for i, name in undefined(data) if name in imports and name in ranks}
    moves = {old: new for old, new in zip(sorted(slots, key=slots.get), slots) if old != new}
    if not moves:
        return
    offset = struct.unpack_from('<I', data, 8)[0]
    table = {i: data[offset + i * 18:offset + (i + 1) * 18] for i in moves}
    for old, new in moves.items():
        data[offset + new * 18:offset + (new + 1) * 18] = table[old]
    for section in range(struct.unpack_from('<H', data, 2)[0]):
        pos, _, count = struct.unpack_from('<IIH', data, 44 + 40 * section)
        for field in range(pos + 4, pos + count * 10, 10):
            index = struct.unpack_from('<I', data, field)[0]
            if index in moves:
                struct.pack_into('<I', data, field, moves[index])


def restore_imports(objects, origins, native, library_dir, imports, section_order=()):
    """Use rebuilt objects for game inputs and the checked archives for runtime inputs.

    origins maps staged paths (including split runs) to their original object paths.
    imports is an unordered set of decorated jump names, without the IAT prefix.
    """
    archives = {}
    for path, original in origins.items():
        data = objects[path]
        if sum(name in imports for _, name in undefined(data)) < 2:
            continue
        if original in section_order:
            reorder_imports(data, section_imports(data, imports), imports)
            continue
        source = native / original
        if original.startswith(('objects/runtime/libcmt/', 'objects/runtime/comsupp/')):
            archive = original.split('/')[2]
            if archive not in archives:
                members = parse_archive((library_dir / (archive + '.lib')).read_bytes())
                archives[archive] = {PureWindowsPath(m.label).name.lower(): m.payload for m in members}
            donor = archives[archive].get(source.name.lower())
        else:
            donor = source.read_bytes() if source.is_file() else None
        if donor:
            reorder_imports(data, (name for _, name in undefined(donor)), imports)


def stage_oldnames(library_dir, requests, inputs):
    """Defer late CRT calls through the SDK's weak aliases in a private copy of OLDNAMES.

    inputs contains only the initial game and VQA objects. Write the returned archive after
    both CRT libraries on the link line. The four disk operations appear elsewhere as native
    calls too, so use their legacy spellings only in the VQA stream handler.
    """
    late = {b'__' + name.encode('ascii') for name in requests}
    disk = {b'__read', b'__open', b'__close', b'__lseek'}
    archive = bytearray((library_dir / 'oldnames.lib').read_bytes())
    available = set()
    for member in parse_archive(bytes(archive)):
        if not member.label.endswith('.obj'):
            continue
        targets = {name for _, name in undefined(member.payload)} & (late | disk)
        if not targets:
            continue
        # Alias members have no payload. Their unspecified alignment otherwise rounds
        # the end of the preceding text up to 16 before LINK emits the next jumps.
        if (struct.unpack_from('<H', member.payload, 2)[0] != 1 or member.payload[20:28] != b'.text\0\0\0'
                or struct.unpack_from('<I', member.payload, 36)[0] or struct.unpack_from('<I', member.payload, 56)[0] != 0x60000020):
            raise ValueError(f'Unexpected OLDNAMES section in {member.label}')
        struct.pack_into('<I', archive, member.header_offset + 60 + 56, 0x60100020)
        available.update(targets)
    missing = (late | disk) - available
    if missing:
        raise ValueError(f'Missing OLDNAMES members for {sorted(missing)}')
    for path, data in inputs.items():
        names = late | disk if path == 'objects/vqalib/dstream.obj' else late
        offset, count = struct.unpack_from('<II', data, 8)
        strings = offset + count * 18
        for index, name in undefined(data, strip_iat=False):
            if name not in names:
                continue
            # Keep symbol and relocation indices fixed. A long name can share string storage.
            field = offset + index * 18
            if len(name[1:]) <= 8:
                struct.pack_into('<8s', data, field, name[1:])
            else:
                struct.pack_into('<II', data, field, 0, len(data) - strings)
                data.extend(name[1:] + b'\0')
                struct.pack_into('<I', data, strings, len(data) - strings)
    return archive


def startup_layout(game, sections):
    """Return original startup labels and LINK options for the retail-export harness.

    Pass a mapping from contribution IDs to logical section names. Apply these labels
    in plain and grouped links alike. Empty .data inputs can align the following
    payload, so enable this only after checking the whole grouped image.
    """
    if not game['relink'].get('native_crt_sections'):
        return {}, []
    labels = {key: name for key, name in sections.items() if name.startswith('.CRT$')}
    if not {'.CRT$XCA', '.CRT$XCU', '.CRT$XCZ', '.CRT$XTZ'}.issubset(labels.values()):
        raise ValueError('Incomplete startup sections in retail export')
    return labels, ['/merge:.CRT=.data']


def initializer_part(data, section, text_parts):
    """Find the text part that supplies a complete .CRT$XCU contribution before splitting COFF.

    Section numbers are one-based. The caller supplies the original object's text
    section to part mapping. Reject mixed or missing targets instead of assigning
    registrations to whichever part happens to appear first.
    """
    count, _, symbols, symbol_count = struct.unpack_from('<HIII', data, 2)
    if not 1 <= section <= count:
        raise ValueError('Invalid initializer section')
    header = 20 + 40 * (section - 1)
    length, _, relocations, _, entries = struct.unpack_from('<IIIIH', data, header + 16)
    if not entries or length != 4 * entries:
        raise ValueError('Expected one relocation per initializer')
    parts = set()
    fields = set()
    for pos in range(relocations, relocations + 10 * entries, 10):
        field, index, kind = struct.unpack_from('<IIH', data, pos)
        if field % 4 or field >= length or field in fields or kind != 6 or index >= symbol_count:
            raise ValueError('Invalid initializer relocation')
        fields.add(field)
        target = struct.unpack_from('<h', data, symbols + index * 18 + 12)[0]
        if target not in text_parts:
            raise ValueError('Initializer outside known text parts')
        parts.add(text_parts[target])
    if len(parts) != 1:
        raise ValueError('Initializers span multiple text parts')
    return parts.pop()


def prepare_inputs(game, toolchains, native, objects, origins, initial, imports):
    """Prepare staged retail objects before applying layout labels and alignment.

    Before splitting, use initializer_part for .CRT$XCU when startup_layout returns native labels.
    Supply mutable COFF buffers keyed by staged path, a staged-to-exported path map,
    initial game/VQA paths and an unordered set of decorated import names as bytes.
    Build the late CRT archive with LIB. After the SDK import libraries, pass the
    late archive, the still-keyed early archive and the returned OLDNAMES copy in
    that order. Only the early archive needs forced member requests.
    """
    options = game['relink']
    library_dir = toolchains / game['toolchain']['comparison_library_dir']
    restore_runtime(game, toolchains, objects)
    restore_imports(objects, origins, native, library_dir, imports, options.get('section_import_order', ()))
    return stage_oldnames(library_dir, options['legacy_requests'], {path: objects[path] for path in initial})
