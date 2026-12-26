"""Independent x86 and relocation checks on a diffzilla-aligned pair."""
from collections import Counter
import csv
import struct

from vc6_lab import check


def csv_rows(project, folder):
    for path in sorted((project / folder).glob('*.csv')):
        with path.open(encoding='utf-8-sig', newline='') as stream:
            yield from csv.DictReader(stream)


def coff_body(data, name, size, offset, *, bindings=False):
    machine, count, _, table, n, optional = struct.unpack_from('<HHIIIH', data)
    strings = table + 18*n
    check(machine == 0x14c and not optional and 20 + 40*count <= table and strings+4 <= len(data), 'Expected i386 COFF')
    end = strings + struct.unpack_from('<I', data, strings)[0]
    check(strings+4 <= end <= len(data), 'Invalid string table')
    symbols = {}
    locations = {}
    found = []
    i = 0
    while i < n:
        pos = table + 18*i
        raw, value, section, kind, _, aux = struct.unpack_from('<8sIhHBB', data, pos)
        check(i+aux < n, 'Invalid auxiliary count')
        if raw[:4] == bytes(4):
            start = strings + int.from_bytes(raw[4:], 'little')
            check(strings+4 <= start < end, 'Invalid symbol name')
            raw = data[start:data.index(b'\0', start, end)]
        label = raw.rstrip(b'\0').decode('latin1')
        symbols[i] = label
        if bindings:
            locations[i] = (kind, data[pos+16], section, value)
        if label == name and section > 0 and kind == 32:
            found.append((section, value, struct.unpack_from('<I', data, pos+22)[0] if aux else None, data[pos+16]))
        i += 1+aux
    check(len(found) == 1, 'Expected one defined COFF function')
    section, value, extent, definition_class = found[0]
    offset_ok = (bindings and offset is None) or (type(offset) is int and value == offset)
    check(section <= count and offset_ok and size > 0, 'Wrong object section offset')
    length, start, rel, _, nr, _, flags = struct.unpack_from('<IIIIHHI', data, 36 + 40*(section-1))
    check(flags & 0x20 and 0 < start <= table-length and value+size <= length and nr < 65535
          and (not nr or 0 < rel <= table-10*nr), 'Invalid COFF function bounds')
    body = data[start+value:start+value+size]
    counts = Counter(symbols.values()) if bindings else None
    refs = {}
    for j in range(nr):
        field, target, kind = struct.unpack_from('<IIH', data, rel+10*j)
        x = field-value
        if -4 < x < size:
            check(kind in (6, 20) and 0 <= x <= size-4 and all(k not in refs for k in range(x-3, x+4)) and target in symbols, 'Unsupported COFF relocation')
            refs[x] = dict(name=symbols[target], kind='dir32' if kind == 6 else 'rel32', addend=struct.unpack_from('<i', body, x)[0],
                           symbol_index=target, verified=True, scope='COFF field only')
            if bindings:
                check(counts[symbols[target]] == 1, 'Ambiguous protected relocation label')
                typ, storage, sec, val = locations[target]
                check(storage in (2, 3) and 0 <= sec <= count, 'Unsupported protected relocation class')
                refs[x].update(binding=(typ, storage, sec > 0, val if sec == 0 else None), location=(sec, val))
    return body, refs, dict(section=section, file_offset=start+value, auxiliary_size=extent, storage=definition_class)


def binding(body, start, field, record, symbols, counts):
    ref = symbols.get(record['target'])
    kind = record['kind']
    addend = int(record['addend'], 0)
    actual = None
    if kind in ('dir32', 'rel32') and 0 <= field <= len(body)-4:
        raw = struct.unpack_from('<i', body, field)[0]
        actual = (raw + (start+field+4 if kind == 'rel32' else 0)) & 0xffffffff
    base = start-int(record['source'], 0)+field
    observed = int(record['observed_target'], 0)+base if record['observed_target'] else None
    anchor = base+int(ref['rva'], 0) if ref and ref['rva'] else None
    valid = (record['state'] == 'accepted' and anchor is not None and actual is not None
             and actual == observed == (anchor+addend) & 0xffffffff)
    return dict(name=ref['name'] if ref else None, kind=kind, addend=addend, destination=actual, verified=valid,
                shared_address=bool(anchor is not None and counts[anchor] > 1), symbol_id=record['target'], relocation=record['id'])


def retail_body(project, image, detail):
    import pefile

    rva = detail['target_rva']
    va = detail['target_va']
    size = detail['target_bytes']
    with pefile.PE(str(image), fast_load=True) as pe:
        base = pe.OPTIONAL_HEADER.ImageBase
        check(base+rva == va and size > 0, 'Incorrect target VA')
        start = pe.get_offset_from_rva(rva)
        check(pe.get_offset_from_rva(rva+size-1) == start+size-1, 'Non-contiguous PE span')
        body = pe.get_data(rva, size)
        check(len(body) == size, 'Truncated PE body')
    symbols = {}
    counts = Counter()
    for symbol in csv_rows(project, 'symbols'):
        check(symbol['id'] not in symbols, 'Duplicate symbol ID')
        symbols[symbol['id']] = symbol
        if symbol['rva'] and symbol['kind'] == 'function':
            counts[base+int(symbol['rva'], 0)] += 1
    symbol = symbols[detail['symbol_id']]
    check(symbol['name'] == detail['target_name'] and int(symbol['rva'], 0) == rva, 'Target symbol mismatch')
    contrib, = [c for c in csv_rows(project, 'contribs') if c['id'] == symbol['contribution']]
    check(contrib['module'] == detail['unit_id'], 'Incorrect contribution owner')
    low = int(contrib['rva'], 0)
    issues = []
    if not (low <= rva and rva+size <= low+int(contrib['size'], 0)) or not symbol['size'] or int(symbol['size'], 0) != size:
        issues.append('review target boundary')
    if counts[va] != 1:
        issues.append('shared target address')
    refs = {}
    for record in csv_rows(project, 'relocs'):
        x = int(record['source'], 0)-rva
        if 0 <= x < size:
            check(all(k not in refs for k in range(x-3, x+4)), 'Multiple retail bindings at one location')
            refs[x] = binding(body, va, x, record, symbols, counts)
            if record['contribution'] != contrib['id']:
                refs[x]['verified'] = False
    return body, refs, dict(file_offset=start, contribution=contrib['id'], issues=issues)


def decode(body, start, refs, rows, side):
    import capstone as cs

    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_32)
    decoder.detail = True
    instructions = {}
    cursor = 0
    issues = []
    used = set()
    for i, row in enumerate(rows):
        offset = row[side+'_offset']
        if offset is None:
            continue
        length = row[side+'_length']
        check(length and cursor <= offset < offset+length <= len(body), 'Overlapping or invalid instruction span')
        if offset != cursor:
            issues.append(f'gap +{cursor:x}')
        cursor = offset+length
        raw = body[offset:cursor]
        ins = next(decoder.disasm(raw, start+offset, 1), None)
        entry = dict(offset=offset, row=i, text=row[side], raw=raw.hex(), line_hint=row.get(side+'_source_line'))
        instructions[offset] = entry
        if ins is None or ins.size != length:
            issues.append(f'undecoded +{offset:x}')
            continue
        entry.update(op=ins.mnemonic, operands=ins.op_str)
        fields = {}
        for pos, width in [(ins.imm_offset, ins.imm_size), (ins.disp_offset, ins.disp_size)]:
            if width == 4 and offset+pos in refs:
                fields[pos] = refs[offset+pos]
                used.add(offset+pos)
        if fields:
            entry['refs'] = fields
        if ins.group(cs.CS_GRP_CALL) or ins.group(cs.CS_GRP_JUMP):
            direct = ins.operands[0].type == cs.x86.X86_OP_IMM
            call = ins.group(cs.CS_GRP_CALL)
            ref = fields.get(ins.imm_offset) if direct else fields.get(ins.disp_offset)
            if direct and ref is None:
                dest = (ins.operands[0].imm-start) & 0xffffffff
                if dest < len(body):
                    entry['local'] = dest
                else:
                    issues.append(f'unbound transfer +{offset:x}')
            if call or 'local' not in entry:
                kind = 'call' if call else 'external jump or indirect dispatch'
                entry['transfer'] = dict(kind=kind, direct=direct, target=ref, operand=ins.op_str, runtime_target='unknown' if not direct else 'direct')
    if cursor != len(body):
        issues.append(f'trailing bytes +{cursor:x}')
    issues.extend(f'unassociated field +{x:x}' for x in sorted(refs.keys()-used))
    issues.extend(f'unverified field +{x:x}' for x, r in refs.items() if not r.get('verified', False))
    boundaries = {0}
    for offset, ins in instructions.items():
        if 'local' in ins:
            if ins['local'] not in instructions:
                issues.append(f'unresolved branch +{offset:x}')
            boundaries.add(ins['local'])
        if 'local' in ins or ins.get('op', '').startswith('ret') or ins.get('transfer', {}).get('kind', '').startswith('external'):
            boundaries.add(offset+len(ins['raw'])//2)
    block = 0
    for offset, ins in instructions.items():
        if offset in boundaries:
            block = offset
        ins['block'] = block
    sequence = list(instructions.values())
    for i, ins in enumerate(sequence):
        if 'transfer' in ins:
            ins['preceding_context'] = [p['text'] for p in sequence[max(0, i-6):i] if p['block'] == ins['block']]
            ins['following'] = [p['text'] for p in sequence[i+1:i+4] if p['block'] == ins['block']]
    return instructions, issues


def compare(target, base, rows):
    changes = []
    transfers = []
    repeats = Counter()
    for i, row in enumerate(rows):
        a, b = target.get(row['target_offset']), base.get(row['base_offset'])
        pair = dict(row=i, target=a, base=b)
        if any(ins and 'transfer' in ins for ins in (a, b)):
            transfers.append(pair)
            for side, ins in zip(('target', 'base'), (a, b)):
                if ins and 'transfer' in ins:
                    ref = ins['transfer']['target'] or {}
                    repeats[side, ref.get('name') or ins['operands']] += 1
        reasons = list(row['causes'])
        if a and b:
            def bindings(ins):
                return [(pos, ref['kind'], ref['name'], ref['addend']) for pos, ref in sorted(ins.get('refs', {}).items())]
            def payload(ins):
                body = bytearray.fromhex(ins['raw'])
                for pos in ins.get('refs', {}):
                    body[pos:pos+4] = bytes(4)
                return body
            if payload(a) != payload(b) and 'local' not in a and 'local' not in b:
                reasons.append('non-relocated bytes differ')
            if bindings(a) != bindings(b):
                reasons.append('relocation fields, targets or addends differ')
        if a and b and ('local' in a or 'local' in b):
            left = target.get(a.get('local'), {}).get('row')
            right = base.get(b.get('local'), {}).get('row')
            if a.get('op') != b.get('op'):
                reasons.append('branch opcode differs')
            if left is None or left != right:
                reasons.append('branch destinations differ or unresolved')
            elif a['raw'] != b['raw'] and a.get('op') == b.get('op'):
                reasons.append('branch encoding differs, destination rows align')
        if (a or b) and (row['change'] or reasons):
            changes.append(dict(**pair, reasons=reasons, change=row['change']))
    for pair in transfers:
        pair['repeated'] = any(repeats[side, (ins['transfer']['target'] or {}).get('name') or ins['operands']] > 1
                               for side in ('target', 'base') if (ins := pair[side]) and 'transfer' in ins)
    return changes, transfers


def code_span(rows, side, length, measured):
    """Exclude trailing table directives only where the executable byte count independently agrees."""
    offsets = [(r[side+'_offset'], r[side]) for r in rows if r[side+'_offset'] is not None]
    if measured and 0 < measured < length:
        tail = [text for offset, text in offsets if offset >= measured]
        if tail and all(text.partition(': ')[2].startswith(('.byte ', '.word ', '.dword ')) for text in tail):
            return measured
    return length


def inspect_site(project, image, obj, detail, measures):
    a, left, retail = retail_body(project, image, detail)
    b, right, rebuilt = coff_body(obj.read_bytes(), detail['base_name'], detail['base_bytes'], detail['base_section_offset'])
    check(rebuilt['file_offset'] == detail['mask_binding']['base_file_offset'], 'Wrong COFF file offset')
    issues = retail['issues'][:]
    if rebuilt['auxiliary_size'] != len(b):
        issues.append('review COFF boundary')
    rows = detail['rows']
    def instructions(body, start, refs, side):
        length = code_span(rows, side, len(body), measures.get(side+'_bytes'))
        selected = [r if r[side+'_offset'] is None or r[side+'_offset'] < length else {side+'_offset': None} for r in rows]
        return decode(body[:length], start, {k: v for k, v in refs.items() if k < length}, selected, side), length

    (target, ta), retail['instruction_span'] = instructions(a, detail['target_va'], left, 'target')
    (base, ba), rebuilt['instruction_span'] = instructions(b, 0, right, 'base')
    issues.extend('target '+s for s in ta)
    issues.extend('base '+s for s in ba)
    changes, transfers = compare(target, base, rows)
    first = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)) if len(a) != len(b) else None)
    if issues:
        test = 'Check flagged boundaries and references before attributing changes to source.'
    elif any(bool((t['target'] or {}).get('transfer')) != bool((t['base'] or {}).get('transfer')) for t in transfers):
        test = 'Check receiver, arguments and parent trace at the unmatched transfer. Shared tails or elimination would refute a simple inline explanation.'
    elif changes:
        test = 'Trace the first changed operands to their definitions and compare branch destinations before testing source changes.'
    else:
        test = 'Keep as a control after checking corresponding paths and bindings.'
    from vc6_flow import compare_flow
    from vc6_routing import scan
    return dict(first_byte=first, first_change=changes[0] if changes else None, changes=changes, transfers=transfers,
                flow=compare_flow(target, base), immediates=scan(target, base, rows, left, right),
                target=retail, base=rebuilt, target_refs=left, base_refs=right, issues=issues, next_test=test)
