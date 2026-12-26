"""Direct call cleanup and virtual frame origins, conditional on normal ABI returns."""
import struct

from vc6_lab import check
from vc6_sites import coff_body
from vc6_codeview import symbol


def exits(data, relocations=()):
    """Cover the reachable near-return paths. Internal calls are assumed to return to the next instruction."""
    import capstone as cs
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_32)
    md.detail = True
    instructions = {ins.address: ins for ins in md.disasm(data, 0)}
    visited = set()
    queue = [0]
    returns = {}
    while queue:
        pc = queue.pop()
        if pc in visited:
            continue
        visited.add(pc)
        ins = instructions.get(pc)
        check(ins is not None, 'Unresolved path in callee')
        if ins.mnemonic == 'ret':
            check(ins.bytes[0] in (0xc2, 0xc3), 'Unusual return')
            returns[pc] = ins.operands[0].imm if ins.operands else 0
            continue
        check(not ins.mnemonic.startswith(('int', 'iret', 'ud', 'hlt', 'ret', 'sys', 'ljmp', 'lcall', 'loop')), 'Unsupported transfer')
        if ins.group(cs.CS_GRP_JUMP):
            check(not any(pc <= field < pc+ins.size for field in relocations), 'Relocated branch in callee')
            check(ins.operands[0].type == cs.x86.X86_OP_IMM, 'Indirect or shared epilogue')
            queue.append(ins.operands[0].imm)
            if ins.mnemonic == 'jmp':
                continue
        queue.append(pc+ins.size)
    check(returns and len(set(returns.values())) == 1, 'No unique callee cleanup')
    return dict(popped=next(iter(returns.values())), returns=sorted(returns), reachable=len(visited))


def paired_cleanup(obj, pe, rows, left, right, image_fields):
    """Check both references and independent return scans. Never use a decorated name alone as an ABI."""
    result = []
    for pos, ref in right.items():
        name = ref['name']
        if ref['kind'] != 'rel32' or ref['addend'] or not ref.get('verified'):
            continue
        refs = [(k, v) for k, v in left.items() if v['name'] == name and v.get('verified')
                and not v.get('shared_address') and v['kind'] == 'rel32' and not v['addend']]
        if len(refs) != 1 or sum(x['name'] == name for x in right.values()) != 1:
            continue
        candidates = [r for r in rows if r['count_symbol'] and r['name'] == name and r['kind'] == 'code']
        if len(candidates) != 1:
            continue
        row = candidates[0]
        if (row['state'] != 'exact' or not row['extent_confirmed'] or row['diagnostics'] or not row['analysis_complete']
                or row['mapping_causes'] or row['base_name'] != name or row['pairing_rule'] != 'exact linkage name'):
            continue
        offset, target = refs[0]
        if row['symbol_id'] != target['symbol_id'] or row['target_va'] != target['destination']:
            continue
        try:
            bound = symbol(obj, name)
            check(bound['index'] == ref['symbol_index'] and bound['ordinal'] == row['base_symbol_index']
                  and bound['extent'] == row['base_bytes'], 'Wrong COFF definition')
            rebuilt, refs, _ = coff_body(obj, name, bound['extent'], bound['offset'])
            retail = pe.get_data(row['target_rva'], row['target_bytes'])
            check(len(retail) == row['target_bytes'], 'Truncated retail callee')
            rva = row['target_rva']
            fields = {k-rva for k in image_fields if rva <= k < rva+len(retail)}
            a, b = exits(retail, fields), exits(rebuilt, refs)
            check(a['popped'] == b['popped'], 'Inconsistent cleanup')
        except (ValueError, struct.error):
            continue
        result.append(dict(name=name, va=row['target_va'], base=pos-1, target=offset-1, retail=a, rebuilt=b, popped=b['popped']))
    return result


def walk(instructions, normal_returns):
    """Refine the original direct-slot walk only across calls with verified cleanup evidence."""
    from vc6_flow import summarize, propagate, instruction, graph
    import capstone as cs
    state = summarize(instructions)
    edges, _ = graph(instructions)
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_32)
    md.detail = True
    decoded = {pc: instruction(bytes.fromhex(item['raw']), pc, md) for pc, item in instructions.items() if 'op' in item}
    for pc, amount in normal_returns.items():
        check(pc in decoded and decoded[pc]['op'] == 'call' and type(amount) is int and 0 <= amount <= 65535, 'Unexpected return evidence')
        decoded[pc]['delta'] = amount
    before = propagate(decoded, edges)
    for slot in state['stack']:
        pc = slot['offset']
        pair = before.get(pc, (None, None))
        value = pair[slot['base'] == 'ebp']
        slot['original_entry_relative'] = slot['entry_relative']
        if value and not slot['indexed'] and not (decoded[pc]['op'] == 'pop' and slot['base'] == 'esp'):
            origin_at, delta = value
            slot.update(anchor_after=origin_at, anchored_offset=delta+slot['displacement'],
                        entry_relative=None if origin_at is not None else delta+slot['displacement'])
    for slot in state['stack']:
        if 'reachable_reads' in slot:
            slot['possible_reads_before_alias_checks'] = slot.pop('reachable_reads')
    state['unresolved'] = sum(x['entry_relative'] is None for x in state['stack'])
    return state


def origin(proc, body):
    """Check observable prologue shape. The debug flag alone is insufficient."""
    if proc['unsupported']:
        return None
    if proc['flags'] & 1:
        return -4 if body.startswith(bytes.fromhex('558bec')) else None
    fpo = proc['fpo']
    if not fpo or fpo['frame'] or fpo['flags'] & 0x0800:
        return None
    import capstone as cs
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_32)
    allocated = saved = 0
    for ins in md.disasm(body, 0, 12):
        if ins.mnemonic == 'push' and ins.op_str in ('ebx', 'ebp', 'edi', 'esi'):
            saved += 1
        elif ins.mnemonic == 'push' and ins.op_str in ('eax', 'ecx', 'edx') and allocated+4 <= fpo['locals']:
            allocated += 4
        elif ins.mnemonic == 'sub' and ins.op_str.startswith('esp, '):
            allocated += int(ins.op_str.split(', ')[1], 0)
        elif not (ins.mnemonic == 'mov' and not ins.op_str.startswith('esp,')):
            break
        if allocated == fpo['locals'] and saved == fpo['saved']:
            break
    if allocated == fpo['locals'] and saved == fpo['saved']:
        return 0
    return None


def observed_slots(proc, body, slots):
    """Report overlapping candidate ranges, never a unique lifetime from a displacement."""
    base = origin(proc, body)
    variables = [s for s in proc['variables'] if 'displacement' in s]
    possible_escapes = set()
    for slot in slots:
        loc = slot['entry_relative']
        if slot['access'] == 'address' and loc is not None:
            possible_escapes.add(loc)
    rows = []
    for slot in slots:
        loc = slot['entry_relative']
        row = dict(slot)
        matches = []
        if loc is not None and base is not None:
            for v in variables:
                start = base+v['displacement']
                size = v['type']['width']
                if (size and loc < start+size and start < loc+slot['width']) or (not size and loc == start):
                    matches.append(v['name'])
        exposed = loc is not None and any(loc <= p < loc+slot['width'] for p in possible_escapes)
        if loc is not None and base is not None:
            exposed |= any(v['name'] in matches and any(base+v['displacement'] <= p < base+v['displacement']+(v['type']['width'] or 1)
                                                        for p in possible_escapes) for v in variables)
        # A missing direct LEA cannot exclude other forms of escape or interior alias.
        row.update(candidates=matches, address_taken=True if exposed else None,
                   status='possible escape' if exposed else 'ambiguous' if len(matches) > 1 else 'coordinate only' if matches else 'unassigned')
        rows.append(row)
    for row in rows:
        if 'reachable_reads' in row:
            row['possible_reads_before_alias_checks'] = row.pop('reachable_reads')
    return dict(virtual_base=base, potential_escapes=sorted(possible_escapes), slots=rows,
                scope='Direct LEA observations only. Missing alias information stays unknown. Only ranges records bounded def-use checks.')


def direct_ranges(instructions, state):
    """Bound a store's def-use evidence to exact-width direct reads before an alias, join or control barrier."""
    from collections import Counter, defaultdict
    import capstone as cs
    from vc6_flow import graph, instruction

    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_32)
    md.detail = True
    edges, opened = graph(instructions)
    joins = Counter(dest for targets in edges.values() for dest in targets)
    slots = defaultdict(list)
    for slot in state['stack']:
        slots[slot['offset']].append(slot)
    indirect = set()
    barriers = set()
    for pc, ins in instructions.items():
        raw = bytes.fromhex(ins['raw'])
        if 'op' not in ins or instruction(raw, pc, md)['barrier'] or pc in opened:
            barriers.add(pc)
            continue
        op = next(md.disasm(raw, pc))
        memories = [o for o in op.operands if o.type == cs.x86.X86_OP_MEM]
        if len(memories) > len(slots[pc]) and op.mnemonic != 'lea':
            indirect.add(pc)
    results = []
    for site in state['stack']:
        if site['access'] != 'write' or site['entry_relative'] is None:
            continue
        start = site['entry_relative']
        width = site['width']
        pc = site['offset']
        reads = []
        reason = 'control edge'
        seen = set()
        while len(edges[pc]) == 1 and len(seen) < 512:
            if pc in seen:
                reason = 'loop'
                break
            seen.add(pc)
            pc = edges[pc][0]
            if joins[pc] > 1:
                reason = 'join'
                break
            if pc in barriers or pc in indirect:
                reason = 'indirect memory' if pc in indirect else 'barrier'
                break
            stop = False
            for other in slots[pc]:
                pos = other['entry_relative']
                if pos is None or other['access'] == 'address':
                    reason, stop = 'possible alias', True
                    break
                if pos+other['width'] <= start or pos >= start+width:
                    continue
                if other['width'] != width or start != pos:
                    reason, stop = 'overlap', True
                elif other['access'] == 'read':
                    reads.append(pc)
                else:
                    reason, stop = 'new definition or unknown access', True
                if stop:
                    break
            if stop:
                break
        results.append(dict(store=site['offset'], displacement=start, width=width, reads=reads, stop=pc, reason=reason, truncated=len(seen) == 512))
    return results
