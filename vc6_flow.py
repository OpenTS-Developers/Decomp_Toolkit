"""Conservative x86 stack and control-flow observations on already bounded instruction rows."""
from collections import defaultdict, deque


def graph(instructions):
    """Include explicit direct successors only. Unknown transfers terminate the known path."""
    edges = {}
    open_ends = []
    for offset, row in instructions.items():
        op = row.get('op')
        dest = None if op == 'call' else row.get('local')
        following = offset+len(row['raw'])//2
        targets = []
        if not op:
            open_ends.append(offset)
        elif not op.startswith(('ret', 'iret')):
            if dest is not None and dest in instructions:
                targets.append(dest)
            elif op.startswith(('j', 'loop')):
                open_ends.append(offset)
            if op != 'jmp':
                if following in instructions:
                    targets.append(following)
                else:
                    open_ends.append(offset)
        edges[offset] = targets
    return edges, open_ends


def long_reg(name):
    for group in ('a', 'b', 'c', 'd'):
        if name in (group+'l', group+'h', group+'x'):
            return 'e'+group+'x'
    return 'e'+name if name in ('si', 'di', 'sp', 'bp') else name


def instruction(raw, address, decoder):
    from capstone import x86, CS_AC_READ, CS_AC_WRITE
    ins = next(decoder.disasm(raw, address, 1))
    reads, writes = ins.regs_access()
    writes = {long_reg(ins.reg_name(r)) for r in writes}
    reads = {long_reg(ins.reg_name(r)) for r in reads}
    op = ins.mnemonic
    step = 0
    if op in ('push', 'pop') and ins.operands[0].size == 4 and ins.op_str != 'esp':
        step = -4 if op == 'push' else 4
    elif op in ('sub', 'add') and ins.op_str.startswith('esp, ') and ins.operands[1].type == x86.X86_OP_IMM:
        step = ins.operands[1].imm * (-1 if op == 'sub' else 1)
    elif 'esp' in writes or op in ('call', 'leave'):
        step = None
    accesses = []
    for operand in ins.operands:
        if operand.type != x86.X86_OP_MEM:
            continue
        mem = operand.mem
        if mem.base not in (x86.X86_REG_ESP, x86.X86_REG_EBP):
            continue
        access = ('address' if op == 'lea' else
                  'read/write' if operand.access == CS_AC_READ | CS_AC_WRITE else
                  'write' if operand.access == CS_AC_WRITE else 'read' if operand.access == CS_AC_READ else 'unknown')
        accesses.append(dict(base=ins.reg_name(mem.base), displacement=mem.disp, indexed=bool(mem.index or mem.segment),
                             width=operand.size, access=access))
    barrier = op.startswith(('push', 'pop', 'enter', 'leave', 'ret', 'call', 'rep')) or step is None
    return dict(op=op, operands=ins.op_str, written=sorted(writes), read=sorted(reads), delta=step, accesses=accesses, barrier=barrier)


def advance(state, item, offset):
    sp, bp = state
    if item['op'] == 'mov' and item['operands'] == 'ebp, esp':
        bp = sp
    elif item['op'] == 'mov' and item['operands'] == 'esp, ebp':
        return bp, bp
    elif 'ebp' in item['written']:
        bp = None
    if item['delta'] is None:
        sp = (offset, 0)
    elif sp is not None:
        sp = (sp[0], sp[1]+item['delta'])
    return sp, bp


def propagate(decoded, edges):
    before = {0: ((None, 0), None)}
    queue = deque([0])
    while queue:
        offset = queue.popleft()
        if offset not in decoded:
            continue
        state = advance(before[offset], decoded[offset], offset)
        for successor in edges[offset]:
            if successor in before:
                state_at_join = tuple(x if x == y else None for x, y in zip(state, before[successor]))
                if state_at_join == before[successor]:
                    continue
                before[successor] = state_at_join
            else:
                before[successor] = state
            queue.append(successor)
    return before


def summarize(instructions):
    import capstone as cs
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_32)
    decoder.detail = True
    edges, open_ends = graph(instructions)
    decoded = {k: instruction(bytes.fromhex(r['raw']), k, decoder) for k, r in instructions.items() if 'op' in r}
    before = propagate(decoded, edges)
    slots = []
    operations = []
    blocks = defaultdict(list)
    branches = []
    definitions = {}
    previous = None
    for offset, row in instructions.items():
        block = row['block']
        blocks[block].append(offset)
        if previous != block:
            definitions.clear()
        previous = block
        if offset not in decoded:
            definitions.clear()
            continue
        ins = decoded[offset]
        sp, bp = before.get(offset, (None, None))
        for operand in ins['accesses']:
            anchor = sp if operand['base'] == 'esp' else bp
            if operand['base'] == 'ebp' and bp is None:
                continue
            origin, delta = anchor or (None, None)
            if ins['op'] == 'pop' and operand['base'] == 'esp':
                delta = None  # The effective address uses the incremented ESP.
            slot = delta+operand['displacement'] if delta is not None and not operand['indexed'] else None
            event = dict(**operand, offset=offset, row=row['row'], text=row['text'], block=block, entry_relative=slot if origin is None else None,
                         anchor_after=origin, anchored_offset=slot,
                         local_register_writes={k: definitions[k] for k in ins['read'] if k in definitions})
            slots.append(event)
        if ins['op'].startswith(('j', 'loop')):
            branches.append(dict(offset=offset, row=row['row'], op=ins['op'], edges=edges[offset], open=offset in open_ends,
                                 last_eflags_write=definitions.get('eflags')))
        if 'transfer' in row or ins['accesses'] or ins['delta'] != 0:
            operations.append(dict(offset=offset, text=row['text'], row=row['row'], before=sp))
        for reg in ins['written']:
            definitions[reg] = offset
        if 'transfer' in row:
            definitions.clear()
    # Direct accesses only. Alias writes, escapes and calls preclude claiming source-level lifetimes.
    uses = defaultdict(list)
    for access in slots:
        if access['entry_relative'] is not None:
            uses[access['entry_relative']].append(access['offset'])
    observations = defaultdict(list)
    for slot in slots:
        observations[slot['offset']].append(slot)
    for slot in slots:
        if slot['access'] != 'write' or slot['anchored_offset'] is None:
            continue
        queue = deque(edges[slot['offset']])
        seen = set()
        reads, ends = set(), set()
        while queue and len(seen) < 512:
            pos = queue.popleft()
            if pos in seen:
                continue
            seen.add(pos)
            if pos not in decoded or decoded[pos]['barrier']:
                ends.add(pos)
                continue
            stop = False
            for other in observations[pos]:
                if other['anchor_after'] != slot['anchor_after'] or other['anchored_offset'] is None:
                    stop = True
                    continue
                gap = other['anchored_offset']-slot['anchored_offset']
                if -other['width'] < gap < slot['width']:
                    if other['access'] in ('read', 'read/write'):
                        reads.add(pos)
                    if other['access'] != 'read':
                        stop = True
            if stop or not edges[pos] or pos in open_ends or 'transfer' in instructions[pos]:
                ends.add(pos)
            else:
                queue.extend(edges[pos])
        slot.update(reachable_reads=sorted(reads), stopped_at=sorted(ends), truncated=bool(queue))
    blocks_out = [dict(start=k, last=v[-1], successors=edges[v[-1]]) for k, v in blocks.items()]
    return dict(blocks=blocks_out, branches=branches, open_ends=open_ends, stack=slots, accesses_by_start=dict(uses),
                operations=operations, unresolved=sum(s['entry_relative'] is None for s in slots))


def anchor_key(instructions, slot):
    """Only align relative origins after identical resets or verified calls on paired rows."""
    if slot['anchored_offset'] is None:
        return None
    if slot['anchor_after'] is None:
        return ('entry',)
    ins = instructions[slot['anchor_after']]
    transfer = ins.get('transfer')
    if not transfer:
        return (ins['row'], ins['raw']) if not ins.get('refs') else None
    ref = transfer.get('target')
    if transfer['direct'] and ref and ref.get('verified') and not ref.get('shared_address'):
        return (ins['row'], ref['kind'], ref['name'], ref['addend'])
    return None


def adjacent_reorders(target, base):
    """Exact transpositions of adjacent instruction encodings at the same relative offset."""
    result = []
    for pos, a in target.items():
        b = base.get(pos)
        if not b or a['raw'] == b['raw']:
            continue
        x = target.get(pos+len(a['raw'])//2)
        y = base.get(pos+len(b['raw'])//2)
        if not x or not y or a['raw'] != y['raw'] or b['raw'] != x['raw']:
            continue
        if a['block'] != x['block'] or b['block'] != y['block']:
            continue
        if any('op' not in op or 'transfer' in op or 'local' in op or 'refs' in op for op in (a, b, x, y)):
            continue
        result.append(dict(offset=pos, target=[a['text'], x['text']], base=[b['text'], y['text']]))
    return result


def compare_flow(target, base):
    a, b = summarize(target), summarize(base)
    keys = ('base', 'displacement', 'indexed', 'width', 'access', 'entry_relative', 'anchored_offset')
    def by_row(side):
        grouped = defaultdict(list)
        for access in side['stack']:
            grouped[access['row']].append(access)
        return grouped

    left, right = by_row(a), by_row(b)
    first = None
    unpaired = []
    for i in sorted(left.keys() | right.keys()):
        if left[i] and right[i]:
            anchors = [anchor_key(target, x) for x in left[i]]
            if None in anchors or anchors != [anchor_key(base, x) for x in right[i]]:
                unpaired.append(i)
        if first is not None:
            continue
        if [[s[k] for k in keys] for s in left[i]] != [[s[k] for k in keys] for s in right[i]]:
            first = dict(row=i, target=left[i], base=right[i])
    return dict(target=a, base=b, first_stack_change=first, uncertain_anchor_rows=unpaired,
                adjacent_reorders=adjacent_reorders(target, base),
                scope='Explicit edges and direct accesses. Calls start a new ESP origin. Register writes are local to the block.')
