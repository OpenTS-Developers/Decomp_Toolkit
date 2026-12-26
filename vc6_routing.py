"""Separate verified operand changes from encoding and incomplete observations."""
from collections import Counter


def immediate(left, right):
    """Compare the effective value for two unbound register/immediate instructions."""
    import capstone as cs
    from capstone import x86 as x
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_32)
    md.detail = True
    parsed = []
    for side in (left, right):
        if not isinstance(side, dict) or type(side.get('bindings')) is not list:
            return dict(status='unknown', reason='missing field coverage')
        try:
            code = bytes.fromhex(side['hex'])
        except (TypeError, KeyError, ValueError):
            return dict(status='unknown', reason='invalid bytes')
        ins = next(md.disasm(code, 0, 1), None)
        if not ins or ins.size != len(code):
            return dict(status='unknown', reason='expected one complete instruction')
        parsed.append(ins)
    if left['bindings'] or right['bindings']:
        return dict(status='excluded', reason='relocated operand')
    values = []
    for ins in parsed:
        ops = ins.operands
        if (ins.mnemonic not in ('cmp', 'test', 'add', 'sub', 'and', 'or', 'xor', 'mov') or len(ops) != 2 or any(ins.prefix)
                or ins.bytes[0] in (0xf0, 0xf2, 0xf3, 0x66, 0x67, 0x2e, 0x36, 0x3e, 0x26, 0x64, 0x65)
                or ops[0].type != x.X86_OP_REG or ops[0].size != 4 or ops[0].reg == x.X86_REG_ESP
                or ops[1].type != x.X86_OP_IMM or ins.imm_size not in (1, 4)):
            return dict(status='excluded', reason='unsupported operand roles')
        literal = ins.bytes[ins.imm_offset:ins.imm_offset+ins.imm_size]
        value = int.from_bytes(literal, 'little', signed=ins.imm_size == 1) & 0xffffffff
        if value != ops[1].imm & 0xffffffff:
            return dict(status='unknown', reason='decoder immediate disagreement')
        values.append([ins.mnemonic, ins.reg_name(ops[0].reg), value])
    if values[0][:2] != values[1][:2]:
        return dict(status='excluded', reason='different operation or register')
    return dict(status='hit' if values[0][2] != values[1][2] else 'no_hit', mnemonic=values[0][0],
                register=values[0][1], values=[v[2] for v in values])


def scan(target, base, rows, left, right):
    def item(ins, fields):
        start = ins['offset']
        end = start+len(ins['raw'])//2
        bound = [v for k, v in fields.items() if k < end and start < k+4]
        return dict(hex=ins['raw'], bindings=bound if all(v.get('verified') for v in bound) else None)
    counts = Counter()
    hits = []
    for i, row in enumerate(rows):
        a = target.get(row['target_offset'])
        b = base.get(row['base_offset'])
        if not (a and b and 'op' in a and 'op' in b):
            counts['unknown'] += 1
            continue
        if a['raw'] == b['raw'] and not (a.get('refs') or b.get('refs')):
            counts['identical_raw'] += 1
            continue
        finding = immediate(item(a, left), item(b, right))
        counts[finding['status']] += 1
        if finding['status'] == 'hit':
            hits.append(dict(row=i, target=a['offset'], base=b['offset'], **finding))
    return dict(counts=dict(counts), hits=hits,
                scope='Aligned instruction candidates only. Inspect operand roles, branch path and uses before assigning a cause.')


def route(site, issues, game, module, name, worker, source=None):
    def command(tool, options=''):
        def quote(value):
            return "'"+value.replace("'", "''")+"'"
        if source and tool != 'frames':
            options += ' --source '+quote(str(source))
        return f'.\\ws.cmd {tool} {quote(game)} {quote(module)} {quote(name)}{options} --worker FRESH'

    if not site or any(i != 'partial unit' for i in issues):
        return dict(kind='incomplete', confidence='unknown', command=command('diagnose'),
                    evidence=list(issues), falsifier='Resolve boundaries and binding evidence first.')
    transfers = []
    for pair in site['transfers']:
        def reference(ins):
            event = (ins or {}).get('transfer') or {}
            ref = event.get('target') or {}
            if (event.get('kind') == 'call' and event['direct'] and ref.get('kind') == 'rel32'
                    and ref.get('verified') and not ref.get('shared_address') and not ref.get('addend')):
                return ref['name']
            if event:
                return False
        a, b = reference(pair['target']), reference(pair['base'])
        if a is not False and b is not False and a != b:
            transfers.append(dict(row=pair['row'], target=a, base=b, repeated=pair['repeated']))
    immediate_hits = site['immediates']['hits']
    if transfers:
        return dict(kind='call boundary', confidence='candidate', command=command('tuples', ' --sites'),
                    evidence=transfers, falsifier='Check the receiver, argument effects, tail jumps and elimination at the same occurrence.')
    if immediate_hits:
        return dict(kind='operand', confidence='observed field', command=command('diagnose'),
                    evidence=immediate_hits, falsifier='Check the producing value and predicate for equivalent encodings or a dead path.')
    if site['flow']['first_stack_change'] or site['flow']['adjacent_reorders']:
        next_step = command('frames', " --diagnosis '"+worker.replace("'", "''")+"'") if worker else command('diagnose')
        return dict(kind='frame or order', confidence='candidate', command=next_step,
                    evidence=site['flow']['first_stack_change'] or site['flow']['adjacent_reorders'],
                    falsifier='Verify cleanup, addresses and data dependencies. A prior changed call can move the frame.')
    return dict(kind='unclassified', confidence='unknown', command=command('diagnose'),
                evidence=site.get('first_change'), falsifier='Inspect an independently bound operand or the first divergent path.')
