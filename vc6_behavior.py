"""Finite witness checks for small synthetic i386 integer snippets. No native execution."""
from vc6_lab import check

MASK = 0xffffffff
STACK = 0x80000000
REGS = ('eax', 'ebx', 'ecx', 'edx', 'esi', 'edi', 'ebp', 'esp')
PRESERVED = ('ebx', 'esi', 'edi', 'ebp', 'esp')


def decode(program):
    import capstone as cs
    check(set(program) == {'hex', 'bindings'}, 'Unknown program field')
    check(type(program['bindings']) is list, 'Expected a binding list')
    code = bytes.fromhex(program['hex'])
    check(0 < len(code) <= 256, 'Expected 1 to 256 bytes')
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_32)
    md.detail = True
    instructions = {i.address: i for i in md.disasm(code, 0)}
    check(sum(i.size for i in instructions.values()) == len(code), 'Undecodable bytes')
    refs = {}
    from capstone import x86 as x
    check(all(i.bytes[0] not in (0xf0, 0xf2, 0xf3, 0x66, 0x67, 0x2e, 0x36, 0x3e, 0x26, 0x64, 0x65)
              and not any(i.prefix) for i in instructions.values()), 'Unsupported instruction prefix')
    for item in program['bindings']:
        check(set(item) == {'field', 'kind', 'name', 'addend'}, 'Incomplete binding')
        k = item['field']
        check(type(k) is int and 0 <= k <= len(code)-4 and type(item['addend']) is int
              and int.from_bytes(code[k:k+4], 'little', signed=True) == item['addend'], 'Invalid addend')
        matches = [i for i in instructions.values() if i.address <= k < i.address+i.size]
        ins, = matches
        if item['kind'] == 'rel32':
            check(ins.bytes[0] == 0xe8 and ins.imm_size == 4 and k == ins.address+ins.imm_offset and item['name'] in ('f', 'g')
                  and not item['addend'], 'Unsupported call contract')
        else:
            check(item['kind'] == 'dir32' and item['name'] in ('p', 'q') and ins.mnemonic == 'mov'
                  and ins.disp_size == 4 and k == ins.address+ins.disp_offset, 'Unknown data binding')
        check(ins.address not in refs, 'Multiple fields in instruction')
        refs[ins.address] = item
    for pc, ins in instructions.items():
        if ins.mnemonic == 'call':
            check(pc in refs and refs[pc]['kind'] == 'rel32', 'Unbound call')
        if ins.mnemonic == 'mov':
            for op in ins.operands:
                if op.type == x.X86_OP_MEM:
                    absolute = not (op.mem.base or op.mem.index or op.mem.segment)
                    check(absolute == (pc in refs), 'Expected a binding only on absolute memory')
    return instructions, refs


def run(decoded, case, live):
    from capstone import x86 as x
    instructions, refs = decoded
    check(set(case) == {'x', 'y', 'cf', 'memory', 'volatile', 'p', 'q'}, 'Incomplete synthetic state')
    check(all(type(case[k]) is int and 0 <= case[k] <= MASK for k in ('x', 'y', 'p', 'q'))
          and type(case['cf']) is int and case['cf'] in (0, 1), 'Invalid inputs')
    check(type(case['memory']) is dict, 'Expected an explicit map of external words')
    memory = {}
    for addr, value in case['memory'].items():
        a = int(addr, 0)
        check(a not in memory and 0 <= a <= MASK-3 and a % 4 == 0 and not STACK-256 <= a <= STACK+256
              and type(value) is int and 0 <= value <= MASK, 'Invalid external word')
        memory[a] = value
    check(type(case['volatile']) is list and all(type(v) is int and v in memory for v in case['volatile']), 'Unknown volatile word')
    regs = dict.fromkeys(REGS, 0)
    regs.update(ecx=case['x'], edx=case['y'], esp=STACK)
    flags = dict(cf=case['cf'])
    stack = {}
    visited = []
    effects = []

    def address(op):
        m = op.mem
        check(not m.index and not m.segment and op.size == 4, 'Unsupported memory expression')
        if pc in refs:
            ref = refs[pc]
            check(not m.base and ref['kind'] == 'dir32', 'Not an absolute data reference')
            return (case[ref['name']]+ref['addend']) & MASK, False
        base = ins.reg_name(m.base)
        check(base in REGS, 'Unbound memory reference')
        return (regs[base]+m.disp) & MASK, base == 'esp'

    class Fault(Exception):
        pass

    def access(op, value=None):
        addr, private = address(op)
        check(not addr % 4, 'Unaligned memory')
        if private:
            check(regs['esp'] <= addr < STACK, 'Not a reserved private word')
            if value is not None:
                stack[addr] = value
            check(addr in stack, 'Uninitialized private read')
            return stack[addr]
        check(not STACK-256 <= addr <= STACK+256, 'External alias to stack')
        if addr not in memory:
            effects.append(['fault', addr, 'read' if value is None else 'write'])
            raise Fault
        if value is not None:
            effects.append(['store', addr, value])
            memory[addr] = value
        elif addr in case['volatile']:
            effects.append(['volatile read', addr, memory[addr]])
        return memory[addr]

    def read(op):
        if op.type == x.X86_OP_IMM:
            return op.imm & MASK
        if op.type == x.X86_OP_REG:
            name = ins.reg_name(op.reg)
            if name == 'al':
                return regs['eax'] & 255
            check(name in REGS, 'Unsupported register read')
            return regs[name]
        check(op.type == x.X86_OP_MEM, 'Unknown operand')
        return access(op)

    def write(op, value):
        value &= MASK
        if op.type == x.X86_OP_MEM:
            access(op, value)
            return
        check(op.type == x.X86_OP_REG, 'Invalid destination')
        name = ins.reg_name(op.reg)
        if name == 'al':
            regs['eax'] = (regs['eax'] & 0xffffff00) | (value & 255)
        else:
            check(name in REGS, 'Unsupported register write')
            if name == 'esp':
                check(ins.mnemonic in ('add', 'sub') and STACK-256 <= value <= STACK and not value % 4, 'Unknown stack movement')
                for k in list(stack):
                    if k < value:
                        del stack[k]
            regs[name] = value

    def condition(op):
        if op in ('e', 'ne'):
            return bool(flags['zf']) == (op == 'e')
        if op in ('b', 'ae'):
            return bool(flags['cf']) == (op == 'b')
        check(op in ('l', 'ge'), 'Unsupported predicate')
        return (flags['sf'] != flags['of']) == (op == 'l')

    pc = 0
    while True:
        check(pc in instructions and pc not in visited and len(visited) < 64, 'Incomplete or cyclic control flow')
        visited.append(pc)
        ins = instructions[pc]
        op = ins.mnemonic
        args = ins.operands
        following = pc+ins.size
        try:
            if op == 'mov':
                write(args[0], read(args[1]))
            elif op in ('cmp', 'add', 'sub', 'adc', 'xor'):
                check(args[0].size == 4 and args[0].type == x.X86_OP_REG and args[1].type != x.X86_OP_MEM,
                      'Arithmetic restricted to register/immediate operands')
                a, b = read(args[0]), read(args[1])
                if op in ('sub', 'cmp'):
                    value = a-b
                    overflow = (a ^ b) & (a ^ value)
                elif op == 'xor':
                    value, overflow = a ^ b, 0
                else:
                    value = a+b+(flags['cf'] if op == 'adc' else 0)
                    overflow = ~(a ^ b) & (a ^ value)
                flags = dict(zf=int((value & MASK) == 0), sf=(value >> 31) & 1, cf=int(not 0 <= value <= MASK), of=(overflow >> 31) & 1)
                if op != 'cmp':
                    write(args[0], value)
            elif op.startswith('set'):
                check(args[0].type == x.X86_OP_REG, 'Unsupported conditional destination')
                write(args[0], int(condition(op[3:])))
            elif op.startswith('j'):
                check(args[0].type == x.X86_OP_IMM, 'Unbound control transfer')
                if op == 'jmp' or condition(op[1:]):
                    following = args[0].imm
            elif op == 'call':
                check(regs['esp']-4 >= STACK-256, 'Call would escape reserved stack')
                name, a, b = refs[pc]['name'], regs['ecx'], regs['edx']
                effects.append(['call', name, a, b])
                regs.update(eax=(a+b*(2 if name == 'f' else 3)) & MASK, ecx=0xdeadbeef, edx=0x55555555)
                flags = {}
            elif op == 'ret':
                check(not args and regs['esp'] == STACK, 'Unverified return cleanup')
                observable = {k: regs[k] for k in (*PRESERVED, 'eax')}
                observable.update({k: flags[k] for k in live})
                return dict(exit='return', values=observable, effects=effects), visited
            else:
                raise ValueError('Unsupported instruction '+op)
        except Fault:
            check(not live, 'Fault-time flags outside contract')
            return dict(exit='fault', effects=effects), visited
        pc = following


def evaluate(left, right, cases, live=()):
    """Agreement is finite and only covers the specified initial states and observations."""
    paths = [set(), set()]
    try:
        live = tuple(live)
        check(type(cases) in (list, tuple) and 1 <= len(cases) <= 256 and set(live) <= {'cf', 'zf', 'sf', 'of'}, 'Invalid input domain')
        pair = [decode(left), decode(right)]
        for i, example in enumerate(cases):
            results, trace = [], []
            for side, program in enumerate(pair):
                outcome, visited = run(program, example, live)
                paths[side].add(tuple(visited))
                results.append(outcome)
                trace.append(visited)
            if results[0] != results[1]:
                return dict(status='difference', checked=i+1, witness=example, outcomes=results, paths=trace)
        return dict(status='agreement on listed states', checked=len(cases), observed_paths=list(map(len, paths)))
    except (ValueError, KeyError, TypeError, IndexError) as exc:
        return dict(status='unknown', reason=str(exc))


def main(argv):
    import argparse
    import json
    from pathlib import Path
    from vc6_lab import child, publish, sha, worker
    from vc6_pairs import private
    import ws_paths
    parser = argparse.ArgumentParser(prog='ws behavior', description=__doc__)
    parser.add_argument('game', help='worker namespace only')
    parser.add_argument('matrix', type=Path)
    parser.add_argument('--worker', required=True)
    opt = parser.parse_args(argv)
    try:
        private(ws_paths.LOCAL/'workers', ws_paths.LOCAL/'workers'/opt.game/opt.worker/'behavior')
        with worker(opt, 'behavior') as root:
            out = child(root, 'comparison.json')
            check(not out.exists() and opt.matrix.stat().st_size <= 1024**2, 'Expected a fresh worker and bounded input')
            digest = sha(opt.matrix)
            def unique(pairs):
                result = dict(pairs)
                check(len(result) == len(pairs), 'Duplicate JSON key')
                return result
            spec = json.loads(opt.matrix.read_bytes(), object_pairs_hook=unique)
            check(spec['schema'] == 'vc6-synthetic.v1' and set(spec) == {'schema','left','right','cases','flags'}
                  and type(spec['cases']) is list and type(spec['flags']) is list, 'Expected a synthetic observation domain')
            result = evaluate(spec['left'], spec['right'], spec['cases'], spec['flags'])
            check(sha(opt.matrix) == digest, 'Changed input domain')
            publish(out, dict(schema='vc6-witness.v1', input=digest, model=sha(Path(__file__)), experiment=spec, result=result))
            print(result['status'], result.get('reason', ''), out)
    except (OSError, KeyError, TypeError, ValueError) as exc:
        parser.error(str(exc))
