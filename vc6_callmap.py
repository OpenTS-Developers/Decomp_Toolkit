"""Call-expression evidence for a measured VC6 candidate tree."""
from collections import defaultdict
import re

from vc6_lab import check


def calls(events, definitions, files):
    """Candidates are hypotheses. An address inside a receiver can also name a function."""
    pending = []
    calls = []
    stack = []
    locals_ = []
    temps = []
    arguments = 0
    unresolved = set()
    previous = None
    file_id = line = None
    opened = False
    for start, end, op, sub, args in events:
        if sub is not None:
            if sub == 1:
                line = args[0]
            elif sub == 2:
                file_id, line = args[0], None
            continue
        if not opened:
            if op == 0x46:
                opened = True
                stack.append(None)
            continue
        if op in (0x3c, 0x40):
            # Jump tables and intrinsic argument lists use the same end marker as a call.
            stack.append(None)
        if op == 0x26 and args[0] in definitions:
            pending.append((args[0], start))
        if op == 0x3e:
            # A virtual dispatch (0x9a) has no direct address. Leave enclosing operators pending.
            handle, address = pending.pop() if pending and previous != 0x9a else (None, None)
            stack.append(dict(handle=handle, address=address, call=start, file=file_id, line=line,
                              source=files.get(file_id, {}).get('source') if line and 0 < line <= files.get(file_id, {}).get('lines', 0) else None,
                              nested=len(stack), signature=args))
        if op == 0x4c:
            if not stack:
                return None
            completed = stack.pop()
            if completed is not None:
                calls.append(dict(completed, end=end))
        if op == 0x5c:
            if not calls or calls[-1]['end'] != start or len(args) != 2:
                return None
            registration = calls.pop()
            flag = args[1]
            if flag == 18:
                # By-value argument. C2 visits its copy here, not its destructor.
                if not arguments:
                    return None
                arguments -= 1
            elif flag in (17, 25):
                # Automatic object or incoming by-value parameter.
                locals_.append(dict(registration, deferred=True))
            elif flag in (19, 83):
                # Ordinary or conditional temporary, even if a local registers later.
                temps.append(dict(registration, deferred=True))
            elif flag != 20:  # A return object has no destruction on this exit.
                return None
        if op == 0x5e:
            if len(args) != 2 or args[1] not in (17, 19, 49, 51):
                return None
            # An early exit runs a suffix of the cleanup stack. Only scope/temporary completion
            # (bit 0x20) removes it from subsequent paths. Keep each emission distinguishable.
            count, flags = args
            active = temps if flags & 2 else locals_
            if count <= 0 or count > len(active):
                # A detached exit with no live registration supplies no expression.
                if active or flags != 17 or count != 1:
                    return None
            for c in reversed(active[-count:]):
                # Only a recorded target can have multiple compiler visits. Keep one
                # expression for an unresolved address so unrelated ordinals stay stable.
                if c['handle'] is None:
                    if c['call'] in unresolved:
                        continue
                    unresolved.add(c['call'])
                calls.append(dict(c, cleanup=start))
            if flags & 0x20:
                del active[-count:]
        elif op == 0x5d and len(args) == 2 and args[1] == 18:
            if arguments or args[0] not in (1, 2):
                return None
            arguments = args[0]
        elif op == 0x5d and len(args) == 2 and args[1] in (17, 177) and 0 < args[0] <= len(locals_):
            # Constructed members or scope end after return. Retire only this suffix.
            del locals_[-args[0]:]
        elif op == 0x5d:
            return None
        if op == 0x4b:
            if arguments:
                return None
            pending.clear()
        previous = op
    if not opened or stack or temps or locals_ or pending or arguments:
        return None
    return calls


def assignment_order(events, expressions, names):
    """Recognize measured constructor argument and indexed assignment order before matching to C2."""
    if not expressions or len(expressions) < 3:
        return expressions
    positions = {event[0]: i for i, event in enumerate(events)}
    result = list(expressions)
    # Virtual dispatch via operator-> with an address or pointer conversion argument.
    # C2 visits that argument before the receiver. Require the complete argument list.
    for i, receiver in enumerate(expressions[:-2]):
        arg, virtual = expressions[i+1:i+3]
        if (not names.get(receiver['handle'], '').startswith('??C') or virtual['handle'] is not None
                or receiver['nested'] != virtual['nested'] or arg['nested'] != virtual['nested']+1
                or any(c.get('deferred') for c in (receiver, arg, virtual))):
            continue
        begin = positions.get(receiver['address'])
        end = positions.get(virtual['end'])
        if begin is None or end is None or not 18 <= end-begin <= 29:
            continue
        span = events[begin:end]
        ops = [e[2] for e in span]
        if (ops[:16] != [0x26,0x26,0x30,0x99,0x3e,0x4c,0x30,0x30,0x9a,0x3e,0x26,0x26,0x30,0x99,0x3e,0x4c]
                or span[9][0] != virtual['call'] or span[10][0] != arg['address']):
            continue
        name = names.get(arg['handle'], '')
        if ((name.startswith('??B') and ops[16:] in ([0x55,0x4c], [0x33,0x77,0x2c,0x55,0x4c]))
                or (name.startswith('??I') and ops[16:] == [0x55,0x33,0x55,0x33,0x55,0x33,0x55,0x26,0x2c,0x2c,0x55,0x4c])):
            result[i:i+2] = [arg, receiver]
    # f(enum_literal, value / literal) with an implicit conversion to a const reference.
    # The explicit constructor lacks the 30 9b 2c 44 tail and keeps EX order.
    for i, div in enumerate(expressions[:-2]):
        ctor, outer = expressions[i+1:i+3]
        if (not names.get(div['handle'], '').startswith('??K') or not names.get(ctor['handle'], '').startswith('??0')
                or div['nested'] != ctor['nested'] or div['nested'] != outer['nested']+1
                or any(c.get('deferred') for c in (div, ctor, outer))):
            continue
        begin = positions.get(outer['call'])
        if begin is None:
            continue
        span = events[begin:begin+28]
        if ([e[2] for e in span] == [0x3e, 0x26, 0x26, 0x30, 0x30, 0x99, 0x3e, 0x33, 0x55, 0x9b, 0x2c, 0x55, 0x4c, 0x55,
                                     0x26, 0x9b, 0x30, 0x99, 0x3e, 0x33, 0x55, 0x4c, 0x30, 0x9b, 0x2c, 0x44, 0x55, 0x4c]
                and span[1][0] == div['address'] and span[14][0] == ctor['address'] and span[-1][1] == outer['end']):
            result[i:i+2] = [ctor, div]
    # In receiver() + T(x,y,z), C2 visits the constructed argument before the receiver.
    # Require the receiver to follow the operator address and the constructor to be the
    # entire explicit argument, followed by the hidden result argument.
    for i, receiver in enumerate(expressions[:-2]):
        ctor, add = expressions[i+1:i+3]
        if (not names.get(add['handle'], '').startswith('??H') or not names.get(ctor['handle'], '').startswith('??0')
                or not receiver['handle'] or receiver['nested'] != add['nested'] or ctor['nested'] != add['nested']+1
                or any(c.get('deferred') for c in (receiver, ctor, add))):
            continue
        begin = positions.get(add['address'])
        end = positions.get(receiver['end'])
        tail = positions.get(ctor['end'])
        if None in (begin, end, tail) or begin+1 >= end or tail != end+17 or tail+7 >= len(events):
            continue
        if (events[begin+1][0] == receiver['address'] and events[end+4][0] == add['call']
                and events[end+5][0] == ctor['address'] and events[tail+7][1] == add['end']
                and [x[2] for x in events[end:tail]] == [0x33, 0x27, 0x30, 0x99, 0x3e, 0x26, 0x9b, 0x30, 0x99, 0x3e,
                                                        0x33, 0x55, 0x33, 0x55, 0x33, 0x55, 0x4c]
                and [x[2] for x in events[tail:tail+7]] == [0x33, 0x77, 0x2c, 0x55, 0x9b, 0x2c, 0x55]
                and events[tail+7][2] == 0x4c):
            result[i:i+2] = [ctor, receiver]
    for i, dest in enumerate(expressions[:-4]):
        if dest['nested'] or not names.get(dest['handle'], '').startswith('??A'):
            continue
        middle = expressions[i+1:i+4]
        ctor = expressions[i+4]
        if (ctor['nested'] or not names.get(ctor['handle'], '').startswith('??0') or dest['end'] != ctor['address']
                or any(c['nested'] != 1 or c.get('deferred') or c['address'] is None
                       or not ctor['call'] < c['address'] < c['end'] < ctor['end'] for c in middle)
                or dest.get('deferred') or ctor.get('deferred')):
            continue
        begin = positions.get(ctor['address'])
        end = positions.get(ctor['end'])
        if begin is None or end is None or end+2 >= len(events):
            continue
        if [x[2] for x in events[begin:begin+5]] != [0x26, 0x9b, 0x30, 0x99, 0x3e]:
            continue
        if [x[2] for x in events[end:end+3]] != [0x30, 0x32, 0x4b]:
            continue
        # EX argument terminators inside a nested call do not separate the constructor's arguments.
        markers = []
        depth = 0
        for start, _, op, _, _ in events[begin+5:end-1]:
            if op in (0x3c, 0x40, 0x3e):
                depth += 1
                markers.append(start)
            elif op == 0x4c:
                depth -= 1
                if depth < 0:
                    break
            elif op == 0x55 and not depth:
                markers.append(None)
        if depth or markers != [x for c in middle for x in (c['call'], None)]:
            continue
        value = events[end+1][4][0]
        if (value != events[begin+1][4][0] or value[0] & 15 != 6
                or tuple(events[end][4][0]) != (value[0] | 0x2000, value[1])):
            continue
        if (any(x[2] in (0x4b, 0x5c, 0x5d, 0x5e) for x in events[begin:end])
                or any(x['handle'] == dest['handle'] for x in middle)):
            continue
        result[i:i+5] = [*middle, ctor, dict(dest, order='indexed destination after aggregate constructor')]
    return result


def partial_slots(expected, actual):
    """Keep pairs common to every longest ordered match of equal handles."""
    # Each matching pair has a fixed rank if it participates in a longest match.
    # Compute the best prefix before each pair, then its best suffix in reverse.
    from bisect import bisect_left

    positions = defaultdict(list)
    for j, handle in enumerate(actual):
        positions[handle].append(j)

    def extend(tails, j):
        rank = bisect_left(tails, j)
        if rank == len(tails):
            tails.append(j)
        else:
            tails[rank] = j
        return rank

    prefix = []
    pairs = []
    for i, handle in enumerate(expected):
        # Descending positions prevent two matches for the same visit.
        for j in reversed(positions[handle]):
            pairs.append((i, j, extend(prefix, j)))
    suffix = []
    choices = {}
    for i, j, rank in reversed(pairs):
        if rank + 1 + extend(suffix, -j) == len(prefix):
            choices[rank] = None if rank in choices else (i, j)
    result = [None]*len(expected)
    for pair in choices.values():
        if pair is not None:
            i, j = pair
            result[i] = j
    return result


def unique_slots(expected, actual):
    """Use the linear full-subsequence check when possible. Never break ties by choosing the first occurrence."""
    def earliest(pattern, sequence):
        result = []
        scan = iter(enumerate(sequence))
        for value in pattern:
            found = next((i for i, item in scan if item == value), None)
            if found is None:
                return None
            result.append(found)
        return result

    left = earliest(expected, actual)
    if left is None:
        return partial_slots(expected, actual)
    reverse = earliest(reversed(expected), reversed(actual))
    right = [len(actual)-1-index for index in reversed(reverse)]
    return [i if i == j else None for i, j in zip(left, right)]


def validate_identity(record, name, cost):
    # The GL spelling omits the leading @ of the /Gr extern "C" names in our probes.
    fastcall = re.fullmatch(r'[A-Za-z_][A-Za-z_0-9]*@[0-9]+', record['name'])
    initializer = re.fullmatch(r'\$E[0-9]+', record['name'])
    check(name and (name == record['name'] or (fastcall and name == '@'+record['name'])
                    or (initializer and name == '_'+record['name'])), 'Name differs across observations')
    check(record['cost'] == cost, 'Cost differs across observations')


def associate(analysis, trace, *, detail=True):
    bodies = {}
    for body in analysis['bodies']:
        if body['record']:
            check(body['handle'] not in bodies, 'Duplicate GL handle')
            bodies[body['handle']] = body
    root = bodies.get(trace['root_handle'])
    check(root and (not detail or 'tuples' in root) and root['record']['cost'] == trace['cost'], 'Root differs between EX and inline trace')
    validate_identity(root['record'], trace['root'], trace['cost'])
    missing = []
    groups = defaultdict(list)
    for i, site in enumerate(trace['sites']):
        parent = site['parent']
        check(parent is None or (type(parent) is int and 0 <= parent < i), 'Invalid candidate parent')
        child = bodies.get(site['handle'])
        if child:
            validate_identity(child['record'], site['name'], site['cost'])
        else:
            missing.append(i)
        groups[parent].append(i)
    placements = [None]*len(trace['sites'])
    local = 0
    for parent, indices in groups.items():
        owner = trace['root_handle'] if parent is None else trace['sites'][parent]['handle']
        owner_body = bodies.get(owner)
        calls_in_body = (owner_body or {}).get('calls')
        if not calls_in_body:
            continue
        siblings = [trace['sites'][i]['handle'] for i in indices]
        positions = unique_slots(siblings, [c['handle'] for c in calls_in_body])
        for i, j in zip(indices, positions):
            if j is None or i in missing:
                continue
            site = trace['sites'][i]
            record = bodies[site['handle']]['record']
            local += 1
            if parent is not None and placements[parent] is None:
                continue
            call = calls_in_body[j]
            placements[i] = dict(owner=owner, parent=parent, occurrence=site['occurrence'], ordinal=j, call=call,
                                 native=site['name'], gl=record['name'], decision=site['decision'])
    return dict(local=local, missing_records=missing, placements=placements, total=len(placements), aligned=sum(x is not None for x in placements),
                located=sum(bool(x and x['call']['source'] and x['call']['line']) for x in placements),
                scope='Ordered handle alignment, conditional on call-expression pairing. Review indirect calls and temporaries.')
