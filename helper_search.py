"""Bounded structural matching of typed C++ trees. Never establishes safe source substitution."""
from collections import Counter, defaultdict
from dataclasses import dataclass

import helper_tree as H

SCHEMA = 'helper-tree.v1'
MAX_DEPTH = 72
MAX_NODES = 160000  # at most two units of 80,000 nodes
MAX_WORK = 2500000
MAX_HITS = 400


def walk(node):
    stack = [node]
    while stack:
        item = stack.pop()
        yield item
        stack.extend(reversed(item[2:]))


def risk(node):
    return any(t[0] in ('?', 'macro', 'asm', 'unresolved') for t in walk(node))


def ordered(node):
    """Hide commutative keys from loose unification. Preserve the receiver and parameter representation."""
    op, attr, *children = node
    if op in H.COMMUTATIVE and len(children) == 2:
        op = 'op:' + op
    return (op, attr, *(ordered(x) for x in children))


def validate(functions):
    seen = set()
    count = work = 0
    for f in functions:
        if f.key in seen:
            raise ValueError('Duplicate owner identity')
        seen.add(f.key)
        stack = [(f.body, 1)]
        while stack:
            t, d = stack.pop()
            count += 1
            work += d
            if count > MAX_NODES or d > MAX_DEPTH or work > MAX_WORK:
                raise ValueError('Tree size or depth limit')
            if (not isinstance(t, tuple) or len(t) < 2 or not all(isinstance(x, str) for x in t[:2])
                    or t[0] in ('', H.META) or t[0].startswith('op:')):
                raise ValueError('Invalid source tree')
            if t[0] in ('p', 'l', 'this') and len(t) != 2:
                raise ValueError('Variable nodes must be leaves')
            stack.extend((child, d + 1) for child in t[2:])
    return count


@dataclass
class Lead:
    form: str
    size: int
    # Raw node references stay inside this process. Export source paths and statement spans separately.
    sites: list
    pattern: tuple
    caution: str = ''


def bind(trees, targets):
    """Require one consistent environment. Restrict substitutions to value-like arguments."""
    env = {}
    if len(trees) != len(targets):
        return None
    for tree, target in zip(trees, targets):
        if risk(target):
            return None
        env = H.unify(ordered(tree), ordered(target), env)
        if env is None:
            return None
    for value in env.values():
        for node in walk(value):
            if node[0] not in ('p', 'l', 'g', 'this', '*', '.', 'i', 'b', 'read', 'type', 'group') or 'volatile' in node[1]:
                return None
    return env


def shapes(f):
    if risk(f.body):
        return
    # A complete if/else followed by another statement cannot be just a return pair.
    body = f.body[2:]
    if len(body) == 2 and body[0][0] == 'if' and len(body[0]) >= 5:
        return
    for p in H.helper_patterns(f):
        if p.form != 'cond' and not any(risk(t) for t in p.trees):
            yield p


def known(functions, identity):
    validate(functions)
    helper, = [f for f in functions if f.key == identity]
    index = H.Index(functions)
    leads = []
    skipped = Counter()
    budget = 0
    patterns = list(shapes(helper))
    if not patterns:
        skipped['unsupported helper body'] += 1
    for p in patterns:
        key = H.root_key(p.trees[0])
        if key is None:
            skipped['unconstrained pattern'] += 1
            continue
        multi = len(p.trees) > 1
        sites = index.stmts[key] if multi else index.exprs[key]
        for s in sites:
            if s.function is helper:
                continue
            group = tuple(s.parent[2+s.index:2+s.index+len(p.trees)]) if multi else (s.node,)
            budget += sum(H.node_count(t) for t in group) + p.size
            if budget > MAX_WORK:
                raise ValueError('Binding work limit')
            env = bind(p.trees, group)
            if env is None:
                skipped['different or unresolved binding'] += 1
                continue
            if s.function.body[2:] == group or (len(s.function.body) == 3 and
                    s.function.body[2][0] == 'return' and s.function.body[2][2:] == group):
                skipped['duplicate definition'] += 1
                continue
            leads.append(Lead(p.form, p.size, [(s.function, group, env)], p.trees))
            if len(leads) > MAX_HITS:
                raise ValueError('Too many known-helper results')
    return leads, dict(skipped)


def discover(functions, minimum=10, owners=3, window=3):
    validate(functions)
    if not (1 <= minimum <= 256 and 2 <= owners <= 64 and 2 <= window <= 6):
        raise ValueError('Cluster limits')
    patterns = defaultdict(list)
    for f in functions:
        for p in shapes(f):
            if p.size > 0:
                patterns[H.root_key(p.trees[0]), len(p.trees)].append(p)
    skipped = Counter()
    leads = []
    work = 0
    # Keep a child when its larger repeat is itself unreviewable. Record the others.
    nested = []
    def suppress(child, parent, count):
        if risk(parent):
            return False
        import hashlib
        import json
        def fingerprint(node):
            return hashlib.sha256(json.dumps(node, separators=(',', ':')).encode()).hexdigest()
        nested.append(dict(child=fingerprint(child), parent=fingerprint(parent), owners=count))
        return True
    for row in H.find_clusters(functions, min_size=minimum, min_functions=owners, window=window, suppress=suppress):
        if risk(row['canon']):
            skipped['unknown in cluster'] += 1
            continue
        group = []
        common = None
        for f, node, _ in row['sites']:
            seq = node[2:] if node[:2] == ('{}', 'run') else (node,)
            aliases = {}
            H.canonical(node, aliases)
            group.append((f, seq, {v[1]: k for k, v in aliases.items()}))
            explained = set()
            for p in patterns[H.root_key(seq[0]), len(seq)]:
                work += row['size'] + p.size
                if work > MAX_WORK:
                    raise ValueError('Cluster explanation limit')
                if bind(p.trees, seq) is not None:
                    explained.add(p.helper.key)
            common = explained if common is None else common & explained
        form = 'explained' if common else 'cluster'
        size = row['size'] - int(row['canon'][:2] == ('{}', 'run'))
        leads.append(Lead(form, size, group, row['canon'], ', '.join(sorted(common or ()))))
        if len(leads) > MAX_HITS:
            raise ValueError('Too many clusters')
    return leads, dict(skipped, nested_clusters=nested)
