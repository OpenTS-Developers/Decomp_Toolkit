"""Tree matching primitives adapted from HoMM3 helper_search (CC0-1.0).

https://github.com/sushi-shi/homm3-decomp/tree/176327068afb99e28518c7359ac73e1c2a0c226d/scripts/homm3/analysis
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import Any, Iterable

COMMUTATIVE = frozenset({"+", "*", "&", "|", "^", "==", "!=", "&&", "||"})


@dataclass
class Function:
    name: str
    display: str
    mangled: str
    file: str
    line: int
    end: int
    kind: str
    method: bool
    static: bool
    in_class: bool
    params: list
    result: str
    body: Any
    identity: str = ""

    @property
    def key(self) -> str:
        return self.identity or f"{self.file}:{self.line}:{self.name}"

    @property
    def where(self) -> str:
        return f"{self.file}:{self.line}"


def freeze(node):
    """JSON lists -> nested tuples (hashable, shared)."""
    if isinstance(node, list):
        return tuple(freeze(n) for n in node)
    return node


META = "$"


def concrete_size(node) -> int:
    if not isinstance(node, tuple):
        return 0
    if node[0] == META:
        return 0
    own = 0 if node[0] in ("{}", "this", "*") and node[1] in ("", "decls") else 1
    return own + sum(concrete_size(c) for c in node[2:])


def node_count(node) -> int:
    if not isinstance(node, tuple):
        return 0
    return 1 + sum(node_count(c) for c in node[2:])


SELF = (META, "S")
THIS_OBJ = ("*", "", ("this", ""))


def to_pattern(node, locals_seen: dict | None = None):
    """Replace parameters, the `this` object and locals with metavariables."""
    if locals_seen is None:
        locals_seen = {}
    if not isinstance(node, tuple):
        return node
    if node == THIS_OBJ:
        return SELF
    if node == ("this", ""):
        return ("&", "", SELF)
    if node[0] == "p":
        return (META, "P" + node[1])
    if node[0] == "l":
        return (META, "L" + node[1])
    if node[0] in ("decl", "sdecl"):
        return (node[0], "L" + node[1], *(to_pattern(c, locals_seen) for c in node[2:]))
    return node[:2] + tuple(to_pattern(c, locals_seen) for c in node[2:])


def unify(pattern, target, env: dict) -> dict | None:
    """Match `pattern` against `target`; return the extended bindings or None."""
    if pattern is target:
        return env
    if not isinstance(pattern, tuple):
        return env if pattern == target else None
    head = pattern[0]
    if head == META:
        name = pattern[1]
        if name in env:
            return env if env[name] == target else None
        if not isinstance(target, tuple):
            return None
        if name.startswith("L") and target[0] not in ("l", "p"):
            return None                       # a helper local binds a caller variable
        new = dict(env)
        new[name] = target
        return new
    if not isinstance(target, tuple):
        return None
    if head in ("decl", "sdecl"):
        if target[0] != head or len(target) != len(pattern):
            return None
        name = pattern[1]
        bound = ("l", target[1])
        if name.startswith("L"):
            if name in env and env[name] != bound:
                return None
            env = dict(env)
            env[name] = bound
        elif target[1] != name:
            return None
        for p, t in zip(pattern[2:], target[2:]):
            env = unify(p, t, env)
            if env is None:
                return None
        return env
    if head == "&" and len(pattern) == 3 and pattern[2] == SELF and target[0] != "&":
        return unify(SELF, simplify_tuple(("*", "", target)), env)
    if head != target[0] or pattern[1] != target[1] or len(pattern) != len(target):
        return None
    if head in COMMUTATIVE and len(pattern) == 4:
        first = unify(pattern[2], target[2], env)
        if first is not None:
            first = unify(pattern[3], target[3], first)
            if first is not None:
                return first
        second = unify(pattern[2], target[3], env)
        if second is not None:
            second = unify(pattern[3], target[2], second)
        return second
    for p, t in zip(pattern[2:], target[2:]):
        env = unify(p, t, env)
        if env is None:
            return None
    return env


def simplify_tuple(node):
    if len(node) == 3 and node[0] in ("*", "&") and isinstance(node[2], tuple) \
            and len(node[2]) == 3 and node[2][0] == ("&" if node[0] == "*" else "*"):
        return node[2][2]
    return node


@dataclass
class Pattern:
    helper: Function
    form: str          # expr | stmts | ternary | cond
    trees: tuple       # one tree (expr) or several statements (stmts)
    size: int


def _returns(node) -> bool:
    if not isinstance(node, tuple):
        return False
    if node[0] == "return":
        return True
    return any(_returns(c) for c in node[2:])


def helper_patterns(function: Function, max_statements: int = 6) -> list[Pattern]:
    """Patterns a helper's body supplies, or none for bodies too big to be one."""
    body = function.body
    if not isinstance(body, tuple) or body[0] != "{}":
        return []
    statements = body[2:]
    if not statements or len(statements) > max_statements:
        return []
    out: list[Pattern] = []
    pat = to_pattern
    if len(statements) == 1 and statements[0][0] == "return" and len(statements[0]) == 3:
        tree = pat(statements[0][2])
        out.append(Pattern(function, "expr", (tree,), concrete_size(tree)))
        return out
    # if (c) return a; [else] return b;  ->  c ? a : b, and its condition
    first = statements[0]
    if first[0] == "if" and len(statements) in (1, 2):
        then = first[3] if len(first) > 3 else None
        other = first[4] if len(first) > 4 else (statements[1] if len(statements) == 2 else None)

        def value(s):
            if isinstance(s, tuple) and s[0] == "{}" and len(s) == 3:
                s = s[2]
            if isinstance(s, tuple) and s[0] == "return" and len(s) == 3:
                return s[2]
            return None
        a, b = value(then), value(other)
        if a is not None and b is not None:
            cond = pat(first[2])
            if a == ("b", "true") and b == ("b", "false"):
                out.append(Pattern(function, "expr", (cond,), concrete_size(cond)))
            else:
                tree = ("?:", "", cond, pat(a), pat(b))
                out.append(Pattern(function, "ternary", (tree,), concrete_size(tree)))
                out.append(Pattern(function, "cond", (cond,), concrete_size(cond)))
            return out
    if not any(_returns(s) for s in statements):
        trees = tuple(pat(s) for s in statements)
        out.append(Pattern(function, "stmts", trees, sum(concrete_size(t) for t in trees)))
    return out


def root_key(node):
    if not isinstance(node, tuple) or node[0] == META:
        return None
    if node[0] in ("decl", "sdecl"):
        return (node[0], None)
    return (node[0], node[1])


@dataclass
class Site:
    function: Function
    node: Any                 # the matched subtree (expr) or the first statement
    parent: Any = None        # the compound for statement runs
    index: int = 0


class Index:
    """Every subtree of every function body, by root key."""

    def __init__(self, functions: Iterable[Function]):
        self.exprs: dict = defaultdict(list)
        self.stmts: dict = defaultdict(list)
        self.functions = list(functions)
        for function in self.functions:
            self._walk(function, function.body)

    def _walk(self, function, node):
        stack = [node]
        while stack:
            current = stack.pop()
            if not isinstance(current, tuple):
                continue
            key = root_key(current)
            if key is not None:
                self.exprs[key].append(Site(function, current))
            if current[0] == "{}":
                for i, child in enumerate(current[2:]):
                    k = root_key(child)
                    if k is not None:
                        self.stmts[k].append(Site(function, child, current, i))
            stack.extend(current[2:])


@dataclass
class Match:
    pattern: Pattern
    site: Site
    bindings: dict
    length: int = 1


def search(pattern: Pattern, index: Index) -> list[Match]:
    out = []
    helper = pattern.helper
    if pattern.form == "stmts":
        first = pattern.trees[0]
        for site in index.stmts.get(root_key(first), ()):
            if site.function is helper:
                continue
            siblings = site.parent[2:]
            if site.index + len(pattern.trees) > len(siblings):
                continue
            env: dict | None = {}
            for p, t in zip(pattern.trees, siblings[site.index:]):
                env = unify(p, t, env)
                if env is None:
                    break
            if env is not None:
                out.append(Match(pattern, site, env, len(pattern.trees)))
        return out
    tree = pattern.trees[0]
    key = root_key(tree)
    if key is None:
        return out
    for site in index.exprs.get(key, ()):
        if site.function is helper:
            continue
        env = unify(tree, site.node, {})
        if env is not None:
            out.append(Match(pattern, site, env))
    return out


def call_arity(node) -> int:
    """Argument count of a call node (a member call's object excluded)."""
    return len(node) - 2


def helper_arity(function: Function) -> int | None:
    """Operand count of calls to it; None for a variadic function."""
    if "..." in function.display:
        return None
    member = function.method and not function.static and function.kind != "CONSTRUCTOR"
    return len(function.params) + (1 if member else 0)


def count_calls(function: Function, helper: Function) -> int:
    """Calls to this overload (name and operand count; default arguments
    make an overload count as itself only when spelled in full)."""
    target, arity, count = helper.name, helper_arity(helper), 0
    stack = [function.body]
    while stack:
        node = stack.pop()
        if isinstance(node, tuple):
            if node[0] in ("call", "ctor") and node[1] == target \
                    and arity in (None, call_arity(node)):
                count += 1
            stack.extend(node[2:])
    return count


def calls_helper(function: Function, helper: Function) -> bool:
    target = helper.name
    stack = [function.body]
    while stack:
        node = stack.pop()
        if isinstance(node, tuple):
            if node[0] == "call" and node[1] == target:
                return True
            stack.extend(node[2:])
    return False


# --------------------------------------------------------------------------
# Rendering trees back to C-like text (reports only)

def render(node, depth: int = 0) -> str:
    if not isinstance(node, tuple):
        return str(node)
    head, attr, kids = node[0], node[1], node[2:]
    r = lambda n: render(n, depth + 1)  # noqa: E731
    if head == META:
        return "$" + attr
    if head in ("i", "f", "s", "c", "b", "fn"):
        return attr
    if head in ("l", "g"):
        return attr.split("::")[-1] if head == "g" else attr
    if head == "p":
        return f"arg{attr}"
    if head == "this":
        return "this"
    if head == ".":
        obj = kids[0]
        member = attr.split("::")[-1]
        if obj == THIS_OBJ:
            return member
        if isinstance(obj, tuple) and obj[0] == "*" and len(obj) == 3:
            return f"{r(obj[2])}->{member}"
        return f"{r(obj)}.{member}"
    if head == "call":
        short = attr.split("::")[-1]
        return f"{short}({', '.join(r(k) for k in kids)})"
    if head == "ctor":
        return f"{attr.split('::')[-1]}({', '.join(r(k) for k in kids)})"
    if head == "[]" and len(kids) == 2:
        return f"{r(kids[0])}[{r(kids[1])}]"
    if head == "?:" and len(kids) == 3:
        return f"({r(kids[0])} ? {r(kids[1])} : {r(kids[2])})"
    if head in ("inc", "dec"):
        return f"{r(kids[0])}{'++' if head == 'inc' else '--'}"
    if head in ("decl", "sdecl"):
        return f"auto {attr}" + (f" = {r(kids[0])}" if kids else "")
    if head == "return":
        return "return" + (f" {r(kids[0])}" if kids else "")
    if head == "{}":
        return "{ " + "; ".join(r(k) for k in kids) + " }"
    if head in ("if", "while", "for", "switch", "do"):
        return f"{head} ({r(kids[0]) if kids else ''}) " + " ".join(r(k) for k in kids[1:])
    if len(kids) == 2 and head not in ("?",) and not head.isupper():
        return f"({r(kids[0])} {head} {r(kids[1])})"
    if len(kids) == 1 and not head.isupper():
        return f"{head.replace('post', '')}{r(kids[0])}" if not head.startswith("post") \
            else f"{r(kids[0])}{head[4:]}"
    return f"{head}<{attr}>(" + ", ".join(r(k) for k in kids) + ")"


def find_helper_matches(functions: list[Function], *, min_size: int = 3,
                        helper_filter: str | None = None,
                        max_matches: int = 400) -> list[dict]:
    """Families of helpers sharing one pattern, with the sites that paste it.

    A function whose own body is the family's pattern is a member (a
    duplicate helper), not a caller; a site inside a member that covers less
    than its whole body is still reported."""
    index = Index(functions)
    families: dict = {}
    for helper in functions:
        if helper_filter and helper_filter not in helper.name:
            continue
        for pattern in helper_patterns(helper):
            if pattern.size < min_size or pattern.form == "cond" and pattern.size < min_size + 2:
                continue
            key = (pattern.form, pattern.trees)
            family = families.get(key)
            if family is None:
                families[key] = {"form": pattern.form, "size": pattern.size,
                                 "pattern": pattern, "helpers": [helper]}
            else:
                family["helpers"].append(helper)
    out = []
    for family in families.values():
        pattern = family["pattern"]
        members = {h.key for h in family["helpers"]}
        matches = search(pattern, index)
        if len(matches) > max_matches:
            continue
        sites, seen = [], set()
        for match in matches:
            caller = match.site.function
            marker = (caller.key, id(match.site.node), match.site.index)
            if marker in seen:
                continue
            seen.add(marker)
            body = caller.body
            whole = caller.key in members and (
                pattern.form == "stmts" and len(body) - 2 == match.length
                or pattern.form != "stmts")
            if whole:
                continue
            if pattern.form == "stmts":
                text = "; ".join(render(n) for n in match.site.parent[
                    2 + match.site.index:2 + match.site.index + match.length])
            else:
                text = render(match.site.node)
            sites.append({"caller": caller, "text": text,
                          "also_calls": any(calls_helper(caller, h) for h in family["helpers"]),
                          "bindings": {k: render(v) for k, v in match.bindings.items()}})
        if not sites:
            continue
        family["sites"] = sites
        out.append(family)
    out.sort(key=lambda f: (-f["size"], f["helpers"][0].name))
    return out


def canonical(node, names: dict | None = None):
    """Rename locals and parameters by first use within the subtree."""
    if names is None:
        names = {}
    if not isinstance(node, tuple):
        return node
    if node[0] in ("l", "p"):
        key = node
        if key not in names:
            names[key] = ("v", str(len(names)))
        return names[key]
    if node[0] in ("decl", "sdecl"):
        key = ("l", node[1])
        if key not in names:
            names[key] = ("v", str(len(names)))
        return (node[0], names[key][1], *(canonical(c, names) for c in node[2:]))
    return node[:2] + tuple(canonical(c, names) for c in node[2:])


def find_clusters(functions: list[Function], *, min_size: int = 10, min_functions: int = 3,
                  window: int = 3, suppress=None) -> list[dict]:
    groups: dict = defaultdict(list)       # canonical -> [(function, node, parent_key)]

    def visit(function, node, parent_canon):
        if not isinstance(node, tuple):
            return
        size = concrete_size(node)
        canon = None
        if size >= min_size and node[0] != "{}":
            canon = canonical(node)
            groups[canon].append((function, node, parent_canon))
        if node[0] == "{}":
            kids = node[2:]
            for w in range(2, window + 1):
                for i in range(0, len(kids) - w + 1):
                    run = kids[i:i + w]
                    if sum(concrete_size(k) for k in run) >= min_size:
                        c = canonical(("{}", "run", *run))
                        groups[c].append((function, ("{}", "run", *run), canon))
        for child in node[2:]:
            visit(function, child, canon if canon is not None else parent_canon)

    for function in functions:
        visit(function, function.body, None)
    clusters = []
    for canon, sites in groups.items():
        owners = {s[0].key for s in sites}
        if len(owners) < min_functions:
            continue
        parents = {s[2] for s in sites}
        if len(parents) == 1 and None not in parents:
            parent = next(iter(parents))
            if len({s[0].key for s in groups.get(parent, ())}) >= len(owners):
                if suppress is None or suppress(canon, parent, len(owners)):
                    continue
        clusters.append({"canon": canon, "size": concrete_size(canon), "sites": sites,
                         "functions": len(owners)})
    clusters.sort(key=lambda c: (-(c["size"] * c["functions"]), -c["size"]))
    return clusters
