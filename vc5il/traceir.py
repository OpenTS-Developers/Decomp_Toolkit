"""Read-only IR-stage observations in the pinned VC5 C2 child.

An existing checked IL capture and an untraced control object are mandatory.
Hardware execution breakpoints only; no instruction or data patches. Outputs
are diagnostic and must not replace normal source builds or acceptance objects.
"""
import argparse
import ctypes as C
import hashlib
import json
import pathlib
import struct
import collections
from unittest.mock import patch

import tracealloc

STAGES = {
    "early": {0x40F391: "pass05_entry", 0x40C726: "pass08_entry",
              0x40A64C: "pass11_entry", 0x40CA32: "pass12_entry"},
    "lower": {0x40A64C: "pass11_entry", 0x422C6D: "pass14_entry",
              0x4243A6: "pass19_entry", 0x41FC21: "pass26_entry"},
    "effects": {0x40A64C: "pass11_entry", 0x40CA32: "pass12_entry",
                0x404BA4: "dataflow_entry", 0x404D99: "effect_result"},
    "unlink": {0x40A64C: "pass11_entry", 0x40CA32: "pass12_entry",
               0x40205C: "tuple_unlink", 0x41FC21: "pass26_entry"},
}


class IRTrace(tracealloc.AllocationTrace):
    def __init__(self, watch_name, mode, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.watch_name = watch_name
        self.mode = mode
        self.stages = STAGES[mode]
        self.points = tuple(self.stages)
        self.hit_counts = {hex(x): 0 for x in self.points}
        self.watched_tuple = None
        self.inside12 = False
        self.current_target = False
        self.selected_names = set()
        self.dynamic_mask = ((1 << 4) | (1 << 6) if mode == "effects" else
                             (1 << 4) if mode == "unlink" else 0)

    def arm(self, tid):
        super().arm(tid)
        if self.dynamic_mask:
            ctx = self.context(tid)
            ctx.Dr7 &= ~self.dynamic_mask
            ctx.ContextFlags = 0x10010
            self.check(self.k.Wow64SetThreadContext(self.threads[tid], C.byref(ctx)),
                       "disable conditional IR probes")

    def required(self, pointer, size):
        raw = self.read(pointer, size)
        if raw is None:
            raise RuntimeError("Unreadable IR record at " + hex(pointer or 0))
        return raw
    def u32(self, address):
        return struct.unpack("<I", self.required(address, 4))[0]

    def member(self, setptr, index):
        if not setptr:
            raise RuntimeError('Null bitset')
        p = self.u32(setptr)
        seen = set()
        base = index & ~31
        nodes = []
        while p:
            if p in seen or len(seen) > 10000:
                raise RuntimeError('Bitset cycle')
            seen.add(p)
            raw = self.read(p, 12)
            if raw is None:
                raise RuntimeError('Unreadable bitset')
            word, nxt, bits = struct.unpack('<III', raw)
            nodes.append({'pointer': p, 'base': word, 'next': nxt, 'bits': bits})
            if word >= base:
                return {'index': index, 'header': setptr, 'present': bool(word == base and bits & 1 << (index & 31)), 'nodes': nodes}
            p = nxt
        return {'index': index, 'header': setptr, 'present': False, 'nodes': nodes}

    def symbol_cache(self, p):
        if p not in self.scache:
            self.scache[p] = self.symbol_info(p)
        return self.scache[p]

    def scan(self, function):
        self.scache = {}
        refs = []
        pool_matches = []
        pool = self.u32(4831944)
        pools = set()
        while pool:
            if pool in pools or len(pools) > 1000:
                raise RuntimeError('Symbol-pool cycle')
            pools.add(pool)
            raw = self.read(pool, 12)
            if raw is None:
                raise RuntimeError('Unreadable symbol pool')
            nxt, end, _ = struct.unpack('<III', raw)
            start = pool + 12
            if not 0 <= end - start <= 80 * 32000 or (end - start) % 80:
                raise RuntimeError('Invalid symbol-pool extent')
            for p in range(start, end, 80):
                head = self.read(p, 8)
                if head and head[4] == 4:
                    info = self.symbol_cache(p)
                    if info.get('name') == self.watch_name:
                        full = self.read(p, 80)
                        pool_matches.append({**info, 'raw': full.hex()})
            pool = nxt
        descriptor = self.u32(function + 8)
        block = self.u32(descriptor)
        blocks = set()
        n_tuples = 0
        n_nodes = 0
        kinds = collections.Counter()
        unknown = collections.Counter()
        cycles = 0
        known = collections.Counter()
        while block:
            if block in blocks or len(blocks) > 10000:
                raise RuntimeError('Block cycle')
            blocks.add(block)
            marker = self.u32(block + 28)
            t = self.u32(block + 32)
            tuples = set()
            while t != marker:
                if not t or t in tuples:
                    raise RuntimeError('Invalid tuple chain')
                tuples.add(t)
                raw = self.read(t, 40)
                if raw is None:
                    raise RuntimeError('Unreadable tuple')
                n_tuples += 1
                if n_tuples > 50000:
                    raise RuntimeError('Tuple limit')
                op = struct.unpack_from('<I', raw, 4)[0]
                tk = raw[8]
                seen = set()
                node_rows = []
                hits = []

                def walk_list(p, path, depth):
                    seq = set()
                    i = 0
                    while p:
                        if p in seq:
                            raise RuntimeError('Operand list cycle at ' + hex(p))
                        seq.add(p)
                        walk(p, path + '/' + str(i), depth)
                        head = self.read(p, 4)
                        if head is None:
                            raise RuntimeError('Unreadable operand link')
                        p = struct.unpack('<I', head)[0]
                        i += 1
                        if i > 1000:
                            raise RuntimeError('Operand list limit')

                def walk(p, path, depth):
                    nonlocal n_nodes, cycles
                    if depth > 100:
                        raise RuntimeError('Operand depth limit')
                    if p in seen:
                        cycles += 1
                        return
                    seen.add(p)
                    data = self.read(p, 32)
                    if data is None:
                        raise RuntimeError('Unreadable operand at ' + hex(p))
                    n_nodes += 1
                    if n_nodes > 100000:
                        raise RuntimeError('Operand count limit')
                    kind = data[8]
                    kinds[kind] += 1
                    row = {'pointer': p, 'path': path, 'kind': kind, 'code': struct.unpack_from('<I', data, 4)[0], 'flags': list(data[16:18])}
                    if kind in (1, 2, 3):
                        symbol = struct.unpack_from('<I', data, 20)[0]
                        info = self.symbol_cache(symbol)
                        row['symbol'] = info
                        if info.get('name'):
                            known[info['name']] += 1
                        if info.get('name') == self.watch_name:
                            hits.append(row)
                        sym = self.read(symbol, 24)
                        if kind in (1, 2) and sym:
                            alias = struct.unpack_from('<I', sym, 20)[0]
                            if alias:
                                walk(alias, path + '/alias', depth + 1)
                    elif kind in (5, 6):
                        mem = self.read(p, 40)
                        if mem is None:
                            raise RuntimeError('Unreadable memory operand')
                        row['offset'] = struct.unpack_from('<I', mem, 32)[0]
                        base = struct.unpack_from('<I', mem, 36)[0]
                        if base:
                            walk(base, path + '/base', depth + 1)
                    elif kind == 7:
                        row['immediate'] = struct.unpack_from('<I', data, 24)[0]
                    elif 11 <= kind <= 20:
                        children = struct.unpack_from('<I', data, 24)[0]
                        if children:
                            walk_list(children, path + '/children', depth + 1)
                    elif kind not in (4, 8, 9, 10):
                        unknown[kind] += 1
                    node_rows.append(row)
                if 11 <= tk <= 20:
                    src, dst = struct.unpack_from('<II', raw, 24)
                    if src:
                        walk_list(src, 'src', 0)
                    if dst:
                        walk_list(dst, 'dst', 0)
                if hits:
                    refs.append({'tuple': t, 'block': block, 'opcode': op, 'kind': tk,
                                 'flags09': raw[9], 'live': bool(raw[9] & 1), 'hits': hits, 'tree': node_rows})
                t = struct.unpack_from('<I', raw, 12)[0]
            block = self.u32(block)
        return {'pool_matches': pool_matches, 'blocks': len(blocks), 'tuples': n_tuples,
                'nodes': n_nodes, 'kinds': dict(kinds), 'unsupported_kinds': dict(unknown),
                'alias_revisits': cycles, 'known_names': known.most_common(12), 'watch_refs': refs}

    def hit(self, ctx, tid):
        address = ctx.Eip
        if address not in self.stages:
            raise RuntimeError("Unexpected IR hardware trap at " + hex(address))
        self.hit_counts[hex(address)] += 1
        if sum(self.hit_counts.values()) > 50000:
            raise RuntimeError("IR trace hit limit")
        if self.stages[address].endswith("_entry") and address != 0x404BA4:
            self.function = self.describe_function(ctx.Ecx)
            self.inside12 = address == 0x40CA32 and bool(self.selected())
            self.current_target = False
            self.watched_tuple = None
            if self.selected():
                self.selected_names.add(self.function["name"])
                if len(self.selected_names) != 1:
                    raise RuntimeError("Function filter selects multiple compiler names")
                row = {"phase": self.stages[address], "function": self.function, **self.scan(ctx.Ecx)}
                self.snapshots.append(row)
                if row["unsupported_kinds"]:
                    raise RuntimeError("Unsupported operand kinds; absence is not evidence")
                if self.inside12 and self.dynamic_mask:
                    refs = row["watch_refs"]
                    if len(refs) != 1 or len(refs[0]["hits"]) != 1 or refs[0]["hits"][0]["path"] != "dst/0":
                        raise RuntimeError("Effects/unlink mode requires exactly one direct watched destination")
                    self.watched_tuple = refs[0]["tuple"]
        elif address == 0x404BA4:
            self.current_target = bool(self.selected() and self.inside12 and ctx.Ecx == self.watched_tuple)
            if self.current_target:
                raw_tuple = self.required(ctx.Ecx, 40)
                dest = self.u32(ctx.Ecx + 28)
                operand = self.required(dest, 32)
                if operand[8] not in (1, 2):
                    raise RuntimeError("Effect proof requires a tracked scalar operand")
                symbol = self.u32(dest + 20)
                raw = self.required(symbol, 80)
                if self.symbol_info(symbol).get("name") != self.watch_name:
                    raise RuntimeError("Watched tuple was reused for another symbol")
                number = struct.unpack_from("<I", raw, 28)[0]
                expression = struct.unpack_from("<I", raw, 20)[0]
                if expression:
                    raise RuntimeError("Effect proof requires a symbol tracked by sparse bitsets")
                live = self.member(ctx.Edx, number)
                written = self.member(self.u32(ctx.Esp + 4), number)
                self.snapshots.append({
                    "phase": "watched_dataflow", "function": self.function, "tuple": ctx.Ecx,
                    "destination": dest, "operand_flags": list(operand[16:18]),
                    "symbol": self.symbol_info(symbol), "backend_number": number,
                    "expression": expression, "live_probe": live, "written_probe": written,
                    "optimizer_round": self.u32(0x49B88C),
                    "symbol_bytes48_49": list(raw[48:50]),
                    "alias_root": struct.unpack_from("<I", raw, 8)[0],
                    "alias_next": struct.unpack_from("<I", raw, 12)[0],
                    "tuple_flags19": raw_tuple[19],
                })
        elif address == 0x404D99 and self.current_target:
            self.snapshots.append({"phase": "required_effect_result", "function": self.function,
                                   "tuple": self.watched_tuple, "eax": ctx.Eax})
            self.current_target = False
        elif address == 0x40205C and self.inside12 and ctx.Ecx == self.watched_tuple:
            raw = self.required(ctx.Ecx, 40)
            self.snapshots.append({
                "phase": "target_unlink", "function": self.function, "tuple": ctx.Ecx,
                "opcode": struct.unpack_from("<I", raw, 4)[0],
                "tuple_raw": raw.hex(), "return_address": self.u32(ctx.Esp),
            })
            self.watched_tuple = None
        if self.dynamic_mask:
            if self.inside12 and self.watched_tuple is not None:
                ctx.Dr7 |= self.dynamic_mask
            else:
                ctx.Dr7 &= ~self.dynamic_mask
        ctx.Dr6 = 0
        ctx.EFlags |= 0x10000
        ctx.ContextFlags = 0x10011
        self.check(self.k.Wow64SetThreadContext(self.threads[tid], C.byref(ctx)),
                   "resume IR hardware breakpoint")


def trace_ir(capture, output, control, function, watch_name, mode="early"):
    capture, output, control = (pathlib.Path(x).resolve() for x in (capture, output, control))
    expected = tracealloc.object_shape(control)
    if not expected:
        raise ValueError("Empty untraced control object")
    def factory(*args, **kwargs):
        return IRTrace(watch_name, mode, *args, **kwargs)
    with patch.object(tracealloc, "AllocationTrace", factory):
        result = tracealloc.trace(capture, output, function_filter=function)
    result.update(mode="ir_" + mode, watched_name=watch_name)
    (output / "trace.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    if not any(s.get("pool_matches") or s.get("watch_refs") for s in result["snapshots"]):
        raise RuntimeError("Watched name never found; absence of references is inconclusive")
    actual = tracealloc.object_shape(output / "traced.obj")
    unchanged = actual == expected
    def digest(path):
        return hashlib.sha256(path.read_bytes()).hexdigest()
    receipt = {
        "mode": mode, "function_filter": function, "watched_name": watch_name,
        "capture": str(capture), "control": str(control), "output": str(output),
        "control_sha256": digest(control), "traced_sha256": digest(output / "traced.obj"),
        "script_sha256": digest(pathlib.Path(__file__)),
        "debugger_sha256": digest(pathlib.Path(tracealloc.__file__)),
        "backend_sha256": result["backend_sha256"],
        "exit_code": result["exit_code"], "instruction_patches": 0,
        "nondebug_sections_and_relocations_equal": unchanged,
    }
    (output / "ir-control.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    if not unchanged:
        raise RuntimeError("Traced output differs from untraced control; reject observation")
    return result, receipt


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=pathlib.Path)
    parser.add_argument("output", type=pathlib.Path)
    parser.add_argument("--control", type=pathlib.Path, required=True, help="Untraced object from these same IL inputs")
    parser.add_argument("--function", required=True, help="Unique substring of compiler linkage name")
    parser.add_argument("--watch", required=True, help="Exact C2 symbol spelling, including its leading underscore")
    parser.add_argument("--mode", choices=tuple(STAGES), default="early")
    args = parser.parse_args()
    result, receipt = trace_ir(args.capture, args.output, args.control, args.function, args.watch, args.mode)
    print(json.dumps({"mode": receipt["mode"], "unchanged_output": True,
                      "snapshots": len(result["snapshots"]), "hits": result["hit_counts"]}, indent=2))
