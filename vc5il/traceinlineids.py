"""Observe VC5 inline-local renumbering with hardware breakpoints and same-input controls."""
import argparse
import hashlib
import json
import pathlib
from unittest.mock import patch
import tracealloc
import tracegraph

ENTRY = 0x4506EB
RETURN = 0x4111EF
INPUT_NEXT = 0x499780
GENERATED_NEXT = 0x499784

class InlineIDTrace(tracegraph.GraphTrace):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.points = (0x40F391, 0x40C726, ENTRY, RETURN)
        self.hit_counts = {hex(p): 0 for p in self.points}
        self.pending = None
        self.active = False

    def arm(self, tid):
        super().arm(tid)
        ctx = self.context(tid)
        ctx.Dr7 = 0x405
        ctx.ContextFlags = 0x10010
        self.check(self.k.Wow64SetThreadContext(self.threads[tid], tracealloc.C.byref(ctx)), "Arm selected inline trace")

    def symbol_name(self, address):
        ptr = self.u32(address + 24)
        data = self.read(ptr, 128) if ptr else None
        if data:
            name = data.split(b"\0", 1)[0]
            if name and all(32 <= c < 127 for c in name):
                return name.decode("ascii")
        return None

    def table(self, table):
        if not table:
            raise RuntimeError("Missing inline symbol table")
        result = []
        seen = set()
        for bucket in range(1024):
            address = self.u32(table + 4 + bucket * 4)
            while address:
                if address in seen or len(seen) >= 5000:
                    raise RuntimeError("Invalid inline symbol chain")
                seen.add(address)
                raw_kind = self.read(address + 4, 1)
                if raw_kind is None:
                    raise RuntimeError("Unreadable inline symbol")
                kind = raw_kind[0]
                flags = self.u32(address + 54) if kind == 1 else None
                result.append(dict(pointer=address, frontend_id=self.u32(address + 40), kind=kind,
                                   storage_flags=flags, name=self.symbol_name(address),
                                   skipped=kind == 1 and flags & 0x70 == 0x30))
                address = self.u32(address)
        return result

    def hit(self, ctx, tid):
        address = ctx.Eip
        if address not in self.points:
            raise RuntimeError("Unexpected inline trace breakpoint")
        self.hit_counts[hex(address)] += 1
        if sum(self.hit_counts.values()) > 50000:
            raise RuntimeError("Inline trace hit budget exceeded")
        if address in self.points[:2]:
            if self.pending is not None:
                raise RuntimeError("Inline helper pending at pass boundary")
            self.function = self.describe_function(ctx.Ecx)
            self.active = self.selected() and address == self.points[0]
            if self.selected():
                self.names.add(self.function["name"])
                if len(self.names) != 1:
                    raise RuntimeError("Ambiguous inline function filter")
                self.snapshots.append(dict(phase="pass05" if self.active else "pass08",
                                           function=self.function, input_next=self.u32(INPUT_NEXT),
                                           generated_next=self.u32(GENERATED_NEXT)))
            ctx.Dr7 = 0x455 if self.active else 0x405
        elif address == ENTRY:
            if not self.active or self.pending is not None or self.u32(ctx.Esp) != RETURN:
                raise RuntimeError("Unexpected inline helper caller")
            self.pending = dict(function=self.function, stack=ctx.Esp, destination_table=ctx.Ecx,
                                source_table=ctx.Edx, generated_before=self.u32(GENERATED_NEXT),
                                symbols=self.table(ctx.Edx))
        else:
            if not self.active or self.pending is None:
                raise RuntimeError("Unmatched inline helper return")
            pending, self.pending = self.pending, None
            if ctx.Esp != pending["stack"] + 4:
                raise RuntimeError("Unexpected inline helper stack adjustment")
            destination = {s["pointer"]: s for s in self.table(pending["destination_table"])}
            changed = []
            for symbol in pending["symbols"]:
                new_id = self.u32(symbol["pointer"] + 40)
                if symbol["skipped"]:
                    if new_id != symbol["frontend_id"]:
                        raise RuntimeError("Skipped symbol ID changed")
                    continue
                if symbol["pointer"] not in destination or new_id == symbol["frontend_id"]:
                    raise RuntimeError("Renumbered symbol was not moved to caller")
                changed.append(dict(symbol, generated_id=new_id))
            after = self.u32(GENERATED_NEXT)
            if after - pending["generated_before"] != len(changed):
                raise RuntimeError("Generated-ID count disagrees with moved symbols")
            if self.table(pending["source_table"]):
                raise RuntimeError("Inline source buckets were not drained")
            self.snapshots.append(dict(phase="inline_renumber", **pending,
                                       generated_after=after, changed=changed, source_buckets_drained=True))
        ctx.Dr6 = 0
        ctx.EFlags |= 0x10000
        ctx.ContextFlags = 0x10011
        self.check(self.k.Wow64SetThreadContext(self.threads[tid], tracealloc.C.byref(ctx)), "Resume inline trace")

def observe(capture, output, control, function):
    capture, output, control = map(pathlib.Path, (capture, output, control))
    expected = tracealloc.object_shape(control)
    if not expected:
        raise ValueError("Missing untraced control")
    with patch.object(tracealloc, "AllocationTrace", InlineIDTrace):
        result = tracealloc.trace(capture, output, function_filter=function)
    if tracealloc.object_shape(output / "traced.obj") != expected:
        raise RuntimeError("Traced nondebug output differs from the same-input control")
    digest = lambda p: hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()
    receipt = dict(backend_sha256=result["backend_sha256"], script_sha256=digest(__file__),
                   control_sha256=digest(control), nondebug_sections_and_relocations_equal=True,
                   entry=hex(ENTRY), return_address=hex(RETURN), instruction_patches=0,
                   scope="Selected pass05 inline-local IDs, with validated caller/return and drained/moved table checks",
                   snapshots=result["snapshots"])
    (output / "inline-id-control.json").write_text(json.dumps(receipt, indent=2))
    return [dict(phase=x["phase"], generated_before=x.get("generated_before"),
                 generated_after=x.get("generated_after"), changed=x.get("changed"))
            for x in result["snapshots"]]

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=pathlib.Path)
    parser.add_argument("output", type=pathlib.Path)
    parser.add_argument("--control", type=pathlib.Path, required=True)
    parser.add_argument("--function", required=True)
    args = parser.parse_args()
    print(json.dumps(observe(args.capture, args.output, args.control, args.function), indent=2))
