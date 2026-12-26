"""Bounded local-register pick trace for pinned VC5 C2. Compiler diagnostic only.
Usage: tracepicks.py CAPTURE FRESH_OUTPUT FUNCTION_SUBSTRING
No compiler instructions are patched. A same-input nondebug/relocation control is mandatory.
"""
import argparse
import hashlib
import json
import pathlib
import sys
from unittest.mock import patch

PICK, ROT, PREF = 0x42F35F, 0x42F416, 0x42F4D4
MAX_HITS, MAX_SNAPSHOTS, MAX_TUPLES, MAX_SYMBOLS = 50000, 128, 128, 256
REG = {1: "EAX", 2: "ECX", 3: "EDX", 4: "EBX", 5: "ESP", 6: "EBP", 7: "ESI", 8: "EDI"}
CUR = {0x496418: "EAX", 0x49641C: "ECX", 0x496420: "EDX"}

class TraceLimitError(RuntimeError):
    pass

def make_collector(allocator, weights):
    # Capture the real initializer BEFORE the temporary replacement in run_trace.
    base_init = allocator.AllocationTrace.__init__
    class PickTrace(weights.WeightTrace):
        def __init__(self, tuple_walk=False, function_filter=None, **kw):
            if not function_filter or len(function_filter) < 4:
                raise ValueError("Select one named function; broad or missing filters are refused")
            base_init(self, False, function_filter)
            self.points = (allocator.POINTS[0], PICK, ROT, PREF)
            self.hit_counts = {hex(p): 0 for p in self.points}
            self.syms, self.tuples = {}, {}
            self.total_hits, self.selected_bodies = 0, 0

        def append_snapshot(self, row):
            if len(self.snapshots) >= MAX_SNAPSHOTS:
                raise TraceLimitError("Selected trace snapshot limit reached")
            self.snapshots.append(row)

        def sym(self, pointer):
            if pointer not in self.syms and len(self.syms) >= MAX_SYMBOLS:
                raise TraceLimitError("Selected symbol cache limit reached")
            return weights.WeightTrace.sym(self, pointer)

        def tuple_info(self, pointer):
            if pointer not in self.tuples and len(self.tuples) >= MAX_TUPLES:
                raise TraceLimitError("Selected tuple cache limit reached")
            return weights.WeightTrace.tuple_info(self, pointer)

        def arm(self, tid):
            ctx = self.context(tid)
            ctx.Dr0, ctx.Dr1, ctx.Dr2, ctx.Dr3 = self.points
            ctx.Dr6 = 0
            # Only the function-boundary hook runs outside the selected body.
            ctx.Dr7 = 0x55 if self.selected() else 1
            ctx.ContextFlags = 0x10011
            self.check(self.k.Wow64SetThreadContext(self.threads[tid], allocator.C.byref(ctx)), "arm pick trace")

        def hit(self, ctx, tid):
            address = ctx.Eip
            if hex(address) not in self.hit_counts:
                raise RuntimeError("Unexpected pick-trace breakpoint")
            self.total_hits += 1
            if self.total_hits > MAX_HITS or len(self.events) > 256:
                raise TraceLimitError("Pick-trace event limit reached")
            self.hit_counts[hex(address)] += 1
            if address == allocator.POINTS[0]:
                self.ordinal += 1; self.function = self.describe_function(ctx.Ecx)
                if self.selected():
                    self.selected_bodies += 1
                    if self.selected_bodies > 1:
                        raise TraceLimitError("Filter matched more than one body")
                    self.append_snapshot(dict(phase="function", ordinal=self.ordinal, function=self.function))
            elif self.selected():
                if address == PICK:
                    cur = self.u32(0x499898)
                    # All decoder reads have fixed widths; cache sizes are checked before allocation.
                    row = dict(phase="entry", ordinal=self.ordinal, cursor=CUR.get(cur, hex(cur or 0)),
                               ecx=ctx.Ecx, edx=ctx.Edx, tuple=dict(self.tuple_info(ctx.Edx)))
                    self.append_snapshot(row)
                else:
                    self.append_snapshot(dict(phase="rot" if address == ROT else "pref",
                                              reg=REG.get(ctx.Edi if address == ROT else ctx.Esi)))
            ctx.Dr7 = 0x55 if self.selected() else 1
            ctx.Dr6 = 0; ctx.EFlags |= 0x10000; ctx.ContextFlags = 0x10011
            self.check(self.k.Wow64SetThreadContext(self.threads[tid], allocator.C.byref(ctx)), "resume pick trace")
    return PickTrace

def run_trace(allocator, weights, capture, output, function):
    collector = make_collector(allocator, weights)
    # No import-time mutation; restore even if construction or tracing raises.
    with patch.object(allocator, "AllocationTrace", collector):
        return allocator.trace(capture, output, function_filter=function, timeout=120)

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=pathlib.Path)
    parser.add_argument("output", type=pathlib.Path)
    parser.add_argument("function")
    args = parser.parse_args(argv)
    if len(args.function) < 4: parser.error("A specific function filter is required")
    from process_budget import ProcessBudget
    budget = ProcessBudget()  # Install OS limits before loading the compiler/debugger modules.
    try:
        import tracealloc as allocator
        import traceweights as weights
        capture, output = args.capture.resolve(), args.output.resolve()
        control = capture / "base.obj"
        if control.stat().st_size > 16 * 1024 * 1024: raise ValueError("Control object exceeds input budget")
        files = [p for p in capture.iterdir() if p.is_file()]
        if any(p.stat().st_size > 16 * 1024 * 1024 for p in files) or sum(p.stat().st_size for p in files) > 64 * 1024 * 1024:
            raise ValueError("IL capture exceeds input budget")
        digest = hashlib.sha256(control.read_bytes()).hexdigest()
        expected = allocator.object_shape(control)
        receipt = run_trace(allocator, weights, capture, output, args.function)
        if receipt.get("exit_code") or receipt.get("terminal_returncode"):
            raise RuntimeError("Traced compiler did not exit successfully")
        if hashlib.sha256(control.read_bytes()).hexdigest() != digest or allocator.object_shape(output / "traced.obj") != expected:
            raise RuntimeError("Traced nondebug sections/full relocations differ from the control")
        selected = [s for s in receipt["snapshots"] if s["phase"] == "function"]
        if len(selected) != 1: raise RuntimeError("Expected exactly one selected body")
        receipt.update(control=str(control), control_sha256=digest, nondebug_sections_and_relocations_equal=True,
                       script_sha256=hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),
                       resources=budget.receipt(), limits=dict(hits=MAX_HITS, snapshots=MAX_SNAPSHOTS,
                                                              tuples=MAX_TUPLES, symbols=MAX_SYMBOLS))
        with (output / "trace.json").open("w", encoding="utf-8") as stream:
            json.dump(receipt, stream, indent=2); stream.write("\n")
        print(json.dumps(dict(exit=receipt["exit_code"], hits=receipt["hit_counts"],
                             snapshots=len(receipt["snapshots"]), control_equal=True, resources=receipt["resources"])), flush=True)
        for row in receipt["snapshots"]: print(json.dumps(row), flush=True)
    finally:
        budget.finish()

if __name__ == "__main__":
    main()
