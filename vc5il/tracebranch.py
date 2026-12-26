"""Observe one pinned VC5 late branch-sharing helper without patching instructions.

Only the selected function's post-lowering pass36 enables the helper probes.
The entry/return pair records positive graph changes and validates the caller
and stack. Requires an untraced object from exactly the same IL capture.
"""
import argparse
import pathlib
import sys
import json
import hashlib
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import tracealloc
import tracegraph

HELPERS = {
    "incoming": (0x433413, 0x42D309),
    "prejump": (0x434172, 0x42D52C),
    "compare": (0x433C6F, 0x42D4A9),
}

class HelperTrace(tracegraph.GraphTrace):
    def __init__(self, entry, ret, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.helper_entry, self.helper_return = entry, ret
        self.points = (0x42D251, 0x43D16C, entry, ret)
        self.hit_counts = {hex(address): 0 for address in self.points}
        self.pending = None
        self.active = False

    def arm(self, tid):
        super().arm(tid)
        ctx = self.context(tid)
        ctx.Dr7 = 0x405
        ctx.ContextFlags = 0x10010
        self.check(
            self.k.Wow64SetThreadContext(self.threads[tid], tracealloc.C.byref(ctx)),
            "Disable conditional helper breakpoints",
        )

    def hit(self, ctx, tid):
        address = ctx.Eip
        if address not in self.points:
            raise RuntimeError("Unexpected helper trace breakpoint")
        self.hit_counts[hex(address)] += 1
        if sum(self.hit_counts.values()) > 50000:
            raise RuntimeError("Helper hit budget exceeded")
        if address in (0x42D251, 0x43D16C):
            if self.pending is not None:
                raise RuntimeError("Pending helper at stage boundary")
            self.function = self.describe_function(ctx.Ecx)
            guard = self.u32(0x4970C0)
            self.active = self.selected() and address == 0x42D251 and not bool(guard)
            if self.selected():
                self.names.add(self.function["name"])
                if len(self.names) != 1:
                    raise RuntimeError("Ambiguous function selector")
                self.snapshots.append(dict(
                    phase="pass36_entry" if address == 0x42D251 else "pass38_entry",
                    function=self.function,
                    late_rewrite_guard=guard,
                    **self.graph(ctx.Ecx),
                ))
            ctx.Dr7 = 0x455 if self.active else 0x405
        elif address == self.helper_entry:
            if not self.active or self.pending is not None:
                raise RuntimeError("Unexpected nested helper")
            if self.u32(ctx.Esp) != self.helper_return:
                raise RuntimeError("Unexpected helper caller")
            self.pending = dict(
                function=self.function,
                tuple_argument=ctx.Ecx,
                stack=ctx.Esp,
                before=self.graph(self.function["pointer"]),
            )
        else:
            if not self.active or self.pending is None:
                raise RuntimeError("Unmatched helper return")
            pending, self.pending = self.pending, None
            if ctx.Esp != pending["stack"] + 4:
                raise RuntimeError("Unexpected helper return stack")
            after = self.graph(pending["function"]["pointer"])
            self.snapshots.append(dict(
                phase="helper_return",
                helper_entry=hex(self.helper_entry),
                helper_return=hex(self.helper_return),
                returned=ctx.Eax,
                **pending,
                after=after,
                removed_tuples=pending["before"]["tuples"] - after["tuples"],
                removed_live_tuples=pending["before"]["live_tuples"] - after["live_tuples"],
            ))
        ctx.Dr6 = 0
        ctx.EFlags |= 0x10000
        ctx.ContextFlags = 0x10011
        self.check(
            self.k.Wow64SetThreadContext(self.threads[tid], tracealloc.C.byref(ctx)),
            "Resume controlled helper observation",
        )


def observe(capture, output, control, function, helper):
    capture, output, control = (pathlib.Path(p).resolve() for p in (capture, output, control))
    expected = tracealloc.object_shape(control)
    if not expected:
        raise ValueError("Empty untraced object control")
    entry, ret = HELPERS[helper]
    def factory(*args, **kwargs):
        return HelperTrace(entry, ret, *args, **kwargs)
    with patch.object(tracealloc, "AllocationTrace", factory):
        result = tracealloc.trace(capture, output, function_filter=function)
    assert tracealloc.object_shape(output / "traced.obj") == expected
    digest = lambda path: hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()
    receipt = {
        "helper": helper,
        "entry": hex(entry),
        "return": hex(ret),
        "function": function,
        "backend_sha256": result["backend_sha256"],
        "script_sha256": digest(__file__),
        "graph_script_sha256": digest(tracegraph.__file__),
        "debugger_script_sha256": digest(tracealloc.__file__),
        "control_sha256": digest(control),
        "traced_sha256": digest(output / "traced.obj"),
        "nondebug_sections_and_relocations_equal": True,
        "instruction_patches": 0,
        "scope": "Outer tuple graphs at validated helper entry and return; no operand traversal or recovered-source claim",
        "snapshots": result["snapshots"],
    }
    (output / "helper-control.json").write_text(json.dumps(receipt, indent=2) + "\n")
    calls = [row for row in result["snapshots"] if row["phase"] == "helper_return"]
    return {
        "helper": helper,
        "calls": len(calls),
        "successes": sum(bool(row["returned"]) for row in calls),
        "removed_tuples": sum(row["removed_tuples"] for row in calls),
        "removed_live_tuples": sum(row["removed_live_tuples"] for row in calls),
        "unchanged_output": True,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=pathlib.Path)
    parser.add_argument("output", type=pathlib.Path)
    parser.add_argument("--control", type=pathlib.Path, required=True)
    parser.add_argument("--function", required=True)
    parser.add_argument("--helper", choices=sorted(HELPERS), required=True)
    args = parser.parse_args()
    print(json.dumps(observe(args.capture, args.output, args.control, args.function, args.helper), indent=2))
