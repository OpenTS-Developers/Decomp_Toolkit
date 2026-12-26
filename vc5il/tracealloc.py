"""Diagnostic hardware-breakpoint trace of the pinned VC5 C2 allocator.

Launches only through vc5_environment.run_tool. Reads C2 memory and changes only
its own child thread's debug registers/resume flag. Never patches instructions.
Not an acceptance build. Validate an untraced/traced control before game probes.
Requires 64-bit Python on Windows and an existing IL capture.
"""
import argparse
import ctypes as C
from ctypes import wintypes as W
import hashlib
import json
import os
import pathlib
import re
import struct
import subprocess
import sys
import time
from unittest.mock import patch

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))
from vc5_environment import run_tool, tool_path
from replay import flags_of

PIN = "6d1406af5f62647347cfa7175cd7e108b838d6841a546396f29252198a14d73d"
POINTS = (0x41FC21, 0x41E1A7, 0x42B175, 0x42AE73)
FRAME_POINTS = (POINTS[0], 0x436AAE, 0x437808, 0x42BE18)
ASSIGNMENT_POINTS = POINTS[:3] + (0x42B1D7,)
# Pinned stack.c: pack entry, attempt, rejection branch, committed membership.
INCOMING_POINTS = (0x436AAE, 0x436D5F, 0x436D95, 0x436D16)
INCOMING_LIMIT = 256
INCOMING_SNAPSHOT_LIMIT = 2048
FULL_DEBUG = 0x10017
CONTINUE = 0x10002
NOT_HANDLED = 0x80010001
SINGLE_STEP = (0x80000004, 0x4000001E)
BREAKPOINT = (0x80000003, 0x4000001F)


class FloatSave(C.Structure):
    _fields_ = [(n, W.DWORD) for n in ("ControlWord", "StatusWord", "TagWord", "ErrorOffset",
                                       "ErrorSelector", "DataOffset", "DataSelector")]
    _fields_ += [("RegisterArea", W.BYTE * 80), ("Cr0NpxState", W.DWORD)]


class Context(C.Structure):
    _fields_ = [(n, W.DWORD) for n in ("ContextFlags", "Dr0", "Dr1", "Dr2", "Dr3", "Dr6", "Dr7")]
    _fields_ += [("FloatSave", FloatSave)]
    _fields_ += [(n, W.DWORD) for n in ("SegGs", "SegFs", "SegEs", "SegDs", "Edi", "Esi", "Ebx",
                                      "Edx", "Ecx", "Eax", "Ebp", "Eip", "SegCs", "EFlags", "Esp", "SegSs")]
    _fields_ += [("ExtendedRegisters", W.BYTE * 512)]


class ExceptionRecord(C.Structure):
    _fields_ = [("code", W.DWORD), ("flags", W.DWORD), ("record", W.LPVOID), ("address", W.LPVOID),
                ("count", W.DWORD), ("info", C.c_size_t * 15)]


class ExceptionInfo(C.Structure):
    _fields_ = [("record", ExceptionRecord), ("first_chance", W.DWORD)]


class CreateProcess(C.Structure):
    _fields_ = [(n, W.HANDLE) for n in ("file", "process", "thread")]
    _fields_ += [("base", W.LPVOID), ("debug_offset", W.DWORD), ("debug_size", W.DWORD),
                 ("tls", W.LPVOID), ("start", W.LPVOID), ("name", W.LPVOID), ("unicode", W.WORD)]


class CreateThread(C.Structure):
    _fields_ = [("thread", W.HANDLE), ("tls", W.LPVOID), ("start", W.LPVOID)]


class LoadDll(C.Structure):
    _fields_ = [("file", W.HANDLE), ("base", W.LPVOID), ("debug_offset", W.DWORD), ("debug_size", W.DWORD),
                ("name", W.LPVOID), ("unicode", W.WORD)]


class EventUnion(C.Union):
    _fields_ = [("exception", ExceptionInfo), ("process", CreateProcess), ("thread", CreateThread),
                ("dll", LoadDll), ("exit_code", W.DWORD), ("alignment", C.c_uint64), ("raw", W.BYTE * 160)]


class DebugEvent(C.Structure):
    _fields_ = [("code", W.DWORD), ("pid", W.DWORD), ("tid", W.DWORD), ("u", EventUnion)]


def api():
    if os.name != "nt" or C.sizeof(C.c_void_p) != 8:
        raise RuntimeError("Trace requires 64-bit Windows Python")
    assert C.sizeof(Context) == 716 and Context.Eip.offset == 184
    assert C.sizeof(DebugEvent) == 176 and DebugEvent.u.offset == 16
    k = C.WinDLL("kernel32", use_last_error=True)
    k.WaitForDebugEvent.argtypes = [C.POINTER(DebugEvent), W.DWORD]
    k.WaitForDebugEvent.restype = W.BOOL
    k.ContinueDebugEvent.argtypes = [W.DWORD, W.DWORD, W.DWORD]
    k.ContinueDebugEvent.restype = W.BOOL
    k.Wow64GetThreadContext.argtypes = [W.HANDLE, C.POINTER(Context)]
    k.Wow64GetThreadContext.restype = W.BOOL
    k.Wow64SetThreadContext.argtypes = [W.HANDLE, C.POINTER(Context)]
    k.Wow64SetThreadContext.restype = W.BOOL
    k.ReadProcessMemory.argtypes = [W.HANDLE, W.LPCVOID, W.LPVOID, C.c_size_t, C.POINTER(C.c_size_t)]
    k.ReadProcessMemory.restype = W.BOOL
    k.DebugActiveProcessStop.argtypes = [W.DWORD]
    k.DebugActiveProcessStop.restype = W.BOOL
    k.CloseHandle.argtypes = [W.HANDLE]
    k.CloseHandle.restype = W.BOOL
    return k


class AllocationTrace:
    def __init__(self, tuple_walk=False, function_filter=None, frame_walk=False, assignment_walk=False, incoming_walk=False):
        if sum((tuple_walk, frame_walk, assignment_walk, incoming_walk)) > 1:
            raise ValueError("Trace modes use different hardware breakpoints")
        self.frame_walk = frame_walk
        self.incoming_walk = incoming_walk
        self.incoming_pack = None
        self.incoming_pending = None
        if incoming_walk:
            self.points = INCOMING_POINTS
        elif frame_walk:
            self.points = FRAME_POINTS
        elif assignment_walk:
            self.points = ASSIGNMENT_POINTS
        else:
            self.points = POINTS[:3] + (0x42A685,) if tuple_walk else POINTS
        self.function_filter = function_filter
        self.k = api()
        self.process = None
        self.threads = {}
        self.ordinal = -1
        self.function = None
        self.current_cost = None
        self.events = []
        self.snapshots = []
        self.hit_counts = {hex(p): 0 for p in self.points}
        self.base = None
        self.child_pid = None
        self.terminal_returncode = None
        self.startup_breaks = 0

    def check(self, ok, message):
        if not ok:
            raise C.WinError(C.get_last_error(), message)

    def read(self, address, size):
        data = C.create_string_buffer(size)
        got = C.c_size_t()
        if not address or not self.k.ReadProcessMemory(self.process, address, data, size, C.byref(got)):
            return None
        return data.raw[:got.value] if got.value == size else None

    def u32(self, address):
        data = self.read(address, 4)
        return struct.unpack("<I", data)[0] if data is not None else None

    def context(self, tid):
        ctx = Context()
        ctx.ContextFlags = FULL_DEBUG
        self.check(self.k.Wow64GetThreadContext(self.threads[tid], C.byref(ctx)), "Wow64GetThreadContext")
        return ctx

    def arm(self, tid):
        ctx = self.context(tid)
        for n, address in enumerate(self.points):
            setattr(ctx, "Dr" + str(n), address)
        ctx.Dr6 = 0
        ctx.Dr7 = 0x455
        ctx.ContextFlags = 0x10010  # Only debug registers are written when arming.
        self.check(self.k.Wow64SetThreadContext(self.threads[tid], C.byref(ctx)), "arm debug registers")

    def describe_function(self, pointer):
        front = self.u32(pointer)
        return {"pointer": pointer, "front": front, "frontend_id": self.u32(front + 40) if front else None,
                "name": self.string(self.u32(front + 24)) if front else None,
                "context_prefix": (self.read(pointer, 64) or b"").hex(),
                "front_prefix": (self.read(front, 128) or b"").hex(),
                "possible_names": {}}

    def ranges(self):
        table = self.read(0x499A00, 4096)
        if table is None:
            raise RuntimeError("Cannot read range table")
        result, seen = [], set()
        for head in struct.unpack("<1024I", table):
            pointer = head
            while pointer:
                if pointer in seen or len(seen) > 100000:
                    raise RuntimeError("Invalid range bucket chain")
                seen.add(pointer)
                raw = self.read(pointer, 68)
                if raw is None:
                    raise RuntimeError("Cannot read live range")
                fields = struct.unpack("<17I", raw)
                symbol = fields[0]
                sym = self.read(symbol, 80)
                row = {"pointer": pointer, "number": fields[7], "priority": C.c_int32(fields[3]).value,
                       "benefit": C.c_int32(fields[15]).value, "definition_order_key": fields[16],
                       "references": fields[9], "flags": list(raw[4:8]), "raw": raw.hex(),
                       "symbol": symbol, "symbol_raw": sym.hex() if sym else None}
                if sym:
                    row.update(self.symbol_info(symbol))
                    kind = sym[4]
                    row["symbol_kind"] = kind
                    row["symbol_number"] = struct.unpack_from("<I", sym, 28)[0]
                    row["type"] = struct.unpack_from("<H", sym, 16)[0]
                    if kind != 3 and kind != 13:
                        base_symbol = struct.unpack_from("<I", sym, 8)[0]
                        front = self.u32(base_symbol) if base_symbol else None
                        row["frontend_id"] = self.u32(front + 40) if front else None
                        row["front_prefix"] = (self.read(front, 80) or b"").hex()

                    if kind == 13:
                        operand = struct.unpack_from("<I", sym, 40)[0]
                        row["constant_operand"] = (self.read(operand, 32) or b"").hex()
                assigned = fields[4]
                if assigned:
                    record = self.read(assigned, 32)
                    if record and record[4] == 1:
                        code = struct.unpack_from("<I", record, 28)[0]
                        row["assigned_register_code"] = code
                        row["assigned_register"] = {1:"EAX",2:"ECX",3:"EDX",4:"EBX",5:"ESP",6:"EBP",7:"ESI",8:"EDI"}.get(code)
                result.append(row)
                pointer = fields[11]
        return result


    def string(self, address):
        raw = self.read(address, 96)
        if raw is None:
            return None
        value = raw.split(b"\0", 1)[0]
        return value.decode("ascii") if value and all(32 <= x < 127 for x in value) else None

    def symbol_info(self, symbol):
        raw = self.read(symbol, 80)
        if raw is None:
            return {"symbol": symbol}
        kind = raw[4]
        row = {"symbol": symbol, "symbol_kind": kind}
        if kind == 3:
            row["temporary"] = struct.unpack_from("<I", raw, 28)[0]
        elif kind != 13:
            base = struct.unpack_from("<I", raw, 8)[0]
            front = self.u32(base) if base else None
            if front:
                row["frontend_id"] = self.u32(front + 40)
                row["name"] = self.string(self.u32(front + 24))
        return row

    def tuple_walk(self, function, mapping):
        descriptor = self.u32(function + 8)
        block = self.u32(descriptor)
        result, ordinal, blocks_seen = [], 0, set()
        while block:
            if block in blocks_seen:
                raise RuntimeError("Block cycle")
            blocks_seen.add(block)
            marker, t = self.u32(block + 28), self.u32(block + 32)
            tuples_seen = set()
            while t != marker:
                if not t or t in tuples_seen:
                    raise RuntimeError("Tuple cycle or missing sentinel")
                tuples_seen.add(t)
                raw = self.read(t, 40)
                if raw is None:
                    raise RuntimeError("Cannot read tuple")
                if raw[9] & 1:
                    ordinal += 1
                    row = {"ordinal": ordinal, "tuple": t, "block": block,
                           "opcode": struct.unpack_from("<I", raw, 4)[0], "kind": raw[8]}
                    for offset in (24, 28):
                        operand = self.u32(t + offset)
                        operands, seen = [], set()
                        while operand:
                            if operand in seen or len(seen) > 1000:
                                raise RuntimeError("Operand cycle")
                            seen.add(operand)
                            data = self.read(operand, 32)
                            if data is None:
                                raise RuntimeError("Cannot read operand")
                            item = {"kind": data[8], "flags": list(data[16:18])}
                            if data[8] in (1, 2):
                                symbol, bound = struct.unpack_from("<II", data, 20)
                                item.update(self.symbol_info(symbol))
                                index = struct.unpack_from("<I", data, 12)[0]
                                item.update(binding=bound, map_index=index)
                                range_pointer = self.u32(mapping + 4 * index) if index and bound == 0x496658 else bound
                                if range_pointer and range_pointer != 0x496658:
                                    item["range_number"] = self.u32(range_pointer + 28)
                            elif data[8] == 7:
                                item["immediate"] = struct.unpack_from("<I", data, 24)[0]
                            operands.append(item)
                            operand = struct.unpack_from("<I", data)[0]
                        row[hex(offset)] = operands
                    result.append(row)
                t = self.u32(t + 12)
            block = self.u32(block)
        return result

    def selected(self):
        return not self.function_filter or (self.function and self.function_filter in (self.function.get("name") or ""))

    def incoming_u32(self, address):
        value = self.u32(address)
        if value is None:
            raise RuntimeError("Cannot read incoming-frame DWORD at " + hex(address))
        return value

    def incoming_set(self, pointer):
        """Sparse-set container -> bounded raw nodes and decoded candidate indices."""
        node = self.incoming_u32(pointer)
        rows, indices, seen = [], [], set()
        while node:
            if node in seen or len(seen) >= INCOMING_LIMIT:
                raise RuntimeError("Incoming-frame sparse-set cycle or node limit")
            seen.add(node)
            raw = self.read(node, 12)
            if raw is None:
                raise RuntimeError("Cannot read incoming-frame sparse-set node")
            base, following, mask = struct.unpack("<III", raw)
            if base & 31 or base >= INCOMING_LIMIT:
                raise RuntimeError("Incoming-frame sparse-set index outside observation bound")
            rows.append({"pointer": node, "raw": raw.hex()})
            indices.extend(base + bit for bit in range(32) if mask & (1 << bit))
            node = following
        return {"pointer": pointer, "nodes": rows, "indices": sorted(indices)}

    def incoming_symbol(self, pointer):
        raw = self.read(pointer, 80)
        if raw is None:
            raise RuntimeError("Cannot read incoming-frame symbol")
        word = lambda offset: struct.unpack_from("<I", raw, offset)[0]
        row = {"symbol": pointer, "kind": raw[4], "flags_05_07": list(raw[5:8]),
               "size": word(0x20), "weight": word(0x34), "index": word(0x38), "raw": raw.hex()}
        root = word(8)
        row["root"] = root
        if root:
            root_raw = self.read(root, 16)
            row["root_prefix"] = root_raw.hex() if root_raw else None
        # Only these named kinds have the frontend geometry used by stack.c.
        front = word(0) if raw[4] in (4, 5) else 0
        if front:
            front_raw = self.read(front, 44)
            if front_raw is None:
                raise RuntimeError("Cannot read incoming-frame frontend symbol")
            fword = lambda offset: struct.unpack_from("<I", front_raw, offset)[0]
            row.update(front=front, frontend_id=fword(40), name=self.string(fword(24)), front_raw=front_raw.hex())
            if raw[4] == 5:
                row.update(incoming_displacement=C.c_int32(fword(12)).value,
                           incoming_capacity=(fword(16) + 3) & 0xFFFFFFFC)
        return row

    def incoming_slot(self, slot_index):
        count = self.incoming_u32(0x49B308)
        if not 0 <= slot_index < count <= INCOMING_LIMIT:
            raise RuntimeError("Incoming-frame slot outside observation bound")
        table = self.incoming_u32(0x49B314)
        raw = self.read(table + 20 * slot_index, 20)
        if raw is None:
            raise RuntimeError("Cannot read incoming-frame slot")
        members, conflicts, capacity, _, displacement = struct.unpack("<IIIII", raw)
        return {"slot_index": slot_index, "pointer": table + 20 * slot_index, "raw": raw.hex(),
                "capacity": capacity, "displacement": C.c_int32(displacement).value,
                "members": self.incoming_set(members), "conflicts": self.incoming_set(conflicts)}

    def incoming_hit(self, ctx, tid):
        if len(self.snapshots) >= INCOMING_SNAPSHOT_LIMIT:
            raise RuntimeError("Incoming-frame snapshot limit reached")
        if ctx.Eip == INCOMING_POINTS[0]:
            if self.incoming_pending is not None:
                raise RuntimeError("Incoming-frame pack entered with an unresolved attempt")
            self.ordinal += 1
            self.function = self.describe_function(ctx.Ecx)
            self.incoming_pack = None
            if not self.selected():
                return
            # 42BC8A pushes count; 42BC8B supplies ECX; EDX is the frame-mode argument.
            if self.incoming_u32(ctx.Esp) != 0x42BC92:
                raise RuntimeError("Unexpected incoming-frame pack caller")
            count = self.incoming_u32(0x49B2FC)
            if not 0 < count <= INCOMING_LIMIT or self.incoming_u32(ctx.Esp + 4) != count:
                raise RuntimeError("Incoming-frame candidate count/stack mismatch or limit")
            candidates, seen = [], set()
            pointer = self.incoming_u32(0x49B30C)
            while pointer:
                if pointer in seen or len(seen) >= count:
                    raise RuntimeError("Incoming-frame candidate cycle or count mismatch")
                seen.add(pointer)
                row = self.incoming_symbol(pointer)
                if row["index"] != len(candidates):
                    raise RuntimeError("Incoming-frame candidate index/order mismatch")
                candidates.append(row)
                pointer = self.incoming_u32(pointer + 0x2C)
            if len(candidates) != count:
                raise RuntimeError("Incomplete incoming-frame candidate list")
            incoming = [row for row in candidates if row["kind"] == 5]
            if len(incoming) != self.incoming_u32(0x49B308):
                raise RuntimeError("Incoming-frame parameter count mismatch")
            flags = self.incoming_u32(ctx.Ecx + 0x34)
            self.incoming_pack = {"tid": tid, "stack": ctx.Esp, "candidates": candidates, "incoming": incoming}
            self.snapshots.append({"phase": "incoming_pack_entry", "ordinal": self.ordinal, "function": self.function,
                                   "function_flags_34": flags, "reuse_disabled_mask": flags & 0x00300040,
                                   "frame_mode_argument": ctx.Edx, "candidate_count_argument": count,
                                   "candidates": candidates, "incoming_symbols_in_slot_order": [row["symbol"] for row in incoming]})
            return
        if not self.selected():
            return
        pack = self.incoming_pack
        if pack is None or pack["tid"] != tid or ctx.Esp != pack["stack"] - 0x24:
            raise RuntimeError("Incoming-frame attempt thread/stack does not match pack entry")
        identity = (ctx.Ebx, ctx.Ebp, ctx.Edi, ctx.Esi)
        if ctx.Esi != 20 * ctx.Edi:
            raise RuntimeError("Incoming-frame slot index/byte-offset mismatch")
        if ctx.Eip == INCOMING_POINTS[1]:
            if self.incoming_pending is not None or ctx.Eax != self.incoming_u32(0x49B314):
                raise RuntimeError("Incoming-frame attempt sequence/table mismatch")
            if not pack.get("initial_slots_recorded"):
                if len(self.snapshots) + 2 > INCOMING_SNAPSHOT_LIMIT:
                    raise RuntimeError("Incoming-frame snapshot limit reached")
                initial_slots = [self.incoming_slot(i) for i in range(len(pack["incoming"]))]
                for initial, owner in zip(initial_slots, pack["incoming"]):
                    if initial["members"]["indices"] != [owner["index"]]:
                        raise RuntimeError("Incoming-frame initial membership is not a lone parameter")
                    if (initial["capacity"] != owner["incoming_capacity"]
                            or initial["displacement"] != owner["incoming_displacement"]):
                        raise RuntimeError("Incoming-frame initial geometry differs from frontend geometry")
                self.snapshots.append({"phase": "incoming_slots_initialized", "ordinal": self.ordinal,
                                       "function": self.function, "slots": initial_slots})
                pack["initial_slots_recorded"] = True
            symbol = self.incoming_symbol(ctx.Ebx)
            if symbol["index"] != ctx.Ebp or not 0 <= ctx.Ebp < len(pack["candidates"]):
                raise RuntimeError("Incoming-frame local index mismatch")
            slot = self.incoming_slot(ctx.Edi)
            conflicts = self.incoming_set(self.incoming_u32(self.incoming_u32(0x49B2F4) + 4 * ctx.Ebp))
            failed = ("capacity" if C.c_int32(symbol["size"]).value > C.c_int32(slot["capacity"]).value else
                      "slot_conflicts_contains_local" if ctx.Ebp in slot["conflicts"]["indices"] else
                      "slot_members_intersect_local_conflicts" if set(slot["members"]["indices"]) & set(conflicts["indices"]) else None)
            row = {"phase": "incoming_attempt", "ordinal": self.ordinal, "function": self.function,
                   "symbol": symbol, "slot": slot, "local_conflicts": conflicts,
                   "incoming_owner": pack["incoming"][ctx.Edi], "decoded_first_failed_check": failed}
            self.incoming_pending = {"identity": identity, "snapshot": len(self.snapshots), "attempt": row}
            self.snapshots.append(row)
        else:
            pending = self.incoming_pending
            if pending is None or pending["identity"] != identity:
                raise RuntimeError("Incoming-frame outcome has no matching attempt")
            accepted = ctx.Eip == INCOMING_POINTS[3]
            attempt = pending["attempt"]
            if accepted != (attempt["decoded_first_failed_check"] is None):
                raise RuntimeError("Observed incoming-frame branch disagrees with decoded checks")
            row = {"phase": "incoming_accept" if accepted else "incoming_reject", "ordinal": self.ordinal,
                   "function": self.function, "attempt_snapshot": pending["snapshot"],
                   "observed_at": hex(ctx.Eip), "registers": {n: getattr(ctx, n) for n in ("Eax", "Ebx", "Ebp", "Edi", "Esi", "Esp", "EFlags")}}
            if accepted:
                slot = self.incoming_slot(ctx.Edi)
                expected_members = set(attempt["slot"]["members"]["indices"]) | {ctx.Ebp}
                expected_conflicts = set(attempt["slot"]["conflicts"]["indices"]) | set(attempt["local_conflicts"]["indices"])
                if set(slot["members"]["indices"]) != expected_members or set(slot["conflicts"]["indices"]) != expected_conflicts:
                    raise RuntimeError("Incoming-frame accepted membership/union did not match actual updates")
                row["slot_after_membership_updates"] = slot
            self.snapshots.append(row)
            self.incoming_pending = None

    def hit(self, ctx, tid):
        address = ctx.Eip
        if address not in self.points:
            raise RuntimeError("Unexpected hardware trap at " + hex(address))
        self.hit_counts[hex(address)] += 1
        if sum(self.hit_counts.values()) > 50000:
            raise RuntimeError("Trace hit limit reached")
        if self.incoming_walk:
            self.incoming_hit(ctx, tid)
        elif address == POINTS[0]:
            self.ordinal += 1
            self.function = self.describe_function(ctx.Ecx)
            self.events.append({"phase": "function", "ordinal": self.ordinal, "function": self.function, "tid": tid})
        elif self.frame_walk and address == 0x437808 and self.selected():
            raw = self.read(ctx.Ecx, 80)
            if raw is None:
                raise RuntimeError("Cannot read frame-placement symbol")
            self.snapshots.append({
                "phase": "frame_place_entry", "ordinal": self.ordinal, "function": self.function,
                "record": self.symbol_info(ctx.Ecx),
                "frame_size": struct.unpack_from("<I", raw, 0x20)[0],
                "frame_weight": struct.unpack_from("<I", raw, 0x34)[0],
                "frame_index": struct.unpack_from("<I", raw, 0x38)[0],
                "raw": raw.hex(),
            })
        elif address == POINTS[1]:
            self.current_cost = {"function_pointer": ctx.Ecx, "register_class": ctx.Edx,
                                 "subset": self.u32(ctx.Esp + 4), "return_address": self.u32(ctx.Esp)}
        elif address == 0x42A685 and self.selected():
            self.events.append({"phase": "binding_walk", "ordinal": self.ordinal, "function": self.function,
                                "tuples": self.tuple_walk(ctx.Ecx, ctx.Edx)})
        elif address == 0x42B1D7 and self.selected():
            self.snapshots.append({
                "phase": "before_assignment_finalization", "ordinal": self.ordinal,
                "function": self.function, "ranges": self.ranges(),
            })
        elif address in POINTS[2:] and self.selected():
            self.snapshots.append({"ordinal": self.ordinal, "function": self.function, "cost_entry": self.current_cost,
                                   "phase": "initial" if address == POINTS[2] else "retry",
                                   "ranges": self.ranges()})
        # Execution breakpoints fault before the instruction. RF suppresses a
        # repeat fault for that instruction and is cleared by the CPU afterward.
        ctx.Dr6 = 0
        ctx.EFlags |= 0x10000
        ctx.ContextFlags = 0x10011  # Control + debug; no integer, x87, or SSE write.
        self.check(self.k.Wow64SetThreadContext(self.threads[tid], C.byref(ctx)), "resume hardware breakpoint")

    def loop(self, popen, timeout):
        deadline = time.monotonic() + min(timeout or 120, 120)
        while True:
            if time.monotonic() > deadline:
                raise subprocess.TimeoutExpired(popen.args, timeout)
            event = DebugEvent()
            if not self.k.WaitForDebugEvent(C.byref(event), 100):
                error = C.get_last_error()
                if error not in (0, 121):
                    raise C.WinError(error)
                if time.monotonic() > deadline:
                    raise subprocess.TimeoutExpired(popen.args, timeout)
                continue
            status, exiting = CONTINUE, False
            try:
                if event.pid != popen.pid:
                    raise RuntimeError("Unexpected debuggee process")
                if event.code == 3:
                    p = event.u.process
                    self.base, self.process = p.base, p.process
                    self.threads[event.tid] = p.thread
                    if p.file:
                        self.k.CloseHandle(p.file)
                    if self.base != 0x400000:
                        raise RuntimeError("Pinned C2 loaded at an unexpected base")
                elif event.code == 2:
                    self.threads[event.tid] = event.u.thread.thread
                elif event.code == 6 and event.u.dll.file:
                    self.k.CloseHandle(event.u.dll.file)
                elif event.code == 4:
                    self.threads.pop(event.tid, None)
                elif event.code == 5:
                    self.events.append({"phase": "exit", "code": int(event.u.exit_code)})
                    exiting = True
                elif event.code == 1:
                    exception = event.u.exception
                    code = exception.record.code
                    if code in BREAKPOINT:
                        self.startup_breaks += 1
                        if self.ordinal >= 0 or self.startup_breaks > 2:
                            raise RuntimeError("Unexpected non-loader breakpoint")
                        self.events.append({"phase": "loader_breakpoint", "address": exception.record.address})
                        self.arm(event.tid)
                    elif code in SINGLE_STEP:
                        ctx = self.context(event.tid)
                        if ctx.Dr6 & 15:
                            self.hit(ctx, event.tid)
                        else:
                            status = NOT_HANDLED
                    else:
                        self.events.append({"phase": "exception", "code": hex(code),
                                            "address": exception.record.address, "first_chance": exception.first_chance})
                        status = NOT_HANDLED
            except BaseException:
                popen.kill()
                self.k.ContinueDebugEvent(event.pid, event.tid, status)
                # Detach only the compiler child after failure, then let Popen reap it.
                self.k.DebugActiveProcessStop.argtypes = [W.DWORD]
                self.k.DebugActiveProcessStop(popen.pid)
                raise
            self.check(self.k.ContinueDebugEvent(event.pid, event.tid, status), "ContinueDebugEvent")
            if exiting:
                return


def trace(ildir, output, timeout=120, tuple_walk=False, function_filter=None, frame_walk=False, assignment_walk=False,
          incoming_walk=False, control=None):
    backend = tool_path("c2")
    if hashlib.sha256(backend.read_bytes()).hexdigest() != PIN:
        raise RuntimeError("C2 hash mismatch")
    ildir, output = pathlib.Path(ildir).resolve(), pathlib.Path(output).resolve()
    expected = None
    if incoming_walk:
        if not control or not function_filter:
            raise ValueError("Incoming-frame mode requires --control and --function")
        control = pathlib.Path(control).resolve()
        expected = object_shape(control)
        if not expected:
            raise ValueError("Empty incoming-frame untraced control")
        control_digest = hashlib.sha256(control.read_bytes()).hexdigest()
    if not output.is_relative_to((ROOT / "local" / "scratch").resolve()):
        raise ValueError("Trace outputs must be under workspace local/scratch/")
    if output.exists() and any(output.iterdir()):
        raise FileExistsError("Choose a fresh trace output directory")
    output.mkdir(parents=True, exist_ok=True)
    flags = flags_of(ildir)
    prefix = re.search(r"-il (\S+)", flags).group(1)
    stem = pathlib.PureWindowsPath(prefix).name
    for path in ildir.iterdir():
        if path.is_file() and path.name.startswith(stem):
            (output / path.name).write_bytes(path.read_bytes())
    flags = flags.replace(prefix, str(output / stem))
    flags = re.sub(r"-Fo\S+", lambda m: "-Fo" + str(output / "traced.obj"), flags)
    flags = re.sub(r"-Fa \S+", lambda m: "-Fa " + str(output / "traced.asm"), flags)
    env = dict(os.environ)
    if incoming_walk:
        temporary = output / "tmp"
        temporary.mkdir()
        env.update(TEMP=str(temporary), TMP=str(temporary))
        flags = re.sub(r"-Fd\s*\S+", lambda m: "-Fd" + str(output / "traced.pdb"), flags)
    env["MSC_CMD_FLAGS"] = flags
    collector_args = dict(frame_walk=frame_walk, assignment_walk=assignment_walk)
    if incoming_walk:
        collector_args["incoming_walk"] = True
    collector = AllocationTrace(tuple_walk, function_filter, **collector_args)
    original = subprocess.Popen

    class DebugPopen(original):
        def communicate(self, input=None, timeout=None):
            if input is not None:
                raise RuntimeError("Unexpected compiler stdin")
            collector.child_pid = self.pid
            if not getattr(self, "_debug_done", False):
                try:
                    collector.loop(self, timeout)
                except BaseException:
                    self._debug_done = True
                    self.kill()
                    collector.k.DebugActiveProcessStop(self.pid)
                    collector.terminal_returncode = self.wait(timeout=10)
                    raise
                self._debug_done = True
            result = super().communicate(input=None, timeout=10)
            collector.terminal_returncode = self.returncode
            return result

    mode_name = ("incoming_frames" if incoming_walk else "frames" if frame_walk else "tuples" if tuple_walk else
                 "assignments" if assignment_walk else "allocation")
    receipt = {"backend_sha256": PIN, "mode": mode_name,
               "breakpoints": [hex(x) for x in collector.points],
               "instruction_patches": 0, "context_size": C.sizeof(Context), "debug_event_size": C.sizeof(DebugEvent),
               "scope": "compiler diagnostic only; validate untraced/traced outputs before interpretation"}
    if incoming_walk:
        receipt.update(control=str(control), control_sha256=control_digest, script_sha256=hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),
                       limits={"candidates": INCOMING_LIMIT, "sparse_nodes_per_set": INCOMING_LIMIT,
                               "snapshots": INCOMING_SNAPSHOT_LIMIT, "hardware_hits": 50000},
                       temporary_directory=str(temporary), replay_flags=flags,
                       scope="Observed incoming scan/reject/committed membership; decoded checks are separate from observed branches. "
                             "Pack-entry ordinals cover only functions reaching the packer. Later reuse rollback/final offsets are not observed.")
    try:
        with (output / "stdout.txt").open("w") as stdout, (output / "stderr.txt").open("w") as stderr:
            with patch("subprocess.Popen", DebugPopen):
                result = run_tool("c2", [], ambient=env, cwd=str(output), stdout=stdout, stderr=stderr,
                                  creationflags=0x2 | subprocess.CREATE_NO_WINDOW, timeout=timeout)
        receipt.update(exit_code=result.returncode)
        if result.returncode:
            raise RuntimeError("Traced C2 failed: " + str(result.returncode))
        if not collector.snapshots:
            raise RuntimeError("No allocator snapshots captured")
        if incoming_walk:
            if collector.incoming_pending is not None:
                raise RuntimeError("Compiler exited with an unresolved incoming-frame attempt")
            if hashlib.sha256(control.read_bytes()).hexdigest() != control_digest or object_shape(output / "traced.obj") != expected:
                raise RuntimeError("Traced nondebug sections/full relocation tuples differ from the untraced control")
            receipt.update(nondebug_sections_and_relocations_equal=True,
                           traced_sha256=hashlib.sha256((output / "traced.obj").read_bytes()).hexdigest(),
                           observed_accepts=sum(row["phase"] == "incoming_accept" for row in collector.snapshots),
                           observed_rejects=sum(row["phase"] == "incoming_reject" for row in collector.snapshots))
    except BaseException as exc:
        receipt["error"] = type(exc).__name__ + ": " + str(exc)
        raise
    finally:
        receipt["child_pid"] = collector.child_pid
        receipt["terminal_returncode"] = collector.terminal_returncode
        receipt["stdout"] = (output / "stdout.txt").read_text(errors="replace") if (output / "stdout.txt").exists() else ""
        receipt["stderr"] = (output / "stderr.txt").read_text(errors="replace") if (output / "stderr.txt").exists() else ""
        receipt.update(hit_counts=collector.hit_counts, events=collector.events, snapshots=collector.snapshots)
        (output / "trace.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    return receipt



def object_shape(path):
    """Strict non-debug section/relocation control; ignores only COFF time/debug."""
    data = pathlib.Path(path).read_bytes()
    machine, count, _, symbols_at, symbol_count, optional, _ = struct.unpack_from("<HHIIIHH", data)
    if machine != 0x14C or optional:
        raise ValueError("Expected i386 COFF")
    strings_at = symbols_at + 18 * symbol_count
    strings_size = struct.unpack_from("<I", data, strings_at)[0]
    strings = data[strings_at:strings_at + strings_size]
    def string_at(offset):
        return strings[offset:strings.index(b"\0", offset)].decode("latin1")
    def name(raw):
        return string_at(struct.unpack_from("<I", raw, 4)[0]) if raw[:4] == b"\0" * 4 else raw.split(b"\0", 1)[0].decode("latin1")
    symbols, i = {}, 0
    while i < symbol_count:
        at = symbols_at + i * 18
        raw = data[at:at + 18]
        value, section, kind, storage, aux = struct.unpack_from("<IhHBB", raw, 8)
        symbols[i] = (name(raw[:8]), value, section, kind, storage)
        i += 1 + aux
    result = []
    for i in range(count):
        at = 20 + i * 40
        raw_name = data[at:at + 8].split(b"\0", 1)[0]
        section_name = string_at(int(raw_name[1:])) if raw_name.startswith(b"/") else raw_name.decode("latin1")
        if section_name.startswith(".debug"):
            continue
        size, raw_at, reloc_at = struct.unpack_from("<III", data, at + 16)
        reloc_count = struct.unpack_from("<H", data, at + 32)[0]
        flags = struct.unpack_from("<I", data, at + 36)[0]
        relocations = []
        for j in range(reloc_count):
            offset, index, kind = struct.unpack_from("<IIH", data, reloc_at + 10 * j)
            relocations.append((offset, symbols[index], kind))
        result.append((section_name, size, flags, data[raw_at:raw_at + size].hex() if raw_at else None, relocations))
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=pathlib.Path)
    parser.add_argument("output", type=pathlib.Path)
    parser.add_argument("--function", help="Substring of compiler linkage name")
    parser.add_argument("--control", type=pathlib.Path, help="Same-input untraced object; required for --incoming-frames")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--tuples", action="store_true", help="Capture binding walk instead of retry-return breakpoint")
    mode.add_argument("--frames", action="store_true", help="Capture lowered local records at frame-placement entry")
    mode.add_argument("--incoming-frames", action="store_true", help="Bounded incoming-home scan/reject/accept observations; requires --control and --function")
    mode.add_argument("--assignments", action="store_true", help="Capture costs and surviving ranges before final tuple cleanup")
    args = parser.parse_args()
    result = trace(args.capture, args.output, tuple_walk=args.tuples, function_filter=args.function,
                   frame_walk=args.frames, assignment_walk=args.assignments, incoming_walk=args.incoming_frames, control=args.control)
    print(json.dumps({"exit": result["exit_code"], "hits": result["hit_counts"],
                      "snapshots": len(result["snapshots"])}, indent=2))
