"""Observe generated-ID and COFF-section allocation history in pinned VC5 C2.

Hardware execution breakpoints only. Requires captured IL, a fresh output directory,
and an untraced control from those exact inputs. Does not patch instructions/data.
"""
import argparse
import collections
import hashlib
import json
import pathlib
from unittest.mock import patch
import tracealloc

ALLOCATE = 0x429C38
PASS05 = 0x40F391
PASS08 = 0x40C726
COFF_CLONE = 0x43F60E
COFF_ALLOCATOR_RETURN = 0x43F61B
GENERATED_NEXT = 0x499784
INPUT_NEXT = 0x499780
LIMIT = 50000


class GeneratedIDTrace(tracealloc.AllocationTrace):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.points = (ALLOCATE, PASS05, PASS08, COFF_CLONE)
        self.hit_counts = {hex(point): 0 for point in self.points}
        self.last_id = None
        self.pending_section = None
        self.seed = None

    def required(self, address):
        value = self.u32(address)
        if value is None:
            raise RuntimeError('Unreadable generated-ID trace value at ' + hex(address))
        return value

    def hit(self, ctx, tid):
        address = ctx.Eip
        if address not in self.points:
            raise RuntimeError('Unexpected generated-ID breakpoint')
        self.hit_counts[hex(address)] += 1
        if sum(self.hit_counts.values()) > LIMIT:
            raise RuntimeError('Generated-ID trace budget exceeded')
        generated = self.required(GENERATED_NEXT)
        seed = self.required(INPUT_NEXT)
        if not generated or not seed:
            raise RuntimeError('Zero generated-ID counter or input seed')
        if self.seed is None:
            self.seed = seed
        elif self.seed != seed:
            raise RuntimeError('Input seed changed during allocation history')
        if address == COFF_CLONE:
            if self.pending_section is not None:
                raise RuntimeError('Nested COFF clone before allocator')
            template = self.read(ctx.Edx, 84)
            parent = self.read(ctx.Ecx, 84)
            if not template or not parent:
                raise RuntimeError('Unreadable COFF clone identities')
            self.pending_section = dict(
                clone_return=hex(self.required(ctx.Esp)),
                template_name=self.string(self.required(ctx.Edx + 24)),
                template_kind=template[68], template_class=template[67],
                parent_id=self.required(ctx.Ecx + 40))
        elif address == ALLOCATE:
            caller = self.required(ctx.Esp)
            if not 0x400000 <= caller < 0x48D000:
                raise RuntimeError('Unexpected generated-ID caller')
            if self.last_id is None:
                if generated != seed:
                    raise RuntimeError('First allocation does not start at input seed')
            elif generated != self.last_id + 1:
                raise RuntimeError('Generated-ID reset or unobserved increment')
            if (caller == COFF_ALLOCATOR_RETURN) != (self.pending_section is not None):
                raise RuntimeError('COFF clone/allocator pairing mismatch')
            self.last_id = generated
            self.snapshots.append(dict(phase='allocate', generated_id=generated,
                                       return_address=hex(caller), ordinal_interval=self.ordinal,
                                       coff_section=self.pending_section))
            self.pending_section = None
        else:
            if self.pending_section is not None:
                raise RuntimeError('Unresolved COFF clone at function boundary')
            self.function = self.describe_function(ctx.Ecx)
            if address == PASS05:
                self.ordinal += 1
            self.snapshots.append(dict(phase='pass05' if address == PASS05 else 'pass08',
                                       ordinal=self.ordinal, function=self.function,
                                       input_next=seed, generated_next=generated))
        ctx.Dr6 = 0
        ctx.EFlags |= 0x10000
        ctx.ContextFlags = 0x10011
        self.check(self.k.Wow64SetThreadContext(self.threads[tid], tracealloc.C.byref(ctx)),
                   'Resume generated-ID history')


def observe(capture, output, control, function):
    capture, output, control = map(pathlib.Path, (capture, output, control))
    digest = hashlib.sha256(control.read_bytes()).hexdigest()
    expected = tracealloc.object_shape(control)
    if not expected:
        raise ValueError('Missing same-input ordinary object')
    with patch.object(tracealloc, 'AllocationTrace', GeneratedIDTrace):
        result = tracealloc.trace(capture, output, timeout=120)
    if result['exit_code'] != 0 or result['terminal_returncode'] != 0:
        raise RuntimeError('Compiler did not finish successfully')
    if hashlib.sha256(control.read_bytes()).hexdigest() != digest:
        raise RuntimeError('Ordinary control changed')
    if tracealloc.object_shape(output / 'traced.obj') != expected:
        raise RuntimeError('Traced code/data or full relocation tuples changed')
    callers, sections, clone_callers = collections.Counter(), collections.Counter(), collections.Counter()
    selected, count = [], 0
    for snapshot in result['snapshots']:
        if snapshot['phase'] == 'allocate':
            callers[snapshot['return_address']] += 1
            count += 1
            section = snapshot['coff_section']
            if section:
                sections[str(section['template_kind']) + ':' + str(section['template_name'])] += 1
                clone_callers[section['clone_return']] += 1
        elif function in (snapshot['function']['name'] or ''):
            selected.append(dict(phase=snapshot['phase'], function=snapshot['function']['name'],
                                 input_next=snapshot['input_next'], generated_next=snapshot['generated_next'],
                                 allocations_seen=count, caller_counts=dict(callers),
                                 section_counts=dict(sections), clone_caller_counts=dict(clone_callers)))
    if len(selected) != 2 or {row['phase'] for row in selected} != {'pass05', 'pass08'}:
        raise RuntimeError('Missing or ambiguous selected function boundaries')
    receipt = dict(backend_sha256=result['backend_sha256'],
                   script_sha256=hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),
                   debugger_script_sha256=hashlib.sha256(pathlib.Path(tracealloc.__file__).read_bytes()).hexdigest(),
                   control_sha256=digest, controlled_output_equal=True, instruction_patches=0, data_patches=0,
                   exit_code=0, terminal_returncode=0, selected=selected, allocation_calls=count,
                   all_caller_counts=dict(callers), all_section_counts=dict(sections),
                   all_clone_caller_counts=dict(clone_callers),
                   scope='Allocator entries and COFF clone arguments, paired at the next allocation; no counter resets or gaps. '
                         'Nearest pass05 interval does not establish parser ownership. No cross-mode IR equivalence is assumed.')
    (output / 'generated-id-control.json').write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf-8')
    return receipt


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('capture', type=pathlib.Path)
    parser.add_argument('output', type=pathlib.Path)
    parser.add_argument('--control', type=pathlib.Path, required=True)
    parser.add_argument('--function', required=True)
    args = parser.parse_args()
    receipt = observe(args.capture, args.output, args.control, args.function)
    print(json.dumps(receipt, indent=2))
