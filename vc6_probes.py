"""Ordinary private probe profiles for CodeView frame attribution."""
from pathlib import Path

from vc6_capture import configure_probe, invoke
from vc6_codeview import debug_sections, type_records, load, locate
from vc6_frame_model import observed_slots, direct_ranges
from vc6_inline import compile_unit
from vc6_lab import check, child, control, sha
from vc6_sites import decode, coff_body
from vc6_flow import summarize


def inline_types(data):
    section, = [blob for name, blob, refs in debug_sections(data) if name == b'.debug$T' and not refs]
    check(section[:4] == b'\x02\0\0\0', 'Unsupported embedded type records')
    return type_records(section, 4)


def compare_code(ordinary, parallel):
    def signature(values):
        proc, code, refs = values
        fields = [(k, v['kind'], v['name'], v['addend'], v['binding']) for k, v in sorted(refs.items())]
        return proc['name'], proc['target']['extent'], proc['target']['storage'], code, fields
    check(signature(ordinary) == signature(parallel), 'Sidecar code or binding drift')


def strict(data, evidence):
    proc, code, _ = evidence
    bound = proc['target']
    actual, refs, info = coff_body(data, proc['name'], bound['extent'], bound['offset'], bindings=True)
    check(actual == code and info['auxiliary_size'] == len(code), 'Stale procedure slice')
    return dict(proc, target=dict(bound, storage=info['storage'])), code, refs


def embedded(path, digest, name):
    check(sha(path) == digest, 'Stale sidecar')
    data = path.read_bytes()
    types = inline_types(data)
    result = strict(data, locate(data, name, types))
    check(sha(path) == digest, 'Sidecar changed')
    return result, types


def disasm(code, refs):
    import capstone as cs
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_32)
    rows = [dict(base_offset=i.address, base_length=i.size, base=i.mnemonic+' '+i.op_str) for i in md.disasm(code, 0)]
    ins, issues = decode(code, 0, refs, rows, 'base')
    check(not issues, 'Unsupported probe decode '+str(issues[:2]))
    return ins


def parallel_probe(unit, baseline, name, directory):
    import vc6_build as build
    def alternate(flags):
        check(flags.count('/Zi') == 1, 'Expected one /Zi flag')
        return ['/Z7' if x == '/Zi' else x for x in flags]
    step = dict(unit.step, args=alternate(unit.step['args']))
    args = alternate(unit.args)
    def inputs():
        return {p: sha(Path(p)) for p in build.compile_inputs(unit.game, unit.directory, unit.root, step, temp=unit.temp)}
    check(inputs() == unit.inputs, 'Sidecar dependency mismatch')
    traces = []
    for label in ('first', 'repeat'):
        folder = child(directory, label)
        folder.mkdir(parents=True)
        unit.reset_outputs()
        compile_unit(unit.game, unit.directory, unit.env, args, folder/'compile.log')
        obj = folder/'unit.obj'
        unit.target.replace(obj)
        traces.append(dict(command=args, object=sha(obj), log=sha(folder/'compile.log')))
    first = directory/'first/unit.obj'
    check(inputs() == unit.inputs and control(first) == control(directory/'repeat/unit.obj'), 'Sidecar controls differ')
    parallel, types = embedded(first, traces[0]['object'], name)
    second, repeat_types = embedded(directory/'repeat/unit.obj', traces[1]['object'], name)
    check(parallel == second and types == repeat_types, 'Sidecar debug mismatch')
    compare_code(baseline, parallel)
    def variables(proc):
        return [(s['name'], s.get('displacement'), s.get('register'), s['type']['width']) for s in proc['variables']]
    return dict(records=traces, procedure=parallel[0], same_locations=variables(baseline[0]) == variables(parallel[0]))


def examine(unit, options):
    data = options.probe.read_bytes()
    check(0 < len(data) <= 65536, 'Expected a standalone source up to 64 KiB')
    root = unit.root
    child(root, 'probe.cpp').write_bytes(data)
    configure_probe(unit)
    runs = {label: invoke(unit, child(root, label)) for label in ('ordinary', 'repeat')}
    folder = root/'ordinary'
    check(control(folder/'unit.obj') == control(root/'repeat/unit.obj'), 'Ordinary probe controls differ')
    ordinary = load(folder/'unit.obj', folder/'compiler.pdb', runs['ordinary'], options.function)
    second = load(root/'repeat/unit.obj', root/'repeat/compiler.pdb', runs['repeat'], options.function)
    check(ordinary == second, 'Repeat debug evidence differs')
    proc, code, refs = ordinary
    ins = disasm(code, refs)
    state = summarize(ins)
    info = observed_slots(proc, code, state['stack'])
    info.update(ranges=direct_ranges(ins, state), unresolved=state['unresolved'], open_ends=state['open_ends'])
    result = dict(procedure=proc, rebuilt=info, runs=runs, unit=unit.metadata())
    if options.z7:
        primary = strict((folder/'unit.obj').read_bytes(), ordinary)
        result.update(parallel=parallel_probe(unit, primary, options.function, child(root, 'z7')))
    unit.verify()
    check(options.probe.read_bytes() == data, 'Probe changed')
    return result
