"""Capture the native VC6 front-end streams and verify repeatable, unchanged back-end replay."""
import argparse
import json
import os
import struct
from pathlib import Path
import re
import subprocess
import time

from vc6_lab import Unit, check, child, control, publish, sha, worker
import ws_toolchain


STREAMS = ('in', 'gl', 'ex', 'sy', 'db')
PROBE = 'inline int bump(int n) { return n + 13; }\nint check(int x) { return bump(x); }\n'


def validate_capture_error(code, output, temp):
    # C1XX wrote our streams, but C2 still opens the driver's own missing seed.
    seed = re.escape(str(temp)) + r"\\a[0-9]+in'"
    check(code == 2 and output.count('C1083') == 1 and re.search(seed, output, re.I)
          and output.lower().count('error ') == 1, f'Unexpected capture result ({code}): {output[-600:]}')


def pdb_identity(data):
    """Read stream 1 from the active MSF 2.00 directory. Old directory pages can contain stale signatures."""
    check(data.startswith(b'Microsoft C/C++ program database 2.00\r\n\x1aJG\0\0'), 'Unsupported PDB')
    size, _, pages, length = struct.unpack_from('<IHHI', data, 44)
    check(size in (1024, 2048, 4096) and size * pages == len(data), 'Invalid PDB geometry')

    def page(number):
        check(0 < number < pages, 'Invalid PDB page')
        return data[number * size:(number + 1) * size]

    check(20 <= length <= len(data) and 60 + 2 * ((length + size - 1) // size) <= size, 'Invalid PDB directory length')
    directory = b''.join(page(struct.unpack_from('<H', data, 60 + 2 * i)[0]) for i in range((length + size - 1) // size))[:length]
    count, old = struct.unpack_from('<Ii', directory)
    info = struct.unpack_from('<i', directory, 12)[0]
    offset = 4 + 8 * count + 2 * ((max(0, old) + size - 1) // size)
    check(count >= 2 and info >= 12 and offset + 2 <= length, 'Missing PDB stream 1')
    return page(struct.unpack_from('<H', directory, offset)[0])[4:12]


def obj_identity(data):
    """Locate the LF_TYPESERVER record in this compiler's .debug$T rather than searching arbitrary bytes."""
    count = struct.unpack_from('<H', data, 2)[0]
    for i in range(count):
        name, size, pos = struct.unpack_from('<8s8xII', data, 20 + 40 * i)
        if name == b'.debug$T':
            section = data[pos:pos + size]
            check(section[:4] == b'\x02\0\0\0' and section[6:8] == b'\x16\0', 'Unknown CodeView record')
            check(len(section) == size and size >= 17 and 17 + section[16] <= size, 'Truncated type-server record')
            return section[8:16]
    raise ValueError('Missing .debug$T')


def inventory(folder):
    files = {s: child(folder, s) for s in STREAMS}
    for path in files.values():
        check(path.is_file() and path.stat().st_size, 'Missing or empty stream ' + path.name)
    ex = files['ex'].read_bytes()
    check(ex.startswith(b'\x5b\x80\xf4\x03') and ex.endswith(b'\x4d'), 'Unexpected EX framing')
    check(files['gl'].read_bytes().startswith(bytes.fromhex('11860396ba3001')), 'Unexpected GL version')
    db = files['db'].read_bytes()
    check(db[12:14] == b'\x16\x00' and db[18:22] == b'\x01\0\0\0' and b'compiler.pdb' in db.lower(), 'Unknown DB format')
    pdb = child(folder, 'compiler.pdb')
    check(db[14:22] == pdb_identity(pdb.read_bytes()), 'Type-server signature does not match the capture PDB')
    return {name: sha(path) for name, path in dict(files, pdb=pdb).items()}


def same_capture(first, second):
    a, b = inventory(first), inventory(second)
    for name in STREAMS:
        if name != 'db':
            check(a[name] == b[name], 'Captures differ in ' + name)
    x, y = (child(folder, 'db').read_bytes() for folder in (first, second))
    check(x[:14] + x[18:] == y[:14] + y[18:], 'Unexpected change beyond the DB signature')


def invoke(unit, directory, *, capture=False, source=None, hashes=None):
    """Use a fresh, equal-length temporary prefix. Leave the saved streams intact."""
    check(not (capture and source), 'Capture and replay must be separate invocations')
    directory.mkdir(exist_ok=True)
    unit.reset_outputs()
    args = list(unit.args)
    paths = {}
    if source or capture:
        # TEMP is already private to this worker. Ignore stale partial streams after interruption.
        prefix = next((unit.temp / f'z{i:05d}' for i in range(1000) if not any(unit.temp.glob(f'z{i:05d}*'))), None)
        check(prefix is not None, f'No free prefix in {unit.temp}. Inspect stale temporary streams or use another worker.')
        paths = {s: Path(str(prefix) + s) for s in STREAMS}
        if source:
            check(inventory(source) == hashes, 'Saved capture changed before replay')
            for name, path in paths.items():
                with path.open('xb') as f:
                    f.write(child(source, name).read_bytes())
                check(sha(path) == hashes[name], 'Changed replay copy of ' + name)
        args.insert(-1, ('/d1il' if capture else '/d2il') + str(prefix))
    started = time.monotonic()
    proc = ws_toolchain.run(unit.game, 'cl', args, cwd=unit.directory, ambient=unit.env, capture_output=True, timeout=120)
    output = (proc.stdout + proc.stderr).decode('mbcs', 'replace')
    record = dict(command=proc.args, exit=proc.returncode, log=output, seconds=round(time.monotonic() - started, 3))
    publish(directory / 'invocation.json', record)
    if capture:
        validate_capture_error(proc.returncode, output, unit.temp)
        check(not unit.target.exists(), 'Capture unexpectedly produced an object')
    else:
        check(proc.returncode == 0 and unit.target.is_file(), f'CL failed: {output[-600:]}')
    unit.pdb.replace(directory / 'compiler.pdb')
    for name, path in paths.items():
        if capture:
            path.replace(directory / name)
        else:
            path.unlink(missing_ok=True)
    if capture:
        record['streams'] = inventory(directory)
    else:
        unit.target.replace(directory / 'unit.obj')
        record['object'] = sha(directory / 'unit.obj')
        record['pdb'] = sha(directory / 'compiler.pdb')  # PDB generated by this invocation
        if source:
            record['type_server'] = dict(capture=source.name, path=str(source / 'compiler.pdb'), sha256=hashes['pdb'])
    return record


def validate_invocation(entry, unit, mode):
    """Match the recorded invocation to the reconstructed profile, including the redirect's direction."""
    cmd = entry['command']
    check(isinstance(cmd, list) and cmd, 'Missing CL invocation')
    check(Path(cmd[0]) == Path(unit.profile['sdk']) / 'VC98/Bin/CL.EXE', 'Wrong compiler in receipt')
    args = cmd[1:]
    if mode:
        check(len(args) == len(unit.args) + 1, 'Wrong CL argument count')
        redirect = args.pop(-2)
        prefix = Path(redirect[5:])
        check(redirect.startswith(mode) and prefix.parent == unit.temp and re.fullmatch(r'z[0-9]{5}', prefix.name),
              'Wrong IL prefix or direction')
    check(args == unit.args, 'Wrong CL arguments')
    if mode == '/d1il':
        validate_capture_error(entry['exit'], entry['log'], unit.temp)
    else:
        check(entry['exit'] == 0, 'Unsuccessful compile in receipt')


def validate_record(unit, record, probe):
    """Match the receipt to this current module before consuming any saved stream."""
    check(record['schema'] == 'vc6-capture.v2' and record['probe'] == probe, 'Wrong capture profile')
    for key, value in unit.metadata().items():
        check(record[key] == value, 'Stale capture: ' + key)
    runs = record['runs']
    for name in ('capture', 'repeat'):
        validate_invocation(runs[name], unit, '/d1il')
    base = child(unit.root, 'before/unit.obj')
    expected = control(base)
    check(expected[0] == record['normalized_sha256'], 'Wrong control digest')
    for name in ('capture', 'repeat'):
        check(inventory(child(unit.root, name)) == runs[name]['streams'], 'Changed streams: ' + name)
    same_capture(unit.root / 'capture', unit.root / 'repeat')
    pairs = {'first-feed': 'capture', 'second-feed': 'repeat'}
    if probe:
        pairs['challenge'] = 'capture'
    for name in ['before', 'after', *pairs, 'changed' if probe else 'nmake']:
        entry = runs[name]
        if name != 'nmake':
            validate_invocation(entry, unit, '/d2il' if name in pairs else None)
        obj = child(unit.root, name + '/unit.obj')
        pdb = child(unit.root, name + '/compiler.pdb')
        check(sha(obj) == entry['object'] and sha(pdb) == entry['pdb'], 'Replaced artifact: ' + name)
        matched = control(obj) == expected
        check(matched == (name != 'changed'), 'Control mismatch: ' + name)
        owner = pairs.get(name, name)
        origin = child(unit.root, owner + '/compiler.pdb')
        check(obj_identity(obj.read_bytes()) == pdb_identity(origin.read_bytes()), 'Wrong type server: ' + name)
        if name in pairs:
            check(entry['type_server'] == dict(capture=owner, path=str(origin), sha256=sha(origin)), 'Wrong capture association')
    unit.verify()


def configure_probe(unit):
    path = child(unit.root, 'probe.cpp')
    unit.step = dict(unit.step, argument=Path(path.name), source=str(path))
    unit.args[-1] = path.name
    unit.inputs = unit.current_inputs()
    return path


def experiment(unit, probe=False):
    runs = {}
    if probe:
        # A controlled change distinguishes an actual feed from an ignored /d2il switch.
        path = child(unit.root, 'probe.cpp')
        path.unlink(missing_ok=True)
        path.write_text(PROBE, encoding='ascii')
        configure_probe(unit)
    else:
        runs['nmake'] = unit.ordinary(child(unit.root, 'nmake'))

    def trial(name, **kwargs):
        folder = child(unit.root, name)
        runs[name] = invoke(unit, folder, **kwargs)
        return folder

    def compare(name, expected, **kwargs):
        folder = trial(name, **kwargs)
        check(control(folder / 'unit.obj') == expected, f'{name} differs from the ordinary build')

    base = trial('before')
    expected = control(base / 'unit.obj')
    first = trial('capture', capture=True)
    second = trial('repeat', capture=True)
    same_capture(first, second)
    for name, key in [('first-feed', 'capture'), ('second-feed', 'repeat')]:
        compare(name, expected, source=unit.root / key, hashes=runs[key]['streams'])
    if probe:
        try:
            path.write_text(PROBE.replace('+ 13', '+ 14'), encoding='ascii')
            different = trial('changed')
            check(control(different / 'unit.obj') != expected, 'Probe source change did not affect the control')
            compare('challenge', expected, source=first, hashes=runs['capture']['streams'])
        finally:
            path.write_text(PROBE, encoding='ascii')
    compare('after', expected)
    return dict(schema='vc6-capture.v2', probe=probe, runs=runs, normalized_sha256=expected[0], **unit.metadata())


def main(argv):
    parser = argparse.ArgumentParser(prog='ws capture')
    parser.add_argument('game')
    parser.add_argument('module', help='C++ module supplying source and flags')
    parser.add_argument('--verify-only', action='store_true', help='recheck the saved worker against current inputs without replay')
    parser.add_argument('--probe', action='store_true', help='test a synthetic input using the selected module profile')
    parser.add_argument('--source', type=Path)
    parser.add_argument('--worker', required=True)
    options = parser.parse_args(argv)
    if os.name != 'nt':
        parser.error('Native VC6 capture requires Windows')
    try:
        with worker(options, 'probe' if options.probe else 'capture') as root:
            path = child(root, 'verified.json')
            if not options.verify_only:
                path.unlink(missing_ok=True)
            unit = Unit(options.game, options.module, options.source, root)
            if options.verify_only:
                if options.probe:
                    configure_probe(unit)
                record = json.loads(path.read_bytes())
            else:
                record = experiment(unit, options.probe)
            validate_record(unit, record, options.probe)
            if not options.verify_only:
                publish(path, record)
            action = 'Rechecked saved capture' if options.verify_only else 'Replayed two captures against ordinary controls'
            print(f'{action}. {path}')
            print('Normalized COFF', record['normalized_sha256'])
    except (ValueError, KeyError, TypeError, struct.error, OSError, subprocess.TimeoutExpired) as exc:
        parser.error(str(exc))
