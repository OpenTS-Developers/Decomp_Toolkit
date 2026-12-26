"""Shared worker context for native VC6 C++ diagnostics. Never uses the accepted object tree."""
import hashlib
import json
import os
from contextlib import contextmanager
from pathlib import Path
import struct
import tempfile

import normalized_objects
import ws_paths
import ws_toolchain


PINS = {
    'CL.EXE': '0c4a635fc6229d70a153295158b2a6f306c4ef5af19ca5d43902f7c7ab17c52a',
    'C1XX.DLL': '28c355499c2f8090910624734faff31fe719a69a8aac7dd44b2ce64addf96ee2',
    'C2.DLL': 'a0cc45f83fd0ed009aa4f43df5598105a1049ad9675de0b1089be7cce7d3c153',
}


def check(condition, message):
    if not condition:
        raise ValueError(message)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def publish(path, value):
    """Only make a complete record visible."""
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False, mode='w', encoding='utf-8') as stream:
        json.dump(value, stream, indent=2)
        stream.write('\n')
    Path(stream.name).replace(path)


def control(path):
    from vc5il import tracealloc
    # The normalized digest omits alignment flags and some function auxiliaries.
    data = path.read_bytes()
    offset, count = struct.unpack_from('<II', data, 8)
    sizes = []
    i = 0
    while i < count:
        pos = offset + 18 * i
        section, kind, _, aux = struct.unpack_from('<hHBB', data, pos + 12)
        if section > 0 and kind == 32 and aux:
            sizes.append(struct.unpack_from('<I', data, pos + 22)[0])
        i += 1 + aux
    return normalized_objects.digest(path), sizes, tracealloc.object_shape(path)


def child(root, relative):
    """Outputs never follow junctions such as the worker's source directory."""
    path = Path(relative)
    check(path.parts and not path.anchor and '..' not in path.parts and ':' not in str(path), 'Invalid output path')
    target = root / path
    check(target.resolve() == root.resolve() / path, f'Unexpected output link at {target}')
    return target


def check_pins(bin_dir):
    for component, pin in PINS.items():
        check(sha(bin_dir / component) == pin, 'Unsupported ' + component)


class Unit:
    def __init__(self, game, module, source, root):
        import vc6_build as build

        self.game = game
        self.root = root
        self.name = module.replace('\\', '/').removeprefix('code/')
        self.profile = ws_toolchain.preflight(game, tool='cl')
        check_pins(Path(self.profile['sdk']) / 'VC98/Bin')
        self.source = source.resolve() if source else ws_paths.source(game)
        self.module = ws_paths.project_module(self.name, game)
        check(self.module and self.module['object_path'], 'Unknown module or missing object path')
        self.target = child(root, Path('objects') / self.module['object_path'])
        target = self.target.relative_to(root)
        self.makefile, self.steps = build.prepare(game, self.source, 'public', root, suffixes=False)
        self.step = self.steps.get(str(target))
        check(self.step and self.step['tool'] == 'cl' and Path(self.step['argument']).suffix.lower() == '.cpp', 'Expected a C++ unit')
        self.args = ['/nologo', '/c', '/Fdcompiler.pdb', *self.step['args'], '/Fo' + str(target), str(self.step['argument'])]
        check('/Zi' in self.args, 'Only the native /Zi profile has been validated')
        self.directory = build.compiler_directory(game, root, self.source)
        check((self.directory / 'source').resolve() == self.source.resolve(), 'Source junction mismatch')
        self.temp = ws_paths.worker_temp(build.temp_name(game, self.directory))
        self.temp.mkdir(exist_ok=True, parents=True)
        self.env = dict(os.environ, TEMP=str(self.temp), TMP=str(self.temp))
        self.pdb = child(root, 'compiler.pdb')
        self.inputs = self.current_inputs()

    def current_inputs(self):
        import vc6_build as build

        return {p: sha(Path(p)) for p in build.compile_inputs(self.game, self.directory, self.root, self.step, temp=self.temp)}

    def ordinary(self, folder):
        """Use the ws unit NMAKE path as an independent control of the reconstructed CL arguments."""
        import vc6_build as build

        target = str(self.target.relative_to(self.root))
        self.reset_outputs()
        build.build_target(self.game, self.makefile, self.source, target, self.steps, only=target,
                           inputs=lambda d, o, step: build.compile_inputs(self.game, d, o, step, temp=self.temp))
        folder.mkdir(exist_ok=True)
        self.target.replace(folder / 'unit.obj')
        self.pdb.replace(folder / 'compiler.pdb')
        return dict(object=sha(folder / 'unit.obj'), pdb=sha(folder / 'compiler.pdb'),
                    log=(self.root / 'nmake.log').read_text(encoding='mbcs', errors='replace'))

    def reset_outputs(self):
        self.target.unlink(missing_ok=True)
        self.pdb.unlink(missing_ok=True)

    def metadata(self):
        return dict(game=self.game, module=self.name, module_id=self.module['id'], source=str(self.source), args=self.args,
                    cwd=str(self.directory), temp=str(self.temp), inputs=self.inputs, pins=PINS, preflight=self.profile)

    def verify(self):
        check(self.inputs == self.current_inputs(), 'Compiler inputs changed')
        check_pins(Path(self.profile['sdk']) / 'VC98/Bin')


@contextmanager
def worker(options, kind):
    import vc6_build as build

    game = options.game
    check(ws_toolchain.spec(game)[0] == 'vc6', 'Expected a native VC6 game')
    name = options.worker
    check(name not in ('', '.', '..') and Path(name).name == name and ':' not in name, 'Expected one worker name')
    root = child(ws_paths.worker_root(name, game), kind)
    with build.output_lock(root):
        yield root
