"""Optional PSX source probes. Keep the desktop compiler and its environment independent."""
import argparse
import os
from pathlib import Path
import subprocess

from ws_paths import ROOT, LOCAL
import ws_toolchain as tc


def command():
    return [str(Path(os.environ['SystemRoot']) / 'System32/wsl.exe'), '--cd', str(ROOT), '--exec']


def assembler(root):
    return ['/lib64/ld-linux-x86-64.so.2', '--library-path', root, root + '/mipsel-linux-gnu-as']


def preflight(game):
    cid = tc.spec(game)[1]['psx_probe']
    data = tc.component(cid)
    if tc.status(cid) != 'installed' or tc.verify(cid):
        raise tc.ToolchainError('Run ws toolchain install ' + cid)
    root = tc.toolchain_root(data).relative_to(ROOT).as_posix()
    for args in (['python3', '-E', '-s', '-B', root + '/maspsx.py', '--help'], assembler(root) + ['--version'],
                 [root + '/cc1', '-quiet', '-o', '-', '-'], [root + '/cc1plus', '-quiet', '-o', '-', '-']):
        try:
            result = subprocess.run(command() + args, input=b'', capture_output=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired) as error:
            raise tc.ToolchainError(str(error)) from error
        if result.returncode:
            raise tc.ToolchainError('Check WSL x86 Linux support for ' + str(args) + ': ' +
                                    (result.stderr or result.stdout).decode(errors='replace'))
    return dict(game=game, environment='psx-probe', sdk=root, status='ready', fingerprint=data['manifest_sha256'],
                components=[cid], pinned_files=len(data['files']))


def run(game, args):
    parser = argparse.ArgumentParser(prog='ws run ' + game + ' psx-probe')
    parser.add_argument('source', type=Path)
    parser.add_argument('-o', required=True, type=Path, help='local/ output (.s for GCC assembly, .o for MIPS ELF)')
    parser.add_argument('-O', choices=['1', '2', '3'], default='2')
    options = parser.parse_args(args)
    source, output = options.source.resolve(), options.o.resolve()
    if not source.is_relative_to(ROOT) or not source.is_file() or source.suffix not in ('.c', '.cpp', '.i', '.ii'):
        parser.error('expected a workspace .c, .cpp, .i or .ii file')
    if not output.is_relative_to(LOCAL) or output.suffix not in ('.s', '.o'):
        parser.error('expected .s or .o under local/')
    try:
        root = preflight(game)['sdk']
    except tc.ToolchainError as error:
        parser.error(str(error))

    def stage(argv, content=b''):
        # WSL can block when GCC writes diagnostics before reading a large input.
        # Drain the Windows pipe first, then let Linux handle the compiler pipes.
        if len(content) >= 65536:
            bridge = 'import subprocess,sys; sys.exit(subprocess.run(sys.argv[1:], input=sys.stdin.buffer.read()).returncode)'
            argv = ['python3', '-I', '-c', bridge, *argv]
        result = subprocess.run(command() + argv, input=content, stdout=subprocess.PIPE)
        if result.returncode:
            raise SystemExit(result.returncode)
        return result.stdout

    cpp = source.suffix in ('.cpp', '.ii')
    # The legacy 32-bit preprocessor cannot stat some DrvFS files. Feed standalone probes through stdin.
    content = source.read_bytes().replace(b'\r\n', b'\n')
    if source.suffix in ('.c', '.cpp'):
        content = stage([root + '/cpp', '-nostdinc', '-lang-c++' if cpp else '-lang-c', '-'], content)
    assembly = stage([root + ('/cc1plus' if cpp else '/cc1'), '-quiet', '-O' + options.O, '-G8', '-mips1', '-o', '-', '-'], content)
    output.parent.mkdir(parents=True, exist_ok=True)
    if output.suffix == '.s':
        output.write_bytes(assembly)
    else:
        converted = stage(['python3', '-E', '-s', '-B', root + '/maspsx.py', '--aspsx-version=2.81', '-G8', '--force-stdin'], assembly)
        stage(assembler(root) + ['-EL', '-mips1', '-mabi=32', '-G0', '-o', output.relative_to(ROOT).as_posix(), '-'], converted)
    return subprocess.CompletedProcess(args, 0, b'', b'')
