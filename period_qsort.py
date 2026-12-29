"""Generate and check a private VC5 or VC6 LINK with the period CRT sort."""
import json
import msvcrt
import os
import shutil
import struct
import subprocess
from contextlib import contextmanager

import vc5_environment as vc5
import vc6_environment as vc6
import vc6_rtm_environment as vc6_rtm
from vc6_imports import Image
import ws_toolchain as tc

# Component: its environment and the number of functions its LINK imports from MSVCRT.
VARIANTS = {'vc5-period-qsort': (vc5, 97), 'vc6-period-qsort': (vc6, 115), 'vc6-rtm-period-qsort': (vc6_rtm, 115)}


@contextmanager
def staging(name):
    work = tc.TOOLCHAINS / '.staging' / f'{name}-{os.getpid()}'
    work.mkdir(parents=True, exist_ok=False)
    try:
        yield work
    finally:
        shutil.rmtree(work)


def inputs(data):
    count = VARIANTS[data['id']][1]
    for row in data['inputs']:
        path = tc.TOOLCHAINS / row['path']
        if not path.is_file() or tc.sha_file(path) != row['sha256']:
            raise tc.ToolchainError(f'{data["id"]}: missing or changed {path}; install the required components: ' + ', '.join(data['requires']))
    link, source = (tc.TOOLCHAINS / row['path'] for row in data['inputs'])
    image = Image(link.read_bytes())
    names = [name for dll, name in image.slots.values() if dll == 'msvcrt.dll']
    patched = image.data.replace(b'MSVCRT.dll\0', b'MSVCRQ.dll\0', 1)
    if len(names) != count or len(set(names)) != count or 'qsort' not in names or patched == image.data:
        raise tc.ToolchainError(data['id'] + ': unexpected LINK imports')
    return source, names, patched


def tool(data, directory, name, *args):
    result = VARIANTS[data['id']][0].run_tool(name, ['/nologo', *args], cwd=directory, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if result.returncode:
        raise tc.ToolchainError(f'{data["id"]}: {name} failed: ' + result.stdout.decode('mbcs', 'replace'))


def generate(data, work, pair):
    source, names, patched = inputs(data)
    exports = ['LIBRARY msvcrq', 'EXPORTS']
    for name in names:
        suffix = ' DATA' if name in ('_iob', '_osver', '_adjust_fdiv') else ''
        exports.append(' qsort' if name == 'qsort' else f' {name}=msvcrt.{name}{suffix}')
    (work / 'shim.def').write_text('\n'.join(exports) + '\n')
    (work / 'cruntime.h').write_text('/* No private CRT declarations required. */\n')
    (work / 'shim.c').write_text(f'#include "{source.as_posix()}"\n')
    tool(data, work, 'cl', '/TC', '/c', '/O2', '/Zl', '/I.', 'shim.c')
    tool(data, work, 'lib', '/machine:i386', '/def:shim.def', '/out:shim.lib')
    tool(data, work, 'link', '/dll', '/noentry', '/machine:i386', '/nodefaultlib', '/incremental:no', 'shim.exp', '/out:msvcrq.dll', 'shim.obj')
    # Only the COFF and export directory timestamps vary between builds.
    raw = bytearray((work / 'msvcrq.dll').read_bytes())
    image = Image(raw)
    pe = image.word(0x3c)
    for offset in (pe + 8, image.offset(image.word(pe + 120)) + 4):
        struct.pack_into('<I', raw, offset, 0)
    (pair / 'msvcrq.dll').write_bytes(raw)
    (pair / 'LINK.EXE').write_bytes(patched)


# Probe in a separate x86 process, including the three data addresses. With nine equal keys the period
# partition swaps the middle element with the first, then skips the entire equal range.
PROBE = r'''
#include <windows.h>
typedef int (__cdecl *Compare)(const void *, const void *);
typedef void (__cdecl *Sort)(void *, unsigned, unsigned, Compare);
static int __cdecl equal(const void *a, const void *b) { return 0; }
static char *names[] = { NAMES 0 };
static int keys[] = {0,1,2,3,4,5,6,7,8};
static int expected[] = {4,1,2,3,0,5,6,7,8};
void main(void) {
    HMODULE crt = LoadLibraryA("msvcrt.dll"), shim = LoadLibraryA("msvcrq.dll");
    Sort sort = (Sort)GetProcAddress(shim, "qsort");
    int i;
    if (!crt || !shim || !sort || sort == (Sort)GetProcAddress(crt, "qsort")) ExitProcess(1);
    for (i = 0; names[i]; ++i) {
        FARPROC p = GetProcAddress(crt, names[i]);
        if (!p || p != GetProcAddress(shim, names[i])) ExitProcess(2);
    }
    sort(keys, 9, sizeof(int), equal);
    for (i = 0; i < 9; ++i) if (keys[i] != expected[i]) ExitProcess(3);
    ExitProcess(0);
}
'''


def check_directory(data, pair):
    # LINK searches its application directory before the checked helper directories.
    if any(p.name not in ('.components', 'LINK.EXE', 'msvcrq.dll') for p in pair.iterdir()):
        raise tc.ToolchainError(f'{data["id"]}: unexpected private helper in {pair}')


def validate(data, pair, probe=False):
    for row in data['files']:
        if not tc.check(pair / row['path'], row):
            raise tc.ToolchainError(f"{data['id']}: missing or changed {row['path']}; run ws toolchain install {data['id']}")
    check_directory(data, pair)
    _, names, patched = inputs(data)
    link = pair / 'LINK.EXE'
    if link.read_bytes() != patched or 'MSVCRQ.dll' not in vc5.pe_imports(link):
        raise tc.ToolchainError(data['id'] + ': unexpected LINK import change')
    if not probe:
        return
    dll = pair / 'msvcrq.dll'
    vc5.pe_imports(dll)
    with staging(data['id'] + '-probe') as work:
        shutil.copyfile(dll, work / dll.name)
        forwarders = ''.join(f'"{name}",\n' for name in names if name != 'qsort')
        (work / 'probe.c').write_text(PROBE.replace('NAMES', forwarders))
        tool(data, work, 'cl', '/c', '/Zl', 'probe.c')
        tool(data, work, 'link', '/entry:main', '/subsystem:console', '/nodefaultlib', 'probe.obj', 'kernel32.lib')
        result = subprocess.run([work / 'probe.exe'], cwd=work, env=VARIANTS[data['id']][0].environment())
        if result.returncode:
            raise tc.ToolchainError(f'{data["id"]}: x86 forwarder/sort probe failed ({result.returncode})')
    return tc.sha_file(vc5.system_dirs(os.environ)[0] / 'msvcrt.dll')


def install(data):
    cid = data['id']
    VARIANTS[cid][0].preflight()
    root = tc.toolchain_root(data)
    with (tc.TOOLCHAINS / (cid + '.lock')).open('a+b') as lock:
        msvcrt.locking(lock.fileno(), msvcrt.LK_LOCK, 1)
        with staging(cid) as work:
            pair = work / cid
            pair.mkdir()
            generate(data, work, pair)
            validate(data, pair, probe=True)
            receipt = pair / '.components' / (cid + '.json')
            receipt.parent.mkdir()
            info = {'id': cid, 'manifest_sha256': data['manifest_sha256'], 'files': len(data['files']), 'source': 'generated'}
            receipt.write_text(json.dumps(info, indent=2) + '\n', encoding='utf-8')
            # Publish both files together. Keep the old directory available for rollback until the rename succeeds.
            if not root.exists():
                pair.rename(root)
            else:
                check_directory(data, root)
                if tc.status(cid) != 'installed' or tc.verify(cid):
                    old = root.with_suffix('.previous')
                    root.rename(old)
                    try:
                        pair.rename(root)
                    except OSError:
                        old.rename(root)
                        raise
                    shutil.rmtree(old)
            return info
