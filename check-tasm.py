"""Build and inspect a TASM/VC5 boundary probe; never execute the result."""
import argparse
import json
import pathlib
import re
import struct
from unittest import mock
import vc5_environment as vc5
from dune_link_order import ROOT, SRC, Image, sha
import ws_paths


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--out', type=pathlib.Path, default=ROOT / 'local/scratch/tasm-smoke')
    args = ap.parse_args()
    out = args.out.resolve()
    if not out.is_relative_to(ROOT / 'local' / 'scratch'):
        raise ValueError('Probe outputs must stay under local/scratch')
    out.mkdir(parents=True, exist_ok=True)
    report = vc5.preflight(tool='tasm')
    pinned = vc5.tool_path('tasm')
    original_sha = vc5.sha
    def bad_sha(path):
        return '0' * 64 if path.resolve() == pinned else original_sha(path)
    with mock.patch.object(vc5, 'sha', side_effect=bad_sha), mock.patch.object(vc5.subprocess, 'run') as launch:
        try:
            vc5.run_tool('tasm', ['must-not-run'])
        except vc5.ToolchainError as error:
            if 'hash differs' not in str(error):
                raise
        else:
            raise ValueError('TASM hash mismatch was not blocked')
        launch.assert_not_called()
    p = vc5.run_tool('nmake', ['/nologo', '/a', '/f', str(ws_paths.TOOLKIT / 'tests/tasm/smoke.mak'),
                             'OUTDIR=' + str(out), 'TASM_TESTS=' + str(ws_paths.TOOLKIT / 'tests/tasm'), 'ASM=' + str(pinned), 'smoke'], cwd=SRC, capture_output=True,
                    text=True, encoding='utf-8', errors='replace', timeout=60)
    log = p.stdout + p.stderr
    (out / 'nmake.log').write_text(log, encoding='utf-8')
    if p.returncode:
        raise ValueError('TASM native NMAKE smoke failed: ' + log)
    if 'converting object format from OMF to COFF' not in log:
        raise ValueError('Expected observed native OMF conversion diagnostic')
    # Validate every original OMF record's length and checksum; no invented COFF input is substituted.
    data = (out / 'probe.obj').read_bytes()
    cursor = records = 0
    while cursor < len(data):
        length = int.from_bytes(data[cursor + 1:cursor + 3], 'little')
        end = cursor + 3 + length
        if not length or end > len(data) or sum(data[cursor:end]) & 255:
            raise ValueError('Invalid OMF record/checksum')
        cursor = end
        records += 1
    if data[0] != 0x80 or not records:
        raise ValueError('Expected TASM OMF source object')
    addresses = {}
    for line in (out / 'probe.map').read_text().splitlines():
        m = re.match(r'^\s+[0-9a-fA-F]{4}:[0-9a-fA-F]{8}\s+(_AsmProbe|_CProbe|_ProbeData)\s+([0-9a-fA-F]{8})\b', line)
        if m:
            addresses[m[1]] = int(m[2], 16)
    if set(addresses) != {'_AsmProbe', '_CProbe', '_ProbeData'}:
        raise ValueError('Missing actual decorated ABI witnesses in linked MAP')
    image = Image(out / 'probe.exe')
    code, _, executable = image.at(addresses['_AsmProbe'] - image.base, 19)
    expected = (b'\x68' + struct.pack('<I', addresses['_ProbeData']) + b'\xe8'
                + struct.pack('<i', addresses['_CProbe'] - (addresses['_AsmProbe'] + 10))
                + b'\x83\xc4\x04\xa1' + struct.pack('<I', addresses['_ProbeData']) + b'\xc3')
    value, _, _ = image.at(addresses['_ProbeData'] - image.base, 4)
    if not executable or code != expected or value != bytes.fromhex('44332211'):
        raise ValueError('OMF conversion changed code, DIR32 data address or REL32 call binding')
    p = vc5.run_tool('dumpbin', ['/headers', str(out / 'probe.lib')], cwd=out, capture_output=True,
                    text=True, encoding='utf-8', errors='replace', timeout=30)
    (out / 'archive-headers.log').write_text(p.stdout + p.stderr, encoding='utf-8')
    if p.returncode or '14C machine (i386)' not in p.stdout:
        raise ValueError('LIB did not produce an inspectable i386 archive member')
    result = {'status': 'passed', 'tasm_sha256': sha(pinned), 'toolchain_fingerprint': report['fingerprint'],
              'native_nmake_assembly_rule': True, 'omf_records_checked': records,
              'native_vc5_lib_and_link_omf_conversion': True, 'case_sensitive_cdecl_symbols': addresses,
              'exact_code_and_DIR32_REL32_bindings': True, 'tampered_tool_blocked_before_launch': True,
              'game_or_probe_executed': False}
    (out / 'receipt.json').write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(result))


if __name__ == '__main__':
    main()
