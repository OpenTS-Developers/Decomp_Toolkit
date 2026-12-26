# VC5 environment

All workers use the same checked launcher. The compiler is VC5 11.00.7022 from the VS97 media; this setup does not establish original Dune optimization flags.

```powershell
& .\toolkit\vc5.ps1 -Check
& .\toolkit\vc5.ps1 dumpbin /disasm .\local\build\dune2000\native\objects\code\memory.obj
& .\toolkit\vc5.ps1 link /?
& .\toolkit\vc5.ps1 cl /?    # the compiler's option list
```

`ws build dune2000` builds Dune. `ws unit dune2000 code/memory --worker memory-a` builds one module.
Both use [dune_build.py](../dune_build.py). `ws audit dune2000 build` adds the receipts the full audits read.

Python probes import run_tool from toolkit/vc5_environment.py. Pass the tool name, its argument list and an explicit working directory; keep each worker's object and PDB outputs separate.

```python
from vc5_environment import run_tool
result = run_tool('dumpbin', ['/symbols', str(object_path)],
                  cwd=probe_directory, capture_output=True, text=True)
if result.returncode:
    raise RuntimeError(result.stderr or result.stdout)
```

The launcher verifies pinned component hashes and x86 PE imports before execution. It also requires the dynamic helpers C1/C1XX/C2, MSVCP50, MSPDB50 and MSDIS100. LINK/LIB/DUMPBIN child processes see the private VC/BIN and SHAREDIDE/BIN first. INCLUDE/LIB point to the extracted VC5 SDK; inherited CL/_CL_/LINK/_LINK_/LIBPATH and modern SDK settings are removed.

MSVCP50.DLL, MSPDB50.DLL and MSDIS100.DLL have private app-local copies beside the tools. Their supplied-media/source hashes are recorded in toolchain.json. No DLL is installed into Windows and no machine PATH is changed.

Missing components fail with a text diagnostic. The runner also sets process-local Windows error flags inherited by child tools so loader/crash dialogs cannot hang unattended builds; see [Microsoft's SetErrorMode documentation](https://learn.microsoft.com/en-us/windows/win32/api/errhandlingapi/nf-errhandlingapi-seterrormode). This does not change error handling in other applications.

Do not invoke SDK executables directly. If a new tool is needed, add its pinned component and launcher alias instead of creating another environment. Do not replace missing runtime DLLs with downloads from unrelated sites.

Run the toolchain preflight, then the SDK smoke test:

```powershell
.\ws.cmd toolchain check dune2000
python -B toolkit/check-vc5-environment.py
```

The smoke test checks polluted inherited flags and paths, NMAKE's nested CL/LIB/LINK calls, PDB creation, object, library and executable inspection,
and disassembly's MSDIS100 dependency. Missing-runtime and hash failure tests launch no legacy process.

`ws toolchain install dune2000` installs the game's components from packs. To install just the VC5 SDK from the VS97 disc image or its .7z, use
`ws toolchain install vc5-rtm-compiler vc5-headers vc5-crt --from PATH`. The [manifests](../toolchains/) install these components under
`local/toolchains/vc5/DEVSTUDIO`. The SDK comes from Visual Studio 97 Enterprise disc 3. CL is 11.00.7022, LINK/LIB 5.00.7022 and NMAKE 1.62.7022.
[toolchain.json](toolchain.json) records the media and runtime sources. MSVCP50 comes from VC/REDIST and MSPDB50/MSDIS100 from SHAREDIDE/BIN.
ATL headers are in VC/ATL/INCLUDE. The native output folder contains `nmake.log` and `deps.json` with command digests and input paths.

## Parallel module workers

Run the preflight first; for parallel builds give each build a worker name:

```powershell
& .\toolkit\vc5.ps1 -Check
.\ws.cmd unit dune2000 code/memory --worker memory-a
```

A worker builds the game source (or a checkout given with `--source`) into its own folder, `local/workers/<game>/<worker>/native`, with
its own objects, PDBs, PCHs and `deps.json`. Run one build per worker name at a time. The module is a diffzilla module name; the
description in `build.vc5.toml` gives its source and command. `--flag F` adds a compiler flag for that object only (not for TASM sources);
the changed command makes the next ordinary build recompile it. `--compare` scores the unit with `diffzilla diff --unit` against a private
copy of the project and prints the summary. C and C++ units also get the syntax-only `LAYOUT_CHECK` pass.

TEMP/TMP is a short folder under `local/tmp/` (or the "temp" folder in `local/workspace.local.json`), because the VC5 and VC6 front ends
fail with C1001 on long TEMP paths.

## Optional x86 MASM

Dune uses MASM from `vc6-build-tools`. The optional `vc5.ps1 -Tool ml` alias selects MASM 14.29.30159.0 from Visual Studio 2019 Build Tools
for experiments. This alias requires that separate installation. The executable and app-local VCRUNTIME140 hashes and paths are pinned
in `toolchain.json`. The ordinary VC5 preflight does not require this assembler.

```powershell
& .\toolkit\vc5.ps1 -Check -Tool ml
& .\toolkit\vc5.ps1 -Tool ml '/?'
```

The selected check verifies the assembler and runtime pins and their actual x86 imports. The documented Windows API-set query is tried first. Only its observed `E_NOTIMPL` result permits a query of the twelve pinned CRT contract names with `LoadLibraryExW` and `LOAD_LIBRARY_SEARCH_SYSTEM32`. That query can initialize a system runtime DLL in the current Python process. Its system path, architecture and hash are recorded separately from the independently checked x86 SysWOW64 host. Every acquired handle is released; unrecognized contracts, other query errors, unexpected hosts and failed cleanup block tool launch. ML and its app-local VCRUNTIME are never loaded into Python.

In the Dune build, `build.vc5.toml` selects the assembler and flags. MASM emits COFF and TASM emits native OMF.
Private COFF inspection converts a copy through checked VC5 LIB. The MASM command places `/Fo` before `/c`.
The unit builder compiles directly from the selected source tree and records assembly dependencies from include directives.
It appends worker `--flag` arguments to MASM commands and rejects extra flags for TASM.

Use a distinct assembly source stem when extracting part of a C++ module. Keep the remaining functions and data in the C++ source
and retain the owning header. The build rejects duplicate object paths.

[Microsoft's MASM option reference](https://learn.microsoft.com/en-us/cpp/assembler/masm/ml-and-ml64-command-line-reference?view=msvc-170) documents COFF, identifier case, INCLUDE handling and output placement. Use named procedures, arguments, locals, labels and typed data when reconstructing assembly; raw byte dumps do not replace reconstruction.

## Build description and optional TASM

[`build.vc5.toml`](https://github.com/OpenTS-Developers/Dune2000_Decomp/blob/main/build.vc5.toml) holds Dune's sources in link order, options and per-source exceptions;
[dune_build.py](../dune_build.py) writes the NMAKE file and runs it. See the [build instructions](https://github.com/OpenTS-Developers/Dune2000_Decomp/blob/main/BUILDING.md).

The optional `tasm` alias selects the pinned Win32 TASM32 4.0, built from CnCNet's dependency archive.
Its selected preflight validates 19 pinned files and 53 dependencies; ordinary VC5 checks remain 18/52.
ML retains its separate existing runtime/API-set checks. See [TASM provenance](../tasm/README.md).

```powershell
& .\toolkit\vc5.ps1 -Check -Tool tasm
```

## Mixed VC5/VC6 build

VQA C/C++ providers use the checked `cl6` profile; game/MovieCode remain on the original VC5 compiler.
The final link uses the VC5 RTM linker and /OPT:REF,ICF, with VC5 SDK/CRT libraries. VQALib providers form VQALib.lib before linking.
See [VC6 pins](../vc6/README.md) and [SP3 linker provenance](../vc5-sp3/README.md).
Builds write to the short fixed `local/build/dune2000/native` path for TASM and run with TEMP under `local/tmp`.
