# Private TASM preparation

Built from [CnCNet's Red Alert dependency archive](https://downloads.cncnet.org/CnCNet_RedAlert_Build_Dependencies.zip).
Only `TASM/BIN/TASM32.EXE` and three documentation files were extracted. TASM32 is the component `tasm-4.0` ([manifest](../toolchains/tasm-4.0.toml)), installed to `local/toolchains/tasm/`. No installer, emulator, system DLL or system PATH change was needed.
The private binary and vendor documentation are ignored by Git.

- Archive SHA256: `0ddb8c4ec0f358bfb0d60953dd158b36b9ecbf9e56dde52b8cd510612c5bef96`.
- Selected TASM32 SHA256: `0307e863a7769d944fd8621c6d9d8b859f72d6c2acea20bd970934d1c406203d`.
- Observed banner: Turbo Assembler Version 4.0, Borland 1988/1993.
- PE imports: `kernel32.dll`; no private runtime dependency.

The archive also has a different `WATCOM106/TASM32.EXE`; it was not substituted for the selected binary.
The selected assembler is a reconstruction candidate, not proof of the original Dune assembler version.
Provenance and the local executable path are recorded in `../vc5/toolchain.json`.

```powershell
& .\toolkit\vc5.ps1 -Check -Tool tasm
& .\toolkit\vc5.ps1 tasm /?
```

The help command returns 1 while printing valid help. Successful assembly returns 0.
Use the checked launcher or the Dune build (`games/dune2000/build.vc5.toml`); do not introduce a separate tool environment.

The native NMAKE smoke test assembles 32-bit code, archives it with VC5 LIB and links it with a VC5 C++ caller.
The verification checks original OMF record checksums, decorated cdecl symbols, exact linked machine code and DIR32/REL32 bindings,
and proves that an altered assembler hash is rejected before tool execution. It never runs the resulting program.

```powershell
python -B toolkit/check-tasm.py
```

TASM's OMF output is accepted by VC5's native conversion; no third-party object converter or binary patch is installed.
TASM 4 treats embedded quotes in comma-separated filenames literally. Assembly paths must avoid spaces.

Dune assembles `asm/moviecode` with TASM and the VQA library with MASM. BitBlit, Clear and Scale use single-pass flags.
The remaining TASM sources use multipass assembly. See [`build.vc5.toml`](https://github.com/OpenTS-Developers/Dune2000_Decomp/blob/main/build.vc5.toml)
and the [Dune build notes](https://github.com/OpenTS-Developers/Dune2000_Decomp/blob/main/BUILDING.md#notes).
