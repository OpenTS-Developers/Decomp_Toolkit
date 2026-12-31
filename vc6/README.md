# Checked VC6 VQA compiler

Built from an existing Visual Studio 6 installation. `toolchain.json` pins CL 12.0.8168, C1/C1XX 12.0.8472,
C2 12.0.8447, MSPDB60 6.0.8168, LINK/CVTRES, and the full 993-file header inventory. These identify the installed compiler;
the original Dune VQA service pack and exact flags remain unverified.
The pinned files are copied from that installation into `local/toolchains/vc6/` as the components `vc6-compiler` and `vc6-headers`
([manifests](../toolchains/)); `toolchain.json` `root` is relative to `local/toolchains`. None of CL, C1, C1XX, C2 or MSPDB60 matches
any archaic-msvc VC6 repository (RTM, SP3–SP6); LINK and CVTRES match SP5/SP6, and 992 of 993 headers match SP3.

`toolchain-rtm.json` pins the original release from the June 1998 disc: CL, C1, C1XX and C2 12.0.8168, LINK 6.0.8168, CVTRES 5.0.1720.
A game selects it with `environment = "vc6-rtm"` and the `vc6-rtm-*` components. The Rich records of a linked image name its compiler: C++ build
8168 with CVTRES 1720 is this release, 8447 with 1735 is the service pack. The object's own `@comp.id` symbol shows the same build number.

`toolchain-sp4.json` pins Service Pack 4: C2 12.0.8799, C1XX 12.0.8867, LINK 6.0.8447. A game selects it with `environment = "vc6-sp4"` and the
`vc6-sp4-*` components. No published pack holds these files yet: install them from the disc the manifests name with `ws toolchain install ... --from PATH`.

Use `toolkit/vc5.ps1 -Check -Tool cl6` or `run_tool('cl6', ...)`. The shared launcher checks the pinned components, their x86 DLL imports
and the SDK headers before starting a compiler. VC6 processes get VC6 include and runtime search paths.
Dune links with VC5 RTM LINK through `vc5-period-qsort` and uses VC5 CRT/SDK libraries. The VQA compiler flags omit `/Gy` for LINK 5 compatibility.
`link5sp3` and `link6` are optional diagnostic alternatives.
NMAKE's checked environment retains VC5 tool precedence and adds only the pinned VC6 PDB-helper directory.
`dune_build.py` resolves the checked VC6 installation and generates the NMAKE rules.

`dune_source_language.source_tool` selects `cl6` for the shared C/C++ player sources in `libs/vqalib/code`. MovieCode uses VC5.
The full-audit and private per-module builders record the selected compiler and environment separately.
The selected matching/reference baseline is not automatically replaced by a new compiler build.
