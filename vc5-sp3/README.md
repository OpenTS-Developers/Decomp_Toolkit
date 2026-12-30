# VC5 SP3 linker

Built from `vs5SP3bins.zip`, SHA-256
`82762e1250d38c34407d4e2b7040bc1d2110103f09efe3bdd78cd1d3f2283adb`.
Only LINK 5.10.7303, MSPDB50 5.0.7113, MSDIS100 1.0.7103 and CVPACK 5.0.7113 were extracted. They are the component `vc5-sp3-linker` ([manifest](../toolchains/vc5-sp3-linker.toml)), installed to `local/toolchains/vc5-sp3/`; `archaic-msvc/msvc500sp3` holds the same four files.
The original VC5 CL/C1/C1XX/C2 and LINK installation is unchanged. No system DLL was installed.
The shared `link5sp3` alias checks those files and x86 DLL dependencies through `vc5_environment`.
The US build of Dune 2000 1.02 links with it. The link of the other versions uses VC5 RTM LINK with period import ordering, VC5 SDK/CRT libraries,
`/OPT:REF,ICF`, `VQALib.lib` and `VQM.lib`.
