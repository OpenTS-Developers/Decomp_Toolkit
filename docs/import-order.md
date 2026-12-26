# Import ordering

LINK sorts imports with the host CRT's `qsort`. Newer CRTs reorder equal DLL keys, moving import slots and the operands that reference
them. A game opts in by adding `"vc5-period-qsort"` or `"vc6-period-qsort"` to `[toolchain].components`. With `vc5-crt` and the
compiler's packs installed, run `ws toolchain install ID`, then `ws toolchain check GAME`. The recipe ([VC5](../toolchains/vc5-period-qsort.toml),
[VC6](../toolchains/vc6-period-qsort.toml)) builds a private LINK and DLL under `local/toolchains/ID/` from the pinned LINK and unmodified
VC5 QSORT.C. The DLL forwards LINK's other imports to the host CRT. Only the game's link step and `ws run GAME link` use the copy.
The generated pair needs no release pack. References that `/OPT:REF` removes still take part in the sort.
