# Dune VC5 instruction diagnosis

Install `capstone` and `pefile` in the Python environment that runs `ws`. Run `ws doctor` and `ws toolchain check dune2000` first.
For an ordinary VC5 game C++ unit, try
`ws vc5-site code/winmain SetPalette --worker dpalette`. Use a fresh short worker and exact linkage if ambiguous.
This runs a private default unit build, layout check and diffzilla measurements. It neither consumes exported
reference objects nor updates the reference selector. Keep any selector mismatch visible. Never compare across
different projects, CLI builds or settings. Only the current project's retail image and ordinary object are in scope.

Read local/workers/dune2000/dpalette/site.json and the raw caller.json, control.json and scores.json alongside.
Check complete, gaps, coverage, individual issues, selector_agrees, masked bytes and CLI statuses before
interpreting the first changed rows. A failed run cannot certify a binding. Review the nearest confirmed exact
code neighbor separately. Its inclusion gives a control, never a proof for the rest of the unit.
Inspect source lines, raw bytes, signed relocation addends and the independent changes under site. Recursive
disassembly adds successor hints. Jump tables, indirect branches and undecoded instructions can hide paths.
A changed register or instruction order cannot identify the original source or prove equivalence.

For stack layout, see [Stack slot order and reference counts](../vc6/diagnostics.md#stack-slot-order-and-reference-counts).
