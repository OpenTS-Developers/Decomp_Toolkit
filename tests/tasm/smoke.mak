# Run from the Dune source root with the checked VC5 NMAKE launcher. No resulting EXE is executed.
# toolkit/check-tasm.py passes OUTDIR and TASM_TESTS (this folder); the defaults assume the source root games/dune2000.
!IFNDEF OUTDIR
OUTDIR=..\..\local\scratch\tasm-smoke
!ENDIF
!IFNDEF TASM_TESTS
TASM_TESTS=..\..\toolkit\tests\tasm
!ENDIF

smoke: "$(OUTDIR)\smoke-directories.stamp" "$(OUTDIR)\probe.exe" "$(OUTDIR)\probe.lib"

# The Dune build's default TASM flags (games/dune2000/build.vc5.toml tasm_flags).
ASM_CFG=/t /m /w+ /jJUMPS /ml

"$(OUTDIR)\smoke-directories.stamp":
	if not exist "$(OUTDIR)" mkdir "$(OUTDIR)"
	@echo TASM interoperability probe>"$(OUTDIR)\smoke-directories.stamp"

{$(TASM_TESTS)}.asm{$(OUTDIR)}.obj:
	$(ASM) $(ASM_CFG) $(<:"=),$(@:"=)

"$(OUTDIR)\probe.obj": "$(OUTDIR)\smoke-directories.stamp"

"$(OUTDIR)\probe-c.obj": $(TASM_TESTS)\probe.cpp "$(OUTDIR)\smoke-directories.stamp"
	cl.exe /nologo /Od /Z7 /c /Fo$@ $(TASM_TESTS)\probe.cpp

"$(OUTDIR)\probe.exe": "$(OUTDIR)\probe-c.obj" "$(OUTDIR)\probe.obj"
	link.exe /nologo /subsystem:console /debug /incremental:no /out:$@ /map:"$(OUTDIR)\probe.map" \
 "$(OUTDIR)\probe-c.obj" "$(OUTDIR)\probe.obj" kernel32.lib

"$(OUTDIR)\probe.lib": "$(OUTDIR)\probe.obj"
	lib.exe /nologo /machine:I386 /out:$@ "$(OUTDIR)\probe.obj"
