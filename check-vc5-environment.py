"""Exercise VC5's shared environment and failure checks without running the game."""
import ctypes, json, os, pathlib, re, struct
from unittest import mock
import vc5_environment as vc5
ROOT = pathlib.Path(__file__).resolve().parents[1]
OUT = ROOT / "local/scratch/vc5-environment/smoke"

def main():
    OUT.mkdir(parents=True, exist_ok=True)
    report = vc5.preflight()
    poison = dict(os.environ)
    poison.update({"CL": "/DVC5_ENV_POISON", "_CL_": "/DVC5_ENV_POISON",
                   "LINK": "/VC5_ENV_POISON", "_LINK_": "/VC5_ENV_POISON",
                   "INCLUDE": r"Z:\invalid-modern-sdk", "LIB": r"Z:\invalid-modern-sdk",
                   "LIBPATH": r"Z:\invalid-modern-sdk",
                   "VCINSTALLDIR": r"Z:\invalid-modern-sdk", "VSINSTALLDIR": r"Z:\invalid-modern-sdk"})
    env = vc5.environment(poison)
    assert not any(k.upper() in {"CL", "_CL_", "LINK", "_LINK_", "LIBPATH"} for k in env)
    assert env["INCLUDE"] == str(vc5.VC/"INCLUDE") + os.pathsep + str(vc5.VC/"ATL/INCLUDE")
    assert env["LIB"] == str(vc5.VC/"LIB")
    assert env["PATH"].split(os.pathsep)[:2] == [str(vc5.VC/"BIN"), str(vc5.SHARED)]
    assert ctypes.WinDLL("kernel32").GetErrorMode() & 0x8003 == 0x8003

    # Simulate a genuinely missing private helper path; no SDK process may start.
    original_path = vc5.sdk_path
    def missing_runtime(relative):
        if pathlib.PureWindowsPath(relative).as_posix().casefold() == "devstudio/vc/bin/msdis100.dll":
            return OUT / "absent-MSDIS100.DLL"
        return original_path(relative)
    with mock.patch.object(vc5, "sdk_path", side_effect=missing_runtime), mock.patch.object(vc5.subprocess, "run") as launch:
        try:
            vc5.run_tool("dumpbin", ["/disasm", "unused.obj"], ambient=poison)
        except vc5.ToolchainError as error:
            assert "Missing private VC5 file" in str(error)
        else:
            raise AssertionError("Missing DLL was not rejected")
        launch.assert_not_called()

    # A mismatched helper hash must fail before launching too.
    original_sha = vc5.sha
    def mismatched_runtime(path):
        if path.resolve() == (vc5.VC/"BIN/MSDIS100.DLL").resolve():
            return "0"*64
        return original_sha(path)
    with mock.patch.object(vc5, "sha", side_effect=mismatched_runtime), mock.patch.object(vc5.subprocess, "run") as launch:
        try:
            vc5.run_tool("dumpbin", ["/disasm", "unused.obj"], ambient=poison)
        except vc5.ToolchainError as error:
            assert "hash differs" in str(error)
        else:
            raise AssertionError("Mismatched DLL was not rejected")
        launch.assert_not_called()

    (OUT/"smoke.c").write_text("#ifdef VC5_ENV_POISON\n#error inherited build flags leaked\n#endif\n#include <stdio.h>\nint main(void) { return 7; }\n", encoding="ascii")
    (OUT/"smoke.mak").write_text("all: smoke.exe smoke.lib\n\nsmoke.obj: smoke.c\n\tcl /nologo /Zi /O2 /c /Fosmoke.obj /Fdsmoke.pdb smoke.c\n\nsmoke.exe: smoke.obj\n\tlink /nologo /debug /incremental:no /subsystem:console /out:smoke.exe smoke.obj libc.lib kernel32.lib\n\nsmoke.lib: smoke.obj\n\tlib /nologo /out:smoke.lib smoke.obj\n", encoding="ascii")
    def run(name, args, log):
        p = vc5.run_tool(name, args, ambient=vc5.default_temp(poison), cwd=OUT, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
        (OUT/log).write_text(p.stdout+p.stderr, encoding="utf-8")
        assert p.returncode == 0, p.stdout+p.stderr
        return p
    # /A forces the nested tools to execute again on repeat checks.
    run("nmake", ["/nologo", "/a", "/f", "smoke.mak"], "nmake.log")
    for name in ("smoke.obj", "smoke.pdb", "smoke.exe", "smoke.lib"):
        assert (OUT/name).is_file(), name
    disasm = run("dumpbin", ["/disasm", "smoke.obj"], "disasm.log")
    assert re.search(r"\bmov\s+eax\s*,\s*(?:0*7|0*07h)\b", disasm.stdout, re.I), disasm.stdout
    run("dumpbin", ["/headers", "smoke.exe"], "headers.log")
    symbols = run("dumpbin", ["/symbols", str(vc5.VC/"LIB/LIBC.LIB")], "crt-symbols.log")
    except_rows = [line for line in symbols.stdout.splitlines() if "__except_list" in line]
    (OUT/"crt-except-list.json").write_text(json.dumps(except_rows, indent=2)+"\n")
    result = {"status": "passed", "fingerprint": report["fingerprint"], "pinned_files": len(report["files"]),
              "dependency_checks": len(report["dependencies"]), "polluted_environment_cleaned": True,
              "missing_and_mismatched_runtime_rejected_before_launch": True, "noninteractive_error_mode": True,
              "nmake_nested_cl_link_lib_passed": True, "pdb_created": True, "dumpbin_disassembly_and_headers_and_crt_symbols_passed": True,
              "game_or_probe_executed": False}
    (OUT.parent/"verification.json").write_text(json.dumps(result, indent=2)+"\n", encoding="utf-8")
    print(json.dumps(result), flush=True)
if __name__ == "__main__":
    main()
