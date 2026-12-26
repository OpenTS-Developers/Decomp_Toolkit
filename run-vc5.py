"""Run a legacy SDK tool through the shared, checked VC5 environment."""
import argparse, json, sys
from vc5_environment import preflight, run_tool, ToolchainError
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("tool", nargs="?")
    parser.add_argument("args", nargs=argparse.REMAINDER)
    options = parser.parse_args()
    try:
        if options.check:
            report = preflight(tool=options.tool)
            print(json.dumps({"status": report["status"], "sdk": report["sdk"],
                              "fingerprint": report["fingerprint"], "pinned_files": len(report["files"]),
                              "dependency_checks": len(report["dependencies"])}, indent=2))
            return 0
        if not options.tool:
            parser.error("Supply cl/link/lib/dumpbin/nmake/etc. or --check")
        args = options.args[1:] if options.args[:1] == ["--"] else options.args
        return run_tool(options.tool, args).returncode
    except (ToolchainError, OSError) as error:
        print("VC5 environment error: " + str(error), file=sys.stderr)
        return 2
if __name__ == "__main__":
    raise SystemExit(main())
