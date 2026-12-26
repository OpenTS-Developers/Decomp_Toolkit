"""Measure VC5 frontend IDs for scalar qualifiers and address/cast expressions.

Diagnostic fixtures only. Output must be a fresh directory below workspace local/scratch/.
"""
import argparse
import hashlib
import json
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
from il import capture
from vc5_environment import preflight, tool_path


CASES = {
    "plain": "unsigned char red; red = (unsigned char)x; return red;",
    "ordinary_cast": "unsigned char red; *(unsigned char *)&red = (unsigned char)x; return red;",
    "volatile_cast": "unsigned char red; *(volatile unsigned char *)&red = (unsigned char)x; return red;",
    "volatile_local": "volatile unsigned char red; red = (unsigned char)x; return red;",
    "const_read": "unsigned char red = (unsigned char)x; return *(const unsigned char *)&red;",
    "ordinary_read": "unsigned char red = (unsigned char)x; return *(unsigned char *)&red;",
    "volatile_read": "unsigned char red = (unsigned char)x; return *(volatile unsigned char *)&red;",
    "repeated_ordinary": (
        "unsigned char red; *(unsigned char *)&red = (unsigned char)x; "
        "*(unsigned char *)&red += 1; return red;"
    ),
    "repeated_volatile": (
        "unsigned char red; *(volatile unsigned char *)&red = (unsigned char)x; "
        "*(volatile unsigned char *)&red += 1; return red;"
    ),
}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=pathlib.Path)
    args = parser.parse_args()
    out = args.output.resolve()
    if not out.is_relative_to((ROOT / "local" / "scratch").resolve()):
        parser.error("Output must be below workspace local/scratch/")
    if out.exists():
        parser.error("Output directory must be fresh")
    checked = preflight()
    out.mkdir(parents=True)
    rows = {}
    cases = {**CASES, "plain_repeat": CASES["plain"]}
    for label, body in cases.items():
        src = out / (label + ".cpp")
        src.write_text("int F(int x) { " + body + " }\nint Tail(int y){return y;}\n", encoding="ascii")
        snapshot = capture(src)
        gl = next(snapshot.glob("*gl"))
        rows[label] = {
            "next_free_id": struct.unpack_from("<I", gl.read_bytes(), 7)[0],
            "source": str(src), "source_sha256": sha(src),
            "object_sha256": sha(src.with_suffix(".obj")),
            "global_stream_sha256": sha(gl),
        }
        print(label, rows[label]["next_free_id"], flush=True)
    equal = rows["plain"]["next_free_id"] == rows["plain_repeat"]["next_free_id"]
    result = {
        "scope": "ID-count experiment; not a game-source or acceptance build",
        "flags": ["/nologo", "/W3", "/GX", "/O2"],
        "environment_fingerprint": checked["fingerprint"],
        "compiler_sha256": sha(tool_path("cl")), "backend_sha256": sha(tool_path("c2")),
        "repeated_plain_id_count_equal": equal, "cases": rows,
    }
    (out / "results.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    if not equal:
        raise RuntimeError("Repeated plain control changed its frontend ID count")


if __name__ == "__main__":
    main()
