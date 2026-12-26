"""Checked VC5 allocation/constant-argument fixtures; diagnostic objects only.
Run toolkit/vc5.ps1 -Check, then python -B toolkit/vc5il/allocatorprobe.py.
"""
import argparse
import hashlib
import json
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
from cc import compile, func
from vc5_environment import preflight, tool_path


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def cases():
    def rank(body):
        return ("extern void Opaque();\nextern void Use(int);\n"
                "int Rank(int a,int b,int c,int d,int e,int count) {\n" + body + "\nreturn 0;\n}\n")
    calls = "Opaque();\nUse(a); Use(b); Use(c); Use(d); Use(e);\nUse(a); Use(b); Use(c); Use(d); Use(e);"
    reverse = "Opaque();\nUse(e); Use(d); Use(c); Use(b); Use(a);\nUse(e); Use(d); Use(c); Use(b); Use(a);"
    constant = ("extern int Colour(int);\nextern void Box(int,int,int,int,int);\n"
                "void Const() { int a=10,b=90,c=233,d=10;\n"
                "Box(a,b,c,d,Colour(1)); Box(a,b,c,d,Colour(2)); Box(a,b,c,d,Colour(3)); }\n")
    defaults = ("extern int Colour(int);\nextern void Box(int colour,int a=10,int b=90,int c=233,int d=10);\n"
                "void Const() { Box(Colour(1)); Box(Colour(2)); Box(Colour(3)); }\n")
    explicit = defaults
    for n in (1, 2, 3):
        explicit = explicit.replace("Box(Colour(%d))" % n, "Box(Colour(%d),10,90,233,10)" % n)
    return [
        ("equal", rank(calls), (), "Rank"),
        ("reverse", rank(reverse), (), "Rank"),
        ("a_more", rank(calls + "\nUse(a);"), (), "Rank"),
        ("e_more", rank(calls + "\nUse(e);"), (), "Rank"),
        ("e_many", rank(calls + "\nUse(e); Use(e); Use(e);"), (), "Rank"),
        ("sum", rank("Opaque();\nUse(a+b+c+d+e); Use(a+b+c+d+e);"), (), "Rank"),
        ("loop", rank("Opaque();\nUse(a); Use(b); Use(c); Use(d); Use(e);\n"
                      "for (int i=0;i<count;++i) Use(a);\nUse(b); Use(c); Use(d); Use(e);"), (), "Rank"),
        ("constant", constant, (), "Const"),
        ("constant_nog", constant, ("/Og-",), "Const"),
        ("defaults", defaults, (), "Const"),
        ("defaults_explicit", explicit, (), "Const"),
        ("equal_repeat", rank(calls), (), "Rank"),
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=pathlib.Path, default=ROOT / "local/scratch/vc5il/allocator-probe")
    args = parser.parse_args()
    out = args.out.resolve()
    if not out.is_relative_to((ROOT / "local" / "scratch").resolve()):
        parser.error("--out must be under the workspace out directory")
    out.mkdir(parents=True, exist_ok=True)
    checked = preflight()
    rows = {}
    for name, source, flags, symbol in cases():
        path = out / (name + ".cpp")
        path.write_text(source, encoding="ascii")
        instructions = func(compile(path, flags), symbol)
        if not instructions:
            raise RuntimeError("Missing listing for " + name)
        assignments = {}
        for line in instructions:
            match = re.match(r"mov\s+(esi|edi|ebx|ebp), DWORD PTR _([abcde]|count)\$", line)
            if match:
                assignments[match[2]] = match[1].upper()
        rows[name] = {
            "flags": ["/nologo", "/W3", "/GX", "/O2", *flags],
            "callee_register_loads": assignments, "instructions": instructions,
            "source_sha256": digest(path), "object_sha256": digest(path.with_suffix(".obj")),
            "listing_sha256": digest(path.with_suffix(".asm")),
        }
        print(name, json.dumps(assignments, sort_keys=True), flush=True)
    same = rows["equal"]["instructions"] == rows["equal_repeat"]["instructions"]
    receipt = {
        "purpose": "diagnostic fixtures; no game-behavior or matching acceptance claim",
        "environment_fingerprint": checked["fingerprint"],
        "compiler_sha256": digest(tool_path("cl")), "backend_sha256": digest(tool_path("c2")),
        "normalized_control_repeat_equal": same, "cases": rows,
    }
    (out / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    if not same:
        raise RuntimeError("Control rebuild changed normalized instructions")
    print("Control repeat: identical normalized instructions")


if __name__ == "__main__":
    main()
