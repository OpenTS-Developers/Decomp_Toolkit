"""Measure front-end ID consumption of C++ snippets: next-free-ID delta versus an empty prefix."""
import sys, pathlib, glob
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from il import capture
D = pathlib.Path(__file__).resolve().parents[2] / 'local' / 'scratch' / 'vc5il' / 'cost'
D.mkdir(parents=True, exist_ok=True)
TAIL = 'int probe_tail(int x) { return x + 1; }\n'
def nextid(src_text, name='c'):
    p = D / (name + '.cpp'); p.write_text(src_text + TAIL)
    d = capture(p)
    gl = [x for x in d.iterdir() if x.name.endswith('gl')][0].read_bytes()
    return int.from_bytes(gl[7:11], 'little')
CASES = {
 'empty': '',
 'typedef': 'typedef int T1;\n',
 'proto void()': 'void f1();\n',
 'proto void(void)': 'void f1(void);\n',
 'proto int(int)': 'int f1(int);\n',
 'proto int(int a)': 'int f1(int a);\n',
 'proto int(int,int)': 'int f1(int,int);\n',
 'proto 3 params': 'int f1(int,char,short);\n',
 'proto twice': 'void f1();\nvoid f1();\n',
 'extern int': 'extern int g1;\n',
 'extern int x2': 'extern int g1, g2;\n',
 'int global def': 'int g1;\n',
 'static int': 'static int g1;\n',
 'enum 0': 'enum E1 {};\n',
 'enum 1': 'enum E1 {a1};\n',
 'enum 3': 'enum E1 {a1,a2,a3};\n',
 'struct fwd': 'struct S1;\n',
 'struct empty': 'struct S1 {};\n',
 'struct 1 member': 'struct S1 { int a; };\n',
 'struct 3 members': 'struct S1 { int a; int b; char c; };\n',
 'struct + typedef': 'typedef struct S1 { int a; } S1T;\n',
 'class 1 method decl': 'struct S1 { int a; void m(); };\n',
 'class inline method': 'struct S1 { int a; int m() { return a; } };\n',
 'class ctor decl': 'struct S1 { int a; S1(); };\n',
 'class virtual': 'struct S1 { int a; virtual void m(); };\n',
 'inline fn unused': 'inline int f1(int a) { return a + 1; }\n',
 'static inline fn unused': 'static inline int f1(int a) { int b = a; return b + 1; }\n',
 'macro': '#define M1 3\n',
 'macro used decl': '#define M1(x) int x\nM1(g1);\n',
 'pointer typedef': 'typedef int *PI;\n',
 'array extern': 'extern int ga[10];\n',
 'fnptr typedef': 'typedef void (*FP)(int);\n',
 'string literal fn': 'const char *f1() { return "abc"; }\n',
 'fn def empty': 'void f1() {}\n',
 'fn def 1 local': 'void f1() { int a; a = 1; }\n',
 'fn def 2 locals': 'void f1() { int a, b; a = 1; b = a; }\n',
 'fn def block local': 'void f1(int c) { if (c) { int a = c; a++; } }\n',
 'fn def param': 'void f1(int p) { }\n',
 'template decl': 'template<class T> struct TT { T v; };\n',
 'namespace-free const': 'const int K1 = 5;\n',
 'const used': 'const int K1 = 5;\nint g1[K1];\n',
}
if __name__ == '__main__':
    base = nextid('', 'empty')
    for i, (k, v) in enumerate(CASES.items()):
        print('%-26s %+d' % (k, nextid(v, 'c%d' % i) - base), flush=True)
