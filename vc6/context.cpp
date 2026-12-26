struct Item { int count; const char *one; const char *many; };
struct Page { const char **labels; const char *at(unsigned n) const { return labels[n]; } };
extern Item catalog[72];
extern Page *page;
extern "C" int __cdecl format(char *, const char *, ...);
inline const char *choose(int index, int n) {
    if (index < 0 || index >= 72) return 0;
    return n == 1 ? catalog[index].one : catalog[index].many;
}
extern "C" void show(char *out) { format(out, page->at(7), choose(10, 4)); }
extern "C" void later(char *out) { format(out, page->at(7), choose(10, 4)); }
extern "C" unsigned stable(unsigned n) { return n * 9 + 1; }
extern "C" void __cdecl output(int *, int *, int *, int, int);
extern int a, b, c, d, e, f;
extern "C" void orders(int n) {
    for (int i = 0; i < n; ++i) {
        output(&a, &b, &c, i + 71, 2048);
        output(&c, &a, &d, i + 12, 72);
        output(&e, &b, &a, i + 13, 4096);
        output(&d, &f, &b, i + 71, 2048);
    }
}
