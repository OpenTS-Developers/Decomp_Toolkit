extern "C" unsigned ProbeData;
extern "C" unsigned __cdecl AsmProbe(void);
extern "C" unsigned __cdecl CProbe(unsigned* p) { return *p; }
int main(void) { return AsmProbe() == 0x11223344UL ? 0 : 1; }
