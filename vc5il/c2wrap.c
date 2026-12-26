/* Diagnostic C2 front: log argv, snapshot IL files named by -il<prefix>, then run the real C2. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <process.h>
#ifndef REAL_C2
#error Build with mkwrap.py, which defines REAL_C2 as the checked VC5 C2.EXE path (C2WRAP_REAL overrides it at run time).
#endif
static const char *REAL = REAL_C2;
int main(int argc, char **argv)
{
	char log[MAX_PATH], pat[MAX_PATH], src[MAX_PATH], dst[MAX_PATH];
	const char *dir = getenv("C2WRAP_DIR");
	const char *real = getenv("C2WRAP_REAL");
	FILE *f; int i; WIN32_FIND_DATA fd; HANDLE h; char *q[256];
	if (!dir) dir = "c2wrap";
	if (!real) real = REAL;
	sprintf(log, "%s/argv.txt", dir);
	f = fopen(log, "a");
	if (f) {
		for (i = 0; i < argc; i++) fprintf(f, "[%d] %s\n", i, argv[i]);
		{ extern char **_environ; char **e; for (e = _environ; *e; e++) if (!strncmp(*e, "MSC_", 4)) fprintf(f, "ENV %s\n", *e); }
		fprintf(f, "----\n"); fclose(f);
	}
	{
		const char *flags = getenv("MSC_CMD_FLAGS");
		const char *il = flags ? strstr(flags, "-il ") : 0;
		static char prefix[MAX_PATH];
		if (il) {
			char *e;
			strncpy(prefix, il + 4, MAX_PATH - 1);
			e = strchr(prefix, ' '); if (e) *e = 0;
		}
		if (il) {
			char *p = prefix, *slash, *slash2;
			sprintf(pat, "%s*", p);
			strcpy(src, p);
			slash = strrchr(src, 92); slash2 = strrchr(src, '/');
			if (slash2 > slash) slash = slash2;
			if (slash) slash[1] = 0; else src[0] = 0;
			h = FindFirstFile(pat, &fd);
			if (h != INVALID_HANDLE_VALUE) {
				do {
					char from[MAX_PATH];
					sprintf(from, "%s%s", src, fd.cFileName);
					sprintf(dst, "%s/%s", dir, fd.cFileName);
					CopyFile(from, dst, FALSE);
				} while (FindNextFile(h, &fd));
				FindClose(h);
			}
		}
	}
	for (i = 0; i < argc && i < 250; i++) {
		if (strchr(argv[i], ' ')) { char *b = malloc(strlen(argv[i]) + 3); sprintf(b, "\"%s\"", argv[i]); q[i] = b; }
		else q[i] = argv[i];
	}
	q[i] = 0;
	return _spawnv(_P_WAIT, real, q);
}
