extern "C" void __cdecl sink(unsigned *,unsigned *,unsigned,unsigned);
extern unsigned A[];
extern unsigned B[];
extern unsigned C[];
extern unsigned D[];
extern unsigned E[];
extern unsigned F[];
extern unsigned G[];
extern unsigned H[];
extern unsigned I[];
extern unsigned J[];
extern unsigned K[];
extern unsigned L[];
extern unsigned M[];
extern unsigned N[];
extern unsigned O[];
extern unsigned P[];
extern "C" unsigned test20(unsigned n, unsigned *p, unsigned x, unsigned y) {
    unsigned r=x,t=y,u=x+y,s=x^y;
    for (unsigned i=0;i<n;++i) {
        sink(&I[i], &L[i], p[i] - F[i], r | E[i]);
        if (A[i] + O[i]) r += C[i] & s;
        I[i] = u * L[i];
        s -= r - s;
        x += t ^ O[i];
        K[i] = G[i] + J[i];
        x = 55u & O[i];
        r += y ^ y;
        if (A[i] * x) r += 138u ^ K[i];
        if (y - A[i]) r += t - y;
    }
    return r+t+u+s+x+y;
}
extern "C" unsigned test315(unsigned n, unsigned *p, unsigned x, unsigned y) {
    unsigned r=x,t=y,u=x+y,s=x^y;
    for (unsigned i=0;i<n;++i) {
        sink(&I[i], &D[i], I[i] + u, y * y);
        if (p[i] & u) r += B[i] + I[i];
        P[i] = x ^ p[i];
        y = p[i] - x;
        K[i] = x ^ M[i];
        if (s - M[i]) r += u + p[i];
        P[i] = u ^ u;
        M[i] = p[i] + u;
        r = s * x;
        t += u * y;
        t = u + i;
        G[i] = i & C[i];
        t -= s + 475u;
        s ^= 219u + r;
        P[i] = t - u;
        sink(&P[i], &C[i], O[i] - K[i], 15u * u);
        sink(&C[i], &K[i], x + M[i], A[i] | P[i]);
        P[i] = t | G[i];
        y -= M[i] | I[i];
        H[i] = F[i] * C[i];
        x = t | r;
        s = y - u;
        if (C[i] + x) y += t ^ u;
        s += r & t;
        J[i] = G[i] & s;
    }
    return r+t+u+s+x+y;
}
extern "C" unsigned stable(unsigned t) { return t*9+1; }
