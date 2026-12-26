inline unsigned leaf(unsigned v, volatile unsigned *p)
{
    v=(v*33u)^p[2];
    v=(v*33u)^p[4];
    v=(v*33u)^p[6];
    return v;
}
inline unsigned wrap(unsigned v, volatile unsigned *p)
{
    return leaf(v,p);
}
extern "C" unsigned outer(unsigned v, volatile unsigned *p)
{
    return wrap(v,p);
}
extern "C" unsigned stable(unsigned v) { return v+1; }
