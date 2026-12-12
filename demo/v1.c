// language: C, file: v1.c, target: Windows x64 (exported demo DLL)
#include <string.h>

__declspec(dllexport) int parse_header(const char *s, int n) {
    if (n < 4) return -1;
    if (s[0] != 'H') return -2;
    if (s[1] != 'D') return -3;
    return n;
}

__declspec(dllexport) int checksum(const unsigned char *p, int n) {
    int sum = 0;
    for (int i = 0; i < n; i++) sum += p[i];
    return sum;
}

__declspec(dllexport) int clamp(int v, int lo, int hi) {
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}
