// language: C, file: v2.c, target: Windows x64 (exported demo DLL)
#include <string.h>

__declspec(dllexport) int parse_header(const char *s, int n) {
    if (n < 8) return -1;            // changed bound
    if (s[0] != 'H') return -2;
    if (s[1] != 'D') return -3;
    if (s[2] != 'R') return -4;
    return n;
}

__declspec(dllexport) int checksum(const unsigned char *p, int n) {
    unsigned int sum = 0;
    for (int i = 0; i < n; i++) sum = sum * 31u + p[i];   // changed algorithm
    return (int)sum;
}

__declspec(dllexport) int clamp(int v, int lo, int hi) {
    return v < lo ? lo : (v > hi ? hi : v);
}

__declspec(dllexport) int newly_added(const char *s) {
    int i = 0;
    while (s[i]) i++;
    return i;
}
