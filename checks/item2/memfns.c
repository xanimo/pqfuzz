/* Plain memset, memcpy, memmove and memcmp for the Binsec harnesses: the analysis starts at
 * main and skips glibc's IFUNC resolution, so the libc versions would jump through
 * unrelocated pointers. Same semantics, byte by byte. */
#include <stddef.h>
void* memset(void* d, int c, size_t n) { volatile unsigned char* p = d; while (n--) *p++ = (unsigned char)c; return d; }
void* memcpy(void* d, const void* s, size_t n) { unsigned char* p = d; const unsigned char* q = s; while (n--) *p++ = *q++; return d; }
void* memmove(void* d, const void* s, size_t n)
{ unsigned char* p = d; const unsigned char* q = s;
  if (p < q) while (n--) *p++ = *q++; else { p += n; q += n; while (n--) *--p = *--q; } return d; }
int memcmp(const void* a, const void* b, size_t n)
{ const unsigned char* p = a; const unsigned char* q = b; for (; n; n--, p++, q++) if (*p != *q) return *p - *q; return 0; }
