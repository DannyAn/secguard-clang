/* A heuristic allocator wrapper: matches IsAllocator's "alloc" substring but is
 * NOT a declared byte-size allocator. Its first argument is a module id, not a
 * capacity, so constantAllocationSize must not read it as the buffer size. */

#include <stdlib.h>
#include <string.h>

void *svn_malloc(int module, size_t size);
void *my_alloc(size_t size);

int wrapper_alloc_secure(void) {
    char *dst = svn_malloc(7, 64);
    if (!dst) {
        return -1;
    }
    strcpy_s(dst, 64, "hello");
    return 0;
}

int single_arg_control(void) {
    char *buf = my_alloc(8);
    if (!buf) {
        return -1;
    }
    strcpy_s(buf, 16, "hello");
    return 0;
}
