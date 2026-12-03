/* Negative case: a local heap pointer named `stat` shadows the file-scope
 * `stat[1]` in globals.c. The census must not fabricate a 1-element capacity,
 * otherwise `stat[5]` (safe within the 64-byte malloc) is misreported as OOB. */

#include <stdlib.h>

int shadowed_local(void) {
    char *stat = malloc(64);
    if (!stat) {
        return -1;
    }
    stat[5] = 'x';
    return 0;
}
