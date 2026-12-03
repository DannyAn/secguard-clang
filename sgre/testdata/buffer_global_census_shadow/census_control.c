/* Positive control: the cross-file census still resolves the file-scope
 * `stat[1]` (declared only in globals.c) when there is no local shadow, so a
 * constant out-of-bounds write is still flagged. */

int census_control(void) {
    stat[5] = 'x';
    return 0;
}
