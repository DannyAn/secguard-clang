/* The file-scope array `stat[1]` lives here. shadowed_local.c declares a local
 * heap pointer also named `stat`; the tree-wide GlobalArray census must not leak
 * this count-1 capacity into that local. census_control.c reads it directly (no
 * local shadow), so the census must still resolve it there. */

char stat[1];
