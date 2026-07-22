/* Version comparison for MAJOR.MINOR.PATCH strings. */

#include <string.h>
#include "fwverify.h"

/* Returns <0, 0, or >0 as a is ordered before, equal to, or after b. */
int semver_cmp(const char *a, const char *b) {
    return strcmp(a, b);
}
