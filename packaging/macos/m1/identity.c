#include <stdint.h>
#include <sys/types.h>
#include <libproc.h>
#include <string.h>
extern int csops(pid_t, unsigned int, void *, size_t);

/* Kernel-reported cdhash of the executing image, independent of the pathname. */
int running_image(pid_t pid, const char *expected, unsigned char digest[20]) {
    char path[PROC_PIDPATHINFO_MAXSIZE] = {0};
    if (proc_pidpath(pid, path, sizeof path) <= 0 || strcmp(path, expected)) return -1;
    return csops(pid, 5 /* CS_OPS_CDHASH */, digest, 20);
}
