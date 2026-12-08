// Privileged entry installed by the independent repair-tools Installer.
int cg_pinned(int,const char *);
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include "repair-pins.h"
int cg_open_protected(const char *,int);
int cg_run_argv(int,const char *,uid_t,char *const[],int);
int main(int argc,char **argv) {
    if (geteuid() || argc != 3 || strlen(argv[2]) != 64 ||
        strspn(argv[2],"0123456789abcdef") != 64) return 77;
    const struct pin *pin = NULL;
    for (size_t i = 0; i < sizeof(pins)/sizeof(*pins); ++i)
        if (!strcmp(argv[1],pins[i].name)) pin = &pins[i];
    if (!pin) return 77;
    int fd = cg_open_protected(pin->path,0);
    if (fd < 0) return 77;
    if (!cg_pinned(fd,pin->sha)) return 77;
    char *args[] = {(char *)pin->path,"repair",argv[2],NULL};
    int rc = cg_run_argv(fd,pin->path,0,args,0);
    close(fd);
    return rc == 0 ? 0 : 77;
}
