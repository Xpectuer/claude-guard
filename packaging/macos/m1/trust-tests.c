// Uses only a disposable directory and a harmless executable that immediately exits.
#include <string.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>
int cg_open_beneath(int,const char *,int,uid_t);
int cg_run_verified(int,const char *,uid_t);
int cg_pinned(int,const char *);
int main(int argc, char **argv) {
    if (argc != 5) return 1;
    int root = open(argv[1],O_RDONLY|O_DIRECTORY);
    int fd = cg_open_beneath(root,"parent/test",0,geteuid());
    if (!strcmp(argv[3],"refuse")) return fd >= 0;
    if (fd < 0) return 1;
    uid_t owner = !strcmp(argv[3],"wrong-owner") ? geteuid()+1 : geteuid();
    int rc = cg_pinned(fd,argv[4]) ? cg_run_verified(fd,argv[2],owner) : -1;
    return !strcmp(argv[3],"run") ? rc != 0 : rc == 0;
}
