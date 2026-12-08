// The independently authenticated entry and delivery are provisioned by the
// administrator in the fixed, root-protected directory named in wrapper-pins.h.
#include <spawn.h>
#include <sys/wait.h>
#include <stdio.h>
#include <unistd.h>
#include "wrapper-pins.h"
int cg_open_protected(const char *,int);
int cg_pinned(int,const char *);
int cg_mapped(pid_t,int);
int cg_run_argv(int,const char *,uid_t,char *const[],int);
static int checked(const char *path,const char *pin) {
    int fd = cg_open_protected(path,0);
    if (fd >= 0 && cg_pinned(fd,pin)) return fd;
    if (fd >= 0) close(fd);
    return -1;
}
static int execute(const char *path,const char *pin,char *arg) {
    int fd = checked(path,pin);
    if (fd < 0) return 77;
    char *args[] = {(char *)path,arg,NULL};
    int rc = cg_run_argv(fd,path,0,args,0);
    close(fd);
    return rc;
}
int main(void) {
    int entry = cg_open_protected(DIR "/install-verified",0);
    if (geteuid() || entry < 0 || !cg_mapped(getpid(),entry)) {
        fputs("仅接受管理员独立核准的固定安装入口 " DIR "/install-verified\n",stderr);
        return 77;
    }
    close(entry);
    int pkg = checked(PACKAGE,PACKAGE_SHA);
    if (pkg < 0) return 77;
    char *args[] = {"/usr/sbin/installer","-pkg",PACKAGE,"-target","/",NULL};
    char *env[] = {"PATH=/usr/bin:/bin:/usr/sbin:/sbin","LC_ALL=C",NULL};
    pid_t pid;
    int status;
    if (posix_spawn(&pid,args[0],NULL,NULL,args,env) || waitpid(pid,&status,0) != pid ||
        !WIFEXITED(status) || WEXITSTATUS(status)) return 77;
    close(pkg);
    for (int i = 0; i < 10; ++i) {
        int rc = execute(DIR "/verify-release",VERIFY_SHA,NULL);
        if (rc == 0) {
#ifdef FINALIZE_SHA
            return execute(DIR "/installer-transaction",FINALIZE_SHA,"finalize") == 0 ? 0 : 77;
#else
            return 0;
#endif
        }
        if (rc != 75) return 77;
        sleep(1);
    }
    return 77;
}
