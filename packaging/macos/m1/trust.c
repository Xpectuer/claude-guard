#include "trust.h"
#include <sys/acl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <libproc.h>
#include <mach/vm_prot.h>
#include <spawn.h>
#include <fcntl.h>
#include <signal.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>
#include <limits.h>

int cg_acl(int fd) {
    acl_t acl = acl_get_fd_np(fd, ACL_TYPE_EXTENDED);
    if (!acl) return errno == ENOENT;
    if (acl_valid(acl)) { acl_free(acl); return 0; }
    acl_entry_t entry;
    int cursor = ACL_FIRST_ENTRY, safe = 0;
    for (;;) {
        if (acl_get_entry(acl,cursor,&entry)) { safe = errno == EINVAL; break; }
        acl_tag_t tag;
        if (acl_get_tag_type(entry,&tag) || tag != ACL_EXTENDED_DENY) break;
        cursor = ACL_NEXT_ENTRY;
    }
    acl_free(acl);
    return safe;
}
static int safe_fd(int fd, mode_t type, uid_t owner) {
    struct stat st;
    return fstat(fd,&st) == 0 && st.st_uid == owner && (st.st_mode & S_IFMT) == type &&
           !(st.st_mode & 022) && cg_acl(fd);
}
// Walk from a previously trusted directory. Reject aliases and check ACLs on
// each descriptor before resolving the next component.
int cg_open_beneath(int parent, const char *relative, int directory, uid_t owner) {
    char buf[PATH_MAX];
    if (strlcpy(buf,relative,sizeof(buf)) >= sizeof(buf) || !safe_fd(parent,S_IFDIR,owner)) return -1;
    int fd = dup(parent);
    char *rest = buf, *name;
    while (fd >= 0 && (name = strsep(&rest,"/"))) {
        if (!*name || !strcmp(name,".") || !strcmp(name,"..")) { close(fd); return -1; }
        int dir = rest != NULL || directory;
        int child = openat(fd,name,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK|(dir ? O_DIRECTORY : 0));
        close(fd);
        if (child < 0) return -1;
        if (!safe_fd(child,dir ? S_IFDIR : S_IFREG,owner)) { close(child); return -1; }
        fd = child;
    }
    return fd;
}
int cg_open_protected(const char *path, int directory) {
    if (*path != '/' || !path[1]) return -1;
    int root = open("/",O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    if (root < 0) return -1;
    int fd = cg_open_beneath(root,path+1,directory,0);
    close(root);
    return fd;
}
#include <stdio.h>
#include <CommonCrypto/CommonDigest.h>
int cg_pinned(int fd,const char *expected) {
    unsigned char digest[CC_SHA256_DIGEST_LENGTH], chunk[65536];
    CC_SHA256_CTX hash;
    CC_SHA256_Init(&hash);
    ssize_t n;
    if (lseek(fd,0,SEEK_SET) < 0) return 0;
    while ((n = read(fd,chunk,sizeof(chunk))) > 0) CC_SHA256_Update(&hash,chunk,(CC_LONG)n);
    if (n < 0) return 0;
    CC_SHA256_Final(digest,&hash);
    char hex[65];
    for (size_t i = 0; i < sizeof(digest); ++i) snprintf(hex+2*i,3,"%02x",digest[i]);
    return !strcmp(hex,expected);
}
int cg_mapped(pid_t pid,int fd) {
    struct stat st;
    struct proc_regionwithpathinfo region;
    return !fstat(fd,&st) && proc_pidinfo(pid,PROC_PIDREGIONPATHINFO,0,&region,sizeof(region)) == sizeof(region) &&
        !region.prp_prinfo.pri_offset && (region.prp_prinfo.pri_protection & VM_PROT_EXECUTE) &&
        region.prp_vip.vip_vi.vi_stat.vst_ino == st.st_ino &&
        region.prp_vip.vip_vi.vi_stat.vst_dev == st.st_dev;
}
// Check the suspended child's executable mapping against the already hashed
// descriptor. A replacement at the launch path cannot execute instructions.
int cg_run_argv(int fd, const char *path, uid_t owner, char *const argv[], int quiet) {
    struct stat st;
    if (!safe_fd(fd,S_IFREG,owner) || fstat(fd,&st) || !(st.st_mode & 0111)) return -1;
    posix_spawnattr_t attr;
    if (posix_spawnattr_init(&attr)) return -1;
    posix_spawn_file_actions_t actions;
    if (posix_spawn_file_actions_init(&actions)) { posix_spawnattr_destroy(&attr); return -1; }
    char *env[] = {"PATH=/usr/bin:/bin:/usr/sbin:/sbin","LC_ALL=C",NULL};
    pid_t pid;
    int rc = posix_spawnattr_setflags(&attr,POSIX_SPAWN_START_SUSPENDED);
    if (!rc && quiet) rc = posix_spawn_file_actions_addopen(&actions,1,"/dev/null",O_WRONLY,0);
    if (!rc && quiet) rc = posix_spawn_file_actions_adddup2(&actions,1,2);
    if (!rc) rc = posix_spawn(&pid,path,&actions,&attr,argv,env);
    posix_spawn_file_actions_destroy(&actions);
    posix_spawnattr_destroy(&attr);
    if (rc) return -1;
    struct proc_bsdinfo who;
    int ok = proc_pidinfo(pid,PROC_PIDTBSDINFO,0,&who,sizeof(who)) == sizeof(who) &&
        who.pbi_uid == owner && who.pbi_ppid == getpid() && cg_mapped(pid,fd);
    if (kill(pid,ok ? SIGCONT : SIGKILL)) ok = 0;
    int status;
    while (waitpid(pid,&status,0) < 0) if (errno != EINTR) return -1;
    return ok && WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

int cg_run_verified(int fd, const char *path, uid_t owner) {
    char *argv[] = {(char *)path,NULL};
    return cg_run_argv(fd,path,owner,argv,1);
}
#include <stdio.h>
#include <stdlib.h>
#include <ctype.h>
// A release's pin is issued by Installer Scripts, outside its payload. Publish
// complete bytes without replacing any previously issued value for the version.
int cg_install_pin(const char *version, const char *pin) {
    if (geteuid() || !*version || strspn(version,"0123456789.") != strlen(version) ||
        strlen(pin) != 64 || strspn(pin,"0123456789abcdef") != 64) return -1;
    int parent = cg_open_protected("/private/var/db",1);
    if (parent < 0) return -1;
    const char *dir = "com.claudeguard.recovery.pins";
    if (mkdirat(parent,dir,0755) && errno != EEXIST) { close(parent); return -1; }
    int store = cg_open_beneath(parent,dir,1,0);
    int sync_ok = !fsync(parent);
    close(parent);
    if (store < 0) return -1;
    char tmp[64], data[66], actual[66];
    snprintf(tmp,sizeof(tmp),".pin-%u-%u",getpid(),arc4random());
    snprintf(data,sizeof(data),"%s\n",pin);
    int fd = openat(store,tmp,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0644);
    if (fd < 0) { close(store); return -1; }
    int ok = sync_ok && safe_fd(fd,S_IFREG,0) && write(fd,data,65) == 65 && !fcntl(fd,F_FULLFSYNC) &&
        (!linkat(store,tmp,store,version,0) || errno == EEXIST);
    close(fd);
    unlinkat(store,tmp,0);
    fd = cg_open_beneath(store,version,0,0);
    ok = ok && fd >= 0 && read(fd,actual,sizeof(actual)) == 65 && !memcmp(actual,data,65) && !fsync(store);
    if (fd >= 0) close(fd);
    close(store);
    return ok ? 0 : -1;
}
