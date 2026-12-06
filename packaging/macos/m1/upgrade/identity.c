#include <unistd.h>
#include <sys/attr.h>
#include <sys/acl.h>
#include <sys/stat.h>
#include <sys/param.h>
#include <libproc.h>
#include <uuid/uuid.h>
#include <errno.h>
#include <string.h>
extern int csops(pid_t, unsigned int, void *, size_t);
int cg_vol(int fd, char out[37]) {
    struct attrlist attrs = {.bitmapcount=ATTR_BIT_MAP_COUNT, .volattr=ATTR_VOL_UUID};
    struct { unsigned length; uuid_t id; } value = {0};
    if (fgetattrlist(fd,&attrs,&value,sizeof(value),0) || value.length != sizeof(value) || uuid_is_null(value.id)) return -1;
    uuid_unparse_upper(value.id,out);
    return 0;
}
int cg_acl(int fd) {
    acl_t acl = acl_get_fd_np(fd, ACL_TYPE_EXTENDED);
    if (!acl) return errno == ENOENT;
    acl_entry_t e;
    int next = ACL_FIRST_ENTRY, ok = 0;
    for (;;) {
        if (acl_get_entry(acl, next, &e)) { ok = errno == EINVAL; break; }
        acl_tag_t t;
        if (acl_get_tag_type(e,&t) || t != ACL_EXTENDED_DENY) break;
        next = ACL_NEXT_ENTRY;
    }
    acl_free(acl);
    return ok;
}
int cg_proc(pid_t pid, unsigned char hash[20], uint64_t *start) {
    struct proc_bsdinfo before, after;
    if (proc_pidinfo(pid,PROC_PIDTBSDINFO,0,&before,sizeof(before)) != sizeof(before) ||
        before.pbi_uid != 0 || before.pbi_ppid != 1 || csops(pid,5,hash,20) ||
        proc_pidinfo(pid,PROC_PIDTBSDINFO,0,&after,sizeof(after)) != sizeof(after) ||
        before.pbi_start_tvsec != after.pbi_start_tvsec || before.pbi_start_tvusec != after.pbi_start_tvusec) return -1;
    *start = before.pbi_start_tvsec * 1000000 + before.pbi_start_tvusec;
    return 0;
}
