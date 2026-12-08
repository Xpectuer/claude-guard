#include <stdint.h>
#include <sys/types.h>
#include <libproc.h>
#include <string.h>
extern int csops(pid_t, unsigned int, void *, size_t);

/* Kernel-reported cdhash of the executing image, independent of the pathname. */
int running_image(pid_t pid, const char *expected, unsigned char digest[20]) {
    char path[PROC_PIDPATHINFO_MAXSIZE] = {0};
    struct proc_bsdinfo before, after;
    if (proc_pidinfo(pid,PROC_PIDTBSDINFO,0,&before,sizeof before) != sizeof before ||
        before.pbi_uid != 0 || before.pbi_ppid != 1 ||
        proc_pidpath(pid,path,sizeof path) <= 0 || strcmp(path,expected) ||
        csops(pid,5,digest,20) ||
        proc_pidinfo(pid,PROC_PIDTBSDINFO,0,&after,sizeof after) != sizeof after ||
        after.pbi_uid != 0 || after.pbi_ppid != 1 ||
        before.pbi_start_tvsec != after.pbi_start_tvsec || before.pbi_start_tvusec != after.pbi_start_tvusec) return -1;
    return 0;
}

/* Keep the API result and errno separate. csops does not return a byte count. */
#include <errno.h>
int cg_image_path(pid_t pid, char *out, unsigned capacity, int *failure_errno) {
    errno = 0;
    int rc = proc_pidpath(pid, out, capacity);
    *failure_errno = rc <= 0 ? errno : 0;
    return rc;
}
int cg_image_digest(pid_t pid, unsigned char *out, unsigned requested, int *failure_errno) {
    errno = 0;
    int rc = csops(pid, 5, out, requested);
    *failure_errno = rc != 0 ? errno : 0;
    return rc;
}

#include <mach/vm_prot.h>
/* These pinned thin arm64 QA executables have an RX file-backed __TEXT at
 * offset zero in the first region. Refuse unknown layouts rather than
 * selecting an arbitrary later mapping with matching bytes. */
int cg_qa_exec_region(pid_t pid, uint64_t *device, uint64_t *inode, uint64_t *start, int *failure_errno) {
    struct proc_bsdinfo before, after;
    struct proc_regionwithpathinfo region;
    *failure_errno = 0;
    if (proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &before, sizeof before) != sizeof before) {
        *failure_errno = errno; return -1;
    }
    errno = 0;
    int n = proc_pidinfo(pid, PROC_PIDREGIONPATHINFO, 0, &region, sizeof region);
    if (n != sizeof region) { *failure_errno = errno; return -2; }
    if (region.prp_prinfo.pri_offset || !(region.prp_prinfo.pri_protection & VM_PROT_EXECUTE) ||
        !(region.prp_prinfo.pri_protection & VM_PROT_READ) || !region.prp_vip.vip_vi.vi_stat.vst_ino) return -3;
    if (proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &after, sizeof after) != sizeof after) {
        *failure_errno = errno; return -4;
    }
    if (before.pbi_start_tvsec != after.pbi_start_tvsec || before.pbi_start_tvusec != after.pbi_start_tvusec) return -5;
    *device = (uint32_t)region.prp_vip.vip_vi.vi_stat.vst_dev;
    *inode = region.prp_vip.vip_vi.vi_stat.vst_ino;
    *start = before.pbi_start_tvsec * 1000000 + before.pbi_start_tvusec;
    return 0;
}
