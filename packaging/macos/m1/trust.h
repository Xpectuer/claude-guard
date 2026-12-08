#ifndef CLAUDE_GUARD_M1_TRUST_H
#define CLAUDE_GUARD_M1_TRUST_H

#include <stdint.h>
#include <sys/types.h>

int cg_acl(int fd);
int cg_open_beneath(int parent, const char *relative, int directory, uid_t owner);
int cg_open_protected(const char *path, int directory);
int cg_pinned(int fd, const char *expected);
int cg_mapped(pid_t pid, int fd);
int cg_run_argv(int fd, const char *path, uid_t owner, char *const argv[], int quiet);
int cg_run_verified(int fd, const char *path, uid_t owner);
int cg_install_pin(const char *version, const char *pin);

int cg_vol(int fd, char out[37]);
int cg_proc(pid_t pid, unsigned char hash[20], uint64_t *start);

#endif
