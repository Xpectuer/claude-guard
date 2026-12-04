// 第二步范围：零 PAC 写入。Desktop 跟随、事务与升级均不在本次放行内。
#include "protocol.h"
#include <Security/Security.h>
#include <dispatch/dispatch.h>
#include <xpc/xpc.h>
#include <os/log.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <unistd.h>

static SecRequirementRef caller_rule;
static uid_t allowed_uid;
static char service[37];
static struct stat installed;
static os_log_t request_log;
static dispatch_source_t idle;
static bool protected_item(const struct stat *s) {
    return s->st_uid == 0 && !(s->st_mode & 0022);
}
static bool load_approval(void) {
    struct stat s;
    if (lstat(INSTALL_DIR, &s) || !S_ISDIR(s.st_mode) || !protected_item(&s) ||
        lstat(CLIENT_PATH, &installed) || !S_ISREG(installed.st_mode) ||
        !protected_item(&installed) || installed.st_nlink != 1) return false;
    int fd = open(POLICY_PATH, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return false;
    if (fstat(fd, &s) || !S_ISREG(s.st_mode) || !protected_item(&s) || s.st_nlink != 1) {
        close(fd); return false;
    }
    FILE *f = fdopen(fd, "r");
    if (!f) { close(fd); return false; }
    char hash[41], extra;
    unsigned uid;
    int n = fscanf(f, "%40[0123456789abcdef] %u %36s %c", hash, &uid, service, &extra);
    fclose(f);
    if (n != 3 || strlen(hash) != 40 || !uid || !valid_uuid(service)) return false;
    allowed_uid = uid;
    CFStringRef text = CFStringCreateWithFormat(NULL,NULL,CFSTR("cdhash H\"%s\""),hash);
    OSStatus status = SecRequirementCreateWithString(text, 0, &caller_rule);
    CFRelease(text);
    return status == errSecSuccess;
}

static const char *decide(xpc_object_t message, uid_t uid) {
    SecCodeRef code = NULL;
    CFURLRef url = NULL;
    const char *result = "deny-code";
    if (SecCodeCreateWithXPCMessage(message, 0, &code) != errSecSuccess) goto done;
    if (SecCodeCheckValidity(code, kSecCSStrictValidate, caller_rule) != errSecSuccess) goto done;
    char path[PATH_MAX];
    struct stat s;
    result = "deny-installation";
    if (SecCodeCopyPath(code, 0, &url) != errSecSuccess ||
        !CFURLGetFileSystemRepresentation(url,true,(UInt8 *)path,sizeof(path)) ||
        strcmp(path,CLIENT_PATH) || lstat(path,&s) || !protected_item(&s) ||
        s.st_nlink != 1 || s.st_dev != installed.st_dev || s.st_ino != installed.st_ino) goto done;
    result = "deny-operator";
    if (uid != allowed_uid || stat("/dev/console",&s) || s.st_uid != uid) goto done;
    result = "deny-service";
    const char *requested = xpc_dictionary_get_string(message,"service");
    if (!requested || strcmp(requested,service)) goto done;
    result = "deny-operation";
    const char *op = xpc_dictionary_get_string(message,"op");
    if (op && !strcmp(op,"observe") && xpc_dictionary_get_count(message)==3) result="observe-ok";
done:
    if (url) CFRelease(url);
    if (code) CFRelease(code);
    return result;
}

static void reset_idle(void) {
    dispatch_source_set_timer(idle, dispatch_time(DISPATCH_TIME_NOW, 30*NSEC_PER_SEC),
                              DISPATCH_TIME_FOREVER, 0);
}
int main(void) {
    if (geteuid() != 0 || !load_approval()) return 78;
    dispatch_queue_t queue = dispatch_get_main_queue();
    request_log=os_log_create(MACH_NAME,"requests");
    idle=dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER,0,0,queue);
    dispatch_source_set_event_handler(idle, ^{ os_log(request_log,"idle-exit"); exit(0); });
    reset_idle(); dispatch_resume(idle);
    xpc_connection_t listener=xpc_connection_create_mach_service(MACH_NAME,queue,XPC_CONNECTION_MACH_SERVICE_LISTENER);
    xpc_connection_set_event_handler(listener, ^(xpc_object_t peer){
        if (xpc_get_type(peer)!=XPC_TYPE_CONNECTION) return;
        xpc_connection_set_target_queue(peer,queue);
        xpc_connection_set_event_handler(peer, ^(xpc_object_t msg){
            if (xpc_get_type(msg)!=XPC_TYPE_DICTIONARY) return;
            const char *id=xpc_dictionary_get_string(msg,"id");
            if (!valid_uuid(id)) { xpc_connection_cancel(peer); return; }
            const char *decision=decide(msg,xpc_connection_get_euid(peer));
            os_log(request_log,"id=%{public}s decision=%{public}s",id,decision);
            if (!strcmp(decision,"observe-ok")) reset_idle();
            xpc_object_t reply=xpc_dictionary_create_reply(msg);
            if (!reply) return;
            xpc_dictionary_set_string(reply,"id",id);
            xpc_dictionary_set_string(reply,"decision",decision);
            xpc_connection_send_message(peer,reply);
            xpc_release(reply);
        });
        xpc_connection_resume(peer);
    });
    xpc_connection_resume(listener); dispatch_main();
}
