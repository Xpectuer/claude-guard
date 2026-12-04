#include <Security/Security.h>
#include <xpc/xpc.h>
#include <sys/stat.h>
#include <signal.h>
#include <limits.h>
#include <unistd.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

static unsigned generation = 1;
static struct stat approved;
static char expected[PATH_MAX];
static SecRequirementRef requirement;

static const char *decide(xpc_object_t msg, unsigned connected, uid_t uid, const char *service) {
    SecCodeRef sender = NULL;
    CFURLRef location = NULL;
    char path[PATH_MAX];
    struct stat current;
    const char *reason = "unknown-sender";
    if (SecCodeCreateWithXPCMessage(msg, 0, &sender) != errSecSuccess) goto done;
    reason = "code-rejected";
    if (SecCodeCheckValidity(sender, kSecCSStrictValidate, requirement) != errSecSuccess) goto done;
    reason = "installation-rejected";
    if (SecCodeCopyPath(sender, 0, &location) != errSecSuccess ||
        !CFURLGetFileSystemRepresentation(location, true, (UInt8 *)path, sizeof(path)) ||
        strcmp(path, expected) || lstat(path, &current) || !S_ISREG(current.st_mode) ||
        current.st_nlink != 1 || current.st_dev != approved.st_dev || current.st_ino != approved.st_ino) goto done;
    reason = "stale-connection";
    if (connected != generation) goto done;
    reason = "service-denied";
    const char *requested = xpc_dictionary_get_string(msg, "service");
    if (uid != getuid() || !requested || strcmp(requested, service)) goto done;
    reason = "observe-ok";
done:
    if (location) CFRelease(location);
    if (sender) CFRelease(sender);
    return reason;
}

int main(int argc, char **argv) {
    if (argc != 5 || getuid() == 0 || !realpath(argv[2], expected) || lstat(expected, &approved)) return 2;
    CFStringRef rule = CFStringCreateWithCString(NULL, argv[3], kCFStringEncodingUTF8);
    if (!rule || SecRequirementCreateWithString(rule, 0, &requirement) != errSecSuccess) return 3;
    dispatch_queue_t q = dispatch_get_main_queue();
    signal(SIGUSR1, SIG_IGN);
    dispatch_source_t changes = dispatch_source_create(DISPATCH_SOURCE_TYPE_SIGNAL, SIGUSR1, 0, q);
    dispatch_source_set_event_handler(changes, ^{ generation++; });
    dispatch_resume(changes);
    xpc_connection_t listener = xpc_connection_create_mach_service(argv[1], q, XPC_CONNECTION_MACH_SERVICE_LISTENER);
    xpc_connection_set_event_handler(listener, ^(xpc_object_t peer) {
        if (xpc_get_type(peer) != XPC_TYPE_CONNECTION) return;
        xpc_connection_set_target_queue(peer, q);
        unsigned connected = generation;
        xpc_connection_set_event_handler(peer, ^(xpc_object_t msg) {
            if (xpc_get_type(msg) != XPC_TYPE_DICTIONARY) return;
            const char *result = decide(msg, connected, xpc_connection_get_euid(peer), argv[4]);
            xpc_object_t reply = xpc_dictionary_create_reply(msg);
            if (!reply) return;
            xpc_dictionary_set_string(reply, "result", result);
            xpc_connection_send_message(peer, reply);
            xpc_release(reply);
        });
        xpc_connection_resume(peer);
    });
    xpc_connection_resume(listener);
    dispatch_main();
}
