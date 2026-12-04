#include <xpc/xpc.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#ifndef BUILD
#define BUILD "candidate"
#endif
int main(int argc, char **argv) {
    if (argc < 3 || argc > 4 || getuid() == 0) return 2;
    alarm(15);
    xpc_connection_t peer = xpc_connection_create_mach_service(argv[1], NULL, 0);
    xpc_connection_set_event_handler(peer, ^(xpc_object_t event) { (void)event; });
    xpc_connection_resume(peer);
    for (int n = 0; n < (argc == 4 ? 2 : 1); n++) {
        if (n && getchar() == EOF) return 3;
        xpc_object_t msg = xpc_dictionary_create(NULL, NULL, 0);
        xpc_dictionary_set_string(msg, "service", argv[2]);
        xpc_object_t answer = xpc_connection_send_message_with_reply_sync(peer, msg);
        if (xpc_get_type(answer) != XPC_TYPE_DICTIONARY) return 4;
        printf("%s %s\n", BUILD, xpc_dictionary_get_string(answer, "result")); fflush(stdout);
        xpc_release(answer); xpc_release(msg);
    }
    return 0;
}
