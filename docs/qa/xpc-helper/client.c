// 第二步范围：零 PAC 写入。Desktop 跟随、事务与升级均不在本次放行内。
#include "protocol.h"
#include <xpc/xpc.h>
#include <stdio.h>
#include <unistd.h>
static void timed_out(int sig) {
    (void)sig;
    static const char text[]="transport-timeout\n";
    write(STDERR_FILENO,text,sizeof(text)-1); _exit(70);
}
int main(int argc,char **argv) {
    if (argc!=4 || !valid_uuid(argv[1]) || !valid_uuid(argv[2]) || getuid()==0) return 64;
    printf("id=%s\n",argv[1]); fflush(stdout);
    signal(SIGALRM,timed_out); alarm(10);
    xpc_connection_t peer=xpc_connection_create_mach_service(MACH_NAME,NULL,XPC_CONNECTION_MACH_SERVICE_PRIVILEGED);
    xpc_connection_set_event_handler(peer, ^(xpc_object_t event){(void)event;});
    if (xpc_connection_set_peer_code_signing_requirement(peer,SERVER_RULE)) return 72;
    xpc_connection_resume(peer);
    xpc_object_t msg=xpc_dictionary_create(NULL,NULL,0);
    xpc_dictionary_set_string(msg,"id",argv[1]); xpc_dictionary_set_string(msg,"service",argv[2]);
    xpc_dictionary_set_string(msg,"op",argv[3]);
    xpc_object_t reply=xpc_connection_send_message_with_reply_sync(peer,msg);
    alarm(0);
    if (reply==XPC_ERROR_PEER_CODE_SIGNING_REQUIREMENT) { fputs("server-identity-rejected\n",stderr);return 72; }
    if (xpc_get_type(reply)!=XPC_TYPE_DICTIONARY) { fputs("transport-no-reply\n",stderr);return 70; }
    const char *id=xpc_dictionary_get_string(reply,"id"), *result=xpc_dictionary_get_string(reply,"decision");
    if (!id || strcmp(id,argv[1]) || !result) return 71;
    printf("id=%s decision=%s\n",id,result);
    if (!strcmp(result,"observe-ok")) return 0;
    return !strncmp(result,"deny-",5) ? 77 : 71;
}
