// 第二步范围：零 PAC 写入。Desktop 跟随、事务与升级均不在本次放行内。
#define MACH_NAME "org.claudeguard.qa.pac-observe-v2"
#define INSTALL_DIR "/Library/GuardPACObservation"
#define CLIENT_PATH INSTALL_DIR "/client"
#define POLICY_PATH INSTALL_DIR "/approval"
#include <stdbool.h>
#include <string.h>
#include <uuid/uuid.h>
static inline bool valid_uuid(const char *s) {
    uuid_t u;
    return s && strlen(s) == 36 && uuid_parse(s, u) == 0;
}
