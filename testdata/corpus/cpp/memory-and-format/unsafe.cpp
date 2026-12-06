// SPDX-License-Identifier: Apache-2.0
#include <cstdio>
#include <cstdlib>
#include <cstring>

struct Session {
    int role;
};

void handle_untrusted(const char* user_input, const char* cmd) {
    char buf[64];
    strcpy(buf, user_input);
    printf(user_input);
    system(cmd);

    Session* s = new Session{1};
    delete s;
    int leaked = s->role;
    (void)leaked;
}
