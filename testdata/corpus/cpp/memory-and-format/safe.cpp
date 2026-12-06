// SPDX-License-Identifier: Apache-2.0
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>

struct Session {
    int role;
};

// strcpy(buf, user_input); printf(user_input); system(cmd); in comments must not trigger.
void handle_safe(const char* user_input) {
    char buf[64];
    snprintf(buf, sizeof(buf), "%s", user_input);
    printf("User message: %s\n", buf);

    auto s = std::make_unique<Session>();
    s->role = 2;
}
