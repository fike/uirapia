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

void handle_safe_exec_and_scanf(const char* user_input, char* const argv[], char* const envp[]) {
    char buf[32];
    scanf("%*d %15s", buf);
    execl("/usr/bin/ls", "ls", "-la", user_input, NULL);
    execve("/usr/bin/git", argv, envp);
}
