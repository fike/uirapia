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

void handle_assigned_and_exec(char* dst, const char* src, const char* cmd, char* const argv[], char* const envp[]) {
    int rc = 0;
    char buf[32];
    rc = system(cmd);
    scanf("%*d %s", buf);
    execvp("/bin/sh", argv);
    (void)dst; (void)src; (void)rc; (void)envp;
}
