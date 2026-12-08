#include <compiler.h>
#include <kpmodule.h>
#include <hook.h>
#include <syscall.h>
#include <kputils.h>
#include <linux/uaccess.h>
#include <uapi/asm-generic/unistd.h>

KPM_NAME("kpm-spoofer");
KPM_VERSION("1.0.0");
KPM_LICENSE("GPL v2");

// Fungsi pencari teks manual
static int my_strstr(const char *haystack, const char *needle)
{
    while (*haystack) {
        const char *h = haystack;
        const char *n = needle;
        while (*h && *n && *h == *n) {
            h++;
            n++;
        }
        if (!*n) return 1;
        haystack++;
    }
    return 0;
}

// Definisi struct utsname manual
struct my_utsname {
    char sysname[65];
    char nodename[65];
    char release[65];
    char version[65];
    char machine[65];
    char domainname[65];
};

static const char fake_build_prop[] =
    "ro.product.brand=TECNO\n"
    "ro.product.model=TECNO SPARK 10\n"
    "ro.build.version.release=12\n"
    "ro.build.fingerprint=TECNO/TECNO-KI5/TECNO:12/SP1A.210812.016/220512V34:user/release-keys\n";

static int target_fds[1024] = {0};

static void before_openat(hook_fargs4_t *args, void *udata)
{
    const char __user *filename = (const char __user *)syscall_argn(args, 1);
    char kfilename[256];

    args->local.data0 = 0;
    if (filename && compat_strncpy_from_user(kfilename, filename, sizeof(kfilename)) > 0) {
        if (my_strstr(kfilename, "build.prop")) {
            args->local.data0 = 1;
        }
    }
}

static void after_openat(hook_fargs4_t *args, void *udata)
{
    long fd = (long)args->ret;
    if (args->local.data0 && fd >= 0 && fd < 1024) {
        target_fds[fd] = 1;
    }
}

static void after_read(hook_fargs3_t *args, void *udata)
{
    long ret = (long)args->ret;
    int fd = (int)syscall_argn(args, 0);
    char __user *buf = (char __user *)syscall_argn(args, 1);
    size_t count = (size_t)syscall_argn(args, 2);

    if (ret > 0 && fd >= 0 && fd < 1024 && target_fds[fd] == 1) {
        size_t len = sizeof(fake_build_prop) - 1;
        if (count > len) count = len;

        int copied = compat_copy_to_user(buf, fake_build_prop, count);
        if (copied > 0) {
            args->ret = copied;
        }
        target_fds[fd] = 0;
    }
}

static void after_uname(hook_fargs1_t *args, void *udata)
{
    long ret = (long)args->ret;
    struct my_utsname __user *name = (struct my_utsname __user *)syscall_argn(args, 0);

    if (ret == 0 && name) {
        compat_copy_to_user(name->release, "4.19.191-perf", 14);
    }
}

static long spoof_init(const char *args, const char *event, void *reserved)
{
    hook_syscalln(__NR_openat, 4, before_openat, after_openat, NULL);
    hook_syscalln(__NR_read, 3, NULL, after_read, NULL);
    hook_syscalln(__NR_uname, 1, NULL, after_uname, NULL);
    return 0;
}

static long spoof_exit(void *reserved)
{
    unhook_syscalln(__NR_openat, before_openat, after_openat);
    unhook_syscalln(__NR_read, NULL, after_read);
    unhook_syscalln(__NR_uname, NULL, after_uname);
    return 0;
}

KPM_INIT(spoof_init);
KPM_EXIT(spoof_exit);
