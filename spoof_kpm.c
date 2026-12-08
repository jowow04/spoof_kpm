#include <compiler.h>
#include <kpmodule.h>
#include <hook.h>
#include <kallsyms.h>
#include <kputils.h>

#define __NR_openat 56
#define __NR_read 63
#define __NR_uname 160

KPM_NAME("kpm-spoofer");
KPM_VERSION("1.0.0");
KPM_LICENSE("GPL v2");

// Fungsi pencari teks manual
static int my_strstr(const char *haystack, const char *needle) {
    while (*haystack) {
        const char *h = haystack;
        const char *n = needle;
        while (*h && *n && *h == *n) { h++; n++; }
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

static char fake_build_prop[512] = 
    "ro.product.brand=TECNO\n"
    "ro.product.model=TECNO SPARK 10\n"
    "ro.build.version.release=12\n"
    "ro.build.fingerprint=TECNO/TECNO-KI5/TECNO:12/SP1A.210812.016/220512V34:user/release-keys\n";

static int target_fds[1024] = {0};

// ==========================================
// DEKLARASI FUNGSI (Menggunakan Tipe Data Spesifik)
// ==========================================
static void after_openat(hook_fargs4_t *args, void *udata);
static void after_read(hook_fargs3_t *args, void *udata);
static void after_uname(hook_fargs1_t *args, void *udata);

static void after_openat(hook_fargs4_t *args, void *udata) {
    if (args->ret < 0 || args->ret >= 1024) return;
    const char *filename = (const char *)syscall_argn(args, 1);
    char kfilename[256];
    if (compat_strncpy_from_user(kfilename, filename, sizeof(kfilename)) > 0) {
        if (my_strstr(kfilename, "build.prop")) {
            target_fds[args->ret] = 1; 
        }
    }
}

static void after_read(hook_fargs3_t *args, void *udata) {
    int fd = (int)syscall_argn(args, 0);
    if (fd < 0 || fd >= 1024 || target_fds[fd] == 0) return;
    if (args->ret <= 0) return;

    char *buf = (char *)syscall_argn(args, 1);
    size_t count = (size_t)syscall_argn(args, 2);
    size_t len = 250; 

    if (count > len) count = len;

    if (compat_copy_to_user(buf, fake_build_prop, count) == 0) {
        args->ret = count;
    }
}

static void after_uname(hook_fargs1_t *args, void *udata) {
    if (args->ret != 0) return;
    struct my_utsname *name = (struct my_utsname *)syscall_argn(args, 0);
    if (name) {
        compat_copy_to_user(name->release, "4.19.191-perf", 13);
    }
}

// ==========================================
// INIT & EXIT (Menggunakan fp_hook_syscalln)
// ==========================================
static long spoof_init(const char *args, const char *event, void *reserved) {
    fp_hook_syscalln(__NR_openat, 4, 0, after_openat, 0);
    fp_hook_syscalln(__NR_read, 3, 0, after_read, 0);
    fp_hook_syscalln(__NR_uname, 1, 0, after_uname, 0);
    return 0;
}

static long spoof_exit(void *reserved) {
    fp_unhook_syscalln(__NR_openat, 0, after_openat);
    fp_unhook_syscalln(__NR_read, 0, after_read);
    fp_unhook_syscalln(__NR_uname, 0, after_uname);
    return 0;
}

KPM_INIT(spoof_init);
KPM_EXIT(spoof_exit);
