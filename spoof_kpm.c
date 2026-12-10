#include <compiler.h>
#include <kpmodule.h>
#include <hook.h>
#include <syscall.h>
#include <kputils.h>
#include <linux/uaccess.h>
#include <uapi/asm-generic/unistd.h>

KPM_NAME("kpm-spoofer");
KPM_VERSION("1.6.1");
KPM_LICENSE("GPL v2");

#ifdef __NR_newfstatat
#define KPM_NR_FSTATAT __NR_newfstatat
#elif defined(__NR3264_fstatat)
#define KPM_NR_FSTATAT __NR3264_fstatat
#endif

// ==========================================
// HELPER MANDIRI (Tanpa libc / -nostdinc)
// ==========================================
static size_t my_strlen(const char *s)
{
    size_t n = 0;
    while (s && s[n]) n++;
    return n;
}

static long my_find(const char *haystack, const char *needle)
{
    const char *p = haystack;
    if (!haystack || !needle || !*needle) return -1;
    while (*p) {
        const char *h = p;
        const char *n = needle;
        while (*h && *n && *h == *n) {
            h++;
            n++;
        }
        if (!*n) return (long)(p - haystack);
        p++;
    }
    return -1;
}

static int my_strstr(const char *haystack, const char *needle)
{
    return my_find(haystack, needle) >= 0;
}

static int my_streq(const char *a, const char *b)
{
    while (*a && *b) {
        if (*a != *b) return 0;
        a++;
        b++;
    }
    return *a == *b;
}

static int my_strncmp(const char *a, const char *b, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        if (a[i] != b[i] || !a[i] || !b[i]) {
            return (unsigned char)a[i] - (unsigned char)b[i];
        }
    }
    return 0;
}

static int my_strend(const char *s, const char *suf)
{
    size_t slen = my_strlen(s);
    size_t ulen = my_strlen(suf);
    if (slen < ulen) return 0;
    return my_streq(s + (slen - ulen), suf);
}

static void my_strlcpy(char *dst, const char *src, size_t size)
{
    size_t i = 0;
    if (size == 0) return;
    while (i + 1 < size && src[i]) {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
}

static void my_strlcat(char *dst, const char *src, size_t size)
{
    size_t dlen = my_strlen(dst);
    if (dlen >= size) return;
    my_strlcpy(dst + dlen, src, size - dlen);
}

static int is_uid_app(void)
{
    unsigned int uid = (unsigned int)current_uid();
    return (uid % 100000U) >= 10000U;
}

// ==========================================
// DATA PROFIL DINAMIS DI MEMORI KERNEL
// ==========================================
struct my_utsname {
    char sysname[65];
    char nodename[65];
    char release[65];
    char version[65];
    char machine[65];
    char domainname[65];
};

static int g_enabled = 1;
static char g_brand[64] = "Xiaomi";
static char g_model[64] = "Redmi Note 7";
static char g_device[64] = "lavender";
static char g_android_ver[16] = "10";
static char g_fingerprint[256] = "xiaomi/lavender/lavender:10/QKQ1.190910.002/V12.5.1.0.QFGMIXM:user/release-keys";
static char g_krelease[65] = "4.4.205-perf-g7a8b9c0";
static char g_soc_serial[32] = "29481057";
static char g_soc_machine[32] = "SDM660";
static char g_soc_id[16] = "317";

static char fake_build_prop[1024] = {0};
static size_t g_build_prop_len = 0;

static char fake_proc_version[256] = {0};
static size_t g_proc_version_len = 0;

static char fake_soc_serial[36] = {0};
static size_t g_soc_serial_len = 0;

static char fake_soc_machine[36] = {0};
static size_t g_soc_machine_len = 0;

static char fake_soc_id[20] = {0};
static size_t g_soc_id_len = 0;

static char fake_cpuinfo[2560] = {0};
static size_t g_cpuinfo_len = 0;

// 0=normal, 1=build.prop, 2=/proc/version, 3=soc_serial, 4=soc_machine, 5=soc_id, 6=cpuinfo, 7=mounts/mountinfo
static int target_fds[1024] = {0};
static size_t fd_offset[1024] = {0};

static void rebuild_spoof_buffers(void)
{
    int core;

    fake_build_prop[0] = '\0';
    my_strlcat(fake_build_prop, "ro.product.brand=", sizeof(fake_build_prop));
    my_strlcat(fake_build_prop, g_brand, sizeof(fake_build_prop));
    my_strlcat(fake_build_prop, "\nro.product.model=", sizeof(fake_build_prop));
    my_strlcat(fake_build_prop, g_model, sizeof(fake_build_prop));
    my_strlcat(fake_build_prop, "\nro.product.device=", sizeof(fake_build_prop));
    my_strlcat(fake_build_prop, g_device, sizeof(fake_build_prop));
    my_strlcat(fake_build_prop, "\nro.build.version.release=", sizeof(fake_build_prop));
    my_strlcat(fake_build_prop, g_android_ver, sizeof(fake_build_prop));
    my_strlcat(fake_build_prop, "\nro.build.fingerprint=", sizeof(fake_build_prop));
    my_strlcat(fake_build_prop, g_fingerprint, sizeof(fake_build_prop));
    my_strlcat(fake_build_prop, "\nro.build.flavor=", sizeof(fake_build_prop));
    my_strlcat(fake_build_prop, g_device, sizeof(fake_build_prop));
    my_strlcat(fake_build_prop, "-user\nro.build.tags=release-keys\nro.build.type=user\nro.build.user=android-build\n", sizeof(fake_build_prop));
    g_build_prop_len = my_strlen(fake_build_prop);

    fake_proc_version[0] = '\0';
    my_strlcat(fake_proc_version, "Linux version ", sizeof(fake_proc_version));
    my_strlcat(fake_proc_version, g_krelease, sizeof(fake_proc_version));
    my_strlcat(fake_proc_version, " (builder@android) (clang version 10.0.7) #1 SMP PREEMPT\n", sizeof(fake_proc_version));
    g_proc_version_len = my_strlen(fake_proc_version);

    fake_soc_serial[0] = '\0';
    my_strlcat(fake_soc_serial, g_soc_serial, sizeof(fake_soc_serial));
    my_strlcat(fake_soc_serial, "\n", sizeof(fake_soc_serial));
    g_soc_serial_len = my_strlen(fake_soc_serial);

    fake_soc_machine[0] = '\0';
    my_strlcat(fake_soc_machine, g_soc_machine, sizeof(fake_soc_machine));
    my_strlcat(fake_soc_machine, "\n", sizeof(fake_soc_machine));
    g_soc_machine_len = my_strlen(fake_soc_machine);

    fake_soc_id[0] = '\0';
    my_strlcat(fake_soc_id, g_soc_id, sizeof(fake_soc_id));
    my_strlcat(fake_soc_id, "\n", sizeof(fake_soc_id));
    g_soc_id_len = my_strlen(fake_soc_id);

    fake_cpuinfo[0] = '\0';
    for (core = 0; core < 8; core++) {
        char num[2];
        num[0] = (char)('0' + core);
        num[1] = '\0';

        my_strlcat(fake_cpuinfo, "processor\t: ", sizeof(fake_cpuinfo));
        my_strlcat(fake_cpuinfo, num, sizeof(fake_cpuinfo));
        my_strlcat(fake_cpuinfo, "\nBogoMIPS\t: 38.40\n", sizeof(fake_cpuinfo));
        my_strlcat(fake_cpuinfo, "Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32\n", sizeof(fake_cpuinfo));
        my_strlcat(fake_cpuinfo, "CPU implementer\t: 0x51\n", sizeof(fake_cpuinfo));
        my_strlcat(fake_cpuinfo, "CPU architecture: 8\n", sizeof(fake_cpuinfo));
        my_strlcat(fake_cpuinfo, "CPU variant\t: 0xa\n", sizeof(fake_cpuinfo));
        my_strlcat(fake_cpuinfo, core < 4 ? "CPU part\t: 0x801\n" : "CPU part\t: 0x800\n", sizeof(fake_cpuinfo));
        my_strlcat(fake_cpuinfo, "CPU revision\t: 2\n\n", sizeof(fake_cpuinfo));
    }
    my_strlcat(fake_cpuinfo, "Hardware\t: Qualcomm Technologies, Inc ", sizeof(fake_cpuinfo));
    my_strlcat(fake_cpuinfo, g_soc_machine, sizeof(fake_cpuinfo));
    my_strlcat(fake_cpuinfo, "\n", sizeof(fake_cpuinfo));
    g_cpuinfo_len = my_strlen(fake_cpuinfo);
}

static void reply_user(char *__user out_msg, int outlen, const char *msg)
{
    size_t len;
    if (!out_msg || outlen <= 0 || !msg) return;
    len = my_strlen(msg) + 1;
    if (len > (size_t)outlen) len = (size_t)outlen;
    compat_copy_to_user(out_msg, msg, len);
}

// Format: set|brand|model|device|ver|fp|krel[|soc_serial[|soc_machine[|soc_id]]]
static int parse_and_set_profile(const char *arg_str)
{
    const char *p = arg_str;
    int idx;

    for (idx = 0; idx < 9; idx++) {
        char *dst;
        size_t cap;
        size_t j = 0;

        switch (idx) {
        case 0: dst = g_brand; cap = sizeof(g_brand); break;
        case 1: dst = g_model; cap = sizeof(g_model); break;
        case 2: dst = g_device; cap = sizeof(g_device); break;
        case 3: dst = g_android_ver; cap = sizeof(g_android_ver); break;
        case 4: dst = g_fingerprint; cap = sizeof(g_fingerprint); break;
        case 5: dst = g_krelease; cap = sizeof(g_krelease); break;
        case 6: dst = g_soc_serial; cap = sizeof(g_soc_serial); break;
        case 7: dst = g_soc_machine; cap = sizeof(g_soc_machine); break;
        default: dst = g_soc_id; cap = sizeof(g_soc_id); break;
        }

        while (*p && *p != '|') {
            if (j + 1 < cap) {
                dst[j++] = *p;
            }
            p++;
        }
        dst[j] = '\0';

        if (*p == '|') {
            p++;
        } else if (idx >= 5) {
            break;
        } else {
            return -1;
        }
    }

    rebuild_spoof_buffers();
    return 0;
}

static int read_user_path(const char __user *filename, char *kbuf, size_t size)
{
    if (!filename) return 0;
    return compat_strncpy_from_user(kbuf, filename, size) > 0;
}

static int is_hidden_rom_str(const char *p)
{
    if (my_strstr(p, "/addon.d")) return 1;
    if (my_strstr(p, "/nad-")) return 1;
    if (my_strstr(p, "custom-livedisplay")) return 1;
    if (my_strstr(p, "wlfx0recovery")) return 1;
    if (my_strstr(p, "CustomDoze")) return 1;
    if (my_strstr(p, "XiaomiParts")) return 1;
    return 0;
}

static int is_hidden_rom_user_path(const char __user *filename)
{
    char kfilename[256];
    if (!read_user_path(filename, kfilename, sizeof(kfilename))) return 0;
    return is_hidden_rom_str(kfilename);
}

static void mask_mounts(char __user *buf, long ret)
{
    char kbuf[512];
    long off = 0;

    if (!buf || ret <= 0) return;

    while (off < ret) {
        long rem = ret - off;
        long chunk = rem > 511 ? 511 : rem;
        long copied = compat_strncpy_from_user(kbuf, buf + off, chunk);
        long pos;

        if (copied <= 0) break;
        if (copied > chunk) copied = chunk;
        kbuf[copied] = '\0';

        pos = my_find(kbuf, "adb /dev/usb-ffs/adb");
        if (pos >= 0) {
            compat_copy_to_user(buf + off + pos, "ffs", 3);
            compat_copy_to_user(buf + off + pos + 17, "ffs", 3);
            kbuf[pos] = 'f'; kbuf[pos + 1] = 'f'; kbuf[pos + 2] = 's';
            kbuf[pos + 17] = 'f'; kbuf[pos + 18] = 'f'; kbuf[pos + 19] = 's';
        }

        pos = my_find(kbuf, "/dev/usb-ffs/adb");
        if (pos >= 0) {
            compat_copy_to_user(buf + off + pos + 13, "ffs", 3);
            kbuf[pos + 13] = 'f'; kbuf[pos + 14] = 'f'; kbuf[pos + 15] = 's';
        }

        pos = my_find(kbuf, "functionfs adb");
        if (pos >= 0) {
            compat_copy_to_user(buf + off + pos + 11, "ffs", 3);
            kbuf[pos + 11] = 'f'; kbuf[pos + 12] = 'f'; kbuf[pos + 13] = 's';
        }

        pos = my_find(kbuf, "release_agent=/sbin/");
        if (pos >= 0) {
            compat_copy_to_user(buf + off + pos + 14, "/none/", 6);
            kbuf[pos + 15] = 'n'; kbuf[pos + 16] = 'o'; kbuf[pos + 17] = 'n'; kbuf[pos + 18] = 'e';
        }

        if (rem <= 511) break;
        off += 480;
    }
}

// ==========================================
// SYSCALL HOOKS
// ==========================================
static void before_openat(hook_fargs4_t *args, void *udata)
{
    const char __user *filename;
    char kfilename[256];
    int app;

    args->local.data0 = 0;
    if (!g_enabled) return;

    filename = (const char __user *)syscall_argn(args, 1);
    if (!read_user_path(filename, kfilename, sizeof(kfilename))) return;

    app = is_uid_app();

    if (app && is_hidden_rom_str(kfilename)) {
        args->skip_origin = 1;
        args->ret = -2; // -ENOENT
        return;
    }

    if (app && (my_streq(kfilename, "/vendor/etc/camera") || my_strstr(kfilename, "/vendor/etc/camera/"))) {
        args->skip_origin = 1;
        args->ret = -13; // -EACCES
        return;
    }

    if (app && ((my_strncmp(kfilename, "/proc/", 6) == 0 &&
        (my_strend(kfilename, "/mounts") || my_strend(kfilename, "/mountinfo"))) ||
        my_streq(kfilename, "mounts") || my_streq(kfilename, "mountinfo"))) {
        args->local.data0 = 7;
        return;
    }

    if (my_streq(kfilename, "/proc/version")) {
        args->local.data0 = 2;
    } else if (my_streq(kfilename, "/sys/devices/soc0/serial_number")) {
        args->local.data0 = 3;
    } else if (my_streq(kfilename, "/sys/devices/soc0/machine")) {
        args->local.data0 = 4;
    } else if (my_streq(kfilename, "/sys/devices/soc0/soc_id")) {
        args->local.data0 = 5;
    } else if (my_streq(kfilename, "/proc/cpuinfo")) {
        args->local.data0 = 6;
    } else if (my_strstr(kfilename, "build.prop")) {
        args->local.data0 = 1;
    }
}

static void after_openat(hook_fargs4_t *args, void *udata)
{
    long fd = (long)args->ret;
    if (fd >= 0 && fd < 1024) {
        target_fds[fd] = (int)args->local.data0;
        fd_offset[fd] = 0;
    }
}

static void before_faccessat(hook_fargs3_t *args, void *udata)
{
    if (!g_enabled || !is_uid_app()) return;
    if (is_hidden_rom_user_path((const char __user *)syscall_argn(args, 1))) {
        args->skip_origin = 1;
        args->ret = -2; // -ENOENT
    }
}

#ifdef KPM_NR_FSTATAT
static void before_fstatat(hook_fargs4_t *args, void *udata)
{
    if (!g_enabled || !is_uid_app()) return;
    if (is_hidden_rom_user_path((const char __user *)syscall_argn(args, 1))) {
        args->skip_origin = 1;
        args->ret = -2; // -ENOENT
    }
}
#endif

static void after_read(hook_fargs3_t *args, void *udata)
{
    int fd = (int)syscall_argn(args, 0);
    int kind;
    long ret;
    char __user *buf;
    size_t count;
    const char *src = NULL;
    size_t slen = 0;
    size_t off;
    size_t rem;

    if (fd < 0 || fd >= 1024) return;
    kind = target_fds[fd];
    if (kind == 0) return;

    if (!g_enabled) {
        target_fds[fd] = 0;
        fd_offset[fd] = 0;
        return;
    }

    ret = (long)args->ret;
    if (ret <= 0) {
        if (ret < 0) {
            target_fds[fd] = 0;
            fd_offset[fd] = 0;
        }
        return;
    }

    buf = (char __user *)syscall_argn(args, 1);

    if (kind == 7) {
        mask_mounts(buf, ret);
        return;
    }

    switch (kind) {
    case 1: src = fake_build_prop; slen = g_build_prop_len; break;
    case 2: src = fake_proc_version; slen = g_proc_version_len; break;
    case 3: src = fake_soc_serial; slen = g_soc_serial_len; break;
    case 4: src = fake_soc_machine; slen = g_soc_machine_len; break;
    case 5: src = fake_soc_id; slen = g_soc_id_len; break;
    case 6: src = fake_cpuinfo; slen = g_cpuinfo_len; break;
    default: return;
    }

    off = fd_offset[fd];
    if (off >= slen) {
        args->ret = 0;
        return;
    }

    count = (size_t)syscall_argn(args, 2);
    if (!buf || count == 0) return;

    rem = slen - off;
    if (count > rem) count = rem;

    {
        int copied = compat_copy_to_user(buf, src + off, count);
        if (copied > 0) {
            fd_offset[fd] = off + (size_t)copied;
            args->ret = copied;
        }
    }
}

static void before_close(hook_fargs1_t *args, void *udata)
{
    int fd = (int)syscall_argn(args, 0);
    if (fd >= 0 && fd < 1024 && target_fds[fd] != 0) {
        target_fds[fd] = 0;
        fd_offset[fd] = 0;
    }
}

static void after_uname(hook_fargs1_t *args, void *udata)
{
    long ret;
    struct my_utsname __user *name;

    if (!g_enabled) return;

    ret = (long)args->ret;
    name = (struct my_utsname __user *)syscall_argn(args, 0);

    if (ret == 0 && name) {
        if (g_krelease[0]) {
            size_t len = my_strlen(g_krelease) + 1;
            if (len > sizeof(name->release)) len = sizeof(name->release);
            compat_copy_to_user(name->release, g_krelease, len);
        }
        compat_copy_to_user(name->version, "#1 SMP PREEMPT", 15);
    }
}

// ==========================================
// KPM CONTROL & LIFECYCLE
// ==========================================
static long spoof_ctl0(const char *ctl_args, char *__user out_msg, int outlen)
{
    if (!ctl_args) {
        reply_user(out_msg, outlen, "ERR: empty args");
        return -1;
    }

    if (my_streq(ctl_args, "on")) {
        g_enabled = 1;
        reply_user(out_msg, outlen, "spoof: ON");
        return 0;
    }

    if (my_streq(ctl_args, "off")) {
        g_enabled = 0;
        reply_user(out_msg, outlen, "spoof: OFF");
        return 0;
    }

    if (my_streq(ctl_args, "status")) {
        char msg[256];
        msg[0] = '\0';
        my_strlcat(msg, g_enabled ? "ON|" : "OFF|", sizeof(msg));
        my_strlcat(msg, g_brand, sizeof(msg));
        my_strlcat(msg, "|", sizeof(msg));
        my_strlcat(msg, g_model, sizeof(msg));
        my_strlcat(msg, "|", sizeof(msg));
        my_strlcat(msg, g_soc_machine, sizeof(msg));
        reply_user(out_msg, outlen, msg);
        return 0;
    }

    if (my_strncmp(ctl_args, "set|", 4) == 0) {
        if (parse_and_set_profile(ctl_args + 4) == 0) {
            g_enabled = 1;
            reply_user(out_msg, outlen, "OK");
            return 0;
        }
        reply_user(out_msg, outlen, "ERR: bad format");
        return -1;
    }

    reply_user(out_msg, outlen, "ERR: unknown cmd");
    return -1;
}

static long spoof_init(const char *args, const char *event, void *reserved)
{
    rebuild_spoof_buffers();
    if (args && my_strncmp(args, "set|", 4) == 0) {
        parse_and_set_profile(args + 4);
    }

    hook_syscalln(__NR_openat, 4, before_openat, after_openat, NULL);
    hook_syscalln(__NR_read, 3, NULL, after_read, NULL);
    hook_syscalln(__NR_close, 1, before_close, NULL, NULL);
    hook_syscalln(__NR_uname, 1, NULL, after_uname, NULL);
    hook_syscalln(__NR_faccessat, 3, before_faccessat, NULL, NULL);
#ifdef KPM_NR_FSTATAT
    hook_syscalln(KPM_NR_FSTATAT, 4, before_fstatat, NULL, NULL);
#endif
    return 0;
}

static long spoof_exit(void *reserved)
{
    unhook_syscalln(__NR_openat, before_openat, after_openat);
    unhook_syscalln(__NR_read, NULL, after_read);
    unhook_syscalln(__NR_close, before_close, NULL);
    unhook_syscalln(__NR_uname, NULL, after_uname);
    unhook_syscalln(__NR_faccessat, before_faccessat, NULL);
#ifdef KPM_NR_FSTATAT
    unhook_syscalln(KPM_NR_FSTATAT, before_fstatat, NULL);
#endif
    return 0;
}

KPM_INIT(spoof_init);
KPM_CTL0(spoof_ctl0);
KPM_EXIT(spoof_exit);
