#include <compiler.h>
#include <kpmodule.h>
#include <hook.h>
#include <syscall.h>
#include <kputils.h>
#include <kallsyms.h>
#include <linux/printk.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/cred.h>
#include <linux/sched.h>
#include <linux/types.h>
#include <linux/fs.h>

#ifndef __NR_openat
#define __NR_openat 56
#endif
#ifndef __NR_read
#define __NR_read 63
#endif
#ifndef __NR_pread64
#define __NR_pread64 67
#endif
#ifndef __NR_uname
#define __NR_uname 160
#endif

#ifndef KPM_INIT
#define KPM_INIT(f) __attribute__((section(".kpm.init"))) long (*__kpm_init_func)(const char *, const char *, void *) = f;
#endif
#ifndef KPM_EXIT
#define KPM_EXIT(f) __attribute__((section(".kpm.exit"))) long (*__kpm_exit_func)(void *) = f;
#endif

static void before_openat(hook_fargs4_t *args, void *udata);
static void after_read(hook_fargs3_t *args, void *udata);
static void after_pread64(hook_fargs4_t *args, void *udata);
static void after_uname(hook_fargs1_t *args, void *udata);

KPM_NAME("kpm-spoofer");
KPM_VERSION("1.0.0");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("Whyred Hacker");
KPM_DESCRIPTION("Kernel-level build.prop & uname spoofer");

static int target_uid = -1;
static char fake_brand[32] = "TECNO";
static char fake_model[64] = "TECNO SPARK 10";
static char fake_android[8] = "12";
static char fake_kernel[64] = "4.19.191-perf";
static char fake_fingerprint[256] = "TECNO/TECNO-KI5/TECNO:12/SP1A.210812.016/220512V34:user/release-keys";
static char fake_build_prop[2048] = {0};
static size_t fake_prop_len = 0;

static void build_fake_prop(void) {
    memset(fake_build_prop, 0, sizeof(fake_build_prop));
    snprintf(fake_build_prop, sizeof(fake_build_prop),
        "ro.product.brand=%s\n"
        "ro.product.model=%s\n"
        "ro.product.manufacturer=%s\n"
        "ro.build.version.release=%s\n"
        "ro.build.fingerprint=%s\n",
        fake_brand, fake_model, fake_brand, fake_android, fake_fingerprint);
    fake_prop_len = strlen(fake_build_prop);
}

static bool is_target_app(void) {
    return (target_uid >= 0 && current_uid().val == (uid_t)target_uid);
}

static void before_openat(hook_fargs4_t *args, void *udata) {
    if (!is_target_app()) return;
    const char __user *filename = (const char __user *)syscall_argn(args, 1);
    char kfilename[256];
    if (compat_strncpy_from_user(kfilename, filename, sizeof(kfilename)) > 0) {
        if (strstr(kfilename, "build.prop")) {
            printk("kpm-spoofer: TikTok membuka build.prop!\n");
        }
    }
}

static void spoof_read_common(unsigned int fd, char __user *buf, size_t count,
                              loff_t explicit_offset, bool use_explicit_offset,
                              uint64_t *ret_ptr) {
    long ret = (long)(*ret_ptr);
    if (!is_target_app() || ret <= 0 || !buf || count == 0) return;

    struct fd f = fdget(fd);
    if (f.file) {
        if (f.file->f_path.dentry && f.file->f_path.dentry->d_name.name &&
            strstr((const char *)f.file->f_path.dentry->d_name.name, "build.prop")) {
            loff_t offset = use_explicit_offset ? explicit_offset : (f.file->f_pos - ret);
            if (offset < 0) offset = 0;
            if ((size_t)offset < fake_prop_len) {
                size_t available = fake_prop_len - (size_t)offset;
                if (count > available) count = available;
                if (compat_copy_to_user(buf, fake_build_prop + offset, count) == 0) {
                    *ret_ptr = (uint64_t)count;
                }
            } else {
                *ret_ptr = 0;
            }
        }
        fdput(f);
    }
}

static void after_read(hook_fargs3_t *args, void *udata) {
    unsigned int fd = (unsigned int)syscall_argn(args, 0);
    char __user *buf = (char __user *)syscall_argn(args, 1);
    size_t count = (size_t)syscall_argn(args, 2);
    spoof_read_common(fd, buf, count, 0, false, &args->ret);
}

static void after_pread64(hook_fargs4_t *args, void *udata) {
    unsigned int fd = (unsigned int)syscall_argn(args, 0);
    char __user *buf = (char __user *)syscall_argn(args, 1);
    size_t count = (size_t)syscall_argn(args, 2);
    loff_t offset = (loff_t)syscall_argn(args, 3);
    spoof_read_common(fd, buf, count, offset, true, &args->ret);
}

static void after_uname(hook_fargs1_t *args, void *udata) {
    if (!is_target_app() || (long)args->ret != 0) return;
    struct new_utsname __user *name = (struct new_utsname __user *)syscall_argn(args, 0);
    if (name) {
        compat_copy_to_user(name->release, fake_kernel, strlen(fake_kernel) + 1);
    }
}

static long spoof_init(const char *args, const char *event, void *reserved) {
    printk("kpm-spoofer: Initializing...\n");
    build_fake_prop();

    hook_syscalln(__NR_openat, 4, before_openat, 0, 0);
    hook_syscalln(__NR_read, 3, 0, after_read, 0);
    hook_syscalln(__NR_pread64, 4, 0, after_pread64, 0);
    hook_syscalln(__NR_uname, 1, 0, after_uname, 0);

    printk("kpm-spoofer: Loaded successfully.\n");
    return 0;
}

static long spoof_exit(void *reserved) {
    printk("kpm-spoofer: Unloading...\n");

    unhook_syscalln(__NR_openat, before_openat, 0);
    unhook_syscalln(__NR_read, 0, after_read);
    unhook_syscalln(__NR_pread64, 0, after_pread64);
    unhook_syscalln(__NR_uname, 0, after_uname);

    printk("kpm-spoofer: Unloaded.\n");
    return 0;
}

KPM_INIT(spoof_init);
KPM_EXIT(spoof_exit);
