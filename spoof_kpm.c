#include <compiler.h>
#include <kpmodule.h>
#include <hook.h>
#include <kallsyms.h>
#include <linux/printk.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/cred.h>
#include <linux/sched.h>
#include <stddef.h> // FIX: Untuk mendefinisikan NULL

// FIX: Definisi manual nomor syscall ARM64 jika header tidak terbaca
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

// ==========================================
// METADATA MODUL (Wajib untuk KPM)
// ==========================================
KPM_NAME("kpm-spoofer");
KPM_VERSION("1.0.0");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("Whyred Hacker");
KPM_DESCRIPTION("Kernel-level build.prop & uname spoofer for specific UID");

// ==========================================
// KONFIGURASI PROFIL
// ==========================================
static int target_uid = -1;
static char fake_brand[32] = "TECNO";
static char fake_model[64] = "TECNO SPARK 10";
static char fake_android[8] = "12";
static char fake_kernel[64] = "4.19.191-perf";
static char fake_fingerprint[256] = "TECNO/TECNO-KI5/TECNO:12/SP1A.210812.016/220512V34:user/release-keys";

static char fake_build_prop[2048] = {0};
static size_t fake_prop_len = 0;

// ==========================================
// FORWARD DECLARATIONS (FIX: Agar dikenali fungsi init)
// ==========================================
static void before_openat(hook_fargs4_t *args, void *udata);
static void after_read(hook_fargs3_t *args, void *udata);
static void after_uname(hook_fargs1_t *args, void *udata);

// ==========================================
// FUNGSI PEMBANTU
// ==========================================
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
    return (target_uid != -1 && current_uid().val == target_uid);
}

// ==========================================
// SYS CALL HOOKS
// ==========================================
static void before_openat(hook_fargs4_t *args, void *udata) {
    if (!is_target_app()) return;

    const char __user *filename = (const char __user *)syscall_argn(args, 1);
    char kfilename[256];
    
    if (compat_strncpy_from_user(kfilename, filename, sizeof(kfilename)) > 0) {
        if (strstr(kfilename, "build.prop")) {
            pr_info("kpm-spoofer: TikTok membuka build.prop!\n");
        }
    }
}

static void after_read(hook_fargs3_t *args, void *udata) {
    if (!is_target_app() || args->ret < 0) return;

    unsigned int fd = (unsigned int)syscall_argn(args, 0);
    char __user *buf = (char __user *)syscall_argn(args, 1);
    size_t count = (size_t)syscall_argn(args, 2);

    struct fd f = fdget(fd);
    if (f.file) {
        if (strstr(f.file->f_path.dentry->d_name.name, "build.prop")) {
            loff_t offset = f.file->f_pos - args->ret; 
            if (offset < 0) offset = 0;

            if (offset < fake_prop_len) {
                size_t available = fake_prop_len - offset;
                if (count > available) count = available;

                if (compat_copy_to_user(buf, fake_build_prop + offset, count) == 0) {
                    args->ret = count; 
                }
            } else {
                args->ret = 0; 
            }
        }
        fdput(f);
    }
}

static void after_uname(hook_fargs1_t *args, void *udata) {
    if (!is_target_app() || args->ret != 0) return;

    struct new_utsname __user *name = (struct new_utsname __user *)syscall_argn(args, 0);
    if (name) {
        compat_copy_to_user(name->release, fake_kernel, strlen(fake_kernel) + 1);
    }
}

// ==========================================
// LIFECYCLE CALLBACKS
// ==========================================
static long spoof_init(const char *args, const char *event, void *reserved) {
    pr_info("kpm-spoofer: Initializing...\n");
    
    build_fake_prop();

    // FIX: Menggunakan hook_syscalln (API standar KPM)
    hook_syscalln(__NR_openat, 4, before_openat, NULL, NULL);
    hook_syscalln(__NR_read, 3, NULL, after_read, NULL);
    hook_syscalln(__NR_pread64, 4, NULL, after_read, NULL);
    hook_syscalln(__NR_uname, 1, NULL, after_uname, NULL);

    pr_info("kpm-spoofer: Loaded successfully.\n");
    return 0;
}

static long spoof_exit(void *reserved) {
    pr_info("kpm-spoofer: Unloading...\n");
    
    // FIX: Menggunakan hook_unwrap untuk melepas hook
    hook_unwrap(__NR_openat, before_openat, NULL);
    hook_unwrap(__NR_read, NULL, after_read);
    hook_unwrap(__NR_pread64, NULL, after_read);
    hook_unwrap(__NR_uname, NULL, after_uname);

    pr_info("kpm-spoofer: Unloaded.\n");
    return 0;
}

KPM_INIT(spoof_init);
KPM_EXIT(spoof_exit);
