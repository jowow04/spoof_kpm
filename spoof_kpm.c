#include <compiler.h>
#include <kpmodule.h>
#include <hook.h>
#include <kallsyms.h>
#include <kputils.h>
#include <asm/ptrace.h>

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

// Pointer fungsi asli
static long (*orig_openat)(const struct pt_regs *regs);
static long (*orig_read)(const struct pt_regs *regs);
static long (*orig_uname)(const struct pt_regs *regs);

// ==========================================
// FUNGSI HOOK (Menggunakan struct pt_regs)
// ==========================================
static long hooked_openat(const struct pt_regs *regs) {
    int dfd = (int)regs->regs[0];
    const char __user *filename = (const char __user *)regs->regs[1];
    
    long ret = orig_openat(regs);
    
    if (ret >= 0 && ret < 1024) {
        char kfilename[256];
        if (compat_strncpy_from_user(kfilename, filename, sizeof(kfilename)) > 0) {
            if (my_strstr(kfilename, "build.prop")) {
                target_fds[ret] = 1; 
            }
        }
    }
    return ret;
}

static long hooked_read(const struct pt_regs *regs) {
    int fd = (int)regs->regs[0];
    char __user *buf = (char __user *)regs->regs[1];
    size_t count = (size_t)regs->regs[2];
    
    long ret = orig_read(regs);
    
    if (ret > 0 && fd >= 0 && fd < 1024 && target_fds[fd] == 1) {
        size_t len = 250; // Panjang fake_build_prop
        if (count > len) count = len;
        
        if (compat_copy_to_user(buf, fake_build_prop, count) == 0) {
            return count; // Kembalikan jumlah byte palsu yang disuntikkan
        }
    }
    return ret;
}

static long hooked_uname(const struct pt_regs *regs) {
    struct my_utsname __user *name = (struct my_utsname __user *)regs->regs[0];
    
    long ret = orig_uname(regs);
    
    if (ret == 0 && name) {
        compat_copy_to_user(name->release, "4.19.191-perf", 13);
    }
    return ret;
}

// ==========================================
// INIT & EXIT (Menggunakan hook_install)
// ==========================================
static long spoof_init(const char *args, const char *event, void *reserved) {
    void *openat_addr = (void *)kallsyms_lookup_name("__arm64_sys_openat");
    void *read_addr = (void *)kallsyms_lookup_name("__arm64_sys_read");
    void *uname_addr = (void *)kallsyms_lookup_name("__arm64_sys_uname");
    
    if (openat_addr) hook_install(openat_addr, (void *)hooked_openat, (void **)&orig_openat);
    if (read_addr) hook_install(read_addr, (void *)hooked_read, (void **)&orig_read);
    if (uname_addr) hook_install(uname_addr, (void *)hooked_uname, (void **)&orig_uname);
    
    return 0;
}

static long spoof_exit(void *reserved) {
    void *openat_addr = (void *)kallsyms_lookup_name("__arm64_sys_openat");
    void *read_addr = (void *)kallsyms_lookup_name("__arm64_sys_read");
    void *uname_addr = (void *)kallsyms_lookup_name("__arm64_sys_uname");
    
    if (openat_addr) hook_uninstall(openat_addr);
    if (read_addr) hook_uninstall(read_addr);
    if (uname_addr) hook_uninstall(uname_addr);
    
    return 0;
}

KPM_INIT(spoof_init);
KPM_EXIT(spoof_exit);
