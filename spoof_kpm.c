// spoof_kpm.c
#include <compiler.h>
#include <kpmodule.h>
#include <hook.h>
#include <kallsyms.h>
#include <linux/printk.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/cred.h>
#include <linux/sched.h>

// ==========================================
// METADATA MODUL (Wajib untuk KPM)
// ==========================================
KPM_NAME("kpm-spoofer");
KPM_VERSION("1.0.0");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("Whyred Hacker");
KPM_DESCRIPTION("Kernel-level build.prop & uname spoofer for specific UID");

// ==========================================
// KONFIGURASI PROFIL (Bisa diubah via init args)
// ==========================================
static int target_uid = -1;
static char fake_brand[32] = "TECNO";
static char fake_model[64] = "TECNO SPARK 10";
static char fake_android[8] = "12";
static char fake_kernel[64] = "4.19.191-perf";
static char fake_fingerprint[256] = "TECNO/TECNO-KI5/TECNO:12/SP1A.210812.016/220512V34:user/release-keys";

// Buffer untuk menyimpan file build.prop palsu
static char fake_build_prop[2048] = {0};
static size_t fake_prop_len = 0;

// ==========================================
// FUNGSI PEMBANTU
// ==========================================
static void build_fake_prop(void) {
    // Membersihkan buffer
    memset(fake_build_prop, 0, sizeof(fake_build_prop));
    
    // Membangun konten build.prop palsu
    snprintf(fake_build_prop, sizeof(fake_build_prop),
        "ro.product.brand=%s\n"
        "ro.product.model=%s\n"
        "ro.product.manufacturer=%s\n"
        "ro.build.version.release=%s\n"
        "ro.build.fingerprint=%s\n",
        fake_brand, fake_model, fake_brand, fake_android, fake_fingerprint);
        
    fake_prop_len = strlen(fake_build_prop);
}

// Cek apakah proses saat ini adalah target (TikTok)
static bool is_target_app(void) {
    return (target_uid != -1 && current_uid().val == target_uid);
}

// ==========================================
// SYS CALL HOOKS
// ==========================================

// --- 1. HOOK OPENAT (Syscall 56) ---
// Menandai jika proses target membuka file build.prop
static void before_openat(hook_fargs4_t *args, void *udata) {
    if (!is_target_app()) return;

    const char __user *filename = (const char __user *)syscall_argn(args, 1);
    char kfilename[256];
    
    // Salin nama file dari userspace ke kernel space
    if (compat_strncpy_from_user(kfilename, filename, sizeof(kfilename)) > 0) {
        if (strstr(kfilename, "build.prop")) {
            // Tandai bahwa openat ini berhasil (jika return >= 0)
            // Kita tidak perlu mengubah apa pun di sini, hanya memastikan hook read nanti aktif
            pr_info("kpm-spoofer: TikTok membuka build.prop!\n");
        }
    }
}

// --- 2. HOOK READ (Syscall 63) & PREAD64 (Syscall 67) ---
// Menyuntikkan data palsu saat file dibaca
static void after_read(hook_fargs3_t *args, void *udata) {
    if (!is_target_app() || args->ret < 0) return;

    unsigned int fd = (unsigned int)syscall_argn(args, 0);
    char __user *buf = (char __user *)syscall_argn(args, 1);
    size_t count = (size_t)syscall_argn(args, 2);

    // Dapatkan struktur file dari file descriptor
    struct fd f = fdget(fd);
    if (f.file) {
        // Cek apakah file yang sedang dibaca adalah build.prop
        if (strstr(f.file->f_path.dentry->d_name.name, "build.prop")) {
            loff_t offset = f.file->f_pos - args->ret; // Hitung offset awal sebelum read
            if (offset < 0) offset = 0;

            // Jika masih dalam jangkauan data palsu, timpa buffer userspace
            if (offset < fake_prop_len) {
                size_t available = fake_prop_len - offset;
                if (count > available) count = available;

                // Overwrite data asli dengan data palsu
                if (compat_copy_to_user(buf, fake_build_prop + offset, count) == 0) {
                    args->ret = count; // Ubah return value agar sesuai dengan jumlah data palsu
                }
            } else {
                args->ret = 0; // EOF
            }
        }
        fdput(f);
    }
}

// --- 3. HOOK UNAME (Syscall 160) ---
// Memalsukan versi kernel
static void after_uname(hook_fargs1_t *args, void *udata) {
    if (!is_target_app() || args->ret != 0) return;

    struct new_utsname __user *name = (struct new_utsname __user *)syscall_argn(args, 0);
    if (name) {
        // Timpa field release dengan versi kernel palsu
        compat_copy_to_user(name->release, fake_kernel, strlen(fake_kernel) + 1);
    }
}

// ==========================================
// LIFECYCLE CALLBACKS
// ==========================================

static long spoof_init(const char *args, const char *event, void *reserved) {
    pr_info("kpm-spoofer: Initializing...\n");
    
    // Parsing arguments (format: "uid=10270 brand=TECNO model=TECNO_SPARK_10 ...")
    // Untuk sederhananya, kita bisa hardcode atau parse manual
    if (args && strlen(args) > 0) {
        // (Logika parsing argumen bisa ditambahkan di sini)
        pr_info("kpm-spoofer: Args: %s\n", args);
    }

    // Bangun file build.prop palsu di memori
    build_fake_prop();

    // Daftarkan hooks
    hook_err_t err;
    
    // Hook openat
    err = fp_hook_syscalln(__NR_openat, 4, before_openat, NULL, NULL);
    if (err) pr_err("kpm-spoofer: Failed to hook openat, err: %d\n", err);

    // Hook read
    err = fp_hook_syscalln(__NR_read, 3, NULL, after_read, NULL);
    if (err) pr_err("kpm-spoofer: Failed to hook read, err: %d\n", err);

    // Hook pread64 (jika ada)
    #ifdef __NR_pread64
    err = fp_hook_syscalln(__NR_pread64, 4, NULL, after_read, NULL);
    if (err) pr_err("kpm-spoofer: Failed to hook pread64, err: %d\n", err);
    #endif

    // Hook uname (newuname)
    #ifdef __NR_uname
    err = fp_hook_syscalln(__NR_uname, 1, NULL, after_uname, NULL);
    if (err) pr_err("kpm-spoofer: Failed to hook uname, err: %d\n", err);
    #endif

    pr_info("kpm-spoofer: Loaded successfully.\n");
    return 0;
}

static long spoof_exit(void *reserved) {
    pr_info("kpm-spoofer: Unloading...\n");
    
    // Lepas semua hooks
    fp_unhook_syscalln(__NR_openat, before_openat, NULL);
    fp_unhook_syscalln(__NR_read, NULL, after_read);
    #ifdef __NR_pread64
    fp_unhook_syscalln(__NR_pread64, NULL, after_read);
    #endif
    #ifdef __NR_uname
    fp_unhook_syscalln(__NR_uname, NULL, after_uname);
    #endif

    pr_info("kpm-spoofer: Unloaded.\n");
    return 0;
}

KPM_INIT(spoof_init);
KPM_EXIT(spoof_exit);
