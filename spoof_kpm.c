#include <compiler.h>
#include <kpmodule.h>
#include <hook.h>
#include <syscall.h>
#include <kputils.h>
#include <linux/uaccess.h>
#include <uapi/asm-generic/unistd.h>

#define SPOOF_VERSION "2.1.6"

KPM_NAME("kpm-spoofer");
KPM_VERSION("2.1.6");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("user");
KPM_DESCRIPTION("System and hardware spoofer");

#ifndef KPM_COPY_MODE
#define KPM_COPY_MODE 2
#endif

#ifdef TRACK_OWNER_ID_OVERRIDE
#define TRACK_OWNER_ID() TRACK_OWNER_ID_OVERRIDE
#define TRACK_OWNER_MODE "override"
#else
#define TRACK_OWNER_ID() ((int)current_uid())
#define TRACK_OWNER_MODE "uid"
#endif

#define READ_ONCE_INT(x)      (*(const volatile int *)&(x))
#define WRITE_ONCE_INT(x, v)  (*(volatile int *)&(x) = (v))
#define READ_ONCE_U32(x)      (*(const volatile unsigned int *)&(x))
#define WRITE_ONCE_U32(x, v)  (*(volatile unsigned int *)&(x) = (v))

#ifdef __NR_newfstatat
#define KPM_NR_FSTATAT __NR_newfstatat
#elif defined(__NR3264_fstatat)
#define KPM_NR_FSTATAT __NR3264_fstatat
#endif

#ifdef __NR_pread64
#define KPM_NR_PREAD __NR_pread64
#elif defined(__NR_pread)
#define KPM_NR_PREAD __NR_pread
#endif

#ifdef __NR_fcntl
#define KPM_NR_FCNTL __NR_fcntl
#elif defined(__NR_fcntl64)
#define KPM_NR_FCNTL __NR_fcntl64
#endif

// ==========================================
// ATOMIC INLINE ARM64
// ==========================================
static inline int a32_load_acq(const volatile int *p)
{
    int v;
    asm volatile("ldar %w0, [%1]" : "=r"(v) : "r"(p) : "memory");
    return v;
}

static inline void a32_store_rel(volatile int *p, int v)
{
    asm volatile("stlr %w1, [%0]" : : "r"(p), "r"(v) : "memory");
}

static inline void *aptr_load_acq(void * const volatile *p)
{
    void *v;
    asm volatile("ldar %0, [%1]" : "=r"(v) : "r"(p) : "memory");
    return v;
}

static inline void aptr_store_rel(void * volatile *p, void *v)
{
    asm volatile("stlr %1, [%0]" : : "r"(p), "r"(v) : "memory");
}

static inline int a32_cas_acq(volatile int *p, int expected, int desired)
{
    int old, tmp;
    asm volatile(
        "1: ldaxr %w0, [%2]\n"
        "   cmp   %w0, %w3\n"
        "   b.ne  2f\n"
        "   stxr  %w1, %w4, [%2]\n"
        "   cbnz  %w1, 1b\n"
        "   mov   %w1, #1\n"
        "   b     3f\n"
        "2: clrex\n"
        "   mov   %w1, #0\n"
        "3:\n"
        : "=&r"(old), "=&r"(tmp)
        : "r"(p), "r"(expected), "r"(desired)
        : "cc", "memory");
    return tmp;
}

static inline int a32_fetch_add(volatile int *p, int delta)
{
    int old, nval, tmp;
    asm volatile(
        "1: ldaxr %w0, [%3]\n"
        "   add   %w1, %w0, %w4\n"
        "   stlxr %w2, %w1, [%3]\n"
        "   cbnz  %w2, 1b\n"
        : "=&r"(old), "=&r"(nval), "=&r"(tmp)
        : "r"(p), "r"(delta)
        : "memory");
    return old;
}

// ==========================================
// HELPER STRING
// ==========================================
static void my_memcpy(void *dst, const void *src, size_t n)
{
    unsigned char *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    size_t i;
    for (i = 0; i < n; i++) d[i] = s[i];
    asm volatile("" ::: "memory");
}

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
        while (*h && *n && *h == *n) { h++; n++; }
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
    while (*a && *b) { if (*a != *b) return 0; a++; b++; }
    return *a == *b;
}

static int my_strncmp(const char *a, const char *b, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        if (a[i] != b[i] || !a[i] || !b[i])
            return (unsigned char)a[i] - (unsigned char)b[i];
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
    while (i + 1 < size && src[i]) { dst[i] = src[i]; i++; }
    dst[i] = '\0';
}

static void my_strlcat(char *dst, const char *src, size_t size)
{
    size_t dlen = my_strlen(dst);
    if (dlen >= size) return;
    my_strlcpy(dst + dlen, src, size - dlen);
}

static int my_parse_uint(const char *s, unsigned int *out)
{
    unsigned int val = 0;
    if (!s || !*s) return -1;
    while (*s) {
        unsigned int digit;
        if (*s < '0' || *s > '9') return -1;
        digit = (unsigned int)(*s - '0');
        if (val > (0xFFFFFFFFU - digit) / 10U) return -1;
        val = val * 10U + digit;
        s++;
    }
    *out = val;
    return 0;
}

static int is_valid_date_str(const char *s)
{
    int i;
    if (!s || !s[0]) return 1;
    if (my_strlen(s) != 10) return 0;
    if (s[4] != '-' || s[7] != '-') return 0;
    for (i = 0; i < 10; i++) {
        if (i == 4 || i == 7) continue;
        if (s[i] < '0' || s[i] > '9') return 0;
    }
    return 1;
}

static int fingerprint_valid(const char *fp)
{
    int colons = 0, slashes = 0;
    const char *p = fp;
    if (!fp || !*fp) return 0;
    while (*p) {
        if (*p == ':') colons++;
        else if (*p == '/') slashes++;
        p++;
    }
    return (colons >= 1 && slashes >= 2);
}

static void extract_fp_parts(const char *fp, char *bld_out, size_t bld_cap, char *inc_out, size_t inc_cap)
{
    const char *p = fp;
    size_t j;

    my_strlcpy(bld_out, "QKQ1.190910.002", bld_cap);
    my_strlcpy(inc_out, "1", inc_cap);
    if (!fp || !fingerprint_valid(fp)) return;

    while (*p && *p != ':') p++;
    if (*p != ':') return;
    p++;
    while (*p && *p != '/') p++;
    if (*p != '/') return;
    p++;

    j = 0;
    while (*p && *p != '/') {
        if (j + 1 < bld_cap) bld_out[j++] = *p;
        p++;
    }
    if (j > 0) bld_out[j] = '\0';
    if (*p != '/') return;
    p++;

    j = 0;
    while (*p && *p != ':') {
        if (j + 1 < inc_cap) inc_out[j++] = *p;
        p++;
    }
    if (j > 0) inc_out[j] = '\0';
}

static const char *android_ver_to_sdk(const char *ver)
{
    if (my_streq(ver, "10")) return "29";
    if (my_streq(ver, "11")) return "30";
    if (my_streq(ver, "12")) return "31";
    if (my_streq(ver, "13")) return "33";
    if (my_streq(ver, "14")) return "34";
    if (my_streq(ver, "9"))  return "28";
    if (my_streq(ver, "8.1") || my_streq(ver, "8.1.0")) return "27";
    if (my_streq(ver, "8.0") || my_streq(ver, "8.0.0")) return "26";
    return "29";
}

// ==========================================
// CPU TOPOLOGY (v2.1.6: SDM845/SM8150 split, SM7450/MT6893 fixed)
// ==========================================
struct cpu_topo {
    int big_start;
    const char *l_imp;
    const char *l_var;
    const char *l_part;
    const char *l_rev;
    const char *b_imp;
    const char *b_var;
    const char *b_part;
    const char *b_rev;
};

static void get_cpu_topology(const char *soc, struct cpu_topo *t)
{
    /* Default: SDM660 / SDM636 / SDM632 / SM6125 (Kryo 260) */
    t->big_start = 4;
    t->l_imp = "0x51"; t->l_var = "0xa"; t->l_part = "0x801"; t->l_rev = "2";
    t->b_imp = "0x51"; t->b_var = "0xa"; t->b_part = "0x800"; t->b_rev = "2";

    if (!soc) return;

    if (my_streq(soc, "SDM439") || my_streq(soc, "SDM450")) {
        /* 8x Cortex-A53 */
        t->big_start = 8;
        t->l_imp = "0x41"; t->l_var = "0x0"; t->l_part = "0xd03"; t->l_rev = "4";
        t->b_imp = "0x41"; t->b_var = "0x0"; t->b_part = "0xd03"; t->b_rev = "4";
    } else if (my_streq(soc, "SM4250") || my_streq(soc, "SM6225")) {
        /* Kryo 240/265: 4x A73 + 4x A53 */
        t->big_start = 4;
        t->l_imp = "0x41"; t->l_var = "0x0"; t->l_part = "0xd03"; t->l_rev = "4";
        t->b_imp = "0x41"; t->b_var = "0x0"; t->b_part = "0xd09"; t->b_rev = "4";
    } else if (my_streq(soc, "SDM710") || my_streq(soc, "SDM712")) {
        /* Kryo 360: 2x A75 + 6x A55 */
        t->big_start = 6;
        t->l_imp = "0x51"; t->l_var = "0x7"; t->l_part = "0x803"; t->l_rev = "12";
        t->b_imp = "0x51"; t->b_var = "0x6"; t->b_part = "0x802"; t->b_rev = "13";
    } else if (my_streq(soc, "SDM845")) {
        /* Kryo 385: 4x A75 + 4x A55  (A75 = 0xd0a) */
        t->big_start = 4;
        t->l_imp = "0x41"; t->l_var = "0x0"; t->l_part = "0xd05"; t->l_rev = "1";
        t->b_imp = "0x41"; t->b_var = "0x0"; t->b_part = "0xd0a"; t->b_rev = "0";
    } else if (my_streq(soc, "SM8150")) {
        /* Kryo 485: 1x A76 + 3x A76 + 4x A55  (A76 = 0xd0b) */
        t->big_start = 4;
        t->l_imp = "0x41"; t->l_var = "0x0"; t->l_part = "0xd05"; t->l_rev = "1";
        t->b_imp = "0x41"; t->b_var = "0x0"; t->b_part = "0xd0b"; t->b_rev = "0";
    } else if (my_streq(soc, "SM6150") || my_streq(soc, "SM7150") || my_streq(soc, "SM7125")) {
        /* Kryo 460/470/465: 2x A76 + 6x A55 */
        t->big_start = 6;
        t->l_imp = "0x51"; t->l_var = "0xd"; t->l_part = "0x805"; t->l_rev = "14";
        t->b_imp = "0x51"; t->b_var = "0xd"; t->b_part = "0x804"; t->b_rev = "14";
    } else if (my_streq(soc, "SM7250")) {
        /* Kryo 475: 1x A76 + 1x A76 + 6x A55 */
        t->big_start = 6;
        t->l_imp = "0x41"; t->l_var = "0x0"; t->l_part = "0xd05"; t->l_rev = "1";
        t->b_imp = "0x41"; t->b_var = "0x1"; t->b_part = "0xd0b"; t->b_rev = "0";
    } else if (my_streq(soc, "SM7225")) {
        /* Kryo 570: 2x A77 + 6x A55 */
        t->big_start = 6;
        t->l_imp = "0x41"; t->l_var = "0x0"; t->l_part = "0xd05"; t->l_rev = "1";
        t->b_imp = "0x41"; t->b_var = "0x1"; t->b_part = "0xd0d"; t->b_rev = "0";
    } else if (my_streq(soc, "SM6375") || my_streq(soc, "MT6833") || my_streq(soc, "MT6785")) {
        /* SM6375: 2x A78 + 6x A55 (0xd41)
         * MT6833/MT6785: 2x A76 + 6x A55 (0xd0b) */
        t->big_start = 6;
        t->l_imp = "0x41"; t->l_var = "0x0"; t->l_part = "0xd05"; t->l_rev = "1";
        t->b_imp = "0x41"; t->b_var = "0x1";
        t->b_part = my_streq(soc, "SM6375") ? "0xd41" : "0xd0b";
        t->b_rev = "0";
    } else if (my_streq(soc, "SM7325") || my_streq(soc, "SM7450") || my_streq(soc, "SM7475")) {
        /* SM7325 (778G)  : 4x A78 + 4x A55 (0xd41)
         * SM7450 (7 Gen1): 4x A710 + 4x A510 (0xd47)
         * SM7475 (7+Gen2): X2 + 3x A710 + 4x A510 (0xd47) */
        t->big_start = 4;
        t->l_imp = "0x41"; t->l_var = "0x0"; t->l_part = "0xd05"; t->l_rev = "1";
        t->b_imp = "0x41"; t->b_var = "0x1";
        if (my_streq(soc, "SM7450") || my_streq(soc, "SM7475"))
            t->b_part = "0xd47";
        else
            t->b_part = "0xd41";
        t->b_rev = "0";
    } else if (my_streq(soc, "SM8250")) {
        /* Kryo 585: 1x A77 + 3x A77 + 4x A55 */
        t->big_start = 4;
        t->l_imp = "0x41"; t->l_var = "0x0"; t->l_part = "0xd05"; t->l_rev = "1";
        t->b_imp = "0x41"; t->b_var = "0x0"; t->b_part = "0xd0b"; t->b_rev = "0";
    } else if (my_streq(soc, "SM8350") || my_streq(soc, "EXYNOS2100")) {
        /* Kryo 680: 1x X1 + 3x A78 + 4x A55 (X1 = 0xd44; A78 = 0xd41) */
        t->big_start = 4;
        t->l_imp = "0x41"; t->l_var = "0x0"; t->l_part = "0xd05"; t->l_rev = "1";
        t->b_imp = "0x41"; t->b_var = "0x1"; t->b_part = "0xd41"; t->b_rev = "0";
    } else if (my_streq(soc, "SM8450") || my_streq(soc, "SM8475")) {
        /* Kryo 780: 1x X2 + 3x A710 + 4x A510 (A710 = 0xd47) */
        t->big_start = 4;
        t->l_imp = "0x41"; t->l_var = "0x0"; t->l_part = "0xd05"; t->l_rev = "1";
        t->b_imp = "0x41"; t->b_var = "0x1"; t->b_part = "0xd47"; t->b_rev = "0";
    } else if (my_streq(soc, "MT6893")) {
        /* Dimensity 1200: 1x A78 + 3x A78 + 4x A55 (A78 = 0xd41) */
        t->big_start = 4;
        t->l_imp = "0x41"; t->l_var = "0x0"; t->l_part = "0xd05"; t->l_rev = "1";
        t->b_imp = "0x41"; t->b_var = "0x0"; t->b_part = "0xd41"; t->b_rev = "0";
    } else if (my_streq(soc, "SM8550")) {
        /* Kryo 780 (8 Gen 2): 1x X3 + 2x A715 + 2x A710 + 3x A510 (A715 = 0xd4d) */
        t->big_start = 4;
        t->l_imp = "0x41"; t->l_var = "0x0"; t->l_part = "0xd05"; t->l_rev = "1";
        t->b_imp = "0x41"; t->b_var = "0x1"; t->b_part = "0xd4d"; t->b_rev = "0";
    }
}

// ==========================================
// COPY MODE + HELPER
// ==========================================
static volatile int g_copy_mode_runtime = 0;

static int get_copy_mode(void)
{
    int m = a32_load_acq(&g_copy_mode_runtime);
    if (m == 1 || m == 2) return m;
    return (KPM_COPY_MODE == 1) ? 1 : 2;
}

static long kpm_copy_to_user_bytes(void __user *dst, const void *src, size_t count)
{
    long r;
    int mode;
    if (count == 0) return 0;
    mode = get_copy_mode();
    r = compat_copy_to_user(dst, src, count);
    if (r < 0) return r;
    if (mode == 1) {
        if ((size_t)r > count) return -14;
        return (long)(count - (size_t)r);
    } else {
        if ((size_t)r > count) return (long)count;
        return r;
    }
}

static long kpm_copy_from_user_bytes(void *dst, const void __user *src, size_t count)
{
    char *d = (char *)dst;
    const char __user *s = (const char __user *)src;
    size_t done = 0;

    if (count == 0) return 0;
    while (done < count) {
        long r = compat_strncpy_from_user(d + done, s + done, (long)(count - done));
        if (r < 0) return r;
        if ((size_t)r >= count - done) {
            done = count;
            break;
        }
        d[done + (size_t)r] = '\0';
        done += (size_t)r + 1;
    }
    return (long)done;
}

// ==========================================
// PATH NORMALIZATION
// ==========================================
static void normalize_path(char *p, size_t size)
{
    size_t r = 0, w = 0;
    int abs_path;
    if (!p || !p[0] || size == 0) return;

    abs_path = (p[0] == '/');
    if (abs_path) {
        if (w + 1 >= size) { p[0] = '\0'; return; }
        p[w++] = '/';
        r++;
    }
    while (p[r]) {
        while (p[r] == '/') r++;
        if (!p[r]) break;
        if (p[r] == '.' && (p[r + 1] == '/' || p[r + 1] == '\0')) {
            r++;
            continue;
        }
        if (p[r] == '.' && p[r + 1] == '.' && (p[r + 2] == '/' || p[r + 2] == '\0')) {
            r += 2;
            if (abs_path) {
                if (w > 1) {
                    w--;
                    while (w > 1 && p[w - 1] != '/') w--;
                }
            } else {
                if (w > 0 && !(w >= 2 && p[w - 1] == '.' && p[w - 2] == '.' && (w == 2 || p[w - 3] == '/'))) {
                    if (w > 0 && p[w - 1] == '/') w--;
                    while (w > 0 && p[w - 1] != '/') w--;
                } else {
                    if (w + 4 >= size) { p[w] = '\0'; return; }
                    if (w > 0 && p[w - 1] != '/') p[w++] = '/';
                    p[w++] = '.'; p[w++] = '.'; p[w++] = '/';
                }
            }
            continue;
        }
        if (w + 1 >= size) { p[w] = '\0'; return; }
        if (w > 0 && p[w - 1] != '/') p[w++] = '/';
        while (p[r] && p[r] != '/') {
            if (w + 1 >= size) { p[w] = '\0'; return; }
            p[w++] = p[r++];
        }
    }
    if (w > 1 && p[w - 1] == '/') w--;
    if (w == 0 && abs_path) w++;
    if (w < size) p[w] = '\0';
    else p[size - 1] = '\0';
}

static int path_contains_suspicious_component(const char *p)
{
    static const char *comps[] = {
        "adb", "ksu", "magisk", "apatch", "susfs", "su", ".magisk", 0
    };
    int i;
    if (!p) return 0;
    while (*p) {
        const char *end = p;
        size_t len;
        while (*end && *end != '/') end++;
        len = (size_t)(end - p);
        if (len > 0) {
            for (i = 0; comps[i]; i++) {
                if (len == my_strlen(comps[i]) && my_strncmp(p, comps[i], len) == 0)
                    return 1;
            }
        }
        p = *end ? end + 1 : end;
    }
    return 0;
}

static int path_prefix_match(const char *p, const char *prefix)
{
    size_t len = my_strlen(prefix);
    if (len == 0) return 0;
    if (my_strncmp(p, prefix, len) != 0) return 0;
    return (p[len] == '\0' || p[len] == '/');
}

static int my_streq_dir(const char *p, const char *dir)
{
    size_t plen = my_strlen(p);
    size_t dlen = my_strlen(dir);
    if (plen > 0 && p[plen - 1] == '/') plen--;
    if (plen != dlen) return 0;
    return my_strncmp(p, dir, dlen) == 0;
}

static int is_system_path(const char *p)
{
    if (p[0] != '/') return 0;
    if (my_strncmp(p, "/system/", 8) == 0)      return 1;
    if (my_strncmp(p, "/system_ext/", 12) == 0) return 1;
    if (my_strncmp(p, "/vendor/", 8) == 0)      return 1;
    if (my_strncmp(p, "/product/", 9) == 0)     return 1;
    if (my_strncmp(p, "/odm/", 5) == 0)         return 1;
    if (my_strncmp(p, "/oem/", 5) == 0)         return 1;
    if (my_streq(p, "/system"))      return 1;
    if (my_streq(p, "/system_ext"))  return 1;
    if (my_streq(p, "/vendor"))      return 1;
    if (my_streq(p, "/product"))     return 1;
    if (my_streq(p, "/odm"))         return 1;
    if (my_streq(p, "/oem"))         return 1;
    return 0;
}

#define MAX_ALLOW_UIDS 8
static unsigned int g_allow_uids[MAX_ALLOW_UIDS];
static volatile int g_allow_uid_cnt = 0;

static int is_uid_allowed(unsigned int uid)
{
    int i, cnt = a32_load_acq(&g_allow_uid_cnt);
    if (cnt > MAX_ALLOW_UIDS) cnt = MAX_ALLOW_UIDS;
    for (i = 0; i < cnt; i++) {
        if (READ_ONCE_U32(g_allow_uids[i]) == uid) return 1;
    }
    return 0;
}

static int is_uid_app(void)
{
    unsigned int uid = (unsigned int)current_uid();
    if (uid == 0) return 0;
    if (uid > 100000000U) return 0;
    if ((uid % 100000U) < 10000U) return 0;
    if (is_uid_allowed(uid)) return 0;
    return 1;
}

// ==========================================
// PROFIL & BUFFERS
// ==========================================
struct my_utsname {
    char sysname[65];
    char nodename[65];
    char release[65];
    char version[65];
    char machine[65];
    char domainname[65];
};

struct spoof_profile {
    char brand[64];
    char model[64];
    char device[64];
    char android_ver[16];
    char fingerprint[256];
    char krelease[65];
    char soc_serial[32];
    char soc_machine[32];
    char soc_id[16];
    char sec_patch[16];
};

#define BUF_SLOTS 4

struct spoof_buffers {
    volatile int readers;
    char   build_prop[2048];
    size_t build_prop_len;
    char   proc_version[256];
    size_t proc_version_len;
    char   soc_serial[36];
    size_t soc_serial_len;
    char   soc_machine[36];
    size_t soc_machine_len;
    char   soc_id[20];
    size_t soc_id_len;
    char   cpuinfo[2560];
    size_t cpuinfo_len;
    char   krelease[65];
    char   sec_patch[16];
};

static int  g_enabled             = 1;
static int  g_block_vendor_camera = 1;
static long g_uptime_offset_sec   = 0;
static volatile size_t g_uptime_fake_len = 0;
static volatile size_t g_mounts_fake_len = 0;

static volatile int g_profile_lock = 0;
static struct spoof_profile g_prof = {
    .brand       = "Xiaomi",
    .model       = "Redmi Note 7",
    .device      = "lavender",
    .android_ver = "10",
    .fingerprint = "xiaomi/lavender/lavender:10/QKQ1.190910.002/V12.5.1.0.QFGMIXM:user/release-keys",
    .krelease    = "4.4.205-perf-g7a8b9c0",
    .soc_serial  = "29481057",
    .soc_machine = "SDM660",
    .soc_id      = "317",
    .sec_patch   = "2021-01-05"
};

static struct spoof_buffers g_bufs[BUF_SLOTS];
static void * volatile g_active_buf = NULL;

static int profile_lock_acquire(void)
{
    int spins = 0;
    while (!a32_cas_acq(&g_profile_lock, 0, 1)) {
        if (++spins > 2000000) return -1;
    }
    return 0;
}

static void profile_lock_release(void)
{
    a32_store_rel(&g_profile_lock, 0);
}

static struct spoof_buffers *acquire_active_buf(void)
{
    for (;;) {
        struct spoof_buffers *b = (struct spoof_buffers *)aptr_load_acq(&g_active_buf);
        if (!b) return NULL;
        a32_fetch_add(&b->readers, 1);
        if ((struct spoof_buffers *)aptr_load_acq(&g_active_buf) == b) {
            return b;
        }
        a32_fetch_add(&b->readers, -1);
    }
}

static void release_active_buf(struct spoof_buffers *b)
{
    if (b) a32_fetch_add(&b->readers, -1);
}

// ==========================================
// TRACKING TABLE
// ==========================================
#define TRACK_CAP 512
#define SLOT_EMPTY 0
#define SLOT_BUSY  1
#define SLOT_READY 2

struct track_ent {
    volatile int state;
    int    owner;
    int    fd;
    int    kind;
    size_t offset;
    size_t fake_len;
};

static struct track_ent g_track[TRACK_CAP];
static volatile int g_track_evict = 0;
static volatile int g_track_hint = -1;

static int track_try_update_existing(int owner, int fd, int kind)
{
    int i;
    for (i = 0; i < TRACK_CAP; i++) {
        if (a32_load_acq(&g_track[i].state) == SLOT_READY) {
            if (a32_cas_acq(&g_track[i].state, SLOT_READY, SLOT_BUSY)) {
                int match = (g_track[i].owner == owner && g_track[i].fd == fd);
                if (match) {
                    g_track[i].kind = kind;
                    g_track[i].offset = 0;
                    g_track[i].fake_len = 0;
                }
                a32_store_rel(&g_track[i].state, SLOT_READY);
                if (match) return 1;
            }
        }
    }
    return 0;
}

static void track_add(int owner, int fd, int kind)
{
    int i, retries;
    for (retries = 0; retries < 3; retries++) {
        if (track_try_update_existing(owner, fd, kind)) return;

        for (i = 0; i < TRACK_CAP; i++) {
            if (a32_cas_acq(&g_track[i].state, SLOT_EMPTY, SLOT_BUSY)) {
                if (track_try_update_existing(owner, fd, kind)) {
                    a32_store_rel(&g_track[i].state, SLOT_EMPTY);
                    return;
                }
                g_track[i].owner  = owner;
                g_track[i].fd     = fd;
                g_track[i].kind   = kind;
                g_track[i].offset = 0;
                g_track[i].fake_len = 0;
                a32_store_rel(&g_track[i].state, SLOT_READY);
                a32_store_rel(&g_track_hint, i);
                return;
            }
        }

        {
            int idx = a32_fetch_add(&g_track_evict, 1) & (TRACK_CAP - 1);
            if (a32_cas_acq(&g_track[idx].state, SLOT_READY, SLOT_BUSY)) {
                if (track_try_update_existing(owner, fd, kind)) {
                    a32_store_rel(&g_track[idx].state, SLOT_EMPTY);
                    return;
                }
                g_track[idx].owner  = owner;
                g_track[idx].fd     = fd;
                g_track[idx].kind   = kind;
                g_track[idx].offset = 0;
                g_track[idx].fake_len = 0;
                a32_store_rel(&g_track[idx].state, SLOT_READY);
                a32_store_rel(&g_track_hint, idx);
                return;
            }
        }
    }
}

static int track_get(int owner, int fd, int *kind_out, size_t *offset_out)
{
    int hint = a32_load_acq(&g_track_hint);
    int i;

    if (hint >= 0 && hint < TRACK_CAP) {
        if (a32_load_acq(&g_track[hint].state) == SLOT_READY) {
            if (a32_cas_acq(&g_track[hint].state, SLOT_READY, SLOT_BUSY)) {
                int match = (g_track[hint].owner == owner && g_track[hint].fd == fd);
                if (match) {
                    if (kind_out)   *kind_out   = g_track[hint].kind;
                    if (offset_out) *offset_out = g_track[hint].offset;
                }
                a32_store_rel(&g_track[hint].state, SLOT_READY);
                if (match) return 1;
            }
        }
    }

    for (i = 0; i < TRACK_CAP; i++) {
        if (a32_load_acq(&g_track[i].state) == SLOT_READY) {
            if (a32_cas_acq(&g_track[i].state, SLOT_READY, SLOT_BUSY)) {
                int match = (g_track[i].owner == owner && g_track[i].fd == fd);
                if (match) {
                    if (kind_out)   *kind_out   = g_track[i].kind;
                    if (offset_out) *offset_out = g_track[i].offset;
                    a32_store_rel(&g_track[i].state, SLOT_READY);
                    a32_store_rel(&g_track_hint, i);
                    return 1;
                }
                a32_store_rel(&g_track[i].state, SLOT_READY);
            }
        }
    }
    return 0;
}

static void track_set_offset(int owner, int fd, size_t new_off)
{
    int hint = a32_load_acq(&g_track_hint);
    int i;

    if (hint >= 0 && hint < TRACK_CAP) {
        if (a32_load_acq(&g_track[hint].state) == SLOT_READY) {
            if (a32_cas_acq(&g_track[hint].state, SLOT_READY, SLOT_BUSY)) {
                int match = (g_track[hint].owner == owner && g_track[hint].fd == fd);
                if (match) g_track[hint].offset = new_off;
                a32_store_rel(&g_track[hint].state, SLOT_READY);
                if (match) return;
            }
        }
    }

    for (i = 0; i < TRACK_CAP; i++) {
        if (a32_load_acq(&g_track[i].state) == SLOT_READY) {
            if (a32_cas_acq(&g_track[i].state, SLOT_READY, SLOT_BUSY)) {
                int match = (g_track[i].owner == owner && g_track[i].fd == fd);
                if (match) g_track[i].offset = new_off;
                a32_store_rel(&g_track[i].state, SLOT_READY);
                if (match) {
                    a32_store_rel(&g_track_hint, i);
                    return;
                }
            }
        }
    }
}

static void track_set_size(int owner, int fd, size_t new_len)
{
    int hint = a32_load_acq(&g_track_hint);
    int i;

    if (hint >= 0 && hint < TRACK_CAP) {
        if (a32_load_acq(&g_track[hint].state) == SLOT_READY) {
            if (a32_cas_acq(&g_track[hint].state, SLOT_READY, SLOT_BUSY)) {
                int match = (g_track[hint].owner == owner && g_track[hint].fd == fd);
                if (match) g_track[hint].fake_len = new_len;
                a32_store_rel(&g_track[hint].state, SLOT_READY);
                if (match) return;
            }
        }
    }

    for (i = 0; i < TRACK_CAP; i++) {
        if (a32_load_acq(&g_track[i].state) == SLOT_READY) {
            if (a32_cas_acq(&g_track[i].state, SLOT_READY, SLOT_BUSY)) {
                int match = (g_track[i].owner == owner && g_track[i].fd == fd);
                if (match) g_track[i].fake_len = new_len;
                a32_store_rel(&g_track[i].state, SLOT_READY);
                if (match) {
                    a32_store_rel(&g_track_hint, i);
                    return;
                }
            }
        }
    }
}

static int track_get_size(int owner, int fd, size_t *size_out)
{
    int hint = a32_load_acq(&g_track_hint);
    int i;

    if (hint >= 0 && hint < TRACK_CAP) {
        if (a32_load_acq(&g_track[hint].state) == SLOT_READY) {
            if (a32_cas_acq(&g_track[hint].state, SLOT_READY, SLOT_BUSY)) {
                int match = (g_track[hint].owner == owner && g_track[hint].fd == fd);
                if (match && size_out) *size_out = g_track[hint].fake_len;
                a32_store_rel(&g_track[hint].state, SLOT_READY);
                if (match) return 1;
            }
        }
    }

    for (i = 0; i < TRACK_CAP; i++) {
        if (a32_load_acq(&g_track[i].state) == SLOT_READY) {
            if (a32_cas_acq(&g_track[i].state, SLOT_READY, SLOT_BUSY)) {
                int match = (g_track[i].owner == owner && g_track[i].fd == fd);
                if (match) {
                    if (size_out) *size_out = g_track[i].fake_len;
                    a32_store_rel(&g_track[i].state, SLOT_READY);
                    a32_store_rel(&g_track_hint, i);
                    return 1;
                }
                a32_store_rel(&g_track[i].state, SLOT_READY);
            }
        }
    }
    return 0;
}

static void track_dup(int owner, int oldfd, int newfd)
{
    int kind = 0;
    size_t off = 0, sz = 0;
    if (oldfd == newfd) return;
    if (track_get(owner, oldfd, &kind, &off) && kind > 0) {
        track_add(owner, newfd, kind);
        track_set_offset(owner, newfd, off);
        if (track_get_size(owner, oldfd, &sz))
            track_set_size(owner, newfd, sz);
    }
}

static void track_remove(int owner, int fd)
{
    int i;
    for (i = 0; i < TRACK_CAP; i++) {
        if (a32_load_acq(&g_track[i].state) == SLOT_READY) {
            if (a32_cas_acq(&g_track[i].state, SLOT_READY, SLOT_BUSY)) {
                if (g_track[i].owner == owner && g_track[i].fd == fd) {
                    a32_store_rel(&g_track[i].state, SLOT_EMPTY);
                    if (a32_load_acq(&g_track_hint) == i)
                        a32_store_rel(&g_track_hint, -1);
                    return;
                }
                a32_store_rel(&g_track[i].state, SLOT_READY);
            }
        }
    }
}

// ==========================================
// UPTIME SEED & BUFFER REBUILD
// ==========================================
static void generate_uptime_offset(const char *seed_extra)
{
    int dummy = 0;
    unsigned long seed = (unsigned long)&dummy;
    seed ^= (unsigned long)current_uid();
    if (seed_extra) {
        const char *p = seed_extra;
        while (*p) {
            seed = seed * 131 + (unsigned char)*p;
            p++;
        }
    }
    seed = seed * 1103515245UL + 12345UL;
    seed ^= (seed >> 17);
    seed = seed * 1103515245UL + 12345UL;
    seed ^= (seed >> 13);
    g_uptime_offset_sec = 604800L + (long)(seed % 604800UL);
}

static struct spoof_buffers *pick_free_buf_slot(void)
{
    int i;
    struct spoof_buffers *cur = (struct spoof_buffers *)aptr_load_acq(&g_active_buf);
    for (i = 0; i < BUF_SLOTS; i++) {
        if (&g_bufs[i] != cur && a32_load_acq(&g_bufs[i].readers) == 0) {
            return &g_bufs[i];
        }
    }
    return NULL;
}

static int rebuild_spoof_buffers_locked(const struct spoof_profile *p)
{
    struct spoof_buffers *b = pick_free_buf_slot();
    struct cpu_topo topo;
    char bld_id[64];
    char inc_ver[64];
    const char *sdk_ver;
    int core;
    if (!b) return -2;

    extract_fp_parts(p->fingerprint, bld_id, sizeof(bld_id), inc_ver, sizeof(inc_ver));
    sdk_ver = android_ver_to_sdk(p->android_ver);
    get_cpu_topology(p->soc_machine, &topo);

    b->build_prop[0] = '\0';
    my_strlcat(b->build_prop, "ro.build.id=", sizeof(b->build_prop));
    my_strlcat(b->build_prop, bld_id, sizeof(b->build_prop));
    my_strlcat(b->build_prop, "\nro.build.display.id=", sizeof(b->build_prop));
    my_strlcat(b->build_prop, inc_ver, sizeof(b->build_prop));
    my_strlcat(b->build_prop, "\nro.build.version.incremental=", sizeof(b->build_prop));
    my_strlcat(b->build_prop, inc_ver, sizeof(b->build_prop));
    my_strlcat(b->build_prop, "\nro.build.version.sdk=", sizeof(b->build_prop));
    my_strlcat(b->build_prop, sdk_ver, sizeof(b->build_prop));
    my_strlcat(b->build_prop, "\nro.build.version.release=", sizeof(b->build_prop));
    my_strlcat(b->build_prop, p->android_ver, sizeof(b->build_prop));
    my_strlcat(b->build_prop, "\nro.product.brand=", sizeof(b->build_prop));
    my_strlcat(b->build_prop, p->brand, sizeof(b->build_prop));
    my_strlcat(b->build_prop, "\nro.product.manufacturer=", sizeof(b->build_prop));
    my_strlcat(b->build_prop, p->brand, sizeof(b->build_prop));
    my_strlcat(b->build_prop, "\nro.product.model=", sizeof(b->build_prop));
    my_strlcat(b->build_prop, p->model, sizeof(b->build_prop));
    my_strlcat(b->build_prop, "\nro.product.name=", sizeof(b->build_prop));
    my_strlcat(b->build_prop, p->device, sizeof(b->build_prop));
    my_strlcat(b->build_prop, "\nro.product.device=", sizeof(b->build_prop));
    my_strlcat(b->build_prop, p->device, sizeof(b->build_prop));
    my_strlcat(b->build_prop, "\nro.build.product=", sizeof(b->build_prop));
    my_strlcat(b->build_prop, p->device, sizeof(b->build_prop));
    /* v2.1.5+: ro.product.board file-level — JANGAN resetprop (bootloop risk) */
    my_strlcat(b->build_prop, "\nro.product.board=", sizeof(b->build_prop));
    my_strlcat(b->build_prop, p->soc_machine, sizeof(b->build_prop));
    my_strlcat(b->build_prop, "\nro.build.fingerprint=", sizeof(b->build_prop));
    my_strlcat(b->build_prop, p->fingerprint, sizeof(b->build_prop));
    my_strlcat(b->build_prop, "\nro.build.description=", sizeof(b->build_prop));
    my_strlcat(b->build_prop, p->device, sizeof(b->build_prop));
    my_strlcat(b->build_prop, "-user ", sizeof(b->build_prop));
    my_strlcat(b->build_prop, p->android_ver, sizeof(b->build_prop));
    my_strlcat(b->build_prop, " ", sizeof(b->build_prop));
    my_strlcat(b->build_prop, bld_id, sizeof(b->build_prop));
    my_strlcat(b->build_prop, " ", sizeof(b->build_prop));
    my_strlcat(b->build_prop, inc_ver, sizeof(b->build_prop));
    my_strlcat(b->build_prop, " release-keys\nro.build.flavor=", sizeof(b->build_prop));
    my_strlcat(b->build_prop, p->device, sizeof(b->build_prop));
    my_strlcat(b->build_prop, "-user\nro.build.tags=release-keys\nro.build.type=user\nro.build.user=android-build\nro.build.characteristics=default\nro.board.platform=", sizeof(b->build_prop));
    my_strlcat(b->build_prop, p->soc_machine, sizeof(b->build_prop));
    if (p->sec_patch[0]) {
        my_strlcat(b->build_prop, "\nro.build.version.security_patch=", sizeof(b->build_prop));
        my_strlcat(b->build_prop, p->sec_patch, sizeof(b->build_prop));
        my_strlcat(b->build_prop, "\nro.vendor.build.security_patch=", sizeof(b->build_prop));
        my_strlcat(b->build_prop, p->sec_patch, sizeof(b->build_prop));
    }
    my_strlcat(b->build_prop, "\n", sizeof(b->build_prop));
    b->build_prop_len = my_strlen(b->build_prop);

    b->proc_version[0] = '\0';
    my_strlcat(b->proc_version, "Linux version ", sizeof(b->proc_version));
    my_strlcat(b->proc_version, p->krelease, sizeof(b->proc_version));
    my_strlcat(b->proc_version, " (builder@android) (clang version 10.0.7) #1 SMP PREEMPT\n", sizeof(b->proc_version));
    b->proc_version_len = my_strlen(b->proc_version);

    b->soc_serial[0] = '\0';
    my_strlcat(b->soc_serial, p->soc_serial, sizeof(b->soc_serial));
    my_strlcat(b->soc_serial, "\n", sizeof(b->soc_serial));
    b->soc_serial_len = my_strlen(b->soc_serial);

    b->soc_machine[0] = '\0';
    my_strlcat(b->soc_machine, p->soc_machine, sizeof(b->soc_machine));
    my_strlcat(b->soc_machine, "\n", sizeof(b->soc_machine));
    b->soc_machine_len = my_strlen(b->soc_machine);

    b->soc_id[0] = '\0';
    my_strlcat(b->soc_id, p->soc_id, sizeof(b->soc_id));
    my_strlcat(b->soc_id, "\n", sizeof(b->soc_id));
    b->soc_id_len = my_strlen(b->soc_id);

    b->cpuinfo[0] = '\0';
    for (core = 0; core < 8; core++) {
        char num[2];
        int is_big = (core >= topo.big_start);
        num[0] = (char)('0' + core);
        num[1] = '\0';
        my_strlcat(b->cpuinfo, "processor\t: ", sizeof(b->cpuinfo));
        my_strlcat(b->cpuinfo, num, sizeof(b->cpuinfo));
        my_strlcat(b->cpuinfo, "\nBogoMIPS\t: 38.40\n", sizeof(b->cpuinfo));
        my_strlcat(b->cpuinfo, "Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32\n", sizeof(b->cpuinfo));
        my_strlcat(b->cpuinfo, "CPU implementer\t: ", sizeof(b->cpuinfo));
        my_strlcat(b->cpuinfo, is_big ? topo.b_imp : topo.l_imp, sizeof(b->cpuinfo));
        my_strlcat(b->cpuinfo, "\nCPU architecture: 8\n", sizeof(b->cpuinfo));
        my_strlcat(b->cpuinfo, "CPU variant\t: ", sizeof(b->cpuinfo));
        my_strlcat(b->cpuinfo, is_big ? topo.b_var : topo.l_var, sizeof(b->cpuinfo));
        my_strlcat(b->cpuinfo, "\nCPU part\t: ", sizeof(b->cpuinfo));
        my_strlcat(b->cpuinfo, is_big ? topo.b_part : topo.l_part, sizeof(b->cpuinfo));
        my_strlcat(b->cpuinfo, "\nCPU revision\t: ", sizeof(b->cpuinfo));
        my_strlcat(b->cpuinfo, is_big ? topo.b_rev : topo.l_rev, sizeof(b->cpuinfo));
        my_strlcat(b->cpuinfo, "\n\n", sizeof(b->cpuinfo));
    }
    my_strlcat(b->cpuinfo, "Hardware\t: Qualcomm Technologies, Inc ", sizeof(b->cpuinfo));
    my_strlcat(b->cpuinfo, p->soc_machine, sizeof(b->cpuinfo));
    my_strlcat(b->cpuinfo, "\n", sizeof(b->cpuinfo));
    b->cpuinfo_len = my_strlen(b->cpuinfo);

    my_strlcpy(b->krelease, p->krelease, sizeof(b->krelease));
    my_strlcpy(b->sec_patch, p->sec_patch, sizeof(b->sec_patch));

    aptr_store_rel(&g_active_buf, b);
    return 0;
}

__attribute__((used)) static long reply_user(char *__user out_msg, int outlen, const char *msg)
{
    size_t len;
    long r;
    if (!out_msg || outlen <= 0 || !msg) return -1;
    len = my_strlen(msg) + 1;
    if (len > (size_t)outlen) len = (size_t)outlen;
    r = kpm_copy_to_user_bytes(out_msg, msg, len);
    if (r < 0) return -14;
    return 0;
}

__attribute__((used)) static int parse_and_set_profile(const char *arg_str)
{
    struct spoof_profile tmp;
    const char *p = arg_str;
    int idx, ret;

    {
        int pipes = 0;
        const char *q;
        for (q = arg_str; *q; q++) if (*q == '|') pipes++;
        if (pipes < 5) return -1;
    }

    if (profile_lock_acquire() != 0) return -2;
    my_memcpy(&tmp, &g_prof, sizeof(tmp));
    profile_lock_release();

    for (idx = 0; idx < 10; idx++) {
        char *dst; size_t cap; size_t j = 0;
        switch (idx) {
        case 0: dst = tmp.brand;       cap = sizeof(tmp.brand);       break;
        case 1: dst = tmp.model;       cap = sizeof(tmp.model);       break;
        case 2: dst = tmp.device;      cap = sizeof(tmp.device);      break;
        case 3: dst = tmp.android_ver; cap = sizeof(tmp.android_ver); break;
        case 4: dst = tmp.fingerprint; cap = sizeof(tmp.fingerprint); break;
        case 5: dst = tmp.krelease;    cap = sizeof(tmp.krelease);    break;
        case 6: dst = tmp.soc_serial;  cap = sizeof(tmp.soc_serial);  break;
        case 7: dst = tmp.soc_machine; cap = sizeof(tmp.soc_machine); break;
        case 8: dst = tmp.soc_id;      cap = sizeof(tmp.soc_id);      break;
        default: dst = tmp.sec_patch;  cap = sizeof(tmp.sec_patch);   break;
        }
        while (*p && *p != '|') {
            if (j + 1 < cap) dst[j++] = *p;
            p++;
        }
        dst[j] = '\0';
        if (*p == '|') { p++; }
        else if (idx >= 5) break;
        else return -1;
    }

    if (!tmp.brand[0] || !tmp.model[0] || !tmp.device[0] ||
        !tmp.android_ver[0] || !tmp.fingerprint[0] || !tmp.krelease[0] ||
        !tmp.soc_machine[0] || !tmp.soc_serial[0] || !tmp.soc_id[0])
        return -1;
    if (!fingerprint_valid(tmp.fingerprint))
        return -1;
    if (!is_valid_date_str(tmp.sec_patch))
        return -1;

    if (profile_lock_acquire() != 0) return -2;
    ret = rebuild_spoof_buffers_locked(&tmp);
    if (ret == 0) {
        my_memcpy(&g_prof, &tmp, sizeof(g_prof));
    }
    profile_lock_release();
    return ret;
}

static int read_user_path_raw(const char __user *filename, char *kbuf, size_t size)
{
    long r;
    if (!filename || size == 0) return 0;
    kbuf[0] = '\0';
    r = compat_strncpy_from_user(kbuf, filename, size);
    if (r <= 0 || (size_t)r >= size) return 0;
    kbuf[r] = '\0';
    return 1;
}

// ==========================================
// MATCHERS
// ==========================================
static int is_hidden_rom_str(const char *p)
{
    if (is_system_path(p)) {
        if (my_strstr(p, "/addon.d"))       return 1;
        if (my_strstr(p, "/nad-"))          return 1;
        if (my_strstr(p, "/wlfx0recovery")) return 1;
    }
    if (my_strstr(p, "custom-livedisplay")) return 1;
    if (my_strstr(p, "/CustomDoze"))        return 1;
    if (my_strstr(p, "/XiaomiParts"))       return 1;
    return 0;
}

static int is_susfs_hidden_str(const char *p)
{
    if (path_prefix_match(p, "/data/adb")) return 1;
    if (path_prefix_match(p, "/sbin/.magisk")) return 1;
    if (path_prefix_match(p, "/debug_ramdisk")) return 1;
    if (path_prefix_match(p, "/dev/magisk")) return 1;
    if (path_prefix_match(p, "/dev/.magisk")) return 1;

    if (my_streq(p, "/system/bin/su") || my_streq(p, "/system/xbin/su") ||
        my_streq(p, "/vendor/bin/su") || my_streq(p, "/sbin/su"))
        return 1;
    if (my_streq(p, "/system/bin/ksu") || my_streq(p, "/system/xbin/ksu"))
        return 1;
    if (my_streq(p, "/system/bin/magisk") || my_streq(p, "/system/xbin/magisk"))
        return 1;
    if (my_streq(p, "/system/bin/apd") || my_streq(p, "/system/xbin/apd"))
        return 1;
    return 0;
}

static int is_hidden_for_app(const char *p)
{
    if (READ_ONCE_INT(g_block_vendor_camera) &&
        path_prefix_match(p, "/vendor/etc/camera"))
        return 1;
    return is_hidden_rom_str(p) || is_susfs_hidden_str(p);
}

__attribute__((used)) static int is_hidden_rom_user_path(const char __user *filename)
{
    char kfilename[1024];
    if (!read_user_path_raw(filename, kfilename, sizeof(kfilename))) return 0;
    if (kfilename[0] != '/' && path_contains_suspicious_component(kfilename))
        return 1;
    normalize_path(kfilename, sizeof(kfilename));
    return is_hidden_for_app(kfilename);
}

static int is_rom_dirent(const char *name)
{
    if (my_streq(name, "addon.d")) return 1;
    if (my_strncmp(name, "nad-", 4) == 0) return 1;
    if (my_strncmp(name, "wlfx0recovery", 13) == 0) return 1;
    if (my_strncmp(name, "custom-livedisplay", 18) == 0) return 1;
    if (my_streq(name, "CustomDoze")) return 1;
    if (my_streq(name, "XiaomiParts")) return 1;
    return 0;
}

static int should_hide_dirent(const char *name, int filter_type)
{
    if (filter_type == 5 && is_rom_dirent(name)) return 1;

    if (filter_type == 1) {
        if (my_streq(name, "adb") || my_streq(name, "magisk") ||
            my_streq(name, "ksu") || my_streq(name, "apatch") ||
            my_streq(name, "susfs") || my_streq(name, ".magisk"))
            return 1;
    } else if (filter_type == 2) {
        if (my_streq(name, "magisk") || my_streq(name, "ksu") ||
            my_streq(name, "apatch") || my_streq(name, "susfs") ||
            my_streq(name, ".magisk") || my_streq(name, "ksud") ||
            my_streq(name, "apd"))
            return 1;
    } else if (filter_type == 3) {
        if (my_streq(name, "su") || my_streq(name, "magisk") ||
            my_streq(name, "ksu") || my_streq(name, "ksud") ||
            my_streq(name, "apd") || my_streq(name, "resetprop") ||
            my_streq(name, "susfs") || my_streq(name, "magiskpolicy") ||
            my_streq(name, "magiskinit"))
            return 1;
    } else if (filter_type == 4) {
        if (READ_ONCE_INT(g_block_vendor_camera) && my_streq(name, "camera"))
            return 1;
    }
    return 0;
}

static int is_build_prop_path(const char *p)
{
    if (!my_strend(p, "/build.prop")) return 0;
    return is_system_path(p);
}

// ==========================================
// MOUNT MASK
// ==========================================
static void mask_all_equal_len(char __user *ubuf, long off, char *kbuf, long klen,
                               const char *needle, const char *repl)
{
    size_t nlen = my_strlen(needle);
    long start = 0;
    long pos;
    if (nlen == 0 || nlen != my_strlen(repl)) return;
    while (start < klen && (pos = my_find(kbuf + start, needle)) >= 0) {
        long abs_pos = start + pos;
        size_t i;
        long c;
        if (abs_pos + (long)nlen > klen) break;
        c = kpm_copy_to_user_bytes(ubuf + off + abs_pos, repl, nlen);
        if (c < 0) return;
        if ((size_t)c != nlen) break;
        for (i = 0; i < nlen; i++) kbuf[abs_pos + (long)i] = repl[i];
        start = abs_pos + (long)nlen;
    }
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
        long pos, start;
        if (copied <= 0) break;
        if (copied > chunk) copied = chunk;
        kbuf[copied] = '\0';

        start = 0;
        while ((pos = my_find(kbuf + start, "adb /dev/usb-ffs/adb")) >= 0) {
            long p = start + pos;
            long c;
            if (p + 20 > copied) break;
            c = kpm_copy_to_user_bytes(buf + off + p, "ffs", 3);
            if (c != 3) goto chunk_done;
            c = kpm_copy_to_user_bytes(buf + off + p + 17, "ffs", 3);
            if (c != 3) goto chunk_done;
            kbuf[p] = 'f'; kbuf[p+1] = 'f'; kbuf[p+2] = 's';
            kbuf[p+17] = 'f'; kbuf[p+18] = 'f'; kbuf[p+19] = 's';
            start = p + 20;
        }
        start = 0;
        while ((pos = my_find(kbuf + start, "/dev/usb-ffs/adb")) >= 0) {
            long p = start + pos;
            long c;
            if (p + 16 > copied) break;
            c = kpm_copy_to_user_bytes(buf + off + p + 13, "ffs", 3);
            if (c != 3) goto chunk_done;
            kbuf[p+13] = 'f'; kbuf[p+14] = 'f'; kbuf[p+15] = 's';
            start = p + 16;
        }
        start = 0;
        while ((pos = my_find(kbuf + start, "functionfs adb")) >= 0) {
            long p = start + pos;
            long c;
            if (p + 14 > copied) break;
            c = kpm_copy_to_user_bytes(buf + off + p + 11, "ffs", 3);
            if (c != 3) goto chunk_done;
            kbuf[p+11] = 'f'; kbuf[p+12] = 'f'; kbuf[p+13] = 's';
            start = p + 14;
        }
        start = 0;
        while ((pos = my_find(kbuf + start, "release_agent=/sbin/")) >= 0) {
            long p = start + pos;
            long c;
            if (p + 20 > copied) break;
            c = kpm_copy_to_user_bytes(buf + off + p + 14, "/none/", 6);
            if (c != 6) goto chunk_done;
            kbuf[p+15] = 'n'; kbuf[p+16] = 'o'; kbuf[p+17] = 'n'; kbuf[p+18] = 'e';
            start = p + 20;
        }

        mask_all_equal_len(buf, off, kbuf, copied, "magisk", "nonexx");
        mask_all_equal_len(buf, off, kbuf, copied, "/ksu", "/xyz");
        mask_all_equal_len(buf, off, kbuf, copied, "apatch", "nonexx");
        mask_all_equal_len(buf, off, kbuf, copied, "susfs", "nonex");

chunk_done:
        if (copied < chunk || rem <= 511) break;
        off += 480;
    }
}

// ==========================================
// UPTIME SPOOF
// ==========================================
static long spoof_uptime_buf(char __user *buf, long ret, size_t user_count,
                             int fd, int update_offset)
{
    char kbuf[64], newbuf[64];
    long copied, sec = 0, c;
    int d1 = 0, d2 = 0, i = 0, n = 0, j = 0, digits = 0;
    char num[32];
    size_t w;

    if (ret <= 0 || !buf) return 0;
    copied = compat_strncpy_from_user(kbuf, buf, ret > 63 ? 63 : ret);
    if (copied <= 0) return 0;
    if (copied > 63) copied = 63;
    kbuf[copied] = '\0';

    while (kbuf[i] >= '0' && kbuf[i] <= '9' && digits < 18) {
        sec = sec * 10 + (kbuf[i] - '0');
        i++; digits++;
    }
    if (digits == 0 || digits >= 18) return 0;

    if (kbuf[i] == '.') {
        i++;
        if (kbuf[i] >= '0' && kbuf[i] <= '9') { d1 = kbuf[i] - '0'; i++; }
        if (kbuf[i] >= '0' && kbuf[i] <= '9') { d2 = kbuf[i] - '0'; i++; }
        while (kbuf[i] >= '0' && kbuf[i] <= '9') i++;
    }

    if (sec > __LONG_MAX__ - g_uptime_offset_sec) return 0;
    sec += g_uptime_offset_sec;

    if (sec == 0) num[n++] = '0';
    while (sec > 0 && n < (int)sizeof(num)) {
        num[n++] = (char)('0' + (sec % 10));
        sec /= 10;
    }
    while (n > 0 && j < (int)sizeof(newbuf) - 1) {
        newbuf[j++] = num[--n];
    }
    if (j < (int)sizeof(newbuf) - 3) {
        newbuf[j++] = '.';
        newbuf[j++] = (char)('0' + d1);
        newbuf[j++] = (char)('0' + d2);
    }
    while (kbuf[i] && j < (int)sizeof(newbuf) - 1) {
        newbuf[j++] = kbuf[i++];
    }
    newbuf[j] = '\0';

    w = (size_t)j;
    if (w == 0) return 0;
    if (user_count > 0 && w > user_count) {
        w = user_count;
        newbuf[w] = '\0';
    }

    c = kpm_copy_to_user_bytes(buf, newbuf, w);
    if (c > 0 && (size_t)c == w) {
        if (fd >= 0) {
            if (update_offset) track_set_offset(TRACK_OWNER_ID(), fd, (size_t)c);
            track_set_size(TRACK_OWNER_ID(), fd, (size_t)c);
        }
        g_uptime_fake_len = (size_t)c;
        return c;
    }
    return 0;
}

// ==========================================
// HOOKS
// ==========================================
static void classify_open(const char *kfilename, int app, int *kind_out)
{
    *kind_out = 0;

    if (app && is_hidden_for_app(kfilename)) {
        *kind_out = -2;
        return;
    }
    if (app && ((my_strncmp(kfilename, "/proc/", 6) == 0 &&
        (my_strend(kfilename, "/mounts") || my_strend(kfilename, "/mountinfo"))) ||
        my_streq(kfilename, "mounts") || my_streq(kfilename, "mountinfo"))) {
        *kind_out = 7; return;
    }
    if (my_streq(kfilename, "/proc/version"))                        *kind_out = 2;
    else if (my_streq(kfilename, "/sys/devices/soc0/serial_number")) *kind_out = 3;
    else if (my_streq(kfilename, "/sys/devices/soc0/machine"))       *kind_out = 4;
    else if (my_streq(kfilename, "/sys/devices/soc0/soc_id"))        *kind_out = 5;
    else if (my_streq(kfilename, "/proc/cpuinfo"))                   *kind_out = 6;
    else if (app && my_streq(kfilename, "/proc/uptime"))             *kind_out = 8;
    else if (is_build_prop_path(kfilename))                          *kind_out = 1;
    else if (app && my_streq_dir(kfilename, "/data"))                *kind_out = 11;
    else if (app && (my_streq_dir(kfilename, "/sdcard") ||
                     my_streq_dir(kfilename, "/storage/emulated/0") ||
                     my_streq_dir(kfilename, "/data/local/tmp")))    *kind_out = 12;
    else if (app && (my_streq_dir(kfilename, "/system/bin") ||
                     my_streq_dir(kfilename, "/system/xbin") ||
                     my_streq_dir(kfilename, "/vendor/bin")))       *kind_out = 13;
    else if (app && READ_ONCE_INT(g_block_vendor_camera) &&
             my_streq_dir(kfilename, "/vendor/etc"))                 *kind_out = 14;
    else if (app && (my_streq_dir(kfilename, "/system") ||
                     my_streq_dir(kfilename, "/vendor") ||
                     my_streq_dir(kfilename, "/product") ||
                     my_streq_dir(kfilename, "/system_ext") ||
                     my_streq_dir(kfilename, "/odm") ||
                     my_streq_dir(kfilename, "/oem")))              *kind_out = 15;
}

__attribute__((used)) static void before_openat(hook_fargs4_t *args, void *udata __attribute__((unused)))
{
    const char __user *filename;
    char kfilename[1024];
    int app, kind;

    args->local.data0 = 0;
    if (!READ_ONCE_INT(g_enabled)) return;

    filename = (const char __user *)syscall_argn(args, 1);
    if (!read_user_path_raw(filename, kfilename, sizeof(kfilename))) return;

    app = is_uid_app();

    if (app && kfilename[0] != '/' && path_contains_suspicious_component(kfilename)) {
        args->skip_origin = 1;
        args->ret = -2;
        args->local.data0 = 0;
        return;
    }

    normalize_path(kfilename, sizeof(kfilename));
    classify_open(kfilename, app, &kind);
    args->local.data0 = (long)kind;

    if (kind < 0) {
        args->skip_origin = 1;
        args->ret = (long)kind;
        args->local.data0 = 0;
    }
}

__attribute__((used)) static void after_openat(hook_fargs4_t *args, void *udata __attribute__((unused)))
{
    long fd = (long)args->ret;
    int kind = (int)args->local.data0;
    if (fd >= 0 && kind > 0) {
        track_add(TRACK_OWNER_ID(), (int)fd, kind);
    }
}

#ifdef __NR_openat2
__attribute__((used)) static void before_openat2(hook_fargs4_t *args, void *udata __attribute__((unused)))
{
    before_openat(args, udata);
}

__attribute__((used)) static void after_openat2(hook_fargs4_t *args, void *udata __attribute__((unused)))
{
    after_openat(args, udata);
}
#endif

static int get_fake_src(const struct spoof_buffers *b, int kind, const char **src, size_t *slen)
{
    switch (kind) {
    case 1: *src = b->build_prop;   *slen = b->build_prop_len;   return 1;
    case 2: *src = b->proc_version; *slen = b->proc_version_len; return 1;
    case 3: *src = b->soc_serial;   *slen = b->soc_serial_len;   return 1;
    case 4: *src = b->soc_machine;  *slen = b->soc_machine_len;  return 1;
    case 5: *src = b->soc_id;       *slen = b->soc_id_len;       return 1;
    case 6: *src = b->cpuinfo;      *slen = b->cpuinfo_len;      return 1;
    default: return 0;
    }
}

__attribute__((used)) static void before_read(hook_fargs3_t *args, void *udata __attribute__((unused)))
{
    int fd = (int)syscall_argn(args, 0);
    int kind;
    size_t off, slen, count, rem;
    struct spoof_buffers *b;
    const char *src;
    char __user *buf;
    long copied;

    if (fd < 0 || !READ_ONCE_INT(g_enabled)) return;
    if (!track_get(TRACK_OWNER_ID(), fd, &kind, &off)) return;
    if (kind == 7 || kind == 8 || kind >= 11) return;

    buf   = (char __user *)syscall_argn(args, 1);
    count = (size_t)syscall_argn(args, 2);
    if (!buf || count == 0) return;

    b = acquire_active_buf();
    if (!b || !get_fake_src(b, kind, &src, &slen)) {
        release_active_buf(b);
        return;
    }

    if (off >= slen) {
        release_active_buf(b);
        args->skip_origin = 1;
        args->ret = 0;
        return;
    }
    rem = slen - off;
    if (count > rem) count = rem;

    copied = kpm_copy_to_user_bytes(buf, src + off, count);
    release_active_buf(b);
    if (copied <= 0) {
        args->skip_origin = 1;
        args->ret = (copied < 0) ? copied : -14;
        return;
    }

    track_set_offset(TRACK_OWNER_ID(), fd, off + (size_t)copied);
    args->skip_origin = 1;
    args->ret = copied;
}

__attribute__((used)) static void after_read(hook_fargs3_t *args, void *udata __attribute__((unused)))
{
    int fd = (int)syscall_argn(args, 0);
    int kind;
    size_t off;
    long ret;
    char __user *buf;

    if (fd < 0 || !READ_ONCE_INT(g_enabled)) return;
    if (!track_get(TRACK_OWNER_ID(), fd, &kind, &off)) return;

    ret = (long)args->ret;
    if (ret <= 0) return;
    buf = (char __user *)syscall_argn(args, 1);

    if (kind == 7) {
        mask_mounts(buf, ret);
        track_set_offset(TRACK_OWNER_ID(), fd, off + (size_t)ret);
        track_set_size(TRACK_OWNER_ID(), fd, (size_t)ret);
        g_mounts_fake_len = (size_t)ret;
        return;
    }

    if (kind == 8 && off == 0 && g_uptime_offset_sec > 0) {
        size_t count = (size_t)syscall_argn(args, 2);
        long w = spoof_uptime_buf(buf, ret, count, fd, 1);
        if (w > 0) args->ret = w;
    }
}

#ifdef KPM_NR_PREAD
__attribute__((used)) static void before_pread(hook_fargs4_t *args, void *udata __attribute__((unused)))
{
    int fd = (int)syscall_argn(args, 0);
    int kind;
    struct spoof_buffers *b;
    const char *src;
    size_t slen, count, pos;
    char __user *buf;
    long copied;

    if (fd < 0 || !READ_ONCE_INT(g_enabled)) return;
    if (!track_get(TRACK_OWNER_ID(), fd, &kind, NULL)) return;
    if (kind == 7 || kind == 8 || kind >= 11) return;

    buf   = (char __user *)syscall_argn(args, 1);
    count = (size_t)syscall_argn(args, 2);
    pos   = (size_t)syscall_argn(args, 3);
    if (!buf || count == 0) return;

    b = acquire_active_buf();
    if (!b || !get_fake_src(b, kind, &src, &slen)) {
        release_active_buf(b);
        return;
    }

    if (pos >= slen) {
        release_active_buf(b);
        args->skip_origin = 1;
        args->ret = 0;
        return;
    }
    if (count > slen - pos) count = slen - pos;

    copied = kpm_copy_to_user_bytes(buf, src + pos, count);
    release_active_buf(b);
    if (copied <= 0) {
        args->skip_origin = 1;
        args->ret = (copied < 0) ? copied : -14;
        return;
    }

    args->skip_origin = 1;
    args->ret = copied;
}

__attribute__((used)) static void after_pread(hook_fargs4_t *args, void *udata __attribute__((unused)))
{
    int fd = (int)syscall_argn(args, 0);
    int kind;
    size_t pos, count;
    long ret;
    char __user *buf;

    if (fd < 0 || !READ_ONCE_INT(g_enabled)) return;
    if (!track_get(TRACK_OWNER_ID(), fd, &kind, NULL)) return;

    ret = (long)args->ret;
    if (ret <= 0) return;

    buf   = (char __user *)syscall_argn(args, 1);
    count = (size_t)syscall_argn(args, 2);
    pos   = (size_t)syscall_argn(args, 3);

    if (kind == 7) {
        mask_mounts(buf, ret);
        g_mounts_fake_len = (size_t)ret;
        return;
    }
    if (kind == 8 && pos == 0 && g_uptime_offset_sec > 0) {
        long w = spoof_uptime_buf(buf, ret, count, fd, 0);
        if (w > 0) args->ret = w;
    }
}
#endif

#ifdef __NR_lseek
__attribute__((used)) static void before_lseek(hook_fargs3_t *args, void *udata __attribute__((unused)))
{
    int fd = (int)syscall_argn(args, 0);
    long offset = (long)syscall_argn(args, 1);
    int whence = (int)syscall_argn(args, 2);
    int kind;
    size_t cur_off = 0, slen = 0;
    struct spoof_buffers *b;
    const char *src;
    long new_off;

    if (fd < 0 || !READ_ONCE_INT(g_enabled)) return;
    if (!track_get(TRACK_OWNER_ID(), fd, &kind, &cur_off)) return;

    if (kind == 7 || kind == 8) {
        if (whence == 0) {  /* SEEK_SET */
            if (offset < 0) {
                args->skip_origin = 1;
                args->ret = -22;
                return;
            }
            track_set_offset(TRACK_OWNER_ID(), fd, (size_t)offset);
            args->skip_origin = 1;
            args->ret = offset;
            return;
        }
        if (whence == 1) {  /* SEEK_CUR */
            if (offset > 0 && (long)cur_off > __LONG_MAX__ - offset) {
                args->skip_origin = 1;
                args->ret = -22;
                return;
            }
            if (offset < 0 && (long)cur_off < __LONG_MIN__ - offset) {
                args->skip_origin = 1;
                args->ret = -22;
                return;
            }
            new_off = (long)cur_off + offset;
            if (new_off < 0) {
                args->skip_origin = 1;
                args->ret = -22;
                return;
            }
            track_set_offset(TRACK_OWNER_ID(), fd, (size_t)new_off);
            args->skip_origin = 1;
            args->ret = new_off;
            return;
        }
        if (whence == 2) {  /* SEEK_END */
            size_t fake = (kind == 8) ? g_uptime_fake_len : g_mounts_fake_len;
            if (fake == 0) fake = (kind == 8) ? 16 : 4096;
            if (offset > 0 && (long)fake > __LONG_MAX__ - offset) {
                args->skip_origin = 1;
                args->ret = -22;
                return;
            }
            new_off = (long)fake + offset;
            if (new_off < 0) {
                args->skip_origin = 1;
                args->ret = -22;
                return;
            }
            track_set_offset(TRACK_OWNER_ID(), fd, (size_t)new_off);
            args->skip_origin = 1;
            args->ret = new_off;
            return;
        }
        args->skip_origin = 1;
        args->ret = -22;
        return;
    }

    if (!(kind >= 1 && kind <= 6)) return;

    b = acquire_active_buf();
    if (!b || !get_fake_src(b, kind, &src, &slen)) {
        release_active_buf(b);
        return;
    }

    if (whence == 0) {
        new_off = offset;
    } else if (whence == 1) {
        if (offset > 0 && (long)cur_off > __LONG_MAX__ - offset) {
            release_active_buf(b);
            args->skip_origin = 1;
            args->ret = -22;
            return;
        }
        if (offset < 0 && (long)cur_off < __LONG_MIN__ - offset) {
            release_active_buf(b);
            args->skip_origin = 1;
            args->ret = -22;
            return;
        }
        new_off = (long)cur_off + offset;
    } else if (whence == 2) {
        if (offset > 0 && (long)slen > __LONG_MAX__ - offset) {
            release_active_buf(b);
            args->skip_origin = 1;
            args->ret = -22;
            return;
        }
        if (offset < 0 && (long)slen < __LONG_MIN__ - offset) {
            release_active_buf(b);
            args->skip_origin = 1;
            args->ret = -22;
            return;
        }
        new_off = (long)slen + offset;
    } else {
        release_active_buf(b);
        return;
    }
    release_active_buf(b);

    if (new_off < 0) {
        args->skip_origin = 1;
        args->ret = -22;
        return;
    }
    track_set_offset(TRACK_OWNER_ID(), fd, (size_t)new_off);
    args->skip_origin = 1;
    args->ret = new_off;
}
#endif

#ifdef __NR_dup
__attribute__((used)) static void after_dup(hook_fargs1_t *args, void *udata __attribute__((unused)))
{
    int oldfd = (int)syscall_argn(args, 0);
    int newfd = (int)args->ret;
    if (oldfd >= 0 && newfd >= 0) {
        track_dup(TRACK_OWNER_ID(), oldfd, newfd);
    }
}
#endif

#ifdef __NR_dup3
__attribute__((used)) static void after_dup3(hook_fargs3_t *args, void *udata __attribute__((unused)))
{
    int oldfd = (int)syscall_argn(args, 0);
    int newfd = (int)args->ret;
    if (oldfd >= 0 && newfd >= 0) {
        track_dup(TRACK_OWNER_ID(), oldfd, newfd);
    }
}
#endif

#ifdef KPM_NR_FCNTL
__attribute__((used)) static void before_fcntl(hook_fargs3_t *args, void *udata __attribute__((unused)))
{
    int fd = (int)syscall_argn(args, 0);
    int cmd = (int)syscall_argn(args, 1);
    int kind;

    args->local.data0 = 0;
    if (fd < 0) return;
    if (cmd != 0 && cmd != 1030) return;
    if (track_get(TRACK_OWNER_ID(), fd, &kind, NULL) && kind > 0 && fd < 0x7FFFFFF0) {
        args->local.data0 = (long)(fd + 1);
    }
}

__attribute__((used)) static void after_fcntl(hook_fargs3_t *args, void *udata __attribute__((unused)))
{
    int oldfd = (int)args->local.data0 - 1;
    int newfd = (int)args->ret;
    if (oldfd >= 0 && newfd >= 0) {
        track_dup(TRACK_OWNER_ID(), oldfd, newfd);
    }
}
#endif

// ==========================================
// GETDENTS64
// ==========================================
#ifdef __NR_getdents64
__attribute__((used)) static void after_getdents64(hook_fargs3_t *args, void *udata __attribute__((unused)))
{
    int fd;
    long ret;
    char __user *dirp;
    int filter_type;
    int kind;
    long in_off = 0;
    long out_off = 0;
    unsigned char hdr[19];
    char name[256];

    if (!READ_ONCE_INT(g_enabled) || !is_uid_app()) return;

    ret = (long)args->ret;
    if (ret <= 0) return;

    fd = (int)syscall_argn(args, 0);
    dirp = (char __user *)syscall_argn(args, 1);
    if (!dirp) return;

    if (track_get(TRACK_OWNER_ID(), fd, &kind, NULL) && kind >= 11) {
        filter_type = (kind == 15) ? 5 : (kind - 10);
    } else {
        filter_type = 0;
    }

    while (in_off + 19 <= ret) {
        unsigned short reclen;
        size_t namelen;
        int hide;
        long r;

        if (kpm_copy_from_user_bytes(hdr, dirp + in_off, 19) != 19) break;

        reclen = (unsigned short)(hdr[16] | ((unsigned short)hdr[17] << 8));
        if (reclen < 20 || in_off + (long)reclen > ret) break;

        namelen = reclen - 19;
        if (namelen > 255) namelen = 255;

        name[0] = '\0';
        r = compat_strncpy_from_user(name, dirp + in_off + 19, namelen);
        if (r < 0) break;
        if ((size_t)r < sizeof(name)) name[r] = '\0';
        else name[sizeof(name) - 1] = '\0';

        hide = should_hide_dirent(name, filter_type);

        if (!hide) {
            int copy_ok = 1;
            if (out_off != in_off) {
                long rem = (long)reclen;
                long done = 0;
                char tmp[512];
                while (rem > 0) {
                    long chunk = rem > (long)sizeof(tmp) ? (long)sizeof(tmp) : rem;
                    if (kpm_copy_from_user_bytes(tmp, dirp + in_off + done, (size_t)chunk) != chunk) {
                        copy_ok = 0; break;
                    }
                    if (kpm_copy_to_user_bytes(dirp + out_off + done, tmp, (size_t)chunk) != chunk) {
                        copy_ok = 0; break;
                    }
                    done += chunk;
                    rem -= chunk;
                }
            }
            if (!copy_ok) break;
            out_off += (long)reclen;
        }
        in_off += (long)reclen;
    }

    if (in_off > 0) {
        args->ret = out_off;
    }
}
#endif

// ==========================================
// CLOCK_GETTIME
// ==========================================
#ifdef __NR_clock_gettime
__attribute__((used)) static void before_clock_gettime(hook_fargs2_t *args, void *udata __attribute__((unused)))
{
    args->local.data0 = 0;
    if (!READ_ONCE_INT(g_enabled) || g_uptime_offset_sec == 0 || !is_uid_app()) return;
    {
        int clockid = (int)syscall_argn(args, 0);
        if (clockid == 1 || clockid == 4 || clockid == 6 || clockid == 7) {
            args->local.data0 = (long)syscall_argn(args, 1);
        }
    }
}

__attribute__((used)) static void after_clock_gettime(hook_fargs2_t *args, void *udata __attribute__((unused)))
{
#if __SIZEOF_LONG__ == 8
    void __user *user_tp = (void __user *)args->local.data0;
    long ktp[2];

    if (!user_tp || (long)args->ret != 0) return;
    if (kpm_copy_from_user_bytes(ktp, user_tp, sizeof(ktp)) != (long)sizeof(ktp)) return;
    ktp[0] += g_uptime_offset_sec;
    if (kpm_copy_to_user_bytes(user_tp, ktp, sizeof(ktp)) != (long)sizeof(ktp)) {
        args->ret = -14;
    }
#else
    (void)args;
#endif
}
#endif

#ifdef __NR_clock_gettime64
__attribute__((used)) static void before_clock_gettime64(hook_fargs2_t *args, void *udata __attribute__((unused)))
{
    args->local.data0 = 0;
    if (!READ_ONCE_INT(g_enabled) || g_uptime_offset_sec == 0 || !is_uid_app()) return;
    {
        int clockid = (int)syscall_argn(args, 0);
        if (clockid == 1 || clockid == 4 || clockid == 6 || clockid == 7) {
            args->local.data0 = (long)syscall_argn(args, 1);
        }
    }
}

__attribute__((used)) static void after_clock_gettime64(hook_fargs2_t *args, void *udata __attribute__((unused)))
{
    void __user *user_tp = (void __user *)args->local.data0;
    long long ktp[2];

    if (!user_tp || (long)args->ret != 0) return;
    if (kpm_copy_from_user_bytes(ktp, user_tp, sizeof(ktp)) != (long)sizeof(ktp)) return;
    ktp[0] += g_uptime_offset_sec;
    if (kpm_copy_to_user_bytes(user_tp, ktp, sizeof(ktp)) != (long)sizeof(ktp)) {
        args->ret = -14;
    }
}
#endif

// ==========================================
// SYSINFO
// ==========================================
#ifdef __NR_sysinfo
__attribute__((used)) static void before_sysinfo(hook_fargs1_t *args, void *udata __attribute__((unused)))
{
    args->local.data0 = 0;
    if (!READ_ONCE_INT(g_enabled) || g_uptime_offset_sec == 0 || !is_uid_app()) return;
    args->local.data0 = (long)syscall_argn(args, 0);
}

__attribute__((used)) static void after_sysinfo(hook_fargs1_t *args, void *udata __attribute__((unused)))
{
#if __SIZEOF_LONG__ == 8
    void __user *info = (void __user *)args->local.data0;
    unsigned char raw[112];
    long upt;
    unsigned long loads[3];
    unsigned short procs;

    if (!info || (long)args->ret != 0) return;

    if (kpm_copy_from_user_bytes(raw, info, sizeof(raw)) == (long)sizeof(raw)) {
        my_memcpy(&upt, raw + 0, sizeof(upt));
        my_memcpy(loads, raw + 8, sizeof(loads));
        my_memcpy(&procs, raw + 80, sizeof(procs));

        upt += g_uptime_offset_sec;
        {
            unsigned long s = (unsigned long)g_uptime_offset_sec;
            s = s * 1103515245UL + 12345UL;
            loads[0] = (4UL << 16) + (s & 0xFFFFUL);
            s = s * 1103515245UL + 12345UL;
            loads[1] = (3UL << 16) + ((s >> 16) & 0xFFFFUL);
            s = s * 1103515245UL + 12345UL;
            loads[2] = (3UL << 16) + ((s >> 32) & 0xFFFFUL);
            s = s * 1103515245UL + 12345UL;
            procs = (unsigned short)(500 + (s % 300UL));
        }

        my_memcpy(raw + 0, &upt, sizeof(upt));
        my_memcpy(raw + 8, loads, sizeof(loads));
        my_memcpy(raw + 80, &procs, sizeof(procs));

        if (kpm_copy_to_user_bytes(info, raw, sizeof(raw)) != (long)sizeof(raw)) {
            args->ret = -14;
        }
    } else {
        if (kpm_copy_from_user_bytes(&upt, info, sizeof(upt)) != (long)sizeof(upt)) return;
        upt += g_uptime_offset_sec;
        if (kpm_copy_to_user_bytes(info, &upt, sizeof(upt)) != (long)sizeof(upt)) {
            args->ret = -14;
        }
    }
#else
    (void)args;
#endif
}
#endif

__attribute__((used)) static void before_close(hook_fargs1_t *args, void *udata __attribute__((unused)))
{
    int fd = (int)syscall_argn(args, 0);
    if (fd >= 0) {
        track_remove(TRACK_OWNER_ID(), fd);
    }
}

__attribute__((used)) static void after_uname(hook_fargs1_t *args, void *udata __attribute__((unused)))
{
    long ret;
    struct my_utsname __user *name;
    struct spoof_buffers *b;
    char buf[65];
    size_t i, len;

    if (!READ_ONCE_INT(g_enabled)) return;
    ret = (long)args->ret;
    name = (struct my_utsname __user *)syscall_argn(args, 0);
    if (ret != 0 || !name) return;

    b = acquire_active_buf();
    if (b) {
        if (b->krelease[0]) {
            len = my_strlen(b->krelease);
            if (len > 64) len = 64;
            for (i = 0; i < 65; i++) buf[i] = 0;
            for (i = 0; i < len; i++) buf[i] = b->krelease[i];
            if (kpm_copy_to_user_bytes(name->release, buf, sizeof(buf)) != (long)sizeof(buf)) {
                args->ret = -14;
            }
        }

        for (i = 0; i < 65; i++) buf[i] = 0;
        my_strlcat(buf, "#1 SMP PREEMPT", sizeof(buf));
        if (b->sec_patch[0]) {
            unsigned long t = (unsigned long)g_uptime_offset_sec;
            int hh = (int)((t / 3600UL) % 24UL);
            int mm = (int)((t / 60UL) % 60UL);
            int ss = (int)(t % 60UL);
            char tbuf[16];
            tbuf[0] = (char)('0' + hh / 10);
            tbuf[1] = (char)('0' + hh % 10);
            tbuf[2] = ':';
            tbuf[3] = (char)('0' + mm / 10);
            tbuf[4] = (char)('0' + mm % 10);
            tbuf[5] = ':';
            tbuf[6] = (char)('0' + ss / 10);
            tbuf[7] = (char)('0' + ss % 10);
            tbuf[8] = '\0';
            my_strlcat(buf, " ", sizeof(buf));
            my_strlcat(buf, b->sec_patch, sizeof(buf));
            my_strlcat(buf, " ", sizeof(buf));
            my_strlcat(buf, tbuf, sizeof(buf));
            my_strlcat(buf, " UTC", sizeof(buf));
        }
        if (kpm_copy_to_user_bytes(name->version, buf, sizeof(buf)) != (long)sizeof(buf)) {
            args->ret = -14;
        }
    } else {
        for (i = 0; i < 65; i++) buf[i] = 0;
        my_strlcat(buf, "#1 SMP PREEMPT", sizeof(buf));
        if (kpm_copy_to_user_bytes(name->version, buf, sizeof(buf)) != (long)sizeof(buf)) {
            args->ret = -14;
        }
    }
    release_active_buf(b);
}

__attribute__((used)) static void before_faccessat(hook_fargs3_t *args, void *udata __attribute__((unused)))
{
    if (!READ_ONCE_INT(g_enabled) || !is_uid_app()) return;
    if (is_hidden_rom_user_path((const char __user *)syscall_argn(args, 1))) {
        args->skip_origin = 1;
        args->ret = -2;
    }
}

#ifdef __NR_faccessat2
__attribute__((used)) static void before_faccessat2(hook_fargs4_t *args, void *udata __attribute__((unused)))
{
    int flags;
    if (!READ_ONCE_INT(g_enabled) || !is_uid_app()) return;
    flags = (int)syscall_argn(args, 3);
    if (flags & 0x1000) return;
    if (is_hidden_rom_user_path((const char __user *)syscall_argn(args, 1))) {
        args->skip_origin = 1;
        args->ret = -2;
    }
}
#endif

#ifdef KPM_NR_FSTATAT
__attribute__((used)) static void before_fstatat(hook_fargs4_t *args, void *udata __attribute__((unused)))
{
    int flags;
    if (!READ_ONCE_INT(g_enabled) || !is_uid_app()) return;
    flags = (int)syscall_argn(args, 3);
    if (flags & 0x1000) return;
    if (is_hidden_rom_user_path((const char __user *)syscall_argn(args, 1))) {
        args->skip_origin = 1;
        args->ret = -2;
    }
}

__attribute__((used)) static void after_fstatat(hook_fargs4_t *args, void *udata __attribute__((unused)))
{
    int dirfd, flags, kind = 0;
    const char __user *filename;
    char kfilename[1024];
    void __user *statbuf;
    struct spoof_buffers *b;
    const char *src;
    size_t slen = 0, fake_size = 0;
    int have_size = 0;

    if (!READ_ONCE_INT(g_enabled)) return;
    if ((long)args->ret != 0) return;

    dirfd    = (int)syscall_argn(args, 0);
    filename = (const char __user *)syscall_argn(args, 1);
    statbuf  = (void __user *)syscall_argn(args, 2);
    flags    = (int)syscall_argn(args, 3);
    if (!statbuf) return;

    if (flags & 0x1000) {
        if (dirfd < 0 || !track_get(TRACK_OWNER_ID(), dirfd, &kind, NULL))
            return;
    } else {
        if (!read_user_path_raw(filename, kfilename, sizeof(kfilename))) return;
        normalize_path(kfilename, sizeof(kfilename));
        if (is_build_prop_path(kfilename)) kind = 1;
        else if (my_streq(kfilename, "/proc/version")) kind = 2;
        else if (my_streq(kfilename, "/sys/devices/soc0/serial_number")) kind = 3;
        else if (my_streq(kfilename, "/sys/devices/soc0/machine")) kind = 4;
        else if (my_streq(kfilename, "/sys/devices/soc0/soc_id")) kind = 5;
        else if (my_streq(kfilename, "/proc/cpuinfo")) kind = 6;
        else if (my_streq(kfilename, "/proc/uptime")) kind = 8;
        else if (my_strncmp(kfilename, "/proc/", 6) == 0 &&
                 (my_strend(kfilename, "/mounts") || my_strend(kfilename, "/mountinfo"))) kind = 7;
        else if (my_streq(kfilename, "mounts") || my_streq(kfilename, "mountinfo")) kind = 7;
    }
    if (!(kind >= 1 && kind <= 8)) return;

    if (kind == 7) {
        fake_size = g_mounts_fake_len;
        if (fake_size == 0 && dirfd >= 0)
            track_get_size(TRACK_OWNER_ID(), dirfd, &fake_size);
        if (fake_size == 0) fake_size = 4096;
        have_size = 1;
    } else if (kind == 8) {
        fake_size = g_uptime_fake_len;
        if (fake_size == 0) fake_size = 16;
        have_size = 1;
    } else {
        b = acquire_active_buf();
        if (!b || !get_fake_src(b, kind, &src, &slen)) {
            release_active_buf(b);
            return;
        }
        fake_size = slen;
        have_size = 1;
        release_active_buf(b);
    }

    if (have_size) {
        long fsz = (long)fake_size;
        if (kpm_copy_to_user_bytes((char __user *)statbuf + 48, &fsz, sizeof(fsz)) != (long)sizeof(fsz)) {
            args->ret = -14;
        }
    }
}
#endif

#ifdef __NR_readlinkat
__attribute__((used)) static void before_readlinkat(hook_fargs4_t *args, void *udata __attribute__((unused)))
{
    if (!READ_ONCE_INT(g_enabled) || !is_uid_app()) return;
    if (is_hidden_rom_user_path((const char __user *)syscall_argn(args, 1))) {
        args->skip_origin = 1;
        args->ret = -2;
    }
}
#endif

// ==========================================
// CTL & LIFECYCLE
// ==========================================
__attribute__((used)) static long spoof_ctl0(const char *ctl_args, char *__user out_msg, int outlen)
{
    if (!ctl_args) { reply_user(out_msg, outlen, "ERR: empty args"); return -1; }

    if (my_streq(ctl_args, "on"))  { WRITE_ONCE_INT(g_enabled, 1); reply_user(out_msg, outlen, "spoof: ON");  return 0; }
    if (my_streq(ctl_args, "off")) { WRITE_ONCE_INT(g_enabled, 0); reply_user(out_msg, outlen, "spoof: OFF"); return 0; }

    if (my_streq(ctl_args, "version")) {
        char msg[128];
        msg[0] = '\0';
        my_strlcat(msg, "v=", sizeof(msg));
        my_strlcat(msg, SPOOF_VERSION, sizeof(msg));
        my_strlcat(msg, " owner=", sizeof(msg));
        my_strlcat(msg, TRACK_OWNER_MODE, sizeof(msg));
        reply_user(out_msg, outlen, msg);
        return 0;
    }

    if (my_streq(ctl_args, "probe-copy")) {
        char msg[256];
        char src[8] = {'A','B','C','D',0,0,0,0};
        char rb[8] = {0};
        long r;
        int written = 0;

        msg[0] = '\0';
        if (!out_msg || outlen < 8) {
            reply_user(out_msg, outlen, "probe: need outlen>=8");
            return 0;
        }

        r = compat_copy_to_user(out_msg, src, 4);
        if (compat_strncpy_from_user(rb, out_msg, 4) == 4 &&
            rb[0] == 'A' && rb[3] == 'D') {
            written = 1;
        }

        my_strlcat(msg, "probe: r=", sizeof(msg));
        {
            long v = (r < 0) ? -r : r;
            char num[24];
            int n = 0, j;
            if (r < 0) my_strlcat(msg, "-", sizeof(msg));
            if (v == 0) num[n++] = '0';
            while (v > 0 && n < (int)sizeof(num)) {
                num[n++] = (char)('0' + (v % 10));
                v /= 10;
            }
            j = (int)my_strlen(msg);
            while (n > 0 && j < (int)sizeof(msg) - 1) msg[j++] = num[--n];
            msg[j] = '\0';
        }

        if (r >= 0) {
            my_strlcat(msg, written ? " WRITTEN" : " NOT_WRITTEN", sizeof(msg));
            if (written) {
                if (r == 0) {
                    my_strlcat(msg, " => kernel-std (mode=1)", sizeof(msg));
                    a32_store_rel(&g_copy_mode_runtime, 1);
                } else if (r == 4) {
                    my_strlcat(msg, " => copied (mode=2)", sizeof(msg));
                    a32_store_rel(&g_copy_mode_runtime, 2);
                } else {
                    my_strlcat(msg, " => unexpected", sizeof(msg));
                }
            }
        }
        reply_user(out_msg, outlen, msg);
        return 0;
    }

    if (my_strncmp(ctl_args, "allow-uid|", 10) == 0) {
        unsigned int uid = 0;
        int i, cnt;
        if (my_parse_uint(ctl_args + 10, &uid) != 0) {
            reply_user(out_msg, outlen, "ERR: bad uid");
            return -1;
        }
        if (profile_lock_acquire() != 0) {
            reply_user(out_msg, outlen, "ERR: lock busy");
            return -1;
        }
        cnt = a32_load_acq(&g_allow_uid_cnt);
        for (i = 0; i < cnt && i < MAX_ALLOW_UIDS; i++) {
            if (READ_ONCE_U32(g_allow_uids[i]) == uid) {
                profile_lock_release();
                reply_user(out_msg, outlen, "OK");
                return 0;
            }
        }
        if (cnt >= MAX_ALLOW_UIDS) {
            profile_lock_release();
            reply_user(out_msg, outlen, "ERR: allow list full");
            return -1;
        }
        WRITE_ONCE_U32(g_allow_uids[cnt], uid);
        a32_store_rel(&g_allow_uid_cnt, cnt + 1);
        profile_lock_release();
        reply_user(out_msg, outlen, "OK");
        return 0;
    }

    if (my_streq(ctl_args, "clear-uid")) {
        if (profile_lock_acquire() != 0) {
            reply_user(out_msg, outlen, "ERR: lock busy");
            return -1;
        }
        a32_store_rel(&g_allow_uid_cnt, 0);
        profile_lock_release();
        reply_user(out_msg, outlen, "OK");
        return 0;
    }

    if (my_streq(ctl_args, "status")) {
        char msg[256];
        char lbrand[64], lmodel[64], lsoc[32];
        int en, cam;

        if (profile_lock_acquire() != 0) {
            reply_user(out_msg, outlen, "ERR: lock busy");
            return -1;
        }
        en = READ_ONCE_INT(g_enabled);
        cam = READ_ONCE_INT(g_block_vendor_camera);
        my_strlcpy(lbrand, g_prof.brand, sizeof(lbrand));
        my_strlcpy(lmodel, g_prof.model, sizeof(lmodel));
        my_strlcpy(lsoc, g_prof.soc_machine, sizeof(lsoc));
        profile_lock_release();

        msg[0] = '\0';
        my_strlcat(msg, en ? "ON|" : "OFF|", sizeof(msg));
        my_strlcat(msg, lbrand, sizeof(msg));
        my_strlcat(msg, "|", sizeof(msg));
        my_strlcat(msg, lmodel, sizeof(msg));
        my_strlcat(msg, "|", sizeof(msg));
        my_strlcat(msg, lsoc, sizeof(msg));
        my_strlcat(msg, cam ? "|cam=on" : "|cam=off", sizeof(msg));
        my_strlcat(msg, "|uptime=on|pathhide=on", sizeof(msg));
        my_strlcat(msg, "|owner=", sizeof(msg));
        my_strlcat(msg, TRACK_OWNER_MODE, sizeof(msg));
        my_strlcat(msg, "|copy=", sizeof(msg));
        my_strlcat(msg, get_copy_mode() == 1 ? "kernel" : "copied", sizeof(msg));
        reply_user(out_msg, outlen, msg);
        return 0;
    }

    if (my_streq(ctl_args, "camera-block on"))  { WRITE_ONCE_INT(g_block_vendor_camera, 1); reply_user(out_msg, outlen, "OK"); return 0; }
    if (my_streq(ctl_args, "camera-block off")) { WRITE_ONCE_INT(g_block_vendor_camera, 0); reply_user(out_msg, outlen, "OK"); return 0; }

    if (my_strncmp(ctl_args, "set|", 4) == 0) {
        int r = parse_and_set_profile(ctl_args + 4);
        if (r == 0) {
            WRITE_ONCE_INT(g_enabled, 1);
            reply_user(out_msg, outlen, "OK");
            return 0;
        }
        reply_user(out_msg, outlen, r == -2 ? "ERR: busy, retry" : "ERR: bad format");
        return -1;
    }

    reply_user(out_msg, outlen, "ERR: unknown cmd");
    return -1;
}

#define HB_OPENAT       (1u << 0)
#define HB_OPENAT2      (1u << 1)
#define HB_READ         (1u << 2)
#define HB_PREAD        (1u << 3)
#define HB_LSEEK        (1u << 4)
#define HB_DUP          (1u << 5)
#define HB_DUP3         (1u << 6)
#define HB_GETDENTS     (1u << 7)
#define HB_CLOSE        (1u << 8)
#define HB_UNAME        (1u << 9)
#define HB_FACCESSAT    (1u << 10)
#define HB_CLOCK_GETTIME    (1u << 11)
#define HB_CLOCK_GETTIME64  (1u << 12)
#define HB_SYSINFO      (1u << 13)
#define HB_FACCESSAT2   (1u << 14)
#define HB_FSTATAT      (1u << 15)
#define HB_READLINKAT   (1u << 16)
#define HB_FCNTL        (1u << 17)

static unsigned int g_hook_mask = 0;
static int g_hook_fail = 0;

static long spoof_exit(void *reserved);

#ifdef KPM_HOOK_RETURNS_VOID
#define HK_BIT(bit, expr) do { (void)(expr); g_hook_mask |= (bit); } while (0)
#else
#define HK_BIT(bit, expr) do { \
    long __hk_r = (long)(expr); \
    if (__hk_r < 0) g_hook_fail++; \
    else g_hook_mask |= (bit); \
} while (0)
#endif

__attribute__((used)) static long spoof_init(const char *args, const char *event __attribute__((unused)), void *reserved __attribute__((unused)))
{
    g_hook_mask = 0;
    g_hook_fail = 0;

    generate_uptime_offset(args ? args : "boot");

    if (profile_lock_acquire() != 0) return -1;
    rebuild_spoof_buffers_locked(&g_prof);
    profile_lock_release();

    if (args && my_strncmp(args, "set|", 4) == 0) {
        parse_and_set_profile(args + 4);
    }

    HK_BIT(HB_OPENAT, hook_syscalln(__NR_openat, 4, before_openat, after_openat, NULL));
#ifdef __NR_openat2
    HK_BIT(HB_OPENAT2, hook_syscalln(__NR_openat2, 4, before_openat2, after_openat2, NULL));
#endif
    HK_BIT(HB_READ, hook_syscalln(__NR_read, 3, before_read, after_read, NULL));
#ifdef KPM_NR_PREAD
    HK_BIT(HB_PREAD, hook_syscalln(KPM_NR_PREAD, 4, before_pread, after_pread, NULL));
#endif
#ifdef __NR_lseek
    HK_BIT(HB_LSEEK, hook_syscalln(__NR_lseek, 3, before_lseek, NULL, NULL));
#endif
#ifdef __NR_dup
    HK_BIT(HB_DUP, hook_syscalln(__NR_dup, 1, NULL, after_dup, NULL));
#endif
#ifdef __NR_dup3
    HK_BIT(HB_DUP3, hook_syscalln(__NR_dup3, 3, NULL, after_dup3, NULL));
#endif
#ifdef KPM_NR_FCNTL
    HK_BIT(HB_FCNTL, hook_syscalln(KPM_NR_FCNTL, 3, before_fcntl, after_fcntl, NULL));
#endif
#ifdef __NR_getdents64
    HK_BIT(HB_GETDENTS, hook_syscalln(__NR_getdents64, 3, NULL, after_getdents64, NULL));
#endif
    HK_BIT(HB_CLOSE, hook_syscalln(__NR_close, 1, before_close, NULL, NULL));
    HK_BIT(HB_UNAME, hook_syscalln(__NR_uname, 1, NULL, after_uname, NULL));
    HK_BIT(HB_FACCESSAT, hook_syscalln(__NR_faccessat, 3, before_faccessat, NULL, NULL));
#ifdef __NR_clock_gettime
    HK_BIT(HB_CLOCK_GETTIME, hook_syscalln(__NR_clock_gettime, 2, before_clock_gettime, after_clock_gettime, NULL));
#endif
#ifdef __NR_clock_gettime64
    HK_BIT(HB_CLOCK_GETTIME64, hook_syscalln(__NR_clock_gettime64, 2, before_clock_gettime64, after_clock_gettime64, NULL));
#endif
#ifdef __NR_sysinfo
    HK_BIT(HB_SYSINFO, hook_syscalln(__NR_sysinfo, 1, before_sysinfo, after_sysinfo, NULL));
#endif
#ifdef __NR_faccessat2
    HK_BIT(HB_FACCESSAT2, hook_syscalln(__NR_faccessat2, 4, before_faccessat2, NULL, NULL));
#endif
#ifdef KPM_NR_FSTATAT
    HK_BIT(HB_FSTATAT, hook_syscalln(KPM_NR_FSTATAT, 4, before_fstatat, after_fstatat, NULL));
#endif
#ifdef __NR_readlinkat
    HK_BIT(HB_READLINKAT, hook_syscalln(__NR_readlinkat, 4, before_readlinkat, NULL, NULL));
#endif

    if (g_hook_fail > 0) {
        spoof_exit(NULL);
        return -1;
    }
    return 0;
}

__attribute__((used)) static long spoof_exit(void *reserved __attribute__((unused)))
{
    if (g_hook_mask & HB_OPENAT)    unhook_syscalln(__NR_openat, before_openat, after_openat);
#ifdef __NR_openat2
    if (g_hook_mask & HB_OPENAT2)   unhook_syscalln(__NR_openat2, before_openat2, after_openat2);
#endif
    if (g_hook_mask & HB_READ)      unhook_syscalln(__NR_read, before_read, after_read);
#ifdef KPM_NR_PREAD
    if (g_hook_mask & HB_PREAD)     unhook_syscalln(KPM_NR_PREAD, before_pread, after_pread);
#endif
#ifdef __NR_lseek
    if (g_hook_mask & HB_LSEEK)     unhook_syscalln(__NR_lseek, before_lseek, NULL);
#endif
#ifdef __NR_dup
    if (g_hook_mask & HB_DUP)       unhook_syscalln(__NR_dup, NULL, after_dup);
#endif
#ifdef __NR_dup3
    if (g_hook_mask & HB_DUP3)      unhook_syscalln(__NR_dup3, NULL, after_dup3);
#endif
#ifdef KPM_NR_FCNTL
    if (g_hook_mask & HB_FCNTL)     unhook_syscalln(KPM_NR_FCNTL, before_fcntl, after_fcntl);
#endif
#ifdef __NR_getdents64
    if (g_hook_mask & HB_GETDENTS)  unhook_syscalln(__NR_getdents64, NULL, after_getdents64);
#endif
    if (g_hook_mask & HB_CLOSE)     unhook_syscalln(__NR_close, before_close, NULL);
    if (g_hook_mask & HB_UNAME)     unhook_syscalln(__NR_uname, NULL, after_uname);
    if (g_hook_mask & HB_FACCESSAT) unhook_syscalln(__NR_faccessat, before_faccessat, NULL);
#ifdef __NR_clock_gettime
    if (g_hook_mask & HB_CLOCK_GETTIME)
        unhook_syscalln(__NR_clock_gettime, before_clock_gettime, after_clock_gettime);
#endif
#ifdef __NR_clock_gettime64
    if (g_hook_mask & HB_CLOCK_GETTIME64)
        unhook_syscalln(__NR_clock_gettime64, before_clock_gettime64, after_clock_gettime64);
#endif
#ifdef __NR_sysinfo
    if (g_hook_mask & HB_SYSINFO)
        unhook_syscalln(__NR_sysinfo, before_sysinfo, after_sysinfo);
#endif
#ifdef __NR_faccessat2
    if (g_hook_mask & HB_FACCESSAT2)
        unhook_syscalln(__NR_faccessat2, before_faccessat2, NULL);
#endif
#ifdef KPM_NR_FSTATAT
    if (g_hook_mask & HB_FSTATAT)
        unhook_syscalln(KPM_NR_FSTATAT, before_fstatat, after_fstatat);
#endif
#ifdef __NR_readlinkat
    if (g_hook_mask & HB_READLINKAT)
        unhook_syscalln(__NR_readlinkat, before_readlinkat, NULL);
#endif
    g_hook_mask = 0;
    return 0;
}

KPM_INIT(spoof_init);
KPM_CTL0(spoof_ctl0);
KPM_EXIT(spoof_exit);
