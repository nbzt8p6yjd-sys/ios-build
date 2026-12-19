/* ChangMods.dylib (arm64, Mach-O dylib)
 *
 * 按镜像反汇编还原: __symtab 保留了全部局部符号, 14 个函数 + 4 个数据符号,
 * __DATA,__interpose 9 条记录, __TEXT,__init_offsets 指向 0x4c00(构造函数)。
 * 对照材料见 evidence/。
 *
 * 作用: 把引擎对 "../mods/..." 与 "scripts/mods/..." 的只读访问重定向到
 *   $HOME/Documents/DoNotStarveTogether/mods, 并合并两个目录的 readdir 结果。
 */
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <mach-o/dyld.h>

/* ---- 常量(地址来自 __TEXT,__cstring) */
#define CM_ENV_HOME        "HOME"                                       /* 0x5180 */
#define CM_ROOT_FMT        "%s/Documents/DoNotStarveTogether/mods"       /* 0x5185 */
#define CM_MODSETTINGS     "/modsettings.lua"                            /* 0x51ab */
#define CM_DOTDOT          ".."                                          /* 0x51bc */
#define CM_FMT_DIR_SLASH   "%s/%s"                                       /* 0x51bf */
#define CM_FMT_PLAIN       "%s"                                          /* 0x51c5 */
#define CM_PAT_SCRIPTS_MODS "scripts/mods"                               /* 0x51c8 */
#define CM_PAT_DOTDOT_MODS "../mods"                                     /* 0x51d5 */
#define CM_SUFFIX_OFF      ".off"                                        /* 0x51dd */
#define CM_SUFFIX_DISABLED ".disabled"                                    /* 0x51e2 */

#define CM_ROOT_SIZE       0x400     /* g_root[1024]，见 __bss 布局      */
#define CM_REDIR_SIZE      0x600     /* redirect2 输出缓冲 (snprintf w1) */
#define CM_PROBE_SIZE      0x578     /* dir_exists 缓冲                  */
#define CM_LIST_SIZE       0x514     /* my_readdir 去重探测缓冲          */
#define CM_PAIR_SLOTS      8         /* g_m[] 槽位数(0xc4d8..0xc598)    */
#define CM_PAIR_STEP       0x18      /* 每槽 24 字节                      */

/* ---- 全局数据 */
/* __DATA,__data @0xc090，首 4 字节 0x32aaaba7 = PTHREAD_MUTEX_SIG_init */
pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;

static char   g_root[CM_ROOT_SIZE];                     /* __bss @0xc0d0 */
static size_t g_root_len;                               /* __bss @0xc4d0 */

/* __bss @0xc4d8：8 槽 × 24B = 到 __bss 末 0xc598，正好用尽 */
struct cm_pair {
    DIR  *moddir;      /* +0x00 重定向目录(Documents 侧)，也是对外返回的句柄 */
    DIR  *gamedir;     /* +0x08 原始目录(游戏包内)句柄                      */
    int   phase;       /* +0x10 0=读 moddir，1=moddir 耗尽后读 gamedir         */
};
static char g_logpath[320];
static struct cm_pair g_m[CM_PAIR_SLOTS];

/* ---- 小工具 */

/* 0x4fe4 - $MODROOT/<rel> 是否存在且为目录 */
static int dir_exists(const char *rel)
{
    char path[CM_PROBE_SIZE];
    struct stat st;

    snprintf(path, sizeof(path), CM_FMT_DIR_SLASH, g_root, rel);
    if (stat(path, &st) != 0)
        return 0;
    return (st.st_mode & S_IFMT) == S_IFDIR;
}

/*
 * 0x4f40 - 名字形如 "<base> <数字>" 时取出 <base>(尾部连续十进制数字，
 * 数字前一位必须是空格，且前缀至少 2 字符)。返回 1 表示 out 已写入。
 */
static int dup_base(const char *name, char *out)
{
    size_t len = strlen(name);
    long   i;
    unsigned char c = 0;

    if (len == 0)
        return 0;

    for (i = 0; i >= -(long)len; i--) {          /* 从尾部往回数数字 */
        c = (unsigned char)name[len - 1 + i];
        if (c < '0' || c > '9')
            break;
    }
    if (i == 0)                                   /* 结尾没有数字 */
        return 0;
    if ((long)len + i < 2)                        /* 前缀太短 */
        return 0;
    if (c != ' ')                                 /* 数字前必须是空格 */
        return 0;

    memcpy(out, name, (size_t)(len + i - 1));
    out[len + i - 1] = '\0';
    return 1;
}

/*
 * 0x4e3c - 目录项过滤。
 * 拒绝：以 '.' 开头；以 ".off"/".disabled" 结尾；含 '"'、'\' 或 ".."；
 *       以及形如 "<base> <数字>" 且 $MODROOT/<base> 已存在的重复项。
 */
static int list_ok(const char *name)
{
    char base[264];
    size_t len;

    if (name[0] == '.')
        return 0;

    len = strlen(name);
    if (len >= 4 && strcmp(name + len - 4, CM_SUFFIX_OFF) == 0)
        return 0;
    if (len >= 9 && strcmp(name + len - 9, CM_SUFFIX_DISABLED) == 0)
        return 0;

    if (strchr(name, '"'))
        return 0;
    if (strchr(name, '\\'))
        return 0;
    if (strstr(name, CM_DOTDOT))
        return 0;

    if (!dup_base(name, base))
        return 1;
    return dir_exists(base) ? 0 : 1;
}

/*
 * 0x4cf0 - 核心路径改写。
 *   "../mods/<rest>"      ->  "<g_root>/<rest>"
 *   "scripts/mods/<rest>" ->  "<g_root>/<rest>"
 * 条件：标记前必须是串首或 '/'；标记后必须是 '/' 或串尾；剩余部分不得含 ".."。
 * 返回 1 表示 out 写入成功；*pflag(若非空)同步置 1。
 */
#if defined(CM_MODS_HOOKS) && CM_MODS_HOOKS
/* ---------- v29：链式转发给 libmodmgr 自己的 hook 实体 ----------
 * libmodmgr 的 __DATA,__interpose 实测有 5 条（镜像偏移）：
 *   open 0xE668C / fopen 0xE6764 / stat 0xE6954 / lstat 0xE6968 / access 0xE697C
 * 虚拟 scripts.zip 就挂在 fopen/stat/open 上。历史上我们直接调 libc 的 open/fopen
 * 透传，会把 libmodmgr 整条跳过去 → “Mounting … scripts.zip skipped.”。
 * 所以未命中 ../mods 时必须交回 libmodmgr，而不是 libc。它内部用
 * dlopen(libSystem)+dlsym 拿真 libc，不会回调我们，不会递归。 */
#define MM_OPEN 0
#define MM_FOPEN 1
#define MM_STAT 2
#define MM_LSTAT 3
#define MM_ACCESS 4
static unsigned long g_mm[5];
static int g_mm_ready;

static void mm_chain_init(void)
{
    uint32_t n, i;
    if (g_mm_ready) return;
    n = _dyld_image_count();
    for (i = 0; i < n; i++) {
        const char *nm = _dyld_get_image_name(i);
        unsigned long b;
        if (!nm || !strstr(nm, "libmodmgr.dylib")) continue;
        b = (unsigned long)_dyld_get_image_header(i);
        if (!b) return;
        g_mm[MM_OPEN]   = b + 0xE668CUL;
        g_mm[MM_FOPEN]  = b + 0xE6764UL;
        g_mm[MM_STAT]   = b + 0xE6954UL;
        g_mm[MM_LSTAT]  = b + 0xE6968UL;
        g_mm[MM_ACCESS] = b + 0xE697CUL;
        g_mm_ready = 1;
        return;
    }
}

static int mm_open_c(const char *p, int fl, mode_t md) {
    mm_chain_init();
    if (g_mm[MM_OPEN]) return ((int (*)(const char *, int, ...))g_mm[MM_OPEN])(p, fl, md);
    return open(p, fl, md);
}
static FILE *mm_fopen_c(const char *p, const char *m) {
    mm_chain_init();
    if (g_mm[MM_FOPEN]) return ((FILE * (*)(const char *, const char *))g_mm[MM_FOPEN])(p, m);
    return fopen(p, m);
}
static int mm_stat_c(const char *p, struct stat *s) {
    mm_chain_init();
    if (g_mm[MM_STAT]) return ((int (*)(const char *, struct stat *))g_mm[MM_STAT])(p, s);
    return stat(p, s);
}
static int mm_lstat_c(const char *p, struct stat *s) {
    mm_chain_init();
    if (g_mm[MM_LSTAT]) return ((int (*)(const char *, struct stat *))g_mm[MM_LSTAT])(p, s);
    return lstat(p, s);
}
static int mm_access_c(const char *p, int m) {
    mm_chain_init();
    if (g_mm[MM_ACCESS]) return ((int (*)(const char *, int))g_mm[MM_ACCESS])(p, m);
    return -1;   /* 绝不回退到 access()：那会回到我们自己的钩子形成递归 */
}

#endif

/* ---------- v32：带递归保护的 open 级重定向 ----------
 * v29 闪退根因（已实测定位）：libmodmgr 的 mm_fopen 在未命中时会兼底调
 * fopen()/open()，那个调用经 interpose 又回到我们的 my_fopen → 互调无限递归。
 * 修正：自己的钩子里加线程局部进入标志；已进入时直通真 libc（dlopen/dlsym，
 * 与 libmodmgr 同一手法）；未命中时转给 libmodmgr 实体，虚拟 scripts.zip 不受影响。 */
static __thread int g_in = 0;
static int g_real_ok = 0;

typedef int (*fn_open)(const char *, int, ...);
typedef FILE *(*fn_fopen)(const char *, const char *);
typedef int (*fn_stat)(const char *, struct stat *);
typedef int (*fn_access)(const char *, int);
static fn_open   p_real_open;
static fn_fopen  p_real_fopen;
static fn_stat   p_real_stat, p_real_lstat;
static fn_access p_real_access;
static void (*p_real_close)(int);

static void cm_resolve_real(void)
{
    void *h = dlopen("/usr/lib/libSystem.B.dylib", RTLD_LAZY);
    if (!h) h = dlopen(NULL, RTLD_LAZY);
    if (!h) return;
    p_real_open = (fn_open)dlsym(h, "open");
    p_real_fopen = (fn_fopen)dlsym(h, "fopen");
    p_real_stat = (fn_stat)dlsym(h, "stat");
    p_real_lstat = (fn_stat)dlsym(h, "lstat");
    p_real_access = (fn_access)dlsym(h, "access");
    p_real_close = (void (*)(int))dlsym(h, "close");
    /* 任何一个拿不到就关掉 open 级重定向，只留目录 4 条，绝不留下递归可能 */
    if (p_real_open && p_real_fopen && p_real_stat && p_real_lstat && p_real_access && p_real_close)
        g_real_ok = 1;
}

static int r_open(const char *p, int f, mode_t m)
{ return p_real_open ? p_real_open(p, f, m) : mm_open_c(p, f, m); }
static FILE *r_fopen(const char *p, const char *m)
{ return p_real_fopen ? p_real_fopen(p, m) : mm_fopen_c(p, m); }
static int r_stat(const char *p, struct stat *s)
{ return p_real_stat ? p_real_stat(p, s) : mm_stat_c(p, s); }
static int r_lstat(const char *p, struct stat *s)
{ return p_real_lstat ? p_real_lstat(p, s) : mm_lstat_c(p, s); }
static int r_access(const char *p, int m)
{ return p_real_access ? p_real_access(p, m) : mm_access_c(p, m); }

static char g_note[512];
static int g_notes = 0;

/* 直接写到原生 modmgr.log（用 open/write，不碰 stdio，避开与 fopen hook 的纠缠） */
static void cm_log_write(const char *msg, size_t len)
{
    int fd;
    if (!g_logpath[0] || len == 0) return;
    /* 用真 libc open，不走我们自己的钩子（v32 起 open 也被接管了） */
    fd = p_real_open ? p_real_open(g_logpath, O_WRONLY | O_APPEND | O_CREAT, 0644)
                     : open(g_logpath, O_WRONLY | O_APPEND | O_CREAT, 0644);
    if (fd < 0) return;
    if (write(fd, msg, len) < 0) { /* 忽略 */ }
    if (p_real_close) p_real_close(fd); else close(fd);
}

static int redirect2(const char *path, char *out, int *pflag)
{
    const char *p, *rest;
    size_t n;
    char c;

    if (pflag)
        *pflag = 0;
    if (!path || g_root_len == 0)
        return 0;

    p = strstr(path, CM_PAT_DOTDOT_MODS);
    if (p) {
        if (p != path && p[-1] != '/')
            goto try_scripts;
        c = p[7];
        if (c != '/' && c != '\0')
            goto try_scripts;
        n = 7;
    } else {
    try_scripts:
        p = strstr(path, CM_PAT_SCRIPTS_MODS);
        if (!p)
            return 0;
        if (p != path && p[-1] != '/')
            return 0;
        n = 12;
        c = p[12];
        if (c != '\0' && c != '/')
            return 0;
    }

    rest = p + n - 1;
    do {                                     /* 吃掉连续的 '/' */
        rest++;
        c = *rest;
    } while (c == '/');

    if (c != '\0' && strstr(rest, CM_DOTDOT)) /* 防目录穿越 */
        return 0;

    if (c == '\0')
        snprintf(out, CM_REDIR_SIZE, CM_FMT_PLAIN, g_root);
    else
        snprintf(out, CM_REDIR_SIZE, CM_FMT_DIR_SLASH, g_root, rest);

    /* v28 观测：引擎到底有没有通过 opendir 来过这里，一次说清 */
    if (g_notes < 16) {
        g_notes++;
        int n_ = snprintf(g_note, sizeof g_note,
                          "[cm] redirect(%.60s) -> %.90s\n", path, out);
        if (n_ > 0) cm_log_write(g_note, (size_t)n_);
    }

    if (pflag)
        *pflag = 1;
    return 1;
}

/*
 * 被 hook 的 open/stat 等都会先做这一段的“黑名单”判定：
 * 若解析后的路径正好是 <g_root>/modsettings.lua，则强制 ENOENT。
 * (游戏会写 modsettings.lua，让它落在 Documents 侧不可见，避免读写位置错配。)
 */
static int cm_blocked(const char *path, int *err_out)
{
    char buf[CM_REDIR_SIZE];
    const char *use;

    if (!path || g_root_len == 0)
        return 0;
    use = redirect2(path, buf, NULL) ? buf : path;
    if (strncmp(use, g_root, g_root_len) != 0)
        return 0;
    if (strcmp(use + g_root_len, CM_MODSETTINGS) != 0)
        return 0;
    *err_out = ENOENT;
    return 1;
}

/* ---- 1) open / fopen / stat / lstat / access */

/* 0x4000 - 写/创建标志位(O_CREAT|O_WRONLY|O_RDWR = 0x203)直接透传 */
int my_open(const char *path, int flags, ...)
{
    char buf[CM_REDIR_SIZE];
    mode_t mode = 0;
    int err, rc;

    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }

    if (g_in)                       /* 递归保护：已在钩子里，直通真 libc */
        return r_open(path, flags, mode);

    if ((flags & (O_CREAT | O_WRONLY | O_RDWR)) == 0) {
        if (cm_blocked(path, &err)) {
            errno = err;
            return -1;
        }
        if (redirect2(path, buf, NULL)) {
            g_in = 1; rc = r_open(buf, flags, mode); g_in = 0;
            return rc;
        }
    }
    /* 未命中 ../mods：交回 libmodmgr 自己的 open 钩子（虚拟 zip 照旧） */
    g_in = 1; rc = mm_open_c(path, flags, mode); g_in = 0;
    return rc;
}

/* 0x4130 - 仅对只读模式(首字符 'r' 且不含 '+')生效 */
FILE *my_fopen(const char *path, const char *mode)
{
    char buf[CM_REDIR_SIZE];
    FILE *fp;
    int err;

    if (g_in)
        return r_fopen(path, mode);

    if (mode && mode[0] == 'r' && !strchr(mode, '+')) {
        if (cm_blocked(path, &err)) {
            errno = err;
            return NULL;
        }
        if (redirect2(path, buf, NULL)) {
            g_in = 1; fp = r_fopen(buf, mode); g_in = 0;
            if (fp) return fp;
        }
    }
    g_in = 1; fp = mm_fopen_c(path, mode); g_in = 0;
    return fp;
}

/* 0x4290 */
int my_stat(const char *path, struct stat *sb)
{
    char buf[CM_REDIR_SIZE];
    struct stat tmp;
    int err, rc;

    if (g_in)
        return r_stat(path, sb);

    if (cm_blocked(path, &err)) {
        errno = err;
        return -1;
    }
    if (redirect2(path, buf, NULL) && r_stat(buf, &tmp) == 0) {
        g_in = 1; rc = r_stat(buf, sb); g_in = 0;
        return rc;
    }
    g_in = 1; rc = mm_stat_c(path, sb); g_in = 0;
    return rc;
}

/* 0x4398 - 与 my_stat 同构，最后走 lstat */
int my_lstat(const char *path, struct stat *sb)
{
    char buf[CM_REDIR_SIZE];
    struct stat tmp;
    int err, rc;

    if (g_in)
        return r_lstat(path, sb);

    if (cm_blocked(path, &err)) {
        errno = err;
        return -1;
    }
    if (redirect2(path, buf, NULL) && r_stat(buf, &tmp) == 0) {
        g_in = 1; rc = r_lstat(buf, sb); g_in = 0;
        return rc;
    }
    g_in = 1; rc = mm_lstat_c(path, sb); g_in = 0;
    return rc;
}

/* 0x44a0 - 要求写权限(W_OK)时不重定向 */
int my_access(const char *path, int mode)
{
    char buf[CM_REDIR_SIZE];
    struct stat tmp;
    int err, rc;

    if (g_in)
        return r_access(path, mode);

    if ((mode & W_OK) == 0) {
        if (cm_blocked(path, &err)) {
            errno = err;
            return -1;
        }
        if (redirect2(path, buf, NULL) && r_stat(buf, &tmp) == 0) {
            g_in = 1; rc = r_access(buf, mode); g_in = 0;
            return rc;
        }
    }
    g_in = 1; rc = mm_access_c(path, mode); g_in = 0;
    return rc;
}

/* ---- 2) 目录三件套：成对打开 + 合并列举 */

/*
 * 0x45ac - 若重定向后的路径确实存在，则同时 opendir 两个目录并登记到 g_m[]，
 * 返回 Documents 侧句柄；表满时关掉原始句柄只返回 Documents 侧。
 */
DIR *my_opendir(const char *path)
{
    char buf[CM_REDIR_SIZE];
    struct stat st;
    int changed = 0;
    DIR *md, *gd;

    if (!redirect2(path, buf, &changed) || stat(buf, &st) != 0)
        return opendir(path);

    md = opendir(buf);
    if (!md)
        return opendir(path);
    if (!changed)
        return md;

    gd = opendir(path);
    if (!gd)
        return md;

    pthread_mutex_lock(&g_lock);
    for (int i = 0; i < CM_PAIR_SLOTS; i++) {
        if (g_m[i].moddir == NULL) {
            g_m[i].moddir  = md;
            g_m[i].gamedir = gd;
            g_m[i].phase   = 0;
            pthread_mutex_unlock(&g_lock);
            return md;
        }
    }
    pthread_mutex_unlock(&g_lock);

    closedir(gd);            /* 表满：丢弃原始目录 */
    return md;
}

/*
 * 0x4724 - 合并两个目录的读取。
 *   phase 0：读 Documents 侧；'.'/'..' 原样放行；其余过 list_ok。
 *            读完置 phase = 1，继续 phase 1。
 *   phase 1：读游戏包侧；跳过 '.'/'..'，过 list_ok，并且跳过
 *            在 $MODROOT 下已同名的条目(去重)。
 * 未登记的目录句柄直接透传给 readdir()。
 */
struct dirent *my_readdir(DIR *dir)
{
    char probe[CM_LIST_SIZE];
    struct stat st;
    struct dirent *de;
    int idx = -1;
    DIR *gd;
    int phase;

    pthread_mutex_lock(&g_lock);
    for (int i = 0; i < CM_PAIR_SLOTS; i++) {
        if (g_m[i].moddir == dir) { idx = i; break; }
    }
    if (idx < 0) {
        pthread_mutex_unlock(&g_lock);
        return readdir(dir);
    }
    gd    = g_m[idx].gamedir;
    phase = g_m[idx].phase;
    pthread_mutex_unlock(&g_lock);

    if (phase == 0) {
        while ((de = readdir(dir)) != NULL) {
            const char *nm = de->d_name;
            if (nm[0] == '.') {
                /* 二进制在 phase 0 里把 "." 和 ".." 原样返回(0x497c / 0x4944) */
                if (nm[1] == '\0')
                    return de;
                if (nm[1] == '.' && nm[2] == '\0')
                    return de;
            } else if (!list_ok(nm)) {
                continue;
            }
            return de;
        }
        pthread_mutex_lock(&g_lock);
        g_m[idx].phase = 1;
        pthread_mutex_unlock(&g_lock);
    }

    while ((de = readdir(gd)) != NULL) {
        const char *nm = de->d_name;
        if (nm[0] == '.' && (nm[1] == '\0' || (nm[1] == '.' && nm[2] == '\0')))
            continue;
        if (!list_ok(nm))
            continue;
        snprintf(probe, sizeof(probe), CM_FMT_DIR_SLASH, g_root, nm);
        if (stat(probe, &st) == 0)
            continue;                               /* Documents 侧已有同名，跳过 */
        return de;
    }
    return NULL;
}

/* 0x49b0 - 清表并关掉两个目录 */
int my_closedir(DIR *dir)
{
    DIR *gd = NULL;

    pthread_mutex_lock(&g_lock);
    for (int i = 0; i < CM_PAIR_SLOTS; i++) {
        if (g_m[i].moddir == dir) {
            gd = g_m[i].gamedir;
            g_m[i].moddir = NULL;
            g_m[i].gamedir = NULL;
            break;
        }
    }
    pthread_mutex_unlock(&g_lock);

    if (gd)
        closedir(gd);
    return closedir(dir);
}

/* 0x4ad8 - 复位 phase 并回卷两个目录 */
void my_rewinddir(DIR *dir)
{
    DIR *gd = NULL;

    pthread_mutex_lock(&g_lock);
    for (int i = 0; i < CM_PAIR_SLOTS; i++) {
        if (g_m[i].moddir == dir) {
            gd = g_m[i].gamedir;
            g_m[i].phase = 0;
            break;
        }
    }
    pthread_mutex_unlock(&g_lock);

    if (gd)
        rewinddir(gd);
    rewinddir(dir);
}

/* ---- 3) 构造函数：拼根目录 + mkdir -p */
__attribute__((constructor))
static void changmods_init(void)
{
    char tmp[CM_ROOT_SIZE];
    const char *home = getenv(CM_ENV_HOME);
    size_t i;

    if (!home)
        return;

    cm_resolve_real();
    snprintf(g_root, sizeof(g_root), CM_ROOT_FMT, home);
    snprintf(g_logpath, sizeof(g_logpath), "%s/Documents/DoNotStarveTogether/logs/modmgr.log", home);

    /*
     * 注意：二进制里这里是
     *     0x4c58  bl _strlen        (x0 = strlen(g_root)，结果被丢弃)
     *     0x4c60  str xzr, [x8, #0x4d0]     ⇒ g_root_len = 0
     * 也就是说这份产物把 g_root_len 置 0，redirect2 永远返回 0，
     * 9 个 hook 实际都是“直通”，本文件其余逻辑在该产物里不会被触发。
     * 按语义这里显然应为 g_root_len = strlen(g_root);(strlen 调用就在那儿)。
     * 下面保留可切换的写法：CM_FIX_ROOT_LEN=1 时启用重定向。
     */
#if defined(CM_FIX_ROOT_LEN) && CM_FIX_ROOT_LEN
    g_root_len = strlen(g_root);
#else
    (void)strlen(g_root);
    g_root_len = 0;
#endif

    /* mkdir -p g_root(逐段截断创建，最后再整体创建一次) */
    snprintf(tmp, sizeof(tmp), CM_FMT_PLAIN, g_root);
    for (i = 1; tmp[i] != '\0'; i++) {
        if (tmp[i] != '/')
            continue;
        tmp[i] = '\0';
        mkdir(tmp, 0755);
        tmp[i] = '/';
    }
    mkdir(tmp, 0755);
}

/* ---- 4) dyld interposing 表(__DATA,__interpose，9 条 × 16B @0xc000) */
/*    顺序与镜像一致：open fopen stat lstat access opendir readdir       */
/*                     closedir rewinddir */
struct cm_interpose { const void *repl; const void *orig; };

#define CM_INTERPOSE(_repl, _orig)                                       \
    __attribute__((used))                                                \
    static const struct cm_interpose                                     \
        __ip_##_orig __attribute__((section("__DATA,__interpose"))) =     \
        { (const void *)(unsigned long)&_repl,                           \
          (const void *)(unsigned long)&_orig }

/* CM_NO_INTERPOSE: 不要注册这 9 条 hook。
 *
 * 原因（2026-12-19 定论）：主程序 LC_LOAD_DYLIB 顺序是
 *   @executable_path/ChangMods.dylib -> @executable_path/libmodmgr.dylib
 * 原版 ChangMods 额外依赖 @executable_path/libmodmgr.dylib，强制 libmodmgr 先加载，
 * 于是 libmodmgr 的 5 条 __interpose（open/fopen/stat/lstat/access，其中 fopen/stat
 * 负责「内存虚拟 databundles/scripts.zip」）先注册并生效。
 * 我们的 hook dylib 丢了那条依赖，加载顺序反转，ChangMods 的 9 条直通 hook 抢先
 * 注册，把 libmodmgr 的虚拟 zip 钩子屏蔽 -> 引擎 "Mounting ... scripts.zip skipped."
 * -> scripts/main.lua 加载失败 -> 卡在启动界面。
 *
 * 原版这 9 条本来就是直通（g_root_len 恒为 0），唯一有效功能是下面 constructor
 * 的 mkdir -p ~/Documents/DoNotStarveTogether/mods。去掉 interpose 表、保留
 * constructor，既消除冲突又保留目录，且对 dyld 两种 interpose 语义都成立。
 */
#if defined(CM_MODS_HOOKS) && CM_MODS_HOOKS
/* v29：9 条全注册，但未命中 ../mods 的调用一律转给 libmodmgr 实体（见上），
 * 因此不会像早期那样把它的虚拟 scripts.zip 钩子跳过去。 */
CM_INTERPOSE(my_open,      open);
CM_INTERPOSE(my_fopen,     fopen);
CM_INTERPOSE(my_stat,      stat);
CM_INTERPOSE(my_lstat,     lstat);
CM_INTERPOSE(my_access,    access);
CM_INTERPOSE(my_opendir,   opendir);
CM_INTERPOSE(my_readdir,   readdir);
CM_INTERPOSE(my_closedir,  closedir);
CM_INTERPOSE(my_rewinddir, rewinddir);
#elif defined(CM_DIR_HOOKS) && CM_DIR_HOOKS
/* v28：只注册目录相关 4 条。
 * 从 libmodmgr 镜像的 __DATA,__interpose 段实测出它只占 5 条
 * （0xE668C open / 0xE6764 fopen / 0xE6954 stat / 0xE6968 lstat / 0xE697C access），
 * 不含 opendir/readdir/closedir/rewinddir，所以这 4 条不存在抢注册，
 * 不会重演“屏蔽虚拟 scripts.zip”（v13 skipped）和“全局 interpose 黑屏”（v15）。
 * 目标：引擎 chdir 到 <bundle>/data 后用 "../mods/" 扫外置模组（v26 实测），
 * 而 app 包对沙盒只读（v27 实测 symlink/mkdir 都被拒），所以只能在这里重定向。 */
CM_INTERPOSE(my_opendir,   opendir);
CM_INTERPOSE(my_readdir,   readdir);
CM_INTERPOSE(my_closedir,  closedir);
CM_INTERPOSE(my_rewinddir, rewinddir);
#elif !defined(CM_NO_INTERPOSE)
CM_INTERPOSE(my_open,      open);
CM_INTERPOSE(my_fopen,     fopen);
CM_INTERPOSE(my_stat,      stat);
CM_INTERPOSE(my_lstat,     lstat);
CM_INTERPOSE(my_access,    access);
CM_INTERPOSE(my_opendir,   opendir);
CM_INTERPOSE(my_readdir,   readdir);
CM_INTERPOSE(my_closedir,  closedir);
CM_INTERPOSE(my_rewinddir, rewinddir);
#endif
