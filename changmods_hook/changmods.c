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


static char g_note[512];
static int g_notes = 0;

/* 直接写到原生 modmgr.log（用 open/write，不碰 stdio，避开与 fopen hook 的纠缠） */
static void cm_log_write(const char *msg, size_t len)
{
    int fd;
    if (!g_logpath[0] || len == 0) return;
    fd = open(g_logpath, O_WRONLY | O_APPEND | O_CREAT, 0644);
    if (fd < 0) return;
    if (write(fd, msg, len) < 0) { /* 忽略 */ }
    close(fd);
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

/* ---- v52: DSTM-ModSync 命令桥 ------------------------------------------------
 * DSTM 版 scripts/networking.lua 进房缺模组时把 kleifileexists("../mods/.dstm_ms_cmd_*")
 * 当命令通道用：
 *   .dstm_ms_cmd_ping                     探测桥是否可用
 *   .dstm_ms_cmd_begin_<job>              开始一个补齐任务
 *   .dstm_ms_cmd_add_<job>_<hex(mid@名)>  追加一个要补的模组
 *   .dstm_ms_cmd_commit_<job>             提交（Lua 要求这次探测返回存在 = ack）
 *   .dstm_ms_cmd_done_/cancelled_/err_<job>  轮询结果（真实文件）
 * 原版由 libmodmgr 的 interpose 伪造存在并由其夸克补齐流程处理。我们走云服务器，
 * 这里抢先接管：命令类探测记队列 + 伪造“存在”，不再落到 libmodmgr 的夸克流程；
 * 结果类名字不拦，走正常 ../mods 重定向去查 hook 落盘的真实文件。 */
#define CM_MSQ_SLOTS 128
#define CM_MSQ_LEN   160
static char g_msq[CM_MSQ_SLOTS][CM_MSQ_LEN];
static int  g_msq_r = 0, g_msq_w = 0;
static pthread_mutex_t g_msq_lock = PTHREAD_MUTEX_INITIALIZER;

/* 供 changmods_hook.m 轮询取命令（返回 1 取到，out=文件名 .dstm_ms_cmd_xxx） */
int cm_mscmd_pop(char *out, int cap)
{
    int ok = 0;
    if (!out || cap <= 0) return 0;
    pthread_mutex_lock(&g_msq_lock);
    if (g_msq_r != g_msq_w) {
        strncpy(out, g_msq[g_msq_r], (size_t)cap - 1);
        out[cap - 1] = '\0';
        g_msq_r = (g_msq_r + 1) % CM_MSQ_SLOTS;
        ok = 1;
    }
    pthread_mutex_unlock(&g_msq_lock);
    return ok;
}

static void cm_mscmd_push(const char *name)
{
    int nw;
    pthread_mutex_lock(&g_msq_lock);
    nw = (g_msq_w + 1) % CM_MSQ_SLOTS;
    if (nw != g_msq_r) {
        strncpy(g_msq[g_msq_w], name, CM_MSQ_LEN - 1);
        g_msq[g_msq_w][CM_MSQ_LEN - 1] = '\0';
        g_msq_w = nw;
    }
    pthread_mutex_unlock(&g_msq_lock);
}

/* 是 ModSync 命令探测就记队列并返回 1（调用方直接伪造成功）；否则 0 */
static int cm_mscmd_hit(const char *path)
{
    const char *b;
    if (!path) return 0;
    b = strrchr(path, '/');
    b = b ? b + 1 : path;
    if (strncmp(b, ".dstm_ms_cmd_", 13) != 0)
        return 0;
    {
        const char *k = b + 13;
        if (strncmp(k, "ping", 4) == 0 || strncmp(k, "begin_", 6) == 0 ||
            strncmp(k, "add_", 4) == 0 || strncmp(k, "commit_", 7) == 0) {
            cm_mscmd_push(b);
            return 1;
        }
    }
    return 0;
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

    if ((flags & (O_CREAT | O_WRONLY | O_RDWR)) == 0) {
        if (cm_mscmd_hit(path))
            return open("/dev/null", O_RDONLY);
        if (cm_blocked(path, &err)) {
            errno = err;
            return -1;
        }
        if (redirect2(path, buf, NULL))
            return open(buf, flags, mode);
    }
    return open(path, flags, mode);
}

/* 0x4130 - 仅对只读模式(首字符 'r' 且不含 '+')生效 */
FILE *my_fopen(const char *path, const char *mode)
{
    char buf[CM_REDIR_SIZE];
    FILE *fp;
    int err;

    if (mode && mode[0] == 'r' && !strchr(mode, '+')) {
        if (cm_mscmd_hit(path))
            return fopen("/dev/null", "rb");
        if (cm_blocked(path, &err)) {
            errno = err;
            return NULL;
        }
        if (redirect2(path, buf, NULL)) {
            fp = fopen(buf, mode);
            if (fp) return fp;
        }
    }
    return fopen(path, mode);
}

/* 0x4290 */
int my_stat(const char *path, struct stat *sb)
{
    char buf[CM_REDIR_SIZE];
    struct stat tmp;
    int err, rc;

    if (cm_mscmd_hit(path)) {
        if (sb) { memset(sb, 0, sizeof(*sb)); sb->st_mode = 0100644; sb->st_nlink = 1; }
        return 0;
    }
    if (cm_blocked(path, &err)) {
        errno = err;
        return -1;
    }
    if (redirect2(path, buf, NULL) && stat(buf, &tmp) == 0)
        return stat(buf, sb);
    return stat(path, sb);
}

/* 0x4398 - 与 my_stat 同构，最后走 lstat */
int my_lstat(const char *path, struct stat *sb)
{
    char buf[CM_REDIR_SIZE];
    struct stat tmp;
    int err, rc;

    if (cm_mscmd_hit(path)) {
        if (sb) { memset(sb, 0, sizeof(*sb)); sb->st_mode = 0100644; sb->st_nlink = 1; }
        return 0;
    }
    if (cm_blocked(path, &err)) {
        errno = err;
        return -1;
    }
    if (redirect2(path, buf, NULL) && stat(buf, &tmp) == 0)
        return lstat(buf, sb);
    return lstat(path, sb);
}

/* 0x44a0 - 要求写权限(W_OK)时不重定向 */
int my_access(const char *path, int mode)
{
    char buf[CM_REDIR_SIZE];
    struct stat tmp;
    int err, rc;

    if ((mode & W_OK) == 0) {
        if (cm_mscmd_hit(path))
            return 0;
        if (cm_blocked(path, &err)) {
            errno = err;
            return -1;
        }
        if (redirect2(path, buf, NULL) && stat(buf, &tmp) == 0)
            return access(buf, mode);
    }
    return access(path, mode);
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
#if defined(CM_DIR_HOOKS) && CM_DIR_HOOKS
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
