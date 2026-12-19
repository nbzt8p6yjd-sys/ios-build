/* ChangMods.dylib —— 只 patch libmodmgr 自己的 __DATA,__la_symbol_ptr 槽。
 *
 * 演进：
 *  v15 全局 __interpose(CC_SHA256)：门禁过了（start game profile=0），但引擎在
 *      "Creating window" 后黑屏 —— 全局 interpose 影响了 SDL/GL 早期调用。
 *  v16 只改 libmodmgr 的一个数据槽：黑屏已修好（引擎跑到 GL 初始化 +
 *      6 个 databundles 挂载成功），但 scripts.zip 仍 skipped，且全程静默。
 *  v17 = v16 行为 + SHA 槽自诊断（真机证实 st=OK / hits=1 / vz=0：
 *      拦截确实生效，失败在它下游）。
 *  v18 = v17 + 沿同一条"只改数据槽"的路子再加 4 个**只记录、透传返回值**的观测点，
 *      把 0xe9498 分片还原链看到底：
 *        _snprintf(槽 0xB44218) -> 0xea5ec 用 "%s/%s/%s%s"(0x906AA1) 拼出的分片完整路径
 *        _calloc  (槽 0xB442E8) -> calloc(1,0x1928) 是 0xe9498 第一条语句 = 入口证明
 *        _pread   (槽 0xB44670) -> 分片是否真被打开并读出字节
 *        _dlsym   (槽 0xB444E8) -> 查 aux1=0 疑点：哪个符号 dlsym 回来是 NULL
 *      另外抓下 key 推导的 64B 输入块与输出 32B，用于离线比对。
 *
 * 原理（反汇编 + 真机双侧确认）：
 *  0xeb0b0 解析传入镜像的 Mach-O 头，取 __TEXT,__text：
 *      data = 镜像基址 + (sect.addr - seg.vmaddr)，len = sect.size
 *  0xeabe0 调它两次：dladdr 得到 libmodmgr 自己（base+0x4000, 9,359,820），
 *  再调 0xe8104 找同目录兄弟镜像（实测 = 主程序，__text 9,551,304），
 *  两个摘要填进 64B 块 -> CC_SHA256 -> 32B key -> 0xea99c/0xea5ec 用 CCHmac
 *  选 <bundle>/<dir>/<16hex><suffix> -> 0xe9498 pread 232B 头 + CCHmac +
 *  SecKeyVerifySignature("DSTM-SP-V5") + CCCryptorCreateWithMode 解密 -> 写 g_vzip_size。
 *  0xEB 的 __stubs@0x8F19C4 实测解码 = adrp x16,#0xb44000 / ldr x16,[x16,#0x550] / br x16
 *  → 读的正是 0xB44550，所以改这一个数据槽就能改变自检结果，且不碰任何字节码。
 *  为过 0x39024 四条 hardened-gate 分支，磁盘必须把 0x39140 起 4 条指令 NOP
 *  （配套还要刷新该 4KB 页在 CodeDirectory 里的页哈希，共 48 字节），
 *  这会让 __text 的 SHA256 从 e16e968b… 变成 8807426f…；这里让 0xeb0b0
 *  那一次调用拿到原版哈希，其余调用走真函数地址。
 */
#include <string.h>
#include <stdio.h>
#include <stdarg.h>
#include <stdint.h>
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <CommonCrypto/CommonDigest.h>

#define MM_TEXT_OFF      0x4000UL
#define MM_TEXT_LEN      9359820UL    /* __TEXT,__text size = 0x8ed1cc */
#define MM_SHA_SLOT      0xB44550UL
#define MM_SHA_STUB      0x8F19C4UL
#define MM_SNPRINTF_SLOT 0xB44218UL
#define MM_SNPRINTF_STUB 0x8F14F0UL
#define MM_CALLOC_SLOT   0xB442E8UL
#define MM_CALLOC_STUB   0x8F1628UL
#define MM_PREAD_SLOT    0xB44670UL
#define MM_PREAD_STUB    0x8F1B74UL
#define MM_DLSYM_SLOT    0xB444E8UL
#define MM_DLSYM_STUB    0x8F1928UL
#define MM_FMT_VZIP_PATH 0x906AA1UL   /* __TEXT,__cstring 里的 "%s/%s/%s%s" */
#define MM_CALLOC_BLOB   0x1928UL     /* 0xe9498 的 calloc(1, 0x1928) */
#define MM_BSS_VZIP      0xB7EAF0UL   /* g_vzip_size：0 就 = Mounting skipped */
#define MM_BSS_AUX1      0xB7EB10UL   /* dlsym 回来的真 access 指针 */
#define MM_BSS_AUX2      0xB7EB18UL   /* dlopen(libSystem) 句柄 */
#define MM_IMG_END       0xB84000UL   /* __LINKEDIT 起始 */

/* v19 根因目标（全部在 __DATA,__bss，只读不写）：
 * 0xeabe0 的 128B 表 table[+0x60] 来自 sub_e64d4() 写入的 0xB7DDE4，仅当
 * 0xB7DE04 == 1；sub_e64d4 由启动门禁 0x39024 成功路径 0x39198 调用，
 * 入参 = 0xB5E2A0 的 32B，受 0xB5E2C0 bit0 门控。缺了它 key 就跟原版不同，
 * 算出的分片名不存在 -> scripts.zip skipped。 */
#define MM_BSS_KEYMAT    0xB7DDE4UL   /* sub_e64d4 存下的 32B key 材 */
#define MM_BSS_KEYFLG    0xB7DE04UL   /* 1 = 已装载 */
#define MM_BSS_PASS32    0xB5E2A0UL   /* 门禁传给 sub_e64d4 的 32B */
#define MM_BSS_PASSFLG   0xB5E2C0UL   /* bit0 = 1 才会走到 0x39198 */

#define ST_NOT_TRIED   0
#define ST_NO_IMAGE    1
#define ST_SLOT_UNRES  2
#define ST_READBACK    3
#define ST_OK          4

/* 底包原版 libmodmgr.dylib 的 __TEXT,__text SHA256 */
static const unsigned char kOrigTextSHA256[32] = {
    0xe1,0x6e,0x96,0x8b,0xfd,0x19,0x96,0xf5,
    0x73,0x5d,0x6e,0x9b,0xab,0x92,0x6c,0x64,
    0x23,0xa7,0xff,0x96,0x97,0x8e,0xfb,0x5e,
    0x78,0x77,0xbb,0xa9,0xb0,0xd4,0x3d,0x59
};

typedef unsigned char *(*cc_sha256_fn)(const void *, uint32_t, unsigned char *);
static cc_sha256_fn   g_real_sha256 = 0;
static void          *(*g_real_calloc)(size_t, size_t) = 0;
static long           (*g_real_pread)(int, void *, unsigned long, long) = 0;
static void          *(*g_real_dlsym)(void *, const char *) = 0;
static uintptr_t      g_mm_base = 0;
static volatile int   g_status = ST_NOT_TRIED;
static int            g_obs_mask = 0;
static volatile unsigned long g_calls = 0, g_hits = 0, g_oddptr = 0;

#define REC_MAX 16
static uintptr_t rec_off[REC_MAX];
static uint32_t  rec_len[REC_MAX];
static unsigned  rec_n = 0;
static unsigned char blk_in[64], blk_out[32];
static int       blk_have = 0;

/* 观测计数 */
#define PATH_REC 6
#define DLSYM_REC 12
static char     vpath[PATH_REC][256];
static unsigned vpath_n = 0;
static char     dlsym_rec[DLSYM_REC][48];
static unsigned dlsym_rec_n = 0;
static volatile unsigned long snp_calls = 0, blob_entry = 0, pread_calls = 0, dlsym_calls = 0;
static long     pread_last = -1;
static int      pread_fd = -1;

static uintptr_t mm_base_nocache(void)
{
    uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; i++) {
        const char *nm = _dyld_get_image_name(i);
        if (nm && strstr(nm, "libmodmgr.dylib"))
            return (uintptr_t)_dyld_get_image_header(i);
    }
    return 0;
}

/* ---------------- 包装：SHA 是唯一改行为的一个，其余全透传 ---------------- */
static unsigned char *my_CC_SHA256(const void *data, uint32_t len, unsigned char *md)
{
    unsigned long n = ++g_calls;
    uintptr_t b = g_mm_base;
    uintptr_t off = (b && (uintptr_t)data >= b && (uintptr_t)data < b + MM_IMG_END)
                        ? ((uintptr_t)data - b) : 0xFFFFFFFFu;
    if (rec_n < REC_MAX) { rec_off[rec_n] = off; rec_len[rec_n] = len; rec_n++; }
    if (data && md && len == MM_TEXT_LEN) {
        if (b && (uintptr_t)data == b + MM_TEXT_OFF) {
            g_hits++;
            memcpy(md, kOrigTextSHA256, 32);
            return md;
        }
        g_oddptr++;
    }
    if (data && md && len == 64 && !blk_have) {
        memcpy(blk_in, data, 64);
        if (g_real_sha256) g_real_sha256(data, len, md);
        memcpy(blk_out, md, 32);
        blk_have = 1;
        return md;
    }
    return g_real_sha256 ? g_real_sha256(data, len, md) : md;
}

static int my_snprintf(char *s, unsigned long n, const char *fmt, ...)
{
    va_list ap;
    int r;
    va_start(ap, fmt);
    r = vsnprintf(s, n, fmt, ap);      /* 走 ChangMods 自己的 libc，不经过 libmodmgr 槽 */
    va_end(ap);
    snp_calls++;
    if (g_mm_base && s && r > 0 && (uintptr_t)fmt == g_mm_base + MM_FMT_VZIP_PATH
        && vpath_n < PATH_REC) {
        unsigned long avail = ((unsigned long)r + 1 < n) ? (unsigned long)r + 1 : n;
        if (avail > sizeof(vpath[0]) - 1) avail = sizeof(vpath[0]) - 1;
        memcpy(vpath[vpath_n], s, (size_t)avail);
        vpath[vpath_n][avail] = 0;
        vpath_n++;
    }
    return r;
}

static void *my_calloc(size_t a, size_t b)
{
    if ((unsigned long)a * (unsigned long)b == MM_CALLOC_BLOB) blob_entry++;
    return g_real_calloc ? g_real_calloc(a, b) : 0;
}

static long my_pread(int fd, void *buf, unsigned long n, long off)
{
    long r = g_real_pread ? g_real_pread(fd, buf, n, off) : -1L;
    pread_calls++;
    pread_fd = fd;
    pread_last = r;
    return r;
}

static void *my_dlsym(void *h, const char *name)
{
    void *r = g_real_dlsym ? g_real_dlsym(h, name) : 0;
    dlsym_calls++;
    if (name && dlsym_rec_n < DLSYM_REC) {
        snprintf(dlsym_rec[dlsym_rec_n], sizeof(dlsym_rec[0]), "%s=%s", name, r ? "ok" : "NULL");
        dlsym_rec_n++;
    }
    return r;
}

/* 预热 libmodmgr 的 stub 让 dyld 解析槽，再把槽换成包装；
 * 真函数地址用 ChangMods 自己的 dlsym(RTLD_DEFAULT) 拿，不依赖槽里的旧值。 */
static int patch_slot(const char *sym, unsigned long slot_vm, unsigned long stub_vm,
                      void *wrap, void **real_out, int warm)
{
    uintptr_t b = g_mm_base;
    void **slot, *cur, *r2;
    char tmp[32];

    if (!b) return 0;
    slot = (void **)(b + slot_vm);
    if (warm == 1) ((int (*)(char *, unsigned long, const char *, ...))(b + stub_vm))(tmp, sizeof tmp, "w");
    else if (warm == 2) ((void *(*)(size_t, size_t))(b + stub_vm))(1, 1);
    else if (warm == 3) ((long (*)(int, void *, unsigned long, long))(b + stub_vm))(-1, tmp, 0, 0);
    else if (warm == 4) ((void *(*)(void *, const char *))(b + stub_vm))(RTLD_DEFAULT, "getenv");
    else ((unsigned char *(*)(const void *, uint32_t, unsigned char *))(b + stub_vm))("x", 1, (unsigned char *)tmp);

    cur = *slot;
    if (!cur || (uintptr_t)cur == b + stub_vm) return 0;   /* 仍未解析，稍后重试 */
    if (real_out) {
        r2 = dlsym(RTLD_DEFAULT, sym);
        /* 千万别把“我们自己的包装”当真函数存下来，否则转发会无限递归 */
        if (r2) *real_out = r2;
        else if (cur != wrap) *real_out = cur;
        else return 0;
    }
    *slot = wrap;
    return *slot == wrap;
}

int cm_install_sha_hook(void)
{
    int ok_sha, s, c, p, y;

    if (g_status == ST_OK && g_obs_mask == 0xF) return g_status;   /* 全装好，不再重做 */

    g_mm_base = mm_base_nocache();
    if (!g_mm_base) { g_status = ST_NO_IMAGE; return g_status; }

    ok_sha = patch_slot("CC_SHA256", MM_SHA_SLOT, MM_SHA_STUB,
                        (void *)my_CC_SHA256, (void **)&g_real_sha256, 0);
    if (!ok_sha) { g_status = ST_SLOT_UNRES; return g_status; }
    if (*(void **)(g_mm_base + MM_SHA_SLOT) != (void *)my_CC_SHA256) {
        g_status = ST_READBACK;
        return g_status;
    }
    s = patch_slot("snprintf", MM_SNPRINTF_SLOT, MM_SNPRINTF_STUB, (void *)my_snprintf, 0, 1);
    c = patch_slot("calloc", MM_CALLOC_SLOT, MM_CALLOC_STUB, (void *)my_calloc, (void **)&g_real_calloc, 2);
    p = patch_slot("pread", MM_PREAD_SLOT, MM_PREAD_STUB, (void *)my_pread, (void **)&g_real_pread, 3);
    y = patch_slot("dlsym", MM_DLSYM_SLOT, MM_DLSYM_STUB, (void *)my_dlsym, (void **)&g_real_dlsym, 4);
    g_obs_mask = (s ? 1 : 0) | (c ? 2 : 0) | (p ? 4 : 0) | (y ? 8 : 0);
    g_status = ST_OK;
    return g_status;
}

int cm_sha_status(void) { return g_status; }

/* v20 收割模式用的紧凑快照（一行）：重点看 p32 / kmflg / vz / name
 * 当原生夸克 daily_pass 装上真 sk 后，p32 会变成非编造值，name 应当命中包内
 * 真实存在的分片，随后 vz>0 且 client_log 里 scripts.zip 变 successful。 */
const char *cm_sha_brief(void)
{
    static char buf[512];
    static const char hxv[] = "0123456789abcdef";
    uintptr_t b = g_mm_base;
    unsigned long long vz = 0, kflg = 0, pflg = 0;
    char p32[65] = "-", km16[33] = "-", name[24] = "-";
    const unsigned char *p, *k;
    char *sl;
    int i;

    if (b) {
        vz   = *(unsigned long long *)(b + MM_BSS_VZIP);
        kflg = *(unsigned long long *)(b + MM_BSS_KEYFLG);
        pflg = *(unsigned long long *)(b + MM_BSS_PASSFLG);
        p = (const unsigned char *)(b + MM_BSS_PASS32);
        k = (const unsigned char *)(b + MM_BSS_KEYMAT);
        for (i = 0; i < 32; i++) { p32[i*2] = hxv[p[i]>>4]; p32[i*2+1] = hxv[p[i]&15]; }
        for (i = 0; i < 16; i++) { km16[i*2] = hxv[k[i]>>4]; km16[i*2+1] = hxv[k[i]&15]; }
        if (vpath_n) {
            const char *last = vpath[vpath_n - 1];
            sl = strrchr(last, '/');
            snprintf(name, sizeof name, "%s", sl ? sl + 1 : last);
        }
    }
    snprintf(buf, sizeof buf, "st=%d hits=%lu vz=%llu passflg=%llx p32=%s km16=%s.. kmflg=%llx name=%s",
             g_status, g_hits, vz, pflg, p32, km16, kflg, name);
    return buf;
}

const char *cm_sha_diag(void)
{
    static char buf[3200];
    static char hx_in[130], hx_out[70];
    uintptr_t b = g_mm_base;
    unsigned long long vz = 0, a1 = 0, a2 = 0;
    const char *st;
    int i, k;

    if (b) {
        vz = *(unsigned long long *)(b + MM_BSS_VZIP);
        a1 = *(unsigned long long *)(b + MM_BSS_AUX1);
        a2 = *(unsigned long long *)(b + MM_BSS_AUX2);
    }
    st = g_status == ST_OK ? "OK" :
         g_status == ST_NO_IMAGE ? "NO-IMAGE" :
         g_status == ST_SLOT_UNRES ? "SLOT-UNRESOLVED" :
         g_status == ST_READBACK ? "READBACK-MISMATCH" : "NOT-TRIED";
    if (blk_have) {
        static const char hx[] = "0123456789abcdef";
        for (i = 0; i < 64; i++) { hx_in[i*2] = hx[blk_in[i]>>4]; hx_in[i*2+1] = hx[blk_in[i]&15]; }
        hx_in[128] = 0;
        for (i = 0; i < 32; i++) { hx_out[i*2] = hx[blk_out[i]>>4]; hx_out[i*2+1] = hx[blk_out[i]&15]; }
        hx_out[64] = 0;
    } else { hx_in[0] = hx_out[0] = '-'; hx_in[1] = hx_out[1] = 0; }

    k = snprintf(buf, sizeof buf,
        "st=%s obs=%x base=%llx calls=%lu hits=%lu odd=%lu vz=%llu aux=%llx/%llx\n",
        st, g_obs_mask, (unsigned long long)b, g_calls, g_hits, g_oddptr, vz, a1, a2);
    if (k > 0 && k < (int)sizeof buf)
        k += snprintf(buf + k, sizeof buf - k, "snp=%lu blob=%lu pread=%lu(fd=%d,r=%ld) dlsym=%lu\n",
                      snp_calls, blob_entry, pread_calls, pread_fd, pread_last, dlsym_calls);
    if (k > 0 && k < (int)sizeof buf)
        k += snprintf(buf + k, sizeof buf - k, "blk_in=%s\nblk_key=%s\n", hx_in, hx_out);
    /* v19：门禁有没有把 32B key 材装进表——这是 scripts.zip skipped 的根因位点 */
    if (b && k > 0 && k < (int)sizeof buf - 160) {
        static char hx_km[65], hx_p32[65];
        static const char hxv[] = "0123456789abcdef";
        const unsigned char *km = (const unsigned char *)(b + MM_BSS_KEYMAT);
        const unsigned char *p32 = (const unsigned char *)(b + MM_BSS_PASS32);
        for (i = 0; i < 32; i++) {
            hx_km[i*2]  = hxv[km[i]>>4];  hx_km[i*2+1]  = hxv[km[i]&15];
            hx_p32[i*2] = hxv[p32[i]>>4]; hx_p32[i*2+1] = hxv[p32[i]&15];
        }
        hx_km[64] = hx_p32[64] = 0;
        k += snprintf(buf + k, sizeof buf - k, "keymat=%s flg=%llx\n", hx_km,
                      *(unsigned long long *)(b + MM_BSS_KEYFLG));
        k += snprintf(buf + k, sizeof buf - k, "pass32=%s flg=%llx\n", hx_p32,
                      *(unsigned long long *)(b + MM_BSS_PASSFLG));
    }
    for (i = 0; i < (int)dlsym_rec_n && k > 0 && k < (int)sizeof buf - 56; i++)
        k += snprintf(buf + k, sizeof buf - k, "dl[%d]=%s\n", i, dlsym_rec[i]);
    for (i = 0; i < (int)vpath_n && k > 0 && k < (int)sizeof buf - 262; i++)
        k += snprintf(buf + k, sizeof buf - k, "try%d=%s\n", i, vpath[i]);
    if (k > 0 && k < (int)sizeof buf - 8) {
        k += snprintf(buf + k, sizeof buf - k, "rec=");
        for (i = 0; i < (int)rec_n && k < (int)sizeof buf - 24; i++)
            k += snprintf(buf + k, sizeof buf - k, "%lx:%u,",
                          (unsigned long)rec_off[i], rec_len[i]);
    }
    return buf;
}
