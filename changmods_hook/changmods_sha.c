/* ChangMods.dylib —— 只 patch libmodmgr 自己的 _CC_SHA256 lazy-bind 槽。
 *
 * 2026-12-19 演进：
 *  v15 用全局 __interpose(CC_SHA256) 让 0xeb0b0 自检看到原版 __text 哈希，
 *  门禁确实过了（start game profile=0），但引擎在 "Creating window" 后黑屏 ——
 *  全局 interpose 影响了 SDL/OpenGL/其它框架早期的 CC_SHA256 调用。
 *  v16 改为 **只改 libmodmgr 镜像内的一个 __DATA 数据槽**，其它镜像零影响。
 *  真机结果：黑屏已修好（引擎走到 GL 初始化、6 个 databundles 正常挂载），
 *  但 scripts.zip 仍然 skipped → 虚拟 zip 没建起来。v16 全程静默，无法判断
 *  是「槽没装上」「装了但 0xeb0b0 没调用」还是「调用了且命中、失败在下游」。
 *
 *  v17 = v16 的行为 + 完整自诊断（拦截逻辑一字未改）：
 *    · 安装结果状态码（找不到镜像 / 槽未解析 / 写后回读不一致 / 成功）
 *    · 每次 CC_SHA256 调用的 (相对镜像偏移, 长度) 前 16 条流水
 *    · 是否命中 (base+0x4000, 9359820) 以及命中次数
 *    · 直接读 libmodmgr __bss 的 g_vzip_size(0xb7eaf0) —— 决定
 *      "Mounting ... scripts.zip" 是 successful 还是 skipped 的那个值
 *
 * 原理（已由反汇编 + 真机双侧确认）：
 *  libmodmgr 的 0xeb0b0 解析自身 Mach-O 头，定位 __TEXT,__text，
 *  data = 镜像基址 + (sect.addr - seg.vmaddr) = base + 0x4000，
 *  len  = sect.size = 0x8ed1cc = 9,359,820，然后 bl #0x8f19c4（__stubs）。
 *  该 stub 实测解码为 adrp x16,#0xb44000 / ldr x16,[x16,#0x550] / br x16
 *  → 读的正是 __DATA,__la_symbol_ptr 里 0xB44550 这个槽，
 *  所以只改这一个数据槽就能改变自检结果，且不碰任何字节码。
 *  0xeb0b0 的哈希进 0xeabe0 的 64B 输入块（32B 常量 + 32B 摘要）→ CC_SHA256
 *  → 0xea99c 派生 32B key → 0xea5ec 用 CCHmac 从候选表里选出
 *  <bundle>/<dir>/<16hex><suffix> → 0xe9498 验签解密 → 写 g_vzip_size。
 *  为过 0x39024 四条 hardened-gate 分支，磁盘必须把 0x39140 起 4 条指令 NOP，
 *  这会让 __text 的 SHA256 从 e16e968b… 变成 8807426f…，分片路径全错。
 *  这里让 0xeb0b0 那一次调用拿到原版哈希，其余调用走保存下来的真函数地址。
 */
#include <string.h>
#include <stdio.h>
#include <stdint.h>
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <pthread.h>
#include <CommonCrypto/CommonDigest.h>

#define MM_TEXT_OFF   0x4000UL
#define MM_TEXT_LEN   9359820UL        /* __TEXT,__text section size = 0x8ed1cc */
#define MM_SHA_SLOT   0xB44550UL       /* __DATA,__la_symbol_ptr 里 _CC_SHA256 的槽(vm) */
#define MM_SHA_STUB   0x8F19C4UL       /* __stubs 里 _CC_SHA256 的桩(vm) */
#define MM_BSS_VZIP   0xB7EAF0UL       /* __DATA,__bss g_vzip_size(8B)：0 就 = skipped */
#define MM_BSS_AUX1   0xB7EB10UL       /* mm_open 路径上一起读的相邻状态 */
#define MM_BSS_AUX2   0xB7EB18UL
#define MM_IMG_END    0xB84000UL       /* __LINKEDIT 末尾，判断指针是否落在本镜像内 */

/* 状态码：写进日志，接手的人一眼能判断卡在哪一步 */
#define ST_NOT_TRIED   0
#define ST_NO_IMAGE    1   /* 没找到 libmodmgr.dylib 镜像 */
#define ST_SLOT_UNRES  2   /* 预热后槽仍是 stub/stub_helper，dyld 没解析 */
#define ST_READBACK    3   /* 写入后回读不是我们的函数 */
#define ST_OK          4

/* 底包原版 libmodmgr.dylib 的 __TEXT,__text SHA256 */
static const unsigned char kOrigTextSHA256[32] = {
    0xe1,0x6e,0x96,0x8b,0xfd,0x19,0x96,0xf5,
    0x73,0x5d,0x6e,0x9b,0xab,0x92,0x6c,0x64,
    0x23,0xa7,0xff,0x96,0x97,0x8e,0xfb,0x5e,
    0x78,0x77,0xbb,0xa9,0xb0,0xd4,0x3d,0x59
};

typedef unsigned char *(*cc_sha256_fn)(const void *, uint32_t, unsigned char *);
static cc_sha256_fn  g_real_sha256 = 0;
static uintptr_t     g_mm_base = 0;
static uintptr_t     g_slot_before = 0;
static volatile int  g_status = ST_NOT_TRIED;
static volatile unsigned long g_calls = 0;
static volatile unsigned long g_hits = 0;
static volatile unsigned long g_len_match_ptr_miss = 0;   /* 长度对但指针不对 */
static uintptr_t     g_last_data = 0;
static uint32_t      g_last_len = 0;

#define REC_MAX 16
static uintptr_t     rec_off[REC_MAX];     /* data - base；不在本镜像则 0xFFFFFFFF */
static uint32_t      rec_len[REC_MAX];
static unsigned      rec_n = 0;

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

static uintptr_t mm_base(void)
{
    if (!g_mm_base) g_mm_base = mm_base_nocache();
    return g_mm_base;
}

static unsigned char *my_CC_SHA256(const void *data, uint32_t len, unsigned char *md)
{
    unsigned long n = ++g_calls;
    uintptr_t b = g_mm_base;
    uintptr_t off = (b && (uintptr_t)data >= b && (uintptr_t)data < b + MM_IMG_END)
                        ? ((uintptr_t)data - b) : 0xFFFFFFFFu;
    if (n <= REC_MAX && rec_n < REC_MAX) { rec_off[rec_n] = off; rec_len[rec_n] = len; rec_n++; }
    g_last_data = (uintptr_t)data;
    g_last_len = len;

    if (data && md && len == MM_TEXT_LEN) {
        if (b && (uintptr_t)data == b + MM_TEXT_OFF) {
            g_hits++;
            memcpy(md, kOrigTextSHA256, 32);
            return md;
        }
        g_len_match_ptr_miss++;      /* 关键异常：自检哈希的目标不是预期地址 */
    }
    return g_real_sha256 ? g_real_sha256(data, len, md) : md;
}

/* 由 changmods_hook.m 调用：ctor 里先试一次，dstm_install() 里再兜一次。
 * 幂等：已成功就直接返回当前状态，不会重复打槽。 */
int cm_install_sha_hook(void)
{
    if (g_status == ST_OK) return g_status;

    uintptr_t b = mm_base_nocache();
    g_mm_base = b;
    if (!b) { g_status = ST_NO_IMAGE; return g_status; }

    /* 先触发 libmodmgr 的 lazy bind，让 dyld 把槽填成真 CC_SHA256 地址 */
    unsigned char tmp[32];
    cc_sha256_fn stub = (cc_sha256_fn)(b + MM_SHA_STUB);
    stub("x", 1, tmp);

    void **slot = (void **)(b + MM_SHA_SLOT);
    cc_sha256_fn real = (cc_sha256_fn)*slot;
    g_slot_before = (uintptr_t)real;
    if (!real || real == stub || (uintptr_t)real == b + MM_SHA_STUB) {
        g_status = ST_SLOT_UNRES;
        return g_status;                        /* 未被 dyld 解析，放弃（下次重试） */
    }
    g_real_sha256 = real;
    *slot = (void *)&my_CC_SHA256;              /* 只改 libmodmgr 这一个数据槽 */
    if (*slot != (void *)&my_CC_SHA256) { g_status = ST_READBACK; return g_status; }
    g_status = ST_OK;
    return g_status;
}

int cm_sha_status(void) { return g_status; }

/* 一行诊断快照，供 modmgr.log 打印 */
const char *cm_sha_diag(void)
{
    static char buf[704];
    uintptr_t b = g_mm_base;
    unsigned long long vz = 0, a1 = 0, a2 = 0;
    if (b) {
        vz = *(unsigned long long *)(b + MM_BSS_VZIP);
        a1 = *(unsigned long long *)(b + MM_BSS_AUX1);
        a2 = *(unsigned long long *)(b + MM_BSS_AUX2);
    }
    const char *st = g_status == ST_OK ? "OK" :
                     g_status == ST_NO_IMAGE ? "NO-IMAGE" :
                     g_status == ST_SLOT_UNRES ? "SLOT-UNRESOLVED" :
                     g_status == ST_READBACK ? "READBACK-MISMATCH" : "NOT-TRIED";
    int k = snprintf(buf, sizeof buf,
        "sha st=%s base=%llx slot=%llx->%llx calls=%lu hits=%lu oddptr=%lu vz=%llu aux=%llx/%llx",
        st, (unsigned long long)b, (unsigned long long)g_slot_before,
        (unsigned long long)(uintptr_t)&my_CC_SHA256,
        g_calls, g_hits, g_len_match_ptr_miss, vz, a1, a2);
    if (k > 0 && (size_t)k < sizeof buf) {
        k += snprintf(buf + k, sizeof buf - k, " rec=");
        for (unsigned i = 0; i < rec_n && k < (int)sizeof buf - 24; i++)
            k += snprintf(buf + k, sizeof buf - k, "%lx:%u,", (unsigned long)rec_off[i], rec_len[i]);
    }
    return buf;
}
