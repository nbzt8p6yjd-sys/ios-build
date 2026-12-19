/* ChangMods.dylib —— 只 patch libmodmgr 自己的 _CC_SHA256 lazy-bind 槽。
 *
 * 2026-12-19 演进：
 *  v15 用全局 __interpose(CC_SHA256) 让 0xeb0b0 自检看到原版 __text 哈希，
 *  门禁确实过了（start game profile=0），但引擎在 "Creating window" 后黑屏 ——
 *  全局 interpose 影响了 SDL/OpenGL/其它框架早期的 CC_SHA256 调用
 *  （透传靠 dlopen+dlsym 拿真实现，不可靠）。
 *  v16 改为 **只改 libmodmgr 镜像内的一个 __DATA 数据槽**，其它镜像零影响。
 *
 * 原理：
 *  libmodmgr 的 0xeb0b0 对自身 __TEXT,__text 整节算 CC_SHA256，结果进
 *  0xeabe0 的 128B 表 -> 0xea99c 派生 32B key -> 0xea5ec 用 HMAC 从 IPA 内
 *  31 个 16-hex 加密分片里选片 -> 0xe9498 验签解密 -> funopen 虚拟 scripts.zip。
 *  为过 0x39024 四条 hardened-gate 分支，磁盘必须把 0x39140 起 4 条指令 NOP，
 *  这会让 __text 的 SHA256 从 e16e968b… 变成 8807426f…，分片路径全错。
 *  这里让 0xeb0b0 那一次调用拿到原版哈希，其余调用走保存下来的真函数地址。
 */
#include <string.h>
#include <stdint.h>
#include <mach-o/dyld.h>
#include <CommonCrypto/CommonDigest.h>

#define MM_TEXT_OFF   0x4000UL
#define MM_TEXT_LEN   9359820UL        /* __TEXT,__text section size */
#define MM_SHA_SLOT   0xB44550UL       /* __DATA,__la_symbol_ptr 里 _CC_SHA256 的槽(vm) */
#define MM_SHA_STUB   0x8F19C4UL       /* __stubs 里 _CC_SHA256 的桩(vm) */

/* 底包原版 libmodmgr.dylib 的 __TEXT,__text SHA256 */
static const unsigned char kOrigTextSHA256[32] = {
    0xe1,0x6e,0x96,0x8b,0xfd,0x19,0x96,0xf5,
    0x73,0x5d,0x6e,0x9b,0xab,0x92,0x6c,0x64,
    0x23,0xa7,0xff,0x96,0x97,0x8e,0xfb,0x5e,
    0x78,0x77,0xbb,0xa9,0xb0,0xd4,0x3d,0x59
};

typedef unsigned char *(*cc_sha256_fn)(const void *, uint32_t, unsigned char *);
static cc_sha256_fn g_real_sha256 = 0;

static uintptr_t mm_base(void)
{
    uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; i++) {
        const char *nm = _dyld_get_image_name(i);
        if (nm && strstr(nm, "libmodmgr.dylib"))
            return (uintptr_t)_dyld_get_image_header(i);
    }
    return 0;
}

static unsigned char *my_CC_SHA256(const void *data, uint32_t len, unsigned char *md)
{
    if (data && md && len == MM_TEXT_LEN) {
        uintptr_t b = mm_base();
        if (b && (uintptr_t)data == b + MM_TEXT_OFF) {
            memcpy(md, kOrigTextSHA256, 32);
            return md;
        }
    }
    return g_real_sha256 ? g_real_sha256(data, len, md) : md;
}

/* 由 changmods_hook.m 的 dstm_install() 调用：那时 libmodmgr 已加载完毕 */
void cm_install_sha_hook(void)
{
    uintptr_t b = mm_base();
    if (!b) return;
    /* 先触发 libmodmgr 的 lazy bind，让 dyld 把槽填成真 CC_SHA256 地址 */
    unsigned char tmp[32];
    cc_sha256_fn stub = (cc_sha256_fn)(b + MM_SHA_STUB);
    stub("x", 1, tmp);
    void **slot = (void **)(b + MM_SHA_SLOT);
    cc_sha256_fn real = (cc_sha256_fn)*slot;
    if (!real || real == (cc_sha256_fn)stub) return;   /* 未被 dyld 解析，放弃 */
    g_real_sha256 = real;
    *slot = (void *)&my_CC_SHA256;                      /* 只改 libmodmgr 这一个数据槽 */
}
