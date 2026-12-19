/* ChangMods.dylib —— 只 interpose CC_SHA256 一条，不与 libmodmgr 的 5 条
 * (open/fopen/stat/lstat/access) 冲突。
 *
 * 背景（2026-12-19 定论）：
 *   libmodmgr 的 0xeb0b0 会对自身镜像 __TEXT,__text 整个节算 CC_SHA256，
 *   结果进 0xeabe0 的 128B 表 -> 0xea99c 派生 32B key -> 0xea5ec 用 HMAC
 *   从 IPA 内 31 个 16-hex 加密分片里选片 -> 0xe9498 验签解密 ->
 *   funopen 虚拟 databundles/scripts.zip。
 *   为了过 0x39024 的四条 hardened-gate 分支，磁盘上必须把 0x39140 起
 *   4 条指令改成 NOP；这会让 __text 的 SHA256 变成 8807426f…，分片路径全错，
 *   引擎 "Mounting ... scripts.zip skipped." -> main.lua 加载失败 -> 卡住。
 *
 * 解法：只针对 0xeb0b0 那一次调用（data == libmodmgr base + 0x4000、
 * len == 9359820）返回原版 __text 的 SHA256 e16e968b…3d59；
 * 其余所有 CC_SHA256 调用一律透传到 libSystem 真实现。
 * 这样磁盘 NOP 与正确的分片 key 可以同时成立，且不动 libmodmgr 任何字节。
 */
#include <dlfcn.h>
#include <string.h>
#include <stdint.h>
#include <mach-o/dyld.h>
#include <CommonCrypto/CommonDigest.h>

#define MM_TEXT_OFF   0x4000UL
#define MM_TEXT_LEN   9359820UL        /* __TEXT,__text section size */

/* 底包原版 libmodmgr.dylib 的 __TEXT,__text SHA256
 * (sha256(file[0x4000:0x4000+9359820])) */
static const unsigned char kOrigTextSHA256[32] = {
    0xe1,0x6e,0x96,0x8b,0xfd,0x19,0x96,0xf5,
    0x73,0x5d,0x6e,0x9b,0xab,0x92,0x6c,0x64,
    0x23,0xa7,0xff,0x96,0x97,0x8e,0xfb,0x5e,
    0x78,0x77,0xbb,0xa9,0xb0,0xd4,0x3d,0x59
};

typedef unsigned char *(*cc_sha256_fn)(const void *, uint32_t, unsigned char *);

static cc_sha256_fn real_cc_sha256(void)
{
    static cc_sha256_fn fn = 0;
    if (!fn) {
        void *h = dlopen("/usr/lib/libSystem.B.dylib", RTLD_LAZY);
        if (h) fn = (cc_sha256_fn)dlsym(h, "CC_SHA256");
    }
    return fn;
}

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

unsigned char *my_CC_SHA256(const void *data, uint32_t len, unsigned char *md)
{
    if (data && md && len == MM_TEXT_LEN) {
        uintptr_t b = mm_base();
        if (b && (uintptr_t)data == b + MM_TEXT_OFF) {
            memcpy(md, kOrigTextSHA256, 32);
            return md;
        }
    }
    cc_sha256_fn fn = real_cc_sha256();
    return fn ? fn(data, len, md) : (unsigned char *)0;
}

struct cm_ip { const void *repl; const void *orig; };
__attribute__((used))
static const struct cm_ip __ip_CC_SHA256
    __attribute__((section("__DATA,__interpose"))) =
        { (const void *)(unsigned long)&my_CC_SHA256,
          (const void *)(unsigned long)&CC_SHA256 };
