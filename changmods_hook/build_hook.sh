#!/bin/bash
# 把登录验证 hook 编进 ChangMods.dylib（替代原包同名文件，不新增 dylib）
# 在 macOS runner 上跑（有 iphoneos SDK）。由 GitHub Actions 调用。
set -e
cd "$(dirname "$0")"

SDK=$(xcrun --sdk iphoneos --show-sdk-path)
echo "SDK=$SDK"
COMMON="-arch arm64 -target arm64-apple-ios12.0 -isysroot $SDK -Os -g0"

# 1) changmods.c
#    v13~v27：CM_NO_INTERPOSE 把 9 条全砍（避开与 libmodmgr 的 open/fopen/stat/
#      lstat/access 抢注册，那会屏蔽虚拟 scripts.zip）。
#    v28：改成 CM_DIR_HOOKS=1 —— 只注册 opendir/readdir/closedir/rewinddir 4 条。
#    v29 真机判决：引擎不靠 opendir 枚举模组（它读 libmodmgr 写的 .extmods_list），
#      v28 日志已出现 “3 个模组在 ../mods/ 下找不到 modinfo.lua” —— 名字通了，
#      卡在 open/fopen 读 modinfo.lua。所以 9 条全注册（CM_CHAIN_HOOKS=1），
#      但未命中 ../mods 的一律转发给 libmodmgr 实体地址，不跳它的虚拟 scripts.zip。
#      CM_FIX_ROOT_LEN=1 修复二进制里 g_root_len=0（0x4c60 str xzr）导致
#      redirect2 整段失效的缺陷。不要 -fobjc-arc
clang $COMMON -DCM_CHAIN_HOOKS=1 -DCM_FIX_ROOT_LEN=1 -c changmods.c -o changmods.o

# 2) hook（ObjC runtime）—— 需要 -fobjc-arc
clang $COMMON -fobjc-arc -c changmods_hook.m -o changmods_hook.o

# 2b) CC_SHA256 interpose（让 0xeb0b0 自检看到原版 __text 哈希）
clang $COMMON -c changmods_sha.c -o changmods_sha.o

# 3) 链接成一个 dylib
#    不加 libmodmgr 静态依赖：hook 用 objc_getClass 运行时找类，
#    主程序本身 LC_LOAD_DYLIB 了 libmodmgr，它必然先加载、类已注册。
clang -arch arm64 -target arm64-apple-ios12.0 -isysroot "$SDK" \
  -dynamiclib \
  -framework Foundation \
  -lz \
  -install_name '@executable_path/Frameworks/ChangMods.dylib' \
  -undefined dynamic_lookup \
  changmods.o changmods_hook.o changmods_sha.o \
  -o ChangMods.dylib

echo "=== built ==="
file ChangMods.dylib
lipo -info ChangMods.dylib
otool -L ChangMods.dylib

# 4) 核对依赖
echo "libs:"; otool -L ChangMods.dylib | grep -E 'libSystem|libmodmgr|Foundation' || true

# 5) ad-hoc 签名（避免 dyld 拒绝；用户重签整包时会覆盖）
codesign --force --sign - ChangMods.dylib || echo "codesign skipped"
echo "=== final ==="
ls -lh ChangMods.dylib
