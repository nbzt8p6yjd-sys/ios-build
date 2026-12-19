#!/bin/bash
# 把登录验证 hook 编进 ChangMods.dylib（替代原包同名文件，不新增 dylib）
# 在 macOS runner 上跑（有 iphoneos SDK）。由 GitHub Actions 调用。
set -e
cd "$(dirname "$0")"

SDK=$(xcrun --sdk iphoneos --show-sdk-path)
echo "SDK=$SDK"
COMMON="-arch arm64 -target arm64-apple-ios12.0 -isysroot $SDK -Os -g0"

# 1) changmods.c（保留 constructor 建 mods 目录，但 CM_NO_INTERPOSE 去掉 9 条
#    __interpose，避免与 libmodmgr 的虚拟 scripts.zip 钩子抢注册）—— 不要 -fobjc-arc
clang $COMMON -DCM_NO_INTERPOSE -c changmods.c -o changmods.o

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
