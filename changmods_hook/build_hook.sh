#!/bin/bash
# 把登录验证 hook 编进 ChangMods.dylib（替代原包同名文件，不新增 dylib）
# 在 macOS runner 上跑（有 iphoneos SDK）。由 GitHub Actions 调用。
set -e
cd "$(dirname "$0")"

SDK=$(xcrun --sdk iphoneos --show-sdk-path)
echo "SDK=$SDK"
COMMON="-arch arm64 -target arm64-apple-ios12.0 -isysroot $SDK -Os -g0"

# 1) 原 changmods.c（纯 C interpose）—— 不要 -fobjc-arc
clang $COMMON -c changmods.c -o changmods.o

# 2) hook（ObjC runtime）—— 需要 -fobjc-arc
clang $COMMON -fobjc-arc -c changmods_hook.m -o changmods_hook.o

# 3) 链接成一个 dylib
#    用 -Wl,-needed-libraries 加 libmodmgr 依赖（保持原包加载顺序，确保 QKLoginVC 类已注册）
STUB=$(mktemp /tmp/libmodmgr.XXXXXX.tbd)
cat > "$STUB" <<'TBD'
--- !tapi-tbd
tbd-version: 4
targets: [ arm64-ios ]
install-name: '@executable_path/libmodmgr.dylib'
exports: []
TBD
clang -arch arm64 -target arm64-apple-ios12.0 -isysroot "$SDK" \
  -dynamiclib \
  -framework Foundation \
  -install_name '@executable_path/Frameworks/ChangMods.dylib' \
  -undefined dynamic_lookup \
  changmods.o changmods_hook.o "$STUB" \
  -o ChangMods.dylib
rm -f "$STUB"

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
