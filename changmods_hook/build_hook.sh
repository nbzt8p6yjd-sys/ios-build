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
clang -arch arm64 -target arm64-apple-ios12.0 -isysroot "$SDK" \
  -dynamiclib \
  -framework Foundation \
  -install_name '@executable_path/Frameworks/ChangMods.dylib' \
  -undefined dynamic_lookup \
  changmods.o changmods_hook.o \
  -o ChangMods.dylib

echo "=== built ==="
file ChangMods.dylib
lipo -info ChangMods.dylib
otool -L ChangMods.dylib

# 4) 补一条对 libmodmgr 的加载依赖（保持原包加载顺序，确保 QKLoginVC 类已注册）
python3 -m pip install --quiet lief 2>/dev/null || true
python3 - <<'PY'
import lief, os
p='ChangMods.dylib'
b=lief.parse(p)
dep='@executable_path/libmodmgr.dylib'
if dep not in [l.name for l in b.libraries]:
    b.add_library(dep)
    tmp=p+'.tmp'; lief.write(b,tmp); os.replace(tmp,p)
    print('added',dep)
else:
    print('dep already present')
print('libs:',[l.name for l in lief.parse(p).libraries])
PY

# 5) ad-hoc 签名（避免 dyld 拒绝；用户重签整包时会覆盖）
codesign --force --sign - ChangMods.dylib || echo "codesign skipped"
echo "=== final ==="
ls -lh ChangMods.dylib
