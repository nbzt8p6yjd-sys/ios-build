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
#    v29：9 条全注册（CM_CHAIN_HOOKS=1）+ 未命中转发给 libmodgr 实体。
#      **真机闪退，已撤销**。原因：libmodmgr 的 mm_fopen/mm_open 在未命中自身
#      mm_redirect 时会兜底调 fopen()/open()，那个调用经 dyld interpose 又被
#      我们的 my_fopen 拦下 → 互相回调无限递归 → 启动即崩。
#    v30：回到 v28 已真机验证的配置（只注册目录 4 条，不碰 open/fopen/stat/
#      lstat/access），那个版本能正常进游戏且引擎已能列出 3 个模组名。
# 1) changmods.c
#    v31：回到 CM_NO_INTERPOSE（v21–v26 真机验证过的配置：能进游戏、能下载、不闪退）。
#      本版只加一个变量：调 libmodmgr 自己的原生登记函数 sub_e65d0(0xE65D0) 把模组根
#      交给原生（详见 changmods_hook.m 的 dstm_register_mod_root 注释）。
#      依据：v28 的 4 条目录 hook 一行 [cm] redirect 都没命中（引擎拿名字走的是
#      manifest.dat，不走我们的 opendir），属于无效噪声；v29 接管 open/fopen 直接递归闪退。
# v33：回到零 interpose 基线（= v30/v28 真机验证过：能进游戏、不闪退）。
# v29/v32 接管 open/fopen 造成递归闪退，v33 改为投递 .dat 给原生 import，
# 不再需要任何 libc 钩子。
#
# v37：修 dstm_dat_unpack 只读 32 字节头（v36 读 48 → CBC 链断 → 解密不通过）。
# v38d、v39：诊断 + 识别补齐 —— 编译配置与 v37 完全一致（仍只注册目录 4 条，不碰
#   open/fopen/stat/lstat/access，避开 v29/v32 递归闪退）。
#   v38d 加了两段只读诊断：把内存虚拟 databundles/scripts.zip 流拷到
#   Documents/DoNotStarveTogether/dstm_scripts_dump.zip，以及对 modinfo.lua 的
#   多种路径形态做 access/stat/fopen/realpath 实测。
#   v39 再加：把服务端 /api/game_manifest.json（原生 7 字段清单明文）落盘到
#   Library/modmgr/manifest_cache.json，并给 .modmgr/library.json 补上清单的
#   12 位 uid 键 —— 补原版“识别每日清单”那一步的输入。不改任何既有行为。
# v40：lib_download 下载完不再自己解包 —— .dat 落回 .modmgr/qk_dl/<stem>.dat，
#   直接调原生 doImport（libmodmgr+0x62820，参数 (path, 0, 1)），让原生自己跑
#   import begin → 已导入 → mod_adapt import → ktex import 整条链（v37~v39 缺失的那一段）。
clang $COMMON -DCM_FIX_ROOT_LEN=1 -c changmods.c -o changmods.o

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
  -framework Security \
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
# v43：删掉 v38d 的两个只读诊断（19MB 虚拟 scripts.zip 转储 + 路径探针），
#   清掉用户设备上遗留的 dstm_scripts_dump.zip；修 manifest_cache 任务没 resume
#   导致 Library/modmgr/manifest_cache.json 从未写出；library.json 键集对齐原版
#   （中文名 / 12 位 uid / workshop-号，不再写 ws-… stem 那一把）。
# v44：auth_sync 全流程补 auth_progress 事件（UI 的「每日清单识别」进度弹窗，
#   UI 本来就有 auth_progress handler，我们一直没发）；成功后跑一遍
#   dstm_align_installed：把本地已装 workshop 目录与今日云端清单对上号，
#   library.json 写三键（中文名 / 12位uid / workshop-号）。
# v45：v44 的对齐只在 auth_sync 后跑（那时还没下载，对齐 0 个）→ 下载完成（lib_download
#   成功回调）与启动前（dstm_do_start）各再对齐一次（dstm_align_from_disk，读
#   mods/.dstm_cloud_manifest.json 的 120 条 items）。

# v55：设备号存钥匙串（Security.framework，卸载重装不变）→ mm:// 下发 ui.html 时把
#   window.__DSTM_DEV_ID__ 注入进 </head> 前，UI 登录的 device 优先用它（兜底才用 localStorage）。

# v57：修断网重启弹夸克登录 —— ① 云 UI 成功后落盘 .modmgr/ui_cache.html，断网时优先用缓存副本
#   下发（不再回退原版内嵌 UI）；② auth_sync 断网且本地今日清单有效 → 直接回 ok/pass_ok（离线放行）。

# v58：彻底杜绝夸克登录 —— /ui.html 的兜底顺序改为 云UI → ui_cache.html → dylib 内置离线页
#   （自动重连+重试+直接启动游戏），不再走 g_orig_scheme 的原版内嵌 UI。

# v62：① 云端地址 116.62.42.84 → 47.122.115.99（迁到新服务器正式上线，含内置离线页的自动重连探测）；
#   ② manifest_cache.json 的「6 小时」跳过改为「同一北京日期内」跳过（跨零点自动换新，不再拿到前一天的缓存）。
