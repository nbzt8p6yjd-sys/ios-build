/*
 * DSTM 云端化 hook —— 编进 ChangMods.dylib（不新增 dylib）
 *
 * 目标：把悬浮窗模组管理器里所有依赖夸克的路径切到自有云服务器：
 *   1) 界面 UI 在线化：mm://.../ui.html 从 http://<server>/ui.html 拉取（后台可编辑，改完重启即生效）
 *   2) 登录/验证：auth_sync -> 云 /api/game_check（不再弹夸克登录）
 *   3) 模组目录：lib_list -> 云 /api/game_mods
 *   4) 模组下载安装：lib_download -> 云 /api/game_download/<id>，本地解压到 mods 目录
 *   5) 更新/公告：check_updates -> 云 notice
 *   6) qk_* 夸克命令全部吞掉，不拉起夸克 App / 网页
 *
 * 只 swizzle libmodmgr 的 _SDLHostLayerViewController 两个方法：
 *   - handle:                         （JS -> native 命令分发）
 *   - webView:startURLSchemeTask:     （mm:// 资源响应，替换 ui.html）
 */
#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <WebKit/WebKit.h>
#import <Security/Security.h>
#import <zlib.h>
#import <CommonCrypto/CommonCrypto.h>
#import <CommonCrypto/CommonHMAC.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>
#import <sys/stat.h>
#import <unistd.h>
#import <dirent.h>
#import <errno.h>
#import <sys/mman.h>
#import <mach/mach.h>
#import <mach/vm_map.h>
#import <mach-o/dyld.h>
#import <libkern/OSCacheControl.h>

static NSString *const kBase = @"http://116.62.42.84";
static NSString *const kNick = @"云用户";

static IMP g_orig_handle = NULL;
static IMP g_orig_scheme = NULL;
static NSInteger g_catalog_count = 0;
static volatile int g_cancel_download = 0;
static NSObject *g_log_lock = nil;
static NSString *g_token = nil;
static NSArray *g_catalog_cache = nil;   /* /api/game_mods 目录，用于中文名->workshop id */

/* v17: CC_SHA256 槽补丁的自诊断（实现见 changmods_sha.c） */
extern int cm_install_sha_hook(void);
extern int cm_sha_status(void);
extern const char *cm_sha_diag(void);
extern const char *cm_sha_brief(void);
static int g_sha_logged_status = -999;

/* v20 收割模式：置 1 时本 hook 完全不接管任何 mm:// 命令也不接管 UI，
 * 让 libmodmgr 原生 夸克 auth_sync / issued daily_pass 流程自己跑完，把真 sk 装进
 * 0xB5E2A0；我们只保留 _CC_SHA256 数据槽补丁（磁盘 NOP 后必须纠正 __text 哈希）
 * 加一个定时快照，把 p32 / kmflg / vz / name 打出来。
 * 拿到真 sk 后，v21 把这里改回 0 并把真 sk 交给云端 / dstm_seed_v5_session。 */
#define DSTM_HARVEST 0
static void dstm_log(NSString *fmt, ...);   /* 前向声明，定义见下方 */

static NSString *dstm_mods_root(void);
static NSString *dstm_dir_name(NSString *n, NSString *mid, NSString *u, NSString *zp);
static int dstm_is_mod_dir(NSString *root, NSString *d);
static NSArray *dstm_local_mod_dirs(void);
static int dstm_is_disabled_dir(NSString *dir);
static void dstm_refresh_modsettings(void);
static void dstm_manifest_migrate(void);
static void dstm_path_diag(void);
static void dstm_write_marker(NSString *dir, NSString *idv, NSString *nm);
static NSDictionary *dstm_marker_of(NSString *leaf);
static NSString *dstm_marker_name(NSString *leaf);
static void dstm_link_mods_roots(void);
static void dstm_register_mod_root(const char *tag);
static int dstm_dat_magic_ok(NSString *path);
static NSString *dstm_stage_dir(void);
static void dstm_fetch_native_manifest(void);
static void dstm_fetch_manifest_cache(void);
static void dstm_library_add(NSString *dirName, NSString *name, NSString *mid, NSString *uid, NSString *stem);
static int dstm_align_installed(NSDictionary *mj);
static int dstm_align_from_disk(void);
static void dstm_native_doimport(NSArray *datPaths);
static void dstm_try_bundle_mods(const char *tag);

static void dstm_log_sha(const char *tag) {
    int st = cm_sha_status();
    dstm_log(@"[sha] %s st=%d %s", tag, st, cm_sha_diag());
    g_sha_logged_status = st;
}

/* ---------------- 日志：同步写进原生 modmgr.log ---------------- */
static void dstm_log(NSString *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    NSLog(@"[DSTM-HOOK] %@", s);

    static dispatch_once_t once;
    dispatch_once(&once, ^{
        g_log_lock = [[NSObject alloc] init];
    });
    @synchronized (g_log_lock) {
        NSDateFormatter *df = [[NSDateFormatter alloc] init];
        df.dateFormat = @"MM-dd HH:mm:ss";
        NSString *ts = [df stringFromDate:[NSDate date]];
        NSString *dir = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/DoNotStarveTogether"];
        [[NSFileManager defaultManager] createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
        NSString *path = [dir stringByAppendingPathComponent:@"modmgr.log"];
        FILE *f = fopen(path.fileSystemRepresentation, "a");
        if (f) {
            fprintf(f, "%s [DSTM-HOOK] %s\n", ts.UTF8String, s.UTF8String);
            fclose(f);
        }
    }
}

/* ---------------- 向悬浮窗 UI 推送进度事件（恢复原生下载进度弹窗） ---------------- */
static void dstm_js_event(id self, NSString *name, NSDictionary *payload) {
    if (!self || !name.length) return;
    NSData *jd = [NSJSONSerialization dataWithJSONObject:(payload ?: @{}) options:0 error:nil];
    NSString *arg = jd ? [[NSString alloc] initWithData:jd encoding:NSUTF8StringEncoding] : @"{}";
    NSString *js = [NSString stringWithFormat:@"(function(){if(window.MM&&MM._ev){MM._ev('%@',%@);}})();", name, arg];
    dispatch_async(dispatch_get_main_queue(), ^{
        @try {
            id wv = ((id (*)(id, SEL))objc_msgSend)(self, sel_registerName("web"));
            SEL ev = sel_registerName("evaluateJavaScript:completionHandler:");
            if ([wv respondsToSelector:ev]) {
                void (^cb)(id, NSError *) = ^(id r, NSError *e) { (void)r; (void)e; };
                ((void (*)(id, SEL, NSString *, void (^)(id, NSError *)))objc_msgSend)(wv, ev, js, cb);
            }
        } @catch (NSException *e) {
            dstm_log(@"js event %@ exception: %@", name, e);
        }
    });
}

/* ---------------- 基础工具 ---------------- */
static void dstm_get(NSString *urlStr, void (^done)(NSInteger status, NSData *data, NSError *err)) {
    NSURL *u = [NSURL URLWithString:urlStr];
    if (!u) {
        NSError *e = [NSError errorWithDomain:@"dstm" code:1 userInfo:@{NSLocalizedDescriptionKey: @"bad url"}];
        dispatch_async(dispatch_get_main_queue(), ^{ done(0, nil, e); });
        return;
    }
    NSURLRequest *req = [NSURLRequest requestWithURL:u
                                         cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                                     timeoutInterval:12.0];
    NSURLSessionDataTask *t = [[NSURLSession sharedSession]
        dataTaskWithRequest:req
          completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
            NSInteger status = 200;
            if ([resp isKindOfClass:[NSHTTPURLResponse class]]) status = [(NSHTTPURLResponse *)resp statusCode];
            else if (err) status = 0;
            dispatch_async(dispatch_get_main_queue(), ^{ done(status, data, err); });
          }];
    [t resume];
}

static NSString *dstm_tok_query(void) {
    NSString *t = g_token ?: @"";
    NSString *enc = [t stringByAddingPercentEncodingWithAllowedCharacters:[NSCharacterSet URLQueryAllowedCharacterSet]] ?: @"";
    return [@"?token=" stringByAppendingString:enc];
}

static void dstm_reply(id self, id cb, NSDictionary *obj) {
    if (!cb || cb == [NSNull null]) return;
    SEL sel = sel_registerName("reply:obj:");
    if ([self respondsToSelector:sel]) {
        ((void (*)(id, SEL, id, id))objc_msgSend)(self, sel, cb, obj ?: @{});
    }
}

static NSDictionary *dstm_json(NSData *data) {
    if (!data.length) return nil;
    id j = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
    return [j isKindOfClass:[NSDictionary class]] ? j : nil;
}

/* -------------- 每日清单（云端下发 → mods/.dstm_cloud_manifest.json） -------------- */
static NSString *g_manifest_body = nil;   /* v24：今日清单 JSON 全文 */
static NSString *g_manifest_day = nil;
static NSInteger g_manifest_version = 0;

static NSString *dstm_mods_dir(void) {
    return [[NSHomeDirectory() stringByAppendingPathComponent:@"Documents/DoNotStarveTogether"]
            stringByAppendingPathComponent:@"mods"];
}
static NSString *dstm_manifest_path(void) {
    /* v24: renamed. mods/manifest.dat belongs to the ORIGINAL DSTM manifest
     * (DSTMMF01 encrypted binary: [16B B1][16B IV][AES-CBC ct][32B HMAC]);
     * v13+ wrote plain JSON there, clobbering a native file. */
    return [dstm_mods_dir() stringByAppendingPathComponent:@".dstm_cloud_manifest.json"];
}
static NSString *dstm_day_cn(void) {
    NSDateFormatter *df = [[NSDateFormatter alloc] init];
    df.dateFormat = @"yyyy-MM-dd";
    df.timeZone = [NSTimeZone timeZoneForSecondsFromGMT:8 * 3600];
    return [df stringFromDate:[NSDate date]];
}

/* 拉取今日清单全文并与 game_sync 下发的日期/签名比对，成功后写入云端专用清单文件 */
static void dstm_fetch_manifest(NSString *expectDay, NSString *expectSig,
                                void (^done)(BOOL ok, NSDictionary *manifest, NSString *err)) {
    NSString *url = [[kBase stringByAppendingString:@"/api/game_manifest"] stringByAppendingString:dstm_tok_query()];
    dstm_get(url, ^(NSInteger status, NSData *data, NSError *err) {
        if (err || status != 200 || !data.length) {
            NSString *em = err ? [NSString stringWithFormat:@"云端清单拉取失败：%@", err.localizedDescription ?: @"timeout"]
                               : [NSString stringWithFormat:@"云端清单拉取失败(%ld)", (long)status];
            done(NO, nil, em);
            return;
        }
        NSDictionary *j = dstm_json(data);
        if (!j || ![j[@"ok"] boolValue]) {
            done(NO, nil, @"云端清单响应异常");
            return;
        }
        NSString *day = [j[@"day"] isKindOfClass:[NSString class]] ? j[@"day"] : @"";
        NSString *sig = [j[@"sig"] isKindOfClass:[NSString class]] ? j[@"sig"] : @"";
        NSArray *items = [j[@"items"] isKindOfClass:[NSArray class]] ? j[@"items"] : nil;
        if (!day.length || sig.length < 16 || !items) {
            done(NO, nil, @"云端清单字段不完整");
            return;
        }
        if (expectDay.length && ![day isEqualToString:expectDay]) {
            dstm_log(@"manifest day mismatch: expect=%@ got=%@", expectDay, day);
            done(NO, nil, @"云端清单日期校验不一致，请重试同步");
            return;
        }
        if (expectSig.length && ![sig isEqualToString:expectSig]) {
            dstm_log(@"manifest sig mismatch: expect=%@ got=%@", expectSig, sig);
            done(NO, nil, @"云端清单签名校验失败，请重试同步");
            return;
        }
        NSString *path = dstm_manifest_path();
        [[NSFileManager defaultManager] createDirectoryAtPath:[path stringByDeletingLastPathComponent]
                                  withIntermediateDirectories:YES attributes:nil error:nil];
        NSError *we = nil;
        if (![data writeToFile:path options:NSDataWritingAtomic error:&we]) {
            dstm_log(@"manifest write failed: %@", we.localizedDescription);
            done(NO, nil, @"云端清单写入本地失败");
            return;
        }
        g_manifest_body = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
        g_manifest_day = day;
        g_manifest_version = [j[@"version"] isKindOfClass:[NSNumber class]] ? [j[@"version"] integerValue] : 0;
        dstm_log(@"manifest saved: %lu bytes day=%@ v=%ld items=%lu sig=%@ -> mods/.dstm_cloud_manifest.json",
                 (unsigned long)data.length, day, (long)g_manifest_version,
                 (unsigned long)items.count, sig);
        dstm_fetch_native_manifest();
        dstm_fetch_manifest_cache();
        done(YES, j, nil);
    });
}

/* 启动门禁：本地必须有服务器今日下发且带签名的清单 */
static BOOL dstm_manifest_valid_today(NSString **outErr) {
    NSData *data = [NSData dataWithContentsOfFile:dstm_manifest_path()];
    NSDictionary *j = dstm_json(data);
    if (!j) {
        if (outErr) *outErr = @"请先点击「同步」获取今日云端 MOD 清单，完成同步后再启动游戏";
        return NO;
    }
    NSString *day = [j[@"day"] isKindOfClass:[NSString class]] ? j[@"day"] : @"";
    NSString *sig = [j[@"sig"] isKindOfClass:[NSString class]] ? j[@"sig"] : @"";
    NSArray *items = [j[@"items"] isKindOfClass:[NSArray class]] ? j[@"items"] : nil;
    NSString *today = dstm_day_cn();
    if (!day.length || ![day isEqualToString:today] || sig.length < 16 || !items) {
        dstm_log(@"manifest gate stale: local_day=%@ sig_len=%lu items=%lu today=%@",
                 day, (unsigned long)sig.length, (unsigned long)items.count, today);
        if (outErr) *outErr = [NSString stringWithFormat:@"今日(%@)云端 MOD 清单尚未同步（本地清单：%@），请先点「同步」后再启动游戏",
                               today, day.length ? day : @"无"];
        return NO;
    }
    g_manifest_day = day;
    g_manifest_version = [j[@"version"] isKindOfClass:[NSNumber class]] ? [j[@"version"] integerValue] : 0;
    return YES;
}

/* ---------------- ZIP 解压（仅 mod 包常用的 store/deflate） ---------------- */
static uint32_t z_rd32(const unsigned char *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint16_t z_rd16(const unsigned char *p) {
    return (uint16_t)(p[0] | (p[1] << 8));
}
static void z_mkdirs(const char *path) {
    char tmp[4096];
    snprintf(tmp, sizeof(tmp), "%s", path);
    size_t n = strlen(tmp);
    for (size_t i = 1; i < n; i++) {
        if (tmp[i] == '/') {
            tmp[i] = 0;
            mkdir(tmp, 0755);
            tmp[i] = '/';
        }
    }
    mkdir(tmp, 0755);
}

/* 返回解出的文件数；<0 表示失败 */
static int dstm_zip_extract(const char *zipPath, const char *destDir) {
    FILE *f = fopen(zipPath, "rb");
    if (!f) return -1;
    fseek(f, 0, SEEK_END);
    long fsz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (fsz < 22) { fclose(f); return -2; }

    long taillen = fsz > 70000 ? 70000 : fsz;
    unsigned char *tail = (unsigned char *)malloc((size_t)taillen);
    fseek(f, fsz - taillen, SEEK_SET);
    if (fread(tail, 1, (size_t)taillen, f) != (size_t)taillen) { free(tail); fclose(f); return -2; }
    long eo = -1;
    for (long i = taillen - 22; i >= 0; i--) {
        if (tail[i] == 0x50 && tail[i + 1] == 0x4b && tail[i + 2] == 0x05 && tail[i + 3] == 0x06) { eo = i; break; }
    }
    if (eo < 0) { free(tail); fclose(f); return -3; }
    uint32_t cdSize = z_rd32(tail + eo + 12);
    uint32_t cdOff = z_rd32(tail + eo + 16);
    free(tail);
    if (cdOff == 0xffffffffu || cdSize == 0xffffffffu || cdSize > 64u * 1024u * 1024u) { fclose(f); return -4; }

    unsigned char *cd = (unsigned char *)malloc(cdSize ? cdSize : 1);
    if (!cd) { fclose(f); return -4; }
    fseek(f, (long)cdOff, SEEK_SET);
    if (fread(cd, 1, cdSize, f) != cdSize) { free(cd); fclose(f); return -4; }

    unsigned pos = 0;
    int count = 0;
    while (pos + 46 <= cdSize && z_rd32(cd + pos) == 0x02014b50u) {
        uint16_t flag = z_rd16(cd + pos + 8);
        uint16_t method = z_rd16(cd + pos + 10);
        uint32_t csize = z_rd32(cd + pos + 20);
        uint32_t usize = z_rd32(cd + pos + 24);
        uint16_t nlen = z_rd16(cd + pos + 28);
        uint16_t elen = z_rd16(cd + pos + 30);
        uint16_t clen = z_rd16(cd + pos + 32);
        uint32_t loff = z_rd32(cd + pos + 42);
        const unsigned char *name = cd + pos + 46;
        unsigned nextpos = pos + 46u + nlen + elen + clen;
        if (nextpos > cdSize) break;

        if (flag & 0x1) { pos = nextpos; continue; }        /* 加密条目跳过 */
        if (nlen == 0 || nlen > 1200) { pos = nextpos; continue; }

        char rel[1300];
        size_t rl = 0;
        int bad = 0;
        for (uint16_t i = 0; i < nlen; i++) {
            unsigned char c = name[i];
            if (c == '\\') c = '/';
            if (c == 0) { bad = 1; break; }
            if (c == '.' && i + 1 < nlen && name[i + 1] == '.' &&
                (i + 2 == nlen || name[i + 2] == '/' || name[i + 2] == '\\')) { bad = 1; break; }
            if (i == 0 && c == '/') { bad = 1; break; }
            rel[rl++] = (char)c;
        }
        rel[rl] = 0;
        if (bad || rl == 0) { pos = nextpos; continue; }
        if (strncmp(rel, "__MACOSX", 8) == 0 || strstr(rel, "/__MACOSX/") ||
            strstr(rel, ".DS_Store") || strcmp(rel, "Thumbs.db") == 0) { pos = nextpos; continue; }

        size_t len = rl;
        if (rel[len - 1] == '/') {
            char full[4096];
            snprintf(full, sizeof(full), "%s/%s", destDir, rel);
            z_mkdirs(full);
            pos = nextpos;
            continue;
        }

        unsigned char lh[30];
        fseek(f, (long)loff, SEEK_SET);
        if (fread(lh, 1, 30, f) != 30 || z_rd32(lh) != 0x04034b50u) { pos = nextpos; continue; }
        uint16_t lnl = z_rd16(lh + 26), lel = z_rd16(lh + 28);
        long dataOff = (long)loff + 30 + lnl + lel;

        char full[4096];
        snprintf(full, sizeof(full), "%s/%s", destDir, rel);
        char dir[4096];
        snprintf(dir, sizeof(dir), "%s", full);
        char *sl = strrchr(dir, '/');
        if (sl) { *sl = 0; z_mkdirs(dir); }

        if (csize > 200u * 1024u * 1024u || usize > 400u * 1024u * 1024u) { pos = nextpos; continue; }
        fseek(f, dataOff, SEEK_SET);
        unsigned char *in = (unsigned char *)malloc(csize ? csize : 1);
        if (!in) { pos = nextpos; continue; }
        if (fread(in, 1, csize, f) != csize) { free(in); pos = nextpos; continue; }

        int ok = 0;
        if (method == 0) {
            FILE *o = fopen(full, "wb");
            if (o) { if (fwrite(in, 1, csize, o) == csize) ok = 1; fclose(o); }
            if (!ok) remove(full);
        } else if (method == 8) {
            FILE *o = fopen(full, "wb");
            if (o) {
                z_stream zs;
                memset(&zs, 0, sizeof(zs));
                if (inflateInit2(&zs, -MAX_WBITS) == Z_OK) {
                    zs.next_in = in;
                    zs.avail_in = csize;
                    unsigned char outbuf[65536];
                    int zr;
                    do {
                        zs.next_out = outbuf;
                        zs.avail_out = sizeof(outbuf);
                        zr = inflate(&zs, Z_NO_FLUSH);
                        size_t have = sizeof(outbuf) - zs.avail_out;
                        if (have) fwrite(outbuf, 1, have, o);
                    } while (zr == Z_OK);
                    inflateEnd(&zs);
                    if (zr == Z_STREAM_END) ok = 1;
                }
                fclose(o);
                if (!ok) remove(full);
            }
        }
        free(in);
        if (ok) count++;
        pos = nextpos;
    }
    free(cd);
    fclose(f);
    return count;
}

/* ---------------- JS 命令处理 ---------------- */
/* v44：把「本地已装的 workshop 目录」与「今日云端清单」对上号 ——
 * 原版登录后会自动做这一步（启用并对齐），把中文名 / 12 位 uid / workshop-号
 * 三把键写进 .modmgr/library.json，后面管理器、游戏才能认这几个模组。 */
static int dstm_align_installed(NSDictionary *mj) {
    NSArray *items = [mj[@"items"] isKindOfClass:[NSArray class]] ? mj[@"items"] : nil;
    if (!items.count) return 0;
    NSArray *local = dstm_local_mod_dirs();
    int n = 0;
    for (id o in items) {
        if (![o isKindOfClass:[NSDictionary class]]) continue;
        NSDictionary *it = (NSDictionary *)o;
        NSString *mid = [it[@"mid"] isKindOfClass:[NSString class]] ? it[@"mid"] : @"";
        NSString *nm = [it[@"n"] isKindOfClass:[NSString class]] ? it[@"n"] : mid;
        NSString *uid = [it[@"u"] isKindOfClass:[NSString class]] ? it[@"u"] : @"";
        if (!mid.length) continue;
        BOOL here = [local containsObject:mid];
        if (!here) {
            if ([local containsObject:[mid stringByAppendingString:@".disabled"]] ||
                [local containsObject:[mid stringByAppendingString:@".off"]]) here = YES;
        }
        if (!here) continue;
        dstm_library_add(mid, nm, mid, uid, nil);
        n++;
    }
    return n;
}

/* v45：从已落盘的 mods/.dstm_cloud_manifest.json 读 items 再对齐一遍
 * （auth_sync 那会儿还没下载，所以 v44 的对齐是 0 个；下载完成 / 启动前必须再对齐一次）。 */
/* v46：把已装模组号写成扫描器名单 lua。
 * 离线证据（_probe_orig_scan.py）：扫描器读 ../mods/chang_mods.lua 与 ../mods/mods.lua
 * 的 return 表当候选名单，再对每个号 kleifileexists(modinfo.lua) 判存在。
 * fastfs root = Documents/mods，落盘实体文件即可被索引命中。 */
static void dstm_write_modlist_lua(void) {
    NSArray *local = dstm_local_mod_dirs();
    NSMutableString *arr = [NSMutableString string];
    for (NSString *d in local) {
        if (![d isKindOfClass:[NSString class]]) continue;
        if (![d hasPrefix:@"workshop-"]) continue;
        if (arr.length) [arr appendString:@","];
        [arr appendFormat:@"'%@'", d];
    }
    NSString *body = [NSString stringWithFormat:@"return {%@}\n", arr];
    NSString *root = dstm_mods_root();
    for (NSString *fn in @[@"chang_mods.lua", @"mods.lua"]) {
        NSString *p = [root stringByAppendingPathComponent:fn];
        [body writeToFile:p atomically:YES encoding:NSUTF8StringEncoding error:nil];
    }
    dstm_log(@"v46 名单 lua 已写入: %@", body);
}

static int dstm_align_from_disk(void) {
    dstm_write_modlist_lua();
    NSString *mp = [dstm_mods_root() stringByAppendingPathComponent:@".dstm_cloud_manifest.json"];
    NSData *d = [NSData dataWithContentsOfFile:mp];
    if (!d) { dstm_log(@"对齐: 找不到 .dstm_cloud_manifest.json"); return -1; }
    id j = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
    if (![j isKindOfClass:[NSDictionary class]]) return -1;
    return dstm_align_installed((NSDictionary *)j);
}

static void dstm_auth_sync(id self, id cb, NSDictionary *msg) {
    id tv = msg[@"token"];
    NSString *tok = [tv isKindOfClass:[NSString class]] ? tv : @"";
    g_token = tok.length ? tok : nil;
    dstm_log(@"cmd auth_sync -> %@/api/game_sync (token=%lu chars)", kBase, (unsigned long)tok.length);
    dstm_js_event(self, @"auth_progress", @{@"msg": @"正在连接云端配置节点…"});
    NSString *url = [[kBase stringByAppendingString:@"/api/game_sync"] stringByAppendingString:dstm_tok_query()];
    dstm_get(url, ^(NSInteger status, NSData *data, NSError *err) {
        NSDictionary *j = err ? nil : dstm_json(data);
        if (err) {
            dstm_log(@"auth_sync network error: %@", err.localizedDescription);
            /* v57：断网离线 —— 本地今日云端清单有效（今天已同步过）→ 直接按「已同步」回包，全天离线可启动。
             * 之前这里只回 ok:NO → 云 UI 弹「今日清单同步未完成」；现在按本地清单离线放行。 */
            NSString *oreason = nil;
            if (dstm_manifest_valid_today(&oreason)) {
                NSDictionary *mj = dstm_json([NSData dataWithContentsOfFile:dstm_manifest_path()]);
                NSString *oday = [mj[@"day"] isKindOfClass:[NSString class]] ? mj[@"day"] : (g_manifest_day ?: @"");
                NSString *ouid = [mj[@"uid"] isKindOfClass:[NSString class]] ? mj[@"uid"] : kNick;
                NSString *otk = [mj[@"ticket"] isKindOfClass:[NSString class]] ? mj[@"ticket"] : @"";
                NSInteger ocnt = [mj[@"catalog_count"] isKindOfClass:[NSNumber class]] ? [mj[@"catalog_count"] integerValue] : 0;
                NSInteger mitems = [mj[@"count"] isKindOfClass:[NSNumber class]] ? [mj[@"count"] integerValue] : 0;
                NSInteger mver = [mj[@"version"] isKindOfClass:[NSNumber class]] ? [mj[@"version"] integerValue] : 0;
                dstm_log(@"auth_sync OFFLINE OK: 本地今日清单有效 day=%@ v=%ld items=%ld -> 离线放行（不联网）", oday, (long)mver, (long)mitems);
                dstm_reply(self, cb, @{@"ok": @YES, @"logged": @YES, @"pass_ok": @YES, @"pass_date": oday,
                                       @"nick": ouid, @"ticket": otk, @"catalog_count": @(ocnt),
                                       @"manifest_day": oday, @"manifest_version": @(mver),
                                       @"manifest_count": @(mitems), @"offline": @YES});
                return;
            }
            dstm_log(@"auth_sync offline but local manifest invalid today: %@", oreason ?: @"?");
            dstm_reply(self, cb, @{@"ok": @NO, @"error": [NSString stringWithFormat:@"云服务器连接失败：%@", err.localizedDescription ?: @"timeout"]});
            return;
        }
        if (!(status == 200 && j && [j[@"ok"] boolValue])) {
            NSString *em = (j && [j[@"error"] isKindOfClass:[NSString class]]) ? j[@"error"] : nil;
            if (!em.length) em = (status == 401 || status == 403) ? @"请先登录云账号" : [NSString stringWithFormat:@"云服务器验证失败(%ld)", (long)status];
            dstm_log(@"auth_sync NEED LOGIN status=%ld err=%@", (long)status, em);
            dstm_reply(self, cb, @{@"ok": @NO, @"need_login": @YES, @"error": em});
            return;
        }
        dstm_js_event(self, @"auth_progress", @{@"msg": @"正在检查今日云端清单…"});
        NSDateFormatter *df = [[NSDateFormatter alloc] init];
        df.dateFormat = @"yyyy-MM-dd";
        NSString *day = [j[@"pass_date"] isKindOfClass:[NSString class]] ? j[@"pass_date"] : [df stringFromDate:[NSDate date]];
        NSString *user = [j[@"uid"] isKindOfClass:[NSString class]] ? j[@"uid"] : ([j[@"nick"] isKindOfClass:[NSString class]] ? j[@"nick"] : kNick);
        NSString *ticket = [j[@"ticket"] isKindOfClass:[NSString class]] ? j[@"ticket"] : @"";
        NSString *msig = [j[@"manifest_sig"] isKindOfClass:[NSString class]] ? j[@"manifest_sig"] : @"";
        NSInteger cnt = [j[@"catalog_count"] isKindOfClass:[NSNumber class]] ? [j[@"catalog_count"] integerValue] : g_catalog_count;
        NSInteger mver = [j[@"manifest_version"] isKindOfClass:[NSNumber class]] ? [j[@"manifest_version"] integerValue] : 0;
        dstm_log(@"auth_sync PASSED user=%@ pass_date=%@ ticket=%@ sync_count=%@ manifest=v%ld/%ld catalog=%ld",
                 user, day, ticket, j[@"sync_count"] ?: @0, (long)mver,
                 [j[@"manifest_count"] isKindOfClass:[NSNumber class]] ? (long)[j[@"manifest_count"] integerValue] : 0L, (long)cnt);
        /* 真实每日下发：必须把服务器今日清单完整拉回并落盘，才允许通过同步 */
        dstm_fetch_manifest(day, msig, ^(BOOL ok, NSDictionary *mj, NSString *merr) {
            if (!ok) {
                dstm_log(@"auth_sync manifest FAILED: %@", merr);
                dstm_reply(self, cb, @{@"ok": @NO, @"need_login": @NO, @"error": merr ?: @"今日云端清单下发失败"});
                return;
            }
            g_catalog_count = [mj[@"catalog_count"] isKindOfClass:[NSNumber class]] ? [mj[@"catalog_count"] integerValue] : cnt;
            NSUInteger nitems = [mj[@"items"] isKindOfClass:[NSArray class]] ? [mj[@"items"] count] : 0;
            dstm_js_event(self, @"auth_progress", @{@"msg": [NSString stringWithFormat:@"正在识别今日云端清单（%lu 条）…", (unsigned long)nitems]});
            int aligned = dstm_align_installed(mj);
            dstm_log(@"对齐本地已装模组与今日清单: %d 个（library.json 三键：中文名 / uid / workshop-号）", aligned);
            dstm_js_event(self, @"auth_progress", @{@"msg": @"正在刷新云端模组目录…"});
            NSMutableDictionary *om = [NSMutableDictionary dictionaryWithDictionary:@{
                @"ok": @YES, @"logged": @YES, @"pass_ok": @YES, @"pass_date": day,
                @"nick": user, @"ticket": ticket, @"catalog_count": @(g_catalog_count),
                @"manifest_day": mj[@"day"] ?: day, @"manifest_version": mj[@"version"] ?: @(mver),
                @"manifest_count": mj[@"count"] ?: @0}];
            if (j[@"ui_version"]) om[@"ui_version"] = j[@"ui_version"];
            dstm_reply(self, cb, om);
        });
    });
}

static void dstm_lib_list(id self, id cb) {
    dstm_log(@"cmd lib_list -> %@/api/game_mods", kBase);
    NSString *url = [[kBase stringByAppendingString:@"/api/game_mods"] stringByAppendingString:dstm_tok_query()];
    dstm_get(url, ^(NSInteger status, NSData *data, NSError *err) {
        NSDictionary *j = err ? nil : dstm_json(data);
        NSArray *mods = (status == 200 && j && [j[@"mods"] isKindOfClass:[NSArray class]]) ? j[@"mods"] : nil;
        if (!mods) {
            NSString *em = err ? err.localizedDescription : @"返回数据异常";
            if (status == 401 || status == 403) em = @"请先登录云账号";
            dstm_log(@"lib_list failed status=%ld: %@", (long)status, em);
            dstm_reply(self, cb, @{@"items": @[], @"logged": @(status != 401 && status != 403),
                                   @"nick": kNick, @"missing_remote": @YES, @"error": em});
            return;
        }
        NSMutableArray *items = [NSMutableArray array];
        NSArray *localDirs = dstm_local_mod_dirs();   /* v22：识别本地已装 */
        for (id mo in mods) {
            if (![mo isKindOfClass:[NSDictionary class]]) continue;
            NSDictionary *m = (NSDictionary *)mo;
            NSString *mid = [m[@"id"] isKindOfClass:[NSString class]] ? m[@"id"] : @"";
            NSString *nm = [m[@"name"] isKindOfClass:[NSString class]] ? m[@"name"] : mid;
            if (!mid.length) continue;
            NSString *dn = dstm_dir_name(nm, mid, mid, mid);
            BOOL inst = [localDirs containsObject:dn];
            if (inst) {   /* 标记存在且 id 不同 -> 那是另一个同工坊号模组占的目录 */
                NSDictionary *mk = dstm_marker_of(dn);
                NSString *mkId = [mk[@"id"] isKindOfClass:[NSString class]] ? mk[@"id"] : nil;
                if (mkId.length && ![mkId isEqualToString:mid]) inst = NO;
            }
            BOOL onDisk = inst && !dstm_is_disabled_dir(dn);
            [items addObject:@{
                @"n": nm, @"u": mid, @"mid": mid, @"p": @"", @"src": @"cloud",
                @"cat": [m[@"cat"] isKindOfClass:[NSString class]] ? m[@"cat"] : @"云端",
                @"ver": [m[@"ver"] isKindOfClass:[NSString class]] ? m[@"ver"] : @"",
                @"dver": [m[@"dver"] isKindOfClass:[NSString class]] ? m[@"dver"] : @"",
                @"desc": [m[@"desc"] isKindOfClass:[NSString class]] ? m[@"desc"] : @"",
                @"zp": mid,
                @"inst": @(inst),
                @"installed": @(inst),
                @"enabled": @(onDisk),
                @"dir_name": dn,
            }];
        }
        g_catalog_count = (NSInteger)items.count;
        g_catalog_cache = [mods copy];
        NSString *nick = [j[@"nick"] isKindOfClass:[NSString class]] ? j[@"nick"] : kNick;
        dstm_log(@"lib_list reply %lu items", (unsigned long)items.count);
        dstm_reply(self, cb, @{@"items": items, @"updated_at": @"", @"logged": @YES,
                               @"nick": nick, @"missing_remote": @NO});
    });
}

static void dstm_fix_single_root(NSString *dest) {
    NSFileManager *fm = [NSFileManager defaultManager];
    if ([fm fileExistsAtPath:[dest stringByAppendingPathComponent:@"modinfo.lua"]]) return;
    NSArray *sub = [fm contentsOfDirectoryAtPath:dest error:nil];
    NSMutableArray *real = [NSMutableArray array];
    for (NSString *s in sub) {
        if ([s hasPrefix:@"__MACOSX"] || [s hasPrefix:@"."]) continue;
        [real addObject:s];
    }
    if (real.count != 1) return;
    NSString *innerName = real[0];
    NSString *inner = [dest stringByAppendingPathComponent:innerName];
    BOOL isDir = NO;
    if (![fm fileExistsAtPath:inner isDirectory:&isDir] || !isDir) return;
    if (![fm fileExistsAtPath:[inner stringByAppendingPathComponent:@"modinfo.lua"]]) return;
    NSString *tmp = [dest stringByAppendingString:@".dstm_swap"];
    [fm removeItemAtPath:tmp error:nil];
    if ([fm moveItemAtPath:dest toPath:tmp error:nil]) {
        NSString *inner2 = [tmp stringByAppendingPathComponent:innerName];
        if ([fm moveItemAtPath:inner2 toPath:dest error:nil]) {
            [fm removeItemAtPath:tmp error:nil];
        } else {
            [fm moveItemAtPath:tmp toPath:dest error:nil];
        }
    }
}

/* ---------- v22 安装目录与流式下载辅助 ---------- */

/* 引擎侧证据（v21 vs 原版可用日志同一行）：
 *   [CHANG:source] 模组目录 ../mods/（外置）：1 个 / 模组: workshop-3710782781
 * 也就是游戏扫的是 mods/<workshop-工坊号>/modinfo.lua，而 v21 存成了中文目录名，
 * 所以“能下载的模组进游戏不显示”。这里统一按工坊号命名。 */
static NSString *dstm_mods_root(void) {
    return [[NSHomeDirectory() stringByAppendingPathComponent:@"Documents/DoNotStarveTogether"]
            stringByAppendingPathComponent:@"mods"];
}

/* 从任意标识里提工坊号，形如 workshop-3710782781；提不到返回 nil */
/* 一个模组目录 = 目录且内含 modinfo.lua（引擎的判据），
 * 避免把 manifest.dat / .json 之类的文件当成模组 */
static int dstm_is_mod_dir(NSString *root, NSString *d) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *full;
    BOOL isDir = NO;
    if (![d length] || [d hasPrefix:@"."]) return 0;
    if ([d hasSuffix:@".dat"] || [d hasSuffix:@".lua"] || [d hasSuffix:@".json"]) return 0;
    full = [root stringByAppendingPathComponent:d];
    if (![fm fileExistsAtPath:full isDirectory:&isDir] || !isDir) return 0;
    return [fm fileExistsAtPath:[full stringByAppendingPathComponent:@"modinfo.lua"]];
}

static NSString *dstm_ws_of(NSString *s) {
    if (![s isKindOfClass:[NSString class]] || !s.length) return nil;
    NSMutableString *run = nil;
    for (NSUInteger i = 0; i <= s.length; i++) {
        unichar c = (i < s.length) ? [s characterAtIndex:i] : (unichar)0;
        if (c >= '0' && c <= '9') {
            if (!run) run = [NSMutableString string];
            [run appendFormat:@"%C", c];
        } else {
            if (run && run.length >= 5) return [@"workshop-" stringByAppendingString:run];
            run = nil;
        }
    }
    return nil;
}

static NSString *dstm_sanitize(NSString *s) {
    NSCharacterSet *bad = [NSCharacterSet characterSetWithCharactersInString:@"/\\:*?\"<>|"];
    NSMutableString *o = [NSMutableString string];
    for (NSUInteger i = 0; i < s.length; i++) {
        unichar c = [s characterAtIndex:i];
        [o appendString:[bad characterIsMember:c] ? @"_" : [NSString stringWithFormat:@"%C", c]];
    }
    return o;
}

/* 优先级：工坊号 > 服务端真实文件名(zp) > mid > 中文名 */
static NSString *dstm_dir_name(NSString *n, NSString *mid, NSString *u, NSString *zp) {
    NSString *arr[4] = { mid, u, zp, n };
    for (int i = 0; i < 4; i++) {
        NSString *w = dstm_ws_of(arr[i]);
        if (w) return w;
    }
    NSString *arr2[3] = { zp, mid, n };
    for (int i = 0; i < 3; i++) {
        NSString *s = arr2[i];
        if ([s isKindOfClass:[NSString class]] && s.length)
            return dstm_sanitize([s hasSuffix:@".zip"] ? [s substringToIndex:s.length - 4] : s);
    }
    return @"cloudmod";
}

/* v51: 下载进度上下文 —— 原版下载弹窗有文件大小 + 实时读条；我们原来只有「下载第几个」的静态文案，
   且只按 idx/total 分段（单个 300MB 大模组全程不动、没有大小）。现在按 task 已收字节/总字节
   每 200ms 推一次 progress（UI 的 import_begin/progress → showProg/setProg 会画条 + 百分比）。 */
static id g_dl_owner = nil;
static NSString *g_dl_name = nil;
static double g_dl_base = 0.0, g_dl_span = 1.0;

static NSString *dstm_human_bytes(int64_t b) {
    if (b < 0) b = 0;
    if (b < 1024) return [NSString stringWithFormat:@"%lld B", b];
    if (b < 1024LL * 1024) return [NSString stringWithFormat:@"%.1f KB", b / 1024.0];
    if (b < 1024LL * 1024 * 1024) return [NSString stringWithFormat:@"%.1f MB", b / 1048576.0];
    return [NSString stringWithFormat:@"%.2f GB", b / 1073741824.0];
}

/* 阻塞式下载到文件（不走内存）。v21 用 dataWithContentsOfURL 把整个模组读进 RAM，
 * 云端 133MB 的「丰耘秘境」连续两次失败（一次 51s、一次 5min），而 46KB/1.2MB 秒成，
 * 典型内存/单请求体积问题。 */
static int dstm_dl_to_file(NSString *urlStr, NSString *dest, NSString **errstr) {
    NSURL *u = [NSURL URLWithString:urlStr];
    if (!u) { if (errstr) *errstr = @"URL 无效"; return 0; }
    NSURLRequest *req = [NSURLRequest requestWithURL:u
                                         cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                                     timeoutInterval:600.0];
    NSURLSessionConfiguration *cf = [NSURLSessionConfiguration ephemeralSessionConfiguration];
    cf.timeoutIntervalForRequest = 600.0;
    cf.timeoutIntervalForResource = 3600.0;
    NSURLSession *ses = [NSURLSession sessionWithConfiguration:cf];
    __block int ok = 0;
    __block NSString *berr = nil;
    __block NSInteger bstatus = 0;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    NSURLSessionDownloadTask *task = [ses downloadTaskWithRequest:req
        completionHandler:^(NSURL *location, NSURLResponse *resp, NSError *err) {
            NSInteger status = 200;
            if ([resp isKindOfClass:[NSHTTPURLResponse class]]) status = [(NSHTTPURLResponse *)resp statusCode];
            bstatus = status;
            if (!err && status == 200 && location) {
                NSFileManager *fm = [NSFileManager defaultManager];
                [fm removeItemAtPath:dest error:nil];
                NSError *cerr = nil;
                if ([fm copyItemAtURL:location toURL:[NSURL fileURLWithPath:dest] error:&cerr]) {
                    ok = 1;
                } else {
                    berr = cerr.localizedDescription ?: @"写入模组文件失败";
                }
            } else if (err) {
                berr = err.localizedDescription ?: @"网络错误";
            } else {
                berr = [NSString stringWithFormat:@"HTTP %ld", (long)status];
            }
            dispatch_semaphore_signal(sem);
        }];
    [task resume];
    __block volatile int dlDone = 0;
    dispatch_source_t dlTick = NULL;
    if (g_dl_owner) {
        dlTick = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0,
                                        dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0));
        dispatch_source_set_timer(dlTick, dispatch_time(DISPATCH_TIME_NOW, 0),
                                  (uint64_t)200 * NSEC_PER_MSEC, (uint64_t)50 * NSEC_PER_MSEC);
        dispatch_source_set_event_handler(dlTick, ^{
            if (dlDone) return;
            int64_t rcvd = task.countOfBytesReceived;
            int64_t exp = task.countOfBytesExpectedToReceive;
            if (exp <= 0 && rcvd <= 0) return;
            double sub = exp > 0 ? (double)rcvd / (double)exp : 0.0;
            if (sub < 0) sub = 0;
            if (sub > 1) sub = 1;
            double frac = g_dl_base + g_dl_span * sub;
            if (frac > 0.97) frac = 0.97;
            NSString *msg = exp > 0
                ? [NSString stringWithFormat:@"正在下载「%@」  %@ / %@（%d%%）",
                   g_dl_name ?: @"", dstm_human_bytes(rcvd), dstm_human_bytes(exp), (int)(sub * 100.0)]
                : [NSString stringWithFormat:@"正在下载「%@」  已接收 %@",
                   g_dl_name ?: @"", dstm_human_bytes(rcvd)];
            if (g_dl_owner) dstm_js_event(g_dl_owner, @"progress", @{@"frac": @(frac), @"msg": msg});
        });
        dispatch_resume(dlTick);
    }
    if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3600 * NSEC_PER_SEC))) != 0) {
        [task cancel];
        ok = 0;
        berr = @"下载超时";
    }
    dlDone = 1;
    if (dlTick) { dispatch_source_cancel(dlTick); dlTick = NULL; }
    [ses finishTasksAndInvalidate];
    if (!ok && errstr) {
        if (bstatus == 404) *errstr = @"云端没有这个模组的文件";
        else if (bstatus == 401 || bstatus == 403) *errstr = @"云账号校验失败，请重新登录";
        else *errstr = berr ?: @"下载失败";
    }
    return ok;
}

/* 下载完成后刷新 modsettings.lua，否则游房不会主动加载新装模组。
 * 格式按 DST 原生：return { enabled_mods={ ["workshop-x"]=true, }, disabled_reason={}, } */
static void dstm_refresh_modsettings(void) {
    NSString *root = dstm_mods_root();
    NSFileManager *fm = [NSFileManager defaultManager];
    NSArray *all = [fm contentsOfDirectoryAtPath:root error:nil];
    NSMutableArray *names = [NSMutableArray array];
    for (NSString *d in all) {
        if ([d hasSuffix:@".disabled"] || [d hasSuffix:@".off"]) continue;
        if (!dstm_is_mod_dir(root, d)) continue;
        [names addObject:d];
    }
    NSMutableString *body = [NSMutableString stringWithString:@"return {\n\tenabled_mods={\n"];
    for (NSString *nm in names) [body appendFormat:@"\t\t[\"%@\"]=true,\n", nm];
    [body appendString:@"\t},\n\tdisabled_reason={},\n}\n"];
    NSString *path = [root stringByAppendingPathComponent:@"modsettings.lua"];
    if (![fm fileExistsAtPath:path]) {
        /* 原版可用设备日志同样 "could not load modsettings"，却仍能发现模组：
         * 说明发现靠目录本身，不需要这个文件。不新建，避免引入回归。 */
        dstm_log(@"modsettings.lua 不存在，保持引擎默认（发现即启用），不新建");
        return;
    }
    NSError *e = nil;
    if (![body writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:&e])
        dstm_log(@"modsettings 写入失败: %@", e.localizedDescription);
    else
        dstm_log(@"modsettings 已刷新，启用 %lu 个模组", (unsigned long)names.count);
}

/* 本地已装目录（含 .disabled/.off 形式，去掉后缀） */
static NSArray *dstm_local_mod_dirs(void) {
    NSString *root = dstm_mods_root();
    NSArray *all = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:root error:nil];
    NSMutableArray *out = [NSMutableArray array];
    for (NSString *d in all) {
        NSString *c = d;
        BOOL wasDis = NO;
        if ([c hasSuffix:@".disabled"]) { c = [c substringToIndex:c.length - 9]; wasDis = YES; }
        else if ([c hasSuffix:@".off"]) { c = [c substringToIndex:c.length - 4]; wasDis = YES; }
        if (!c.length) continue;
        if (!dstm_is_mod_dir(root, wasDis ? d : c)) continue;
        if (![out containsObject:c]) [out addObject:c];
    }
    return out;
}

static int dstm_is_disabled_dir(NSString *dir) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *root = dstm_mods_root();
    if ([fm fileExistsAtPath:[root stringByAppendingPathComponent:dir]]) return 0;
    return ([fm fileExistsAtPath:[root stringByAppendingPathComponent:[dir stringByAppendingString:@".disabled"]]] ||
            [fm fileExistsAtPath:[root stringByAppendingPathComponent:[dir stringByAppendingString:@".off"]]]) ? 1 : 0;
}

/* v23：把 v21/v22 之前装在 mods/<中文名>/ 的模组改名成引擎认的 workshop 目录名。
 * 证据：20:23:54 那次启动（3 个模组已装好、libmodmgr 侧 mod_adapt mods=3 / fastfs 93 entries）
 * 引擎仍报 [CHANG:source] 模组目录 ../mods/（外置）：0 个，
 * 而原版设备里同一个目录是 "workshop-3710782781" 且报 1 个。 */

/* 启动前把 mods 目录的真实样子打出来，免得下次还要靠猜 */

// KDF：与虚拟 scripts.zip / 清单 / 模组包共用的那把 64 字节主密钥（v36 前移到使用点之前）
static const unsigned char kDstmKdf[64] = {
    0x35,0x39,0x61,0x31,0x31,0x66,0x37,0x63, 0x35,0x33,0x39,0x61,0x33,0x30,0x62,0x31,
    0x66,0x66,0x63,0x34,0x35,0x61,0x34,0x30, 0x31,0x37,0x63,0x30,0x37,0x38,0x30,0x62,
    0x30,0x30,0x62,0x65,0x62,0x62,0x65,0x32, 0x36,0x63,0x36,0x64,0x61,0x36,0x31,0x66,
    0x33,0x39,0x38,0x39,0x66,0x38,0x61,0x38, 0x64,0x33,0x63,0x65,0x36,0x38,0x31,0x62
};

/* v36：原版安装那一步的本地实现。容器格式已在工作区 121/121 个原版 .dat 上实测通过：
 *   [B1 16][B2 16][AES-256-CBC(PKCS7) = "DSTMMOD1" + u32le(zip长度) + zip][HMAC 32]
 *   derived=HMAC(kdf64,"dstm-modpack-v2.1"); mac1=HMAC(derived,"dstm2026");
 *   encKey=SHA256(mac1||B1||"enc"); IV=B2
 * 全程 CCCryptorUpdate 流式，373MB 模组也不会整体进内存（v21 曾因 OOM 失败）。
 * 原版行为参照：导入后 mods/workshop-x/ 出现、.modmgr 只剩 library.json（无残留 .dat）。 */
static int dstm_dat_unpack(NSString *dat, NSString *zipOut) {
    FILE *f = fopen([dat fileSystemRepresentation], "rb");
    if (!f) return 0;
    fseek(f, 0, SEEK_END);
    long long fsz = ftell(f);
    if (fsz < 128) { fclose(f); return 0; }
    fseek(f, 0, SEEK_SET);
    /* 只能读 32 字节（B1+B2）：密文从偏移 32 开始。v36 读成 48 字节 → 文件指针
     * 停在 48，解密流从第 2 个密文块起跑（CBC 链断）→ 首块永远不是 "DSTMMOD1"，
     * 于是报"解密不通过"。已用同一份 .dat 离线复现（32→DSTMMOD1，48→乱码）。 */
    unsigned char hdr[32];
    if (fread(hdr, 1, 32, f) != 32) { fclose(f); return 0; }
    unsigned char derived[32], mac1[32], cat[64], enc[32];
    CCHmac(kCCHmacAlgSHA256, kDstmKdf, sizeof kDstmKdf, "dstm-modpack-v2.1", 17, derived);
    CCHmac(kCCHmacAlgSHA256, derived, 32, "dstm2026", 8, mac1);
    memcpy(cat, mac1, 32); memcpy(cat + 32, hdr, 16); memcpy(cat + 48, "enc", 3);
    CC_SHA256(cat, 51, enc);
    CCCryptorRef cr = NULL;
    if (CCCryptorCreate(kCCDecrypt, kCCAlgorithmAES, 0, enc, 32, hdr + 16, &cr) != kCCSuccess) { fclose(f); return 0; }
    FILE *o = fopen([zipOut fileSystemRepresentation], "wb");
    if (!o) { CCCryptorRelease(cr); fclose(f); return 0; }
    unsigned char in[65536], out[65552];   /* 64KB streaming, GCD thread stack is 512KB */
    long long left = fsz - 32 - 32, written = 0, skip = 12;
    size_t moved = 0;
    unsigned int zlen = 0;
    int seen = 0;
    while (left > 0) {
        size_t want = (size_t)(left > (long long)sizeof(in) ? (long long)sizeof(in) : left);
        want -= want % 16;
        if (want == 0) break;
        if (fread(in, 1, want, f) != want) break;
        if (CCCryptorUpdate(cr, in, want, out, sizeof(out), &moved) != kCCSuccess || moved == 0) break;
        if (!seen) {
            if (moved < 12 || memcmp(out, "DSTMMOD1", 8) != 0) break;
            memcpy(&zlen, out + 8, 4);
            if (zlen < 22 || zlen > 800u * 1024u * 1024u) break;
            seen = 1;
        }
        size_t off = 0;
        if (skip > 0) { size_t k = (skip < (long long)moved) ? (size_t)skip : moved; off = k; skip -= (long long)k; }
        size_t n = moved - off;
        if (written + (long long)n > (long long)zlen) n = (size_t)((long long)zlen - written);
        if (n && fwrite(out + off, 1, n, o) != n) { written = -1; break; }
        written += (long long)n;
        left -= (long long)want;
        if (written >= (long long)zlen) break;
    }
    fclose(o); CCCryptorRelease(cr); fclose(f);
    if (!(seen && written == (long long)zlen)) {
        dstm_log(@"[unpack] FAIL seen=%d written=%lld zlen=%u fsz=%lld left=%lld", seen, written, zlen, fsz, left);
        return 0;
    }
    dstm_log(@"[unpack] OK zlen=%u (dat=%lld)", zlen, fsz);
    return 1;
}

/* 原版 .modmgr/library.json 的键是「显示名 / 夸克uid / mid / 目录名」→ [目录名]。
 * 管理器就是靠它把已装模组和清单条目对应起来（原版样本 782 B 即此结构）。 */
/* 从已落盘的 .dstm_cloud_manifest.json 里取该条目的 12 位夸克 uid。
 * 原版 .modmgr/library.json 的键包含这个 uid（如 6e66fd03aefa），而 /api/game_mods
 * 返回的 u 是服务端文件 stem，两者不同 —— 缺这把键，管理器就认不上清单条目。 */
static NSString *dstm_manifest_uid(NSString *mid, NSString *name, NSString *stem) {
    static NSMutableDictionary *g_uid_map = nil;
    static NSString *g_uid_map_day = nil;
    NSString *mp = [dstm_mods_dir() stringByAppendingPathComponent:@".dstm_cloud_manifest.json"];
    NSData *d = [NSData dataWithContentsOfFile:mp];
    NSDictionary *j = d ? [NSJSONSerialization JSONObjectWithData:d options:0 error:nil] : nil;
    NSArray *items = [j[@"items"] isKindOfClass:[NSArray class]] ? j[@"items"] : nil;
    if (!g_uid_map) g_uid_map = [NSMutableDictionary dictionary];
    if (items) {
        NSString *day = [j[@"day"] isKindOfClass:[NSString class]] ? j[@"day"] : @"";
        if (!g_uid_map_day || ![g_uid_map_day isEqualToString:day]) {
            [g_uid_map removeAllObjects];
            for (id it in items) {
                if (![it isKindOfClass:[NSDictionary class]]) continue;
                NSString *u = [it[@"u"] isKindOfClass:[NSString class]] ? it[@"u"] : @"";
                if (u.length == 0 || u.length > 40) continue;
                for (NSString *k in @[ it[@"mid"] ?: @"", it[@"n"] ?: @"", it[@"zp"] ?: @"", it[@"u"] ?: @"" ])
                    if ([k isKindOfClass:[NSString class]] && k.length)
                        g_uid_map[[k lowercaseString]] = u;
            }
            g_uid_map_day = day;
        }
    }
    for (NSString *k in @[ mid ?: @"", name ?: @"", stem ?: @"" ])
        if (k.length) { NSString *v = g_uid_map[[k lowercaseString]]; if (v) return v; }
    return nil;
}

static void dstm_library_add(NSString *dirName, NSString *name, NSString *mid,
                             NSString *uid, NSString *stem) {
    NSString *docs = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/DoNotStarveTogether"];
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *stage = [docs stringByAppendingPathComponent:@".modmgr"];
    [fm createDirectoryAtPath:stage withIntermediateDirectories:YES attributes:nil error:nil];
    NSString *fp = [stage stringByAppendingPathComponent:@"library.json"];
    NSMutableDictionary *lib = nil;
    NSData *d = [NSData dataWithContentsOfFile:fp];
    if (d) {
        id j = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
        if ([j isKindOfClass:[NSDictionary class]]) lib = [(NSDictionary *)j mutableCopy];
    }
    if (!lib) lib = [NSMutableDictionary dictionary];
    NSArray *v = @[dirName];
    /* v43：键集对齐原版 library.json —— 中文名 / 12 位 uid / workshop-号（不再写 ws-… stem 那一把，
     * 原版 782 B 那份样本里没有它）。 */
    (void)stem;
    NSArray *ks = @[name ?: @"", mid ?: @"", uid ?: @"", dirName ?: @""];
    for (NSString *k in ks) { if (k.length) lib[k] = v; }
    NSData *out = [NSJSONSerialization dataWithJSONObject:lib options:0 error:nil];
    if (out) [out writeToFile:fp atomically:YES];
}

static void dstm_lib_download(id self, id cb, NSDictionary *msg) {
    NSArray *items = [msg[@"items"] isKindOfClass:[NSArray class]] ? msg[@"items"] : nil;
    if (!items.count) { dstm_reply(self, cb, @{@"error": @"没有可下载的模组"}); return; }
    dstm_log(@"cmd lib_download start items=%lu", (unsigned long)items.count);
    g_cancel_download = 0;
    NSUInteger total = items.count;
    dstm_js_event(self, @"import_begin", @{@"title": [NSString stringWithFormat:@"正在从云端下载并安装 %lu 个模组", (unsigned long)total]});
    NSString *tokq = dstm_tok_query();
    NSString *modsRoot = [[NSHomeDirectory() stringByAppendingPathComponent:@"Documents/DoNotStarveTogether"]
                          stringByAppendingPathComponent:@"mods"];
    [[NSFileManager defaultManager] createDirectoryAtPath:modsRoot withIntermediateDirectories:YES attributes:nil error:nil];

    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
        NSMutableArray *okNames = [NSMutableArray array];
        NSMutableArray *okResults = [NSMutableArray array];
        NSMutableArray *badNames = [NSMutableArray array];
        NSUInteger idx = 0;
        NSFileManager *fm = [NSFileManager defaultManager];
        NSString *tmpZip = [NSTemporaryDirectory() stringByAppendingPathComponent:@"dstm_cloud_mod.zip"];
        for (id it in items) {
            if (g_cancel_download) {
                dstm_log(@"lib_download cancelled by user");
                break;
            }
            if (![it isKindOfClass:[NSDictionary class]]) continue;
            NSDictionary *d = (NSDictionary *)it;
            NSString *zs = [d[@"zp"] isKindOfClass:[NSString class]] ? d[@"zp"] : @"";
            NSString *um = [d[@"u"] isKindOfClass:[NSString class]] ? d[@"u"] : @"";            NSString *md = [d[@"mid"] isKindOfClass:[NSString class]] ? d[@"mid"] : @"";
            NSString *nm = [d[@"n"] isKindOfClass:[NSString class]] ? d[@"n"] : (zs.length ? zs : md);
            /* v22：下载标识依次试 zp(服务端真实文件 stem) > mid > u > n。
             * v21 只用 u，而清单条目的 u 是夸克 12 位 uid，必然 404。 */
            NSString *cands[4] = { zs, md, um, nm };
            NSString *dirName = dstm_dir_name(nm, md, um, zs);
            NSString *dest = [modsRoot stringByAppendingPathComponent:dirName];
            idx++;
            g_dl_owner = self;
            g_dl_name = nm;
            g_dl_base = total ? (double)(idx - 1) / (double)total : 0.0;
            g_dl_span = total ? 1.0 / (double)total : 1.0;
            double frac = g_dl_base + 0.01;
            if (frac > 0.97) frac = 0.97;
            dstm_js_event(self, @"progress", @{@"frac": @(frac),
                @"msg": [NSString stringWithFormat:@"正在下载「%@」(%lu/%lu)…", nm, (unsigned long)idx, (unsigned long)total]});

            NSString *dlerr = nil;
            NSString *usedId = nil;
            int got = 0;
            for (int ci = 0; ci < 4 && !got; ci++) {
                NSString *idv = cands[ci];
                if (![idv isKindOfClass:[NSString class]] || !idv.length) continue;
                int dup = 0;
                for (int pj = 0; pj < ci; pj++)
                    if ([idv isEqualToString:cands[pj]]) { dup = 1; break; }
                if (dup) continue;
                NSString *enc = [idv stringByAddingPercentEncodingWithAllowedCharacters:[NSCharacterSet URLPathAllowedCharacterSet]];
                NSString *url = [NSString stringWithFormat:@"%@/api/game_download/%@%@", kBase, enc, tokq];
                [fm removeItemAtPath:tmpZip error:nil];
                if (!dstm_dl_to_file(url, tmpZip, &dlerr)) continue;
                unsigned char sig[2] = { 0, 0 };
                FILE *pf = fopen([tmpZip fileSystemRepresentation], "rb");
                if (pf) { if (fread(sig, 1, 2, pf) != 2) { sig[0] = sig[1] = 0; } fclose(pf); }
                /* v33：服务端下发的是原版 DSTMMOD1 容器(.dat)，不是 zip。
                 * 只解第一个 AES 块验 magic，错误页/截断文件会被挡下。 */
                /* v34：magic 校验只作诊断，不再当闸门。
                 * v33 因为我自己写错 encKey（漏拼 "enc"）把 121 个模组全部挡掉，
                 * 教训是：观测代码没有资格让主流程失败。真正拒收只留两条硬指标：
                 * 文件太小（错误页/404 体）或以 '{' / '<' 开头（JSON/HTML 错误响应）。 */
                NSDictionary *af = [fm attributesOfItemAtPath:tmpZip error:nil];
                long long got_sz = af ? (long long)[af fileSize] : 0;
                char head[2] = { 0, 0 };
                FILE *hf = fopen([tmpZip fileSystemRepresentation], "rb");
                if (hf) { if (fread(head, 1, 1, hf) != 1) head[0] = 0; fclose(hf); }
                int mg = dstm_dat_magic_ok(tmpZip);
                if (got_sz >= 64 && head[0] != '{' && head[0] != '<') {
                    got = 1; usedId = idv;
                    if (!mg) dstm_log(@"lib_download %@ magic 未验通(仍继续投递) size=%lld", nm, got_sz);
                } else {
                    dlerr = [NSString stringWithFormat:@"返回内容不像模组包(size=%lld head=%c)",
                             got_sz, head[0] ? head[0] : '?'];
                }
            }
            g_dl_owner = nil;
            g_dl_name = nil;
            if (!got) {
                /* 单个失败不再中断整批：v21 是一个失败 break，后面全没下 */
                [badNames addObject:[NSString stringWithFormat:@"下载「%@」失败：%@", nm, dlerr ?: @"未知错误"]];
                dstm_log(@"lib_download SKIP %@: %@", nm, dlerr ?: @"?");
                [fm removeItemAtPath:tmpZip error:nil];
                continue;
            }
            /* v40：不再自己解包 —— 把 .dat 放回原版的位置 .modmgr/qk_dl/<stem>.dat，
             * 然后直接调原生 doImport（libmodmgr+0x62820，签名 (path, scoped, local)）。
             * 原版日志的完整链：doImport … scoped=0 local=1 → import begin … dir=0 →
             * pure mod dat unwrapped → import workshop-x ok=1 已导入 → import done installed=1
             * → mod_adapt import（生成 chang_adapt.lua）→ ktex import（贴图转码）。
             * v37~v39 用 dstm_dat_unpack + dstm_zip_extract 自己替代了这一段，结果 mod_adapt /
             * ktex / 名字对齐从来没跑过（v39 日志里 mod_adapt 只有 auto mods=0）。
             * v35 的教训：JS 层的 "import" 命令会弹系统文件选择器 —— 所以这里走内部函数。 */
            NSDictionary *fi = [fm attributesOfItemAtPath:tmpZip error:nil];
            long long dsize = fi ? [fi fileSize] : 0;
            NSString *stem = (zs.length ? zs : usedId);
            NSString *docsDir = [modsRoot stringByDeletingLastPathComponent];
            NSString *qkdl = [docsDir stringByAppendingPathComponent:@".modmgr/qk_dl"];
            [fm createDirectoryAtPath:qkdl withIntermediateDirectories:YES attributes:nil error:nil];
            NSString *datFile = [qkdl stringByAppendingPathComponent:[stem stringByAppendingString:@".dat"]];
            [fm removeItemAtPath:datFile error:nil];
            NSError *mvErr = nil;
            BOOL moved = [fm moveItemAtPath:tmpZip toPath:datFile error:&mvErr];
            if (!moved) {
                [fm copyItemAtPath:tmpZip toPath:datFile error:nil];
                moved = [fm fileExistsAtPath:datFile];
            }
            if (!moved) {
                [badNames addObject:[NSString stringWithFormat:@"落盘「%@」失败", nm]];
                dstm_log(@"lib_download SAVE FAIL %@: %@", nm, mvErr ? mvErr.localizedDescription : @"?");
                [fm removeItemAtPath:tmpZip error:nil];
                continue;
            }
            for (NSString *suf in @[@"", @".disabled", @".off"]) {
                [fm removeItemAtPath:[dest stringByAppendingString:suf] error:nil];
            }
            dstm_native_doimport(@[[NSURL fileURLWithPath:datFile]]);
            [fm removeItemAtPath:tmpZip error:nil];
            int rc = [fm fileExistsAtPath:dest] ? 1 : 0;
            dstm_log(@"lib_download %@ -> %@ 原生doImport=%d (dat=%lld)", nm, dirName, rc, dsize);
            if (rc <= 0) {
                /* 原生没产出目标目录：退回 v37 自解包，至少把模组装进去 */
                NSString *inner = [NSTemporaryDirectory() stringByAppendingPathComponent:@"dstm_mod_inner.zip"];
                [fm removeItemAtPath:inner error:nil];
                if (!dstm_dat_unpack(datFile, inner)) {
                    [badNames addObject:[NSString stringWithFormat:@"解包「%@」失败：DSTMMOD1 解密不通过", nm]];
                    dstm_log(@"lib_download UNPACK FAIL %@ (%lld bytes)", nm, dsize);
                    [fm removeItemAtPath:datFile error:nil];
                    continue;
                }
                rc = dstm_zip_extract([inner fileSystemRepresentation], [dest fileSystemRepresentation]);
                [fm removeItemAtPath:inner error:nil];
                [fm removeItemAtPath:datFile error:nil];
                dstm_log(@"lib_download 回退自解包 %@ -> %@ rc=%d", nm, dirName, rc);
                if (rc <= 0) {
                    [badNames addObject:[NSString stringWithFormat:@"解压「%@」失败(rc=%d)", nm, rc]];
                    continue;
                }
            }
            dstm_fix_single_root(dest);
            dstm_write_marker(dest, (usedId.length ? usedId : md), nm);
            NSString *muid = dstm_manifest_uid(md, nm, stem);
            dstm_library_add(dirName, nm, md, (muid.length ? muid : um), nil);
            [okNames addObject:nm];
            /* v50: 结果里补 id/mid/name —— UI import_end 用 nameById.get(x.id)||x.name 显示名字，
               之前只给 title，成功弹窗里每个模组名字都是空的（只剩 （已安装））。 */
            [okResults addObject:@{@"ok": @YES, @"id": dirName, @"mid": dirName,
                                   @"name": nm, @"title": nm, @"msg": @"已安装"}];
            double doneFrac = total ? ((double)idx / (double)total) : 1.0;
            if (doneFrac > 0.98) doneFrac = 0.98;
            dstm_js_event(self, @"progress", @{@"frac": @(doneFrac),
                @"msg": [NSString stringWithFormat:@"已安装「%@」", nm]});
        }
        [fm removeItemAtPath:tmpZip error:nil];
        if (okNames.count) dstm_refresh_modsettings();

        NSMutableArray *results = [okResults mutableCopy];
        NSArray *errors = [badNames copy];
        dstm_js_event(self, @"import_end", @{@"results": results, @"errors": errors});
        dispatch_async(dispatch_get_main_queue(), ^{
            if (!okNames.count && errors.count) {
                NSString *joined = [errors componentsJoinedByString:@"\n"];
                dstm_log(@"lib_download failed: %@", joined);
                dstm_reply(self, cb, @{@"error": joined, @"errors": errors});
            } else {
                dstm_log(@"lib_download done: %@ （%lu 个已解密装入 mods/，library.json 已更新）",
                         okNames, (unsigned long)okNames.count);
                dstm_fetch_native_manifest();
                dstm_fetch_manifest_cache();
                {
                    int al2 = dstm_align_from_disk();
                    dstm_log(@"下载后对齐本地已装模组与今日清单: %d 个", al2);
                }
                dstm_reply(self, cb, @{@"ok": @YES, @"installed": okNames,
                                       @"cancelled": @(g_cancel_download != 0)});
                /* v36：不再转交原生 import —— 原生 import 是"从文件App导入"
                 * 的入口，v35 那样调用会直接弹出系统文件管理器（真机已复现）。
                 * 改为在本地自己完成原版那一步：.dat 解密 -> mods/workshop-x
                 * -> 删除 .dat -> 写 .modmgr/library.json。*/
           }
        });
    });
}

static void dstm_check_updates(id self, id cb) {
    dstm_log(@"cmd check_updates -> cloud game_sync + manifest");
    NSString *url = [[kBase stringByAppendingString:@"/api/game_sync"] stringByAppendingString:dstm_tok_query()];
    dstm_get(url, ^(NSInteger status, NSData *data, NSError *err) {
        NSDictionary *j = (status == 200 && !err) ? dstm_json(data) : nil;
        NSMutableDictionary *out = [NSMutableDictionary dictionary];
        out[@"updates"] = @[];
        if (j && [j[@"ok"] boolValue]) {
            if ([j[@"notice"] isKindOfClass:[NSString class]]) out[@"notice"] = j[@"notice"];
            if ([j[@"notice_date"] isKindOfClass:[NSString class]]) out[@"notice_date"] = j[@"notice_date"];
            if ([j[@"ticket"] isKindOfClass:[NSString class]]) out[@"sync_ticket"] = j[@"ticket"];
            if ([j[@"pass_date"] isKindOfClass:[NSString class]]) out[@"sync_date"] = j[@"pass_date"];
            if ([j[@"sync_count"] isKindOfClass:[NSNumber class]]) out[@"sync_count"] = j[@"sync_count"];
            if (j[@"ui_version"]) out[@"ui_version"] = j[@"ui_version"];
            NSString *day = [j[@"pass_date"] isKindOfClass:[NSString class]] ? j[@"pass_date"] : @"";
            NSString *msig = [j[@"manifest_sig"] isKindOfClass:[NSString class]] ? j[@"manifest_sig"] : @"";
            dstm_log(@"check_updates sync ticket=%@ date=%@ count=%@ manifest_sig=%@",
                     j[@"ticket"] ?: @"", j[@"pass_date"] ?: @"", j[@"sync_count"] ?: @0, msig);
            dstm_fetch_manifest(day, msig, ^(BOOL ok, NSDictionary *mj, NSString *merr) {
                if (ok) {
                    out[@"manifest_day"] = mj[@"day"] ?: day;
                    out[@"manifest_version"] = mj[@"version"] ?: @0;
                    out[@"manifest_count"] = mj[@"count"] ?: @0;
                    out[@"catalog_count"] = mj[@"catalog_count"] ?: @0;
                } else {
                    dstm_log(@"check_updates manifest FAILED: %@", merr);
                    out[@"manifest_error"] = merr ?: @"清单下发失败";
                }
                dstm_reply(self, cb, out);
            });
        } else {
            dstm_log(@"check_updates sync failed status=%ld", (long)status);
            dstm_reply(self, cb, out);
        }
    });
}

/* ---------------- 原生启动管线桥接 ----------------
 * libmodmgr 的 JS 命令「start」在原生 handle: 里还有一层本地状态检查（依赖夸克每日
 * 校验流程留下的标志位），云端模式不经过它，直接驱动原生启动管线：
 *   1) 0x93830(32B key)  建好 v5 session sk（写 b5dd58，置 b5e2c0=1）
 *   2) 回复 JS 空包（UI 显示启动中）
 *   3) 0xa4804() 置 b5b958=1 并派发 ktex 预扫 → 0x39024 启动函数（4 条门禁分支已在
 *      IPA 的 libmodmgr.dylib 内磁盘级 NOP 掉）
 */
static uintptr_t dstm_libmodmgr_base(void) {
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char *nm = _dyld_get_image_name(i);
        if (nm && strstr(nm, "libmodmgr.dylib")) {
            return (uintptr_t)_dyld_get_image_header(i);
        }
    }
    return 0;
}

/* v42：原生 doImport —— libmodmgr+0x62820，签名 (NSArray *urls, int scoped, int local)。
 * v41 传的是 NSString 数组，枚举能过，但函数体随即对每个元素发
 * -startAccessingSecurityScopedResource（真机异常原文）→ 元素必须是 NSURL。
 * 原版这条数组就是 documentPicker 的 didPickDocumentsAtURLs: 那批 file URL
 * （documentPicker:didPickDocumentsAtURLs: → runImport: → 0x10310 block → 0x62820）。
 * v40 传 NSString 直接崩：该函数入口对 x0 做 for-in 枚举
 * （-[NSPathStore2 countByEnumeratingWithState:objects:count:] unrecognized selector）。
 * 对照 _SDLHostLayerViewController::runImport:(0x10198)：它把收到的数组 x19 捕获进 block
 * (0x10310)，block 里 ldr x0,[x0,#0x20] → sub_62820(x0, 0, 1) —— 第一参是数组。
 * 这个数组就是 runImport: 的入参（documentPicker 那边 url.path 组出来的字符串数组）。
 * 函数体内引用 cfstring "doImport %@ scoped=%d local=%d"（0x901ea5）、
 * "mod_adapt import %@ rc=%d …"（0x901fef）、"ktex import %@ rc=%d …"（0x902069）。
 * 走内部函数而不是 JS 层 "import" 命令：后者会弹系统文件选择器（v35 复现过）。 */
static void dstm_native_doimport(NSArray *datPaths) {
    uintptr_t base = dstm_libmodmgr_base();
    if (!base) { dstm_log(@"v43 doImport: libmodmgr base NOT FOUND"); return; }
    void (*fn)(NSArray *, int, int) =
        (void (*)(NSArray *, int, int))(void *)(base + 0x62820UL);
    dstm_log(@"v43 doImport -> %@", datPaths.lastObject);
    @try {
        fn(datPaths, 0, 1);
    } @catch (NSException *e) {
        /* v40 就是这么崩的（NSString 被当数组枚举）。包起来：失败只写日志，不带崩 App。 */
        dstm_log(@"v43 doImport EXCEPTION %@: %@", e.name, e.reason);
    }
    dstm_log(@"v43 doImport 返回");
}

static void dstm_seed_v5_session(uintptr_t base) {
    void **pObj = (void **)(base + 0xb5dd58);
    uint8_t *pHasKey = (uint8_t *)(base + 0xb5e2c0);
    if (*pObj != NULL && *pHasKey != 0) {
        dstm_log(@"v5 session already present (obj=%p)", *pObj);
        return;
    }
    /* v21：不再是编造的占位 key。
     * 这 32 字节 = 原版 夸克 daily_pass 流程真正下发的 session sk，
     * 于 2026-12-19 19:49:23 由 v20 收割版从 0xB5E2A0 读出：
     *   issued daily_pass date=2026-12-19 srv_ts=1797680962 sk=1
     *   p32=34a7de1c09421acded2f92e1f351d67c8d99ea8080f950b46ce36c39f10e8b3d
     * 它经 0x93830 存进 0xB5E2A0，再由门禁 0x39198 的 sub_e64d4 拷到 0xB7DDE4，
     * 成为 0xeabe0 那面 128B 表的 table[+0x60]，直接影响分片文件名。
     * TODO（v22）：改成从云端清单/配置下发，不要硬编码，便于轮换。 */
    static const uint8_t key[32] = {
        0x34,0xa7,0xde,0x1c,0x09,0x42,0x1a,0xcd,
        0xed,0x2f,0x92,0xe1,0xf3,0x51,0xd6,0x7c,
        0x8d,0x99,0xea,0x80,0x80,0xf9,0x50,0xb4,
        0x6c,0xe3,0x6c,0x39,0xf1,0x0e,0x8b,0x3d
    };
    typedef void (*seed_fn)(void *);
    ((seed_fn)(base + 0x93830))((void *)key);
    dstm_log(@"v5 session seeded: obj=%p hasKey=%d", *pObj, (int)*pHasKey);
}

/* ---------- v22：控制房（五穿服）MOD 对齐 ----------
 * 原生命令 controlled_room_mods 依赖夸克 controlled_rooms / mods_spec 云端清单，
 * 去夸克后一律回 status=unavailable，UI 就显示"云端未收录"。这里改为：
 * 解析房间 mods_spec 里的工坊号 -> 比对本地 mods 目录 + 我们的云端目录。
 */
static NSDictionary *dstm_fetch_dict(NSString *urlStr, NSInteger *statusOut) {
    NSURL *u = [NSURL URLWithString:urlStr];
    if (!u) return nil;
    NSURLRequest *req = [NSURLRequest requestWithURL:u
                                         cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                                     timeoutInterval:20.0];
    __block NSDictionary *out = nil;
    __block NSInteger st = 0;
    __block BOOL timed = NO;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __block NSURLSessionDataTask *task = nil;
    task = [[NSURLSession sharedSession] dataTaskWithRequest:req
        completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
            st = [resp isKindOfClass:[NSHTTPURLResponse class]] ? [(NSHTTPURLResponse *)resp statusCode] : 0;
            if (!err && data.length) {
                id j = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
                if ([j isKindOfClass:[NSDictionary class]]) out = j;
            }
            dispatch_semaphore_signal(sem);
        }];
    [task resume];
    if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(30 * NSEC_PER_SEC))) != 0) {
        timed = YES;
        [task cancel];
    }
    if (timed) return nil;
    if (statusOut) *statusOut = st;
    return out;
}

/* v50: 读已装模组 modinfo.lua 的 version —— 只用于「同工坊号多条目」时确认本地装的是哪个变体 */
static NSString *dstm_read_modinfo_version(NSString *dir) {
    NSData *d = [NSData dataWithContentsOfFile:[dir stringByAppendingPathComponent:@"modinfo.lua"]];
    if (!d) return nil;
    NSString *t = [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding];
    if (!t.length) return nil;
    for (NSString *line in [t componentsSeparatedByCharactersInSet:[NSCharacterSet newlineCharacterSet]]) {
        NSString *s = [line stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
        if (![s hasPrefix:@"version"]) continue;
        if (s.length > 7) {
            unichar c7 = [s characterAtIndex:7];
            if (c7 != ' ' && c7 != 9 && c7 != '=') continue;   /* 排除 api_version 等 */
        }
        NSUInteger n = s.length;
        for (NSUInteger i = 7; i + 1 < n; i++) {
            unichar q = [s characterAtIndex:i];
            if (q == 0x22 || q == 0x27) {   /* " 或 ' */
                for (NSUInteger k = i + 1; k < n; k++) {
                    if ([s characterAtIndex:k] == q) {
                        if (k > i + 1) return [s substringWithRange:NSMakeRange(i + 1, k - i - 1)];
                        break;
                    }
                }
                break;
            }
        }
    }
    return nil;
}

static void dstm_controlled_room_mods(id self, id cb, NSDictionary *m) {
    NSString *spec = [m[@"mods"] isKindOfClass:[NSString class]] ? m[@"mods"] : @"";
    dstm_log(@"cmd controlled_room_mods spec=%.140@", spec);
    if (!spec.length) { dstm_reply(self, cb, @{@"ok": @YES, @"items": @[]}); return; }

    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
        NSInteger st = 0;
        NSString *url = [NSString stringWithFormat:@"%@/api/game_mods%@", kBase, dstm_tok_query()];
        NSDictionary *j = dstm_fetch_dict(url, &st);
        NSArray *mods = [j[@"mods"] isKindOfClass:[NSArray class]] ? j[@"mods"] : nil;

        NSCharacterSet *sep = [NSCharacterSet characterSetWithCharactersInString:@";,\n\r \t"];
        NSMutableArray *ids = [NSMutableArray array];
        NSMutableDictionary *tagByWs = [NSMutableDictionary dictionary];
        for (NSString *raw in [spec componentsSeparatedByCharactersInSet:sep]) {
            NSString *body = raw, *tag = @"";
            NSRange atr = [raw rangeOfString:@"@"];
            if (atr.location != NSNotFound) {
                body = [raw substringToIndex:atr.location];
                tag = [[raw substringFromIndex:atr.location + 1]
                       stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
            }
            NSString *w = dstm_ws_of(body);
            if (!w) w = dstm_ws_of(raw);
            if (w && ![ids containsObject:w]) {
                [ids addObject:w];
                if (tag.length) tagByWs[w] = tag;
            }
        }
        NSArray *localDirs = dstm_local_mod_dirs();
        NSMutableArray *outItems = [NSMutableArray array];
        NSInteger resolved = 0;
        for (NSString *ws in ids) {
            NSString *hitName = nil, *hitVer = nil, *hitStem = nil, *hitSize = nil;
            NSString *wantTag = tagByWs[ws] ?: @"";
            /* v50: 同一工坊号可能有多个云端条目（workshop-3322803908 = 云霄国度 / 云霄国度-五穿，
               两个包同 id 不同版本）。spec 的 "@五穿" 标记决定该房间要哪个变体 ——
               以前无脑取第一条，五穿房补齐时下成了普通版「云霄国度」：它加载报
               MergeTable 错误被引擎 Disabling，进房时服务器又要 1.0.50-mobile.18-ia19 五穿版
               → “缺少服务器要求的模组” 卡死在连接（v49 真机日志实证）。
               现在：有标记就优先选名字/文件 stem 带该标记的条目，没标记才用第一条。 */
            for (id mo in mods) {
                if (![mo isKindOfClass:[NSDictionary class]]) continue;
                NSString *mn = [mo[@"name"] isKindOfClass:[NSString class]] ? mo[@"name"] : @"";
                NSString *mi = [mo[@"id"] isKindOfClass:[NSString class]] ? mo[@"id"] : @"";
                NSString *mu = [mo[@"u"] isKindOfClass:[NSString class]] ? mo[@"u"] : @"";
                if (!mi.length) continue;
                if (![dstm_dir_name(mn, mi, mu, mi) isEqualToString:ws]) continue;
                NSString *mv = [mo[@"mid"] isKindOfClass:[NSString class]] ? mo[@"mid"] : @"";
                BOOL tagOk = (!wantTag.length)
                    || ([mn rangeOfString:wantTag].location != NSNotFound)
                    || ([mi rangeOfString:wantTag].location != NSNotFound)
                    || ([mv rangeOfString:wantTag].location != NSNotFound);
                if (!hitName) {
                    hitName = mn.length ? mn : ws;
                    hitStem = mi;
                    hitVer = [mo[@"ver"] isKindOfClass:[NSString class]] ? mo[@"ver"] : @"";
                    hitSize = [mo[@"size"] description];
                }
                if (tagOk) {
                    hitName = mn.length ? mn : ws;
                    hitStem = mi;
                    hitVer = [mo[@"ver"] isKindOfClass:[NSString class]] ? mo[@"ver"] : @"";
                    hitSize = [mo[@"size"] description];
                    break;
                }
            }
            NSMutableDictionary *row = [NSMutableDictionary dictionary];
            row[@"mid"] = ws;
            row[@"id"] = ws;
            {   /* 安装标记的名字优先：可区分同工坊号的两个模组 */
                NSString *mnk = dstm_marker_name(ws);
                if (mnk.length) hitName = mnk;
            }
            row[@"title"] = hitName ?: ws;
            row[@"dir_name"] = ws;
            row[@"req_dir"] = ws;
            if (hitVer.length) row[@"ver"] = hitVer;
            if (hitName) resolved++;
            /* v50: 房间带 @变体标签（如 @五穿）且同工坊号有多条目时，核对本地已装版本的 modinfo.version；
               装错变体（比如 3322803908 装成普通版 1.0.50-mobile.18，房间要 1.0.50-mobile.18-ia19）
               不能再算「已就绪」，要按「可下载」让用户一键补齐换回正确变体，否则进房卡死。 */
            BOOL wrongVer = NO;
            NSString *instVer = nil;
            if (wantTag.length && hitVer.length && [localDirs containsObject:ws]) {
                instVer = dstm_read_modinfo_version([dstm_mods_root() stringByAppendingPathComponent:ws]);
                if (instVer.length && ![instVer isEqualToString:hitVer]) wrongVer = YES;
            }
            if (wrongVer) {
                dstm_log(@"controlled_room_mods: %@ 本地版本 %@ ≠ 房间要求 %@，标记为需重新下载",
                         ws, instVer, hitVer);
            }
            if ([localDirs containsObject:ws] && !wrongVer) {
                row[@"status"] = dstm_is_disabled_dir(ws) ? @"disabled" : @"ready";
                row[@"installed"] = @YES;
            } else if (hitStem) {
                row[@"status"] = @"quark";   /* UI 里等价于"云端可下"，走 lib_download */
                if (wrongVer) { row[@"have_ver"] = instVer; row[@"need_ver"] = hitVer; }
                row[@"item"] = @{ @"n": hitName, @"mid": ws, @"u": hitStem,
                                  @"zp": hitStem, @"p": @"", @"src": @"cloud" };
            } else {
                row[@"status"] = @"unavailable";
            }
            [outItems addObject:row];
        }
        dstm_log(@"controlled_room_mods -> ids=%lu resolved=%lu catalog=%ld",
                 (unsigned long)ids.count, (unsigned long)resolved, (long)(mods ? mods.count : -1));
        dispatch_async(dispatch_get_main_queue(), ^{
            dstm_reply(self, cb, @{@"ok": @YES, @"items": outItems, @"profile": @0,
                                   @"catalog_count": @(mods ? (int)mods.count : 0)});
        });
    });
}

/* 一键补齐里的"已下载未启用"：把 .disabled/.off 目录改回来 */
static void dstm_enable_mods_batch(id self, id cb, NSDictionary *m) {
    NSArray *dirs = [m[@"dirs"] isKindOfClass:[NSArray class]] ? m[@"dirs"] : nil;
    NSMutableArray *errs = [NSMutableArray array];
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *root = dstm_mods_root();
    NSInteger turned = 0;
    if (dirs.count) {
        for (id o in dirs) {
            if (![o isKindOfClass:[NSString class]] || ![(NSString *)o length]) continue;
            NSString *w = dstm_ws_of((NSString *)o);
            NSString *dn = [o hasPrefix:@"workshop-"] ? o : (w ?: o);
            NSString *full = [root stringByAppendingPathComponent:dn];
            NSString *dis = [full stringByAppendingString:@".disabled"];
            NSString *off = [full stringByAppendingString:@".off"];
            NSError *e = nil;
            if ([fm fileExistsAtPath:dis]) {
                [fm removeItemAtPath:full error:nil];
                if ([fm moveItemAtPath:dis toPath:full error:&e]) turned++;
                else [errs addObject:[NSString stringWithFormat:@"启用「%@」失败：%@", dn, e.localizedDescription ?: @"?"]];
            } else if ([fm fileExistsAtPath:off]) {
                [fm removeItemAtPath:full error:nil];
                if ([fm moveItemAtPath:off toPath:full error:&e]) turned++;
                else [errs addObject:[NSString stringWithFormat:@"启用「%@」失败：%@", dn, e.localizedDescription ?: @"?"]];
            } else if (![fm fileExistsAtPath:full]) {
                [errs addObject:[NSString stringWithFormat:@"未找到模组目录「%@」", dn]];
            }
        }
        if (turned) dstm_refresh_modsettings();
    }
    dstm_log(@"enable_mods_batch in=%lu enabled=%ld errs=%lu",
             (unsigned long)(dirs ? dirs.count : 0), (long)turned, (unsigned long)errs.count);
    dstm_reply(self, cb, @{@"ok": @(errs.count == 0), @"errors": errs, @"enabled": @(turned)});
}

/* 真正放行启动：迁移中文目录 -> 工坊目录、打印 mods 现状、纠正哈希、走原生管线 */
/* v23：中文目录模组改名 + mods 现状快照。
 * 证据：20:23:54 那次启动（3 个模组已装好、libmodmgr 侧 mod_adapt mods=3 / fastfs 93 entries）
 * 引擎仍报 [CHANG:source] 模组目录 ../mods/（外置）：0 个；而原版设备同一目录叫
 * "workshop-3710782781" 且报 1 个。所以引擎的 Lua 侧按工坊号目录名识别模组。
 *
 * 这两个函数刻意用外部链接（不加 static）：上一版它们作为 static 被整函数消除，
 * 二进制里连字符串都没留下，无法从产物侧确认是否生效。 */
NSInteger dstm_migrate_mod_dirs(void) {
    NSArray *cat = g_catalog_cache;
    NSString *root = dstm_mods_root();
    NSFileManager *fm = [NSFileManager defaultManager];
    NSInteger moved = 0;
    if (!cat.count) { dstm_log(@"[migrate] 尚无云端目录缓存，跳过（下次启动再试）"); return 0; }
    NSArray *all = [fm contentsOfDirectoryAtPath:root error:nil];
    for (NSString *d in all) {
        if ([d hasPrefix:@"."] || [d hasPrefix:@"workshop-"] || [d hasPrefix:@"ws-"]) continue;
        if (!dstm_is_mod_dir(root, d)) continue;
        for (id mo in cat) {
            if (![mo isKindOfClass:[NSDictionary class]]) continue;
            NSString *mn = [mo[@"name"] isKindOfClass:[NSString class]] ? mo[@"name"] : @"";
            NSString *mi = [mo[@"id"] isKindOfClass:[NSString class]] ? mo[@"id"] : @"";
            if (!mn.length || ![mn isEqualToString:d]) continue;
            NSString *target = dstm_dir_name(mn, mi, mi, mi);
            if (!target.length || [target isEqualToString:d]) break;
            NSString *src = [root stringByAppendingPathComponent:d];
            NSString *dstp = [root stringByAppendingPathComponent:target];
            if ([fm fileExistsAtPath:dstp]) { dstm_log(@"[migrate] 跳过「%@」：目标 %@ 已存在", d, target); break; }
            NSError *e = nil;
            if ([fm moveItemAtPath:src toPath:dstp error:&e]) { moved++; dstm_log(@"[migrate] 「%@」 -> %@", d, target); }
            else dstm_log(@"[migrate] 失败「%@」: %@", d, e.localizedDescription ?: @"?");
            break;
        }
    }
    return moved;
}

void dstm_mods_diag(const char *tag) {
    NSString *root = dstm_mods_root();
    NSFileManager *fm = [NSFileManager defaultManager];
    NSArray *all = [fm contentsOfDirectoryAtPath:root error:nil];
    NSInteger nmods = 0, nws = 0;
    NSMutableString *sample = [NSMutableString string];
    for (NSString *d in all) {
        if (!dstm_is_mod_dir(root, d)) continue;
        nmods++;
        int isws = ([d hasPrefix:@"workshop-"] || [d hasPrefix:@"ws-"]) ? 1 : 0;
        if (isws) nws++;
        if (sample.length < 220) [sample appendString:[NSString stringWithFormat:@" [%@]%d", d, isws]];
    }
    dstm_log(@"[mods:%s] root 条目=%lu 模组目录=%ld 工坊命名=%ld 样例:%@",
             tag, (unsigned long)all.count, (long)nmods, (long)nws, sample);
}


/* v24：旧版本把 JSON 写到了原生 mods/manifest.dat（那是 DSTM 自己的 DSTMMF01
 * 清单）。这里把云端清单收回到 .dstm_cloud_manifest.json，并且只在“今日清单
 * 已经安全落盘”的前提下才动那个文件，否则保持原样等待重新同步。 */
static void dstm_manifest_migrate(void) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *nat = [dstm_mods_dir() stringByAppendingPathComponent:@"manifest.dat"];
    NSString *own = dstm_manifest_path();
    if (![fm fileExistsAtPath:nat]) return;
    NSData *head = [NSData dataWithContentsOfFile:nat];
    if (head.length >= 8 && memcmp(head.bytes, "DSTMMF01", 8) == 0) { dstm_log(@"[path] manifest.dat 是原生 DSTMMF01，不动"); return; }
    if (![fm fileExistsAtPath:own] && g_manifest_body.length) {
        NSData *d = [g_manifest_body dataUsingEncoding:NSUTF8StringEncoding];
        if (![d writeToFile:own options:NSDataWritingAtomic error:nil]) { dstm_log(@"[path] 云端清单回写失败，暂不动 manifest.dat"); return; }
        dstm_log(@"[path] 云端清单已安全落盘，继续清理 manifest.dat");
    } else if (![fm fileExistsAtPath:own]) {
        dstm_log(@"[path] 今日清单未就绪，manifest.dat 暂不处理（请同步一次）");
        return;
    }
    if ([fm removeItemAtPath:nat error:nil])
        dstm_log(@"[path] 已清除旧版误写的 manifest.dat (%lu B)，原生路径归还游戏", (unsigned long)head.length);
}

static void dstm_path_diag(void) {
    char cwd[1024];
    if (getcwd(cwd, sizeof cwd)) dstm_log(@"[path] getcwd = %s", cwd);
    else dstm_log(@"[path] getcwd FAILED errno=%d", errno);

    NSString *root = dstm_mods_root();
    const char *cDir = [root UTF8String];
    struct stat st;
    DIR *d = opendir("../mods");
    int nRel = 0;
    if (d) { struct dirent *de; while ((de = readdir(d)) != NULL) { if (de->d_name[0] != '.') nRel++; } closedir(d); }
    dstm_log(@"[path] ../mods: access=%d stat=%s opendir=%s 非隐藏条目=%d | 绝对 stat=%s 条目=%lu",
             access("../mods", F_OK), stat("../mods", &st) == 0 ? "yes" : "no",
             d ? "ok" : "FAIL", nRel,
             stat(cDir, &st) == 0 ? "yes" : "no",
             (unsigned long)[[NSFileManager defaultManager] contentsOfDirectoryAtPath:root error:nil].count);

    NSFileManager *fm = [NSFileManager defaultManager];
    NSArray *all = [fm contentsOfDirectoryAtPath:root error:nil];
    NSMutableArray *ws = [NSMutableArray array];
    NSString *first = nil;
    for (NSString *e in all) {
        if ([e hasPrefix:@"workshop-"] || [e hasPrefix:@"ws-"]) { [ws addObject:e]; if (!first) first = e; }
    }
    if (first) {
        char cRel[600], cAbs[760];
        snprintf(cRel, sizeof cRel, "../mods/%s/modinfo.lua", [first UTF8String]);
        snprintf(cAbs, sizeof cAbs, "%s/%s/modinfo.lua", cDir, [first UTF8String]);
        struct stat s1, s2;
        dstm_log(@"[path] %@ modinfo: 相对 access=%d stat=%s | 绝对 access=%d stat=%s",
                 first, access(cRel, F_OK), stat(cRel, &s1) == 0 ? "yes" : "no",
                 access(cAbs, F_OK), stat(cAbs, &s2) == 0 ? "yes" : "no");
        NSArray *sub = [fm contentsOfDirectoryAtPath:[root stringByAppendingPathComponent:first] error:nil];
        dstm_log(@"[path] %@ 顶层 %lu 项: %@", first, (unsigned long)sub.count,
                 [sub subarrayWithRange:NSMakeRange(0, sub.count > 12 ? 12 : sub.count)]);
    }
    dstm_log(@"[path] 工坊目录=%@", ws);

    for (NSString *fn in [NSArray arrayWithObjects:@"manifest.dat", @".extmods_list", @"modsettings.lua", nil]) {
        NSString *fp = [root stringByAppendingPathComponent:fn];
        NSData *dd = [NSData dataWithContentsOfFile:fp];
        if (!dd) { dstm_log(@"[path] %@ 不存在", fn); continue; }
        NSString *magic = dd.length >= 8 ? [[NSString alloc] initWithBytes:dd.bytes length:8 encoding:NSUTF8StringEncoding] : nil;
        NSString *snip = dd.length <= 180 ? [[NSString alloc] initWithData:dd encoding:NSUTF8StringEncoding] : nil;
        dstm_log(@"[path] %@ = %lu B magic=%@%@", fn, (unsigned long)dd.length,
                 magic ?: @"-", snip ? [@" text=" stringByAppendingString:snip] : @"");
    }
}

/* 引擎日志里 "模组目录 ../mods/（外置）" 是相对路径，基准是进程运行时 CWD
 * （v24 实测 getcwd = .app 包内，所以 ../mods 打不到 Documents 里的模组）。
 * libmodmgr 的 mm_redirect(0xe8ab8) 相对分支只认 "../unsafedata/..."，帮不上。
 * 这里把 ../mods 所有可能的可写落点都做成指向真实模组目录的符号链接。 */
/* 安装标记 .dstm_mod.json：记录服务端 id 与显示名。
 * 需要它是因为同一工坊号可被两个模组共用（实测 workshop-3322803908 =
 * 云霄国度 / 云霄国度-五穿），只按目录名判断会把两者当成同一个，名字就串了。 */
static void dstm_write_marker(NSString *dir, NSString *idv, NSString *nm) {
    if (!dir.length || !idv.length) return;
    NSString *mf = [dir stringByAppendingPathComponent:@".dstm_mod.json"];
    NSData *d = [NSJSONSerialization dataWithJSONObject:@{@"id": idv, @"name": (nm.length ? nm : idv)}
                                          options:0 error:nil];
    if (d) [d writeToFile:mf atomically:YES];
}

static NSDictionary *dstm_marker_of(NSString *leaf) {
    if (!leaf.length) return nil;
    NSString *root = dstm_mods_root();
    NSFileManager *fm = [NSFileManager defaultManager];
    NSArray *tries = @[leaf, [leaf stringByAppendingString:@".disabled"], [leaf stringByAppendingString:@".off"]];
    for (NSString *c in tries) {
        NSString *mf = [[root stringByAppendingPathComponent:c] stringByAppendingPathComponent:@".dstm_mod.json"];
        if (![fm fileExistsAtPath:mf]) continue;
        NSData *d = [NSData dataWithContentsOfFile:mf];
        id j = d ? [NSJSONSerialization JSONObjectWithData:d options:0 error:nil] : nil;
        if ([j isKindOfClass:[NSDictionary class]]) return j;
    }
    return nil;
}

static NSString *dstm_marker_name(NSString *leaf) {
    NSDictionary *m = dstm_marker_of(leaf);
    return [m[@"name"] isKindOfClass:[NSString class]] ? m[@"name"] : nil;
}

/* v26：拉 iOS 原生格式的每日清单（DSTMMF01 加密容器），原样落到 mods/manifest.dat。
 * 这是 libmodmgr 唯一能解析的封装；v13~v23 我们往那里写的是自家 JSON（格式不对），
 * v24~v25 又干脆不写（文件缺失），两种都不是原版状态。服务端由 manifest_dat.py
 * 用逆向出的同一套 KDF 生成，已线上自测：验签通过、120 条、字段与原版一致。 */
/* v27：引擎 chdir 到 <bundle>/data 后用相对路径 "../mods/" 扫外置模组
 * （v26 实测 [path] getcwd = …/dontstarvetogether.app/data，且 ../mods access=-1）。
 * 所以真正的落点是 app 包内的 <bundle>/mods，而不是 Data 容器。这里尝试把它建起来：
 * 先整目录符号链；不行就建目录再逐个符号链每个模组；都失败也只打日志、不影响启动。 */
static void dstm_try_bundle_mods(const char *tag) {
    NSString *bundle = [[NSBundle mainBundle] bundlePath];
    NSString *target = [bundle stringByAppendingPathComponent:@"mods"];
    NSString *real = dstm_mods_root();
    NSFileManager *fm = [NSFileManager defaultManager];
    if ([fm fileExistsAtPath:target]) {
        NSString *tgt = [fm destinationOfSymbolicLinkAtPath:target error:nil];
        dstm_log(@"[bundle:%s] mods 已存在 -> %@", tag, tgt ?: @"(real dir)");
        return;
    }
    NSError *e1 = nil;
    if ([fm createSymbolicLinkAtPath:target withDestinationPath:real error:&e1]) {
        dstm_log(@"[bundle:%s] symlink OK %@", tag, target);
    } else {
        NSError *e2 = nil;
        if (![fm createDirectoryAtPath:target withIntermediateDirectories:NO attributes:nil error:&e2]) {
            dstm_log(@"[bundle:%s] 不可写 symlink=%@ mkdir=%@", tag,
                     e1.localizedDescription ?: @"-", e2.localizedDescription ?: @"-");
            return;
        }
        NSArray *all = [fm contentsOfDirectoryAtPath:real error:nil];
        NSInteger linked = 0;
        for (NSString *n in all) {
            NSError *e3 = nil;
            if ([fm createSymbolicLinkAtPath:[target stringByAppendingPathComponent:n]
                         withDestinationPath:[real stringByAppendingPathComponent:n] error:&e3]) linked++;
            else dstm_log(@"[bundle:%s] 逐条失败 %@: %@", tag, n, e3.localizedDescription ?: @"-");
        }
        dstm_log(@"[bundle:%s] 目录已建，逐条链接 %ld/%lu", tag, (long)linked, (unsigned long)all.count);
    }
    /* 用绝对路径复核目标确实存在，再看一个已知模组能不能命中 */
    struct stat st0;
    int dirOK = (stat([target UTF8String], &st0) == 0);
    NSArray *now = [fm contentsOfDirectoryAtPath:target error:nil];
    NSString *first = nil;
    for (NSString *n in now) {
        if ([n hasPrefix:@"workshop-"] || [n hasPrefix:@"ws-"]) { first = n; break; }
    }
    NSString *probe = first ? [target stringByAppendingPathComponent:
                                [first stringByAppendingPathComponent:@"modinfo.lua"]] : nil;
    dstm_log(@"[bundle:%s] 复核 stat=%d 条目=%lu 首个=%@ modinfo=%d", tag, dirOK,
             (unsigned long)now.count, first ?: @"-",
             probe ? (int)[fm fileExistsAtPath:probe] : 0);
}

/* v39：把原生清单明文落到原版同一个位置 Library/modmgr/manifest_cache.json。
 * 原版那个“识别每日清单”的长弹窗读的就是它；我们接管 auth_sync 后从来没写过。 */
static void dstm_fetch_manifest_cache(void) {
    /* 同一份缓存 6 小时内不重拉（check_updates 很频繁） */
    NSString *mm0 = [[NSHomeDirectory() stringByAppendingPathComponent:@"Library/modmgr"] stringByStandardizingPath];
    NSString *fp0 = [mm0 stringByAppendingPathComponent:@"manifest_cache.json"];
    NSDictionary *ex = [[NSFileManager defaultManager] attributesOfItemAtPath:fp0 error:nil];
    NSDate *mt = [ex[NSFileModificationDate] isKindOfClass:[NSDate class]] ? ex[NSFileModificationDate] : nil;
    if (mt && ([NSDate date].timeIntervalSince1970 - mt.timeIntervalSince1970) < 6 * 3600) {
        dstm_log(@"manifest_cache \u4ecd\u662f 6h \u5185\u7684\u65b0\u9c9c\u526f\u672c\uff0c\u8df3\u8fc7\u91cd\u62c9");
        return;
    }
    NSString *url = [NSString stringWithFormat:@"%@/api/game_manifest.json%@", kBase, dstm_tok_query()];
    NSURL *u = [NSURL URLWithString:url];
    if (!u) { dstm_log(@"manifest_cache: bad url"); return; }
    NSURLRequest *req = [NSURLRequest requestWithURL:u
                                   cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                               timeoutInterval:60];
    NSURLSession *ses = [NSURLSession sessionWithConfiguration:
                            [NSURLSessionConfiguration ephemeralSessionConfiguration]];
    [ses dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        NSInteger st = [resp isKindOfClass:[NSHTTPURLResponse class]] ? ((NSHTTPURLResponse *)resp).statusCode : 0;
        if (err || st != 200 || data.length < 64) {
            dstm_log(@"manifest_cache FAILED status=%ld err=%@ len=%lu",
                     (long)st, err.localizedDescription ?: @"-", (unsigned long)data.length);
            return;
        }
        /* \u53ea\u63a5\u542b items \u6570\u7ec4\u7684 JSON \u5bf9\u8c61\uff0c\u907f\u514d\u628a\u9519\u8bef\u9875\u5199\u8fdb\u53bb */
        id top = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
        if (![top isKindOfClass:[NSDictionary class]]) {
            dstm_log(@"manifest_cache \u4e0d\u662f JSON \u5bf9\u8c61\uff0c\u4e22\u5f03");
            return;
        }
        NSDictionary *obj = (NSDictionary *)top;
        if (![obj[@"items"] isKindOfClass:[NSArray class]]) {
            dstm_log(@"manifest_cache \u7f3a items \u6570\u7ec4\uff0c\u4e22\u5f03");
            return;
        }
        NSArray *arr = (NSArray *)obj[@"items"];
        NSFileManager *fm = [NSFileManager defaultManager];
        [fm createDirectoryAtPath:mm0 withIntermediateDirectories:YES attributes:nil error:nil];
        NSError *we = nil;
        if ([data writeToFile:fp0 options:NSDataWritingAtomic error:&we]) {
            dstm_log(@"manifest_cache saved: %lu B -> Library/modmgr/manifest_cache.json (items=%lu updated=%@)",
                     (unsigned long)data.length, (unsigned long)arr.count,
                     [obj[@"updated_at"] isKindOfClass:[NSString class]] ? obj[@"updated_at"] : @"-");
        } else {
            dstm_log(@"manifest_cache \u5199\u5165\u5931\u8d25: %@", we.localizedDescription);
        }
    }].resume;
}

static void dstm_fetch_native_manifest(void) {
    NSString *url = [NSString stringWithFormat:@"%@/api/game_manifest.dat%@", kBase, dstm_tok_query()];
    NSURL *u = [NSURL URLWithString:url];
    if (!u) { dstm_log(@"native manifest: bad url"); return; }
    NSURLRequest *req = [NSURLRequest requestWithURL:u
                                   cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                               timeoutInterval:60];
    NSURLSession *ses = [NSURLSession sessionWithConfiguration:
                            [NSURLSessionConfiguration ephemeralSessionConfiguration]];
    [ses dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        NSInteger st = [resp isKindOfClass:[NSHTTPURLResponse class]] ? ((NSHTTPURLResponse *)resp).statusCode : 0;
        if (err || st != 200 || data.length < 64) {
            dstm_log(@"native manifest FAILED status=%ld err=%@ len=%lu",
                     (long)st, err.localizedDescription ?: @"-", (unsigned long)data.length);
            return;
        }
        const unsigned char *b = (const unsigned char *)data.bytes;
        if (memcmp(b, "DSTMMF01", 8) != 0) {
            dstm_log(@"native manifest bad magic: %02x%02x%02x%02x%02x%02x%02x%02x",
                     b[0],b[1],b[2],b[3],b[4],b[5],b[6],b[7]);
            return;
        }
        NSString *path = [dstm_mods_dir() stringByAppendingPathComponent:@"manifest.dat"];
        NSError *we = nil;
        if ([data writeToFile:path options:NSDataWritingAtomic error:&we])
            dstm_log(@"native manifest saved: %lu B -> mods/manifest.dat", (unsigned long)data.length);
        else
            dstm_log(@"native manifest write fail: %@", we.localizedDescription ?: @"?");
    }].resume;
}


/* ---------- v33：原生 DSTMMOD1 (.dat) 支持 ----------
 * 依据：原版容器实测结构 [B1 16][B2 16][AES-256-CBC(DSTMMOD1 + u32 + zip + 尾部)][HMAC 32]，
 * kdf64 = libmodmgr 镜像两段异或，derived = HMAC(kdf,"dstm-modpack-v2.1"),
 * mac1 = HMAC(derived,"dstm2026"), encKey = SHA256(mac1||B1||"enc"), IV = B2。
 * 只解第一个 AES 块来验 magic，成本恒定，能挡住错误页/截断文件。 */

/* 返回 1 = 是合法 DSTMMOD1 容器；0 = 不是（错误页/zip/截断） */
static int dstm_dat_magic_ok(NSString *path) {
    FILE *f = fopen([path fileSystemRepresentation], "rb");
    if (!f) return 0;
    unsigned char hdr[48];
    if (fread(hdr, 1, 48, f) != 48) { fclose(f); return 0; }
    fclose(f);
    unsigned char derived[32], mac1[32], ek[32], iv[16], out[16];
    CCHmac(kCCHmacAlgSHA256, kDstmKdf, sizeof kDstmKdf, "dstm-modpack-v2.1", 17, derived);
    CCHmac(kCCHmacAlgSHA256, derived, 32, "dstm2026", 8, mac1);
    /* v34 修正：encKey = SHA256(mac1 || B1 || "enc")，那 3 个字节 v33 漏了，
     * 导致密钥错误、magic 永远验不过，把 121 个能正常下载的模组全部挡掉。
     * 离线用同一份线上文件复现：漏 "enc" 解出 ©Ã…，补上解出 DSTMMOD1。 */
    unsigned char cat[64];
    memcpy(cat, mac1, 32); memcpy(cat + 32, hdr, 16);
    memcpy(cat + 48, "enc", 3);
    CC_SHA256(cat, 51, ek);
    memcpy(iv, hdr + 16, 16);
    size_t moved = 0;
    CCCryptorStatus cs = CCCrypt(kCCDecrypt, kCCAlgorithmAES, 0, ek, 32, iv,
                                 hdr + 32, 16, out, 16, &moved);
    return (cs == kCCSuccess && memcmp(out, "DSTMMOD1", 8) == 0);
}

/* 原版导入器的取件目录：libmodmgr 在这里找 *.dat */
static NSString *dstm_stage_dir(void) {
    NSString *d = [[NSHomeDirectory() stringByAppendingPathComponent:@"Documents/DoNotStarveTogether"]
                   stringByAppendingPathComponent:@".modmgr"];
    [[NSFileManager defaultManager] createDirectoryAtPath:d withIntermediateDirectories:YES attributes:nil error:nil];
    return d;
}

static void dstm_link_mods_roots(void) {
    NSString *real = dstm_mods_root();
    NSString *data = NSHomeDirectory();
    NSArray *cands = @[ [data stringByAppendingPathComponent:@"Documents/mods"],
                        [data stringByAppendingPathComponent:@"mods"],
                        [data stringByAppendingPathComponent:@"Library/mods"],
                        [data stringByAppendingPathComponent:@"Library/Caches/mods"],
                        [data stringByAppendingPathComponent:@"tmp/mods"] ];
    NSFileManager *fm = [NSFileManager defaultManager];
    for (NSString *pth in cands) {
        if ([fm fileExistsAtPath:pth]) {
            NSString *tgt = [fm destinationOfSymbolicLinkAtPath:pth error:nil];
            dstm_log(@"[link] \u5df2\u5b58\u5728 %@ -> %@", pth, tgt ?: @"(real dir, keep)");
            continue;
        }
        NSString *par = [pth stringByDeletingLastPathComponent];
        [fm createDirectoryAtPath:par withIntermediateDirectories:YES attributes:nil error:nil];
        NSError *e = nil;
        if ([fm createSymbolicLinkAtPath:pth withDestinationPath:real error:&e])
            dstm_log(@"[link] OK %@", pth);
        else
            dstm_log(@"[link] fail %@: %@", pth, e.localizedDescription);
    }
}

/* 引擎日志里 "模组目录 ../mods/（外置）" 是相对路径，基准是进程运行时 CWD
 * （v24 实测 getcwd = .app 包内，所以 ../mods 打不到 Documents 里的模组）。
 * libmodmgr 的 mm_redirect(0xe8ab8) 相对分支只认 "../unsafedata/..."，帮不上。
 * 这里把 ../mods 所有可能的可写落点都做成指向真实模组目录的符号链接。 */

/* v31：补回被连带砍掉的原生“模组根登记”。本轮从底包逐项实测的证据链：
 *   - libmodmgr 里没有任何 chdir/fchdir 调用 ⇒ 引擎 CWD 不是关键；
 *   - mm_redirect(0xE8AB8) 相对分支 0xE8C34-0xE8C5C 只认 ../unsafedata ⇒ 它不管 ../mods；
 *   - 真正的登记函数 sub_e65d0（镜像内 0xE65D0）把字符串 strncpy 进映射根 0xB7DE14
 *     （先取锁 0xB7DE10、cap 0x3FF），而全镜像只有一个调用点 0x54A68，位于函数
 *     0x54460（1376 行）内，且该函数静态调用者为 0 ⇒ 只能经 ObjC 消息进入，
 *     属于砍掉夸克时一并消失的原生环节。
 * 原版真机（无 [DSTM-HOOK] 行）的模组同样落在 Documents/DoNotStarveTogether/mods，
 * mod_adapt import 与 v28 逐字相同 ⇒ 底层一直是对的，缺的就是这一步。
 * 零 interpose，只按原生约定调它自己的代码。 */
static void dstm_register_mod_root(const char *tag) {
    uintptr_t base = dstm_libmodmgr_base();
    if (!base) { dstm_log(@"[reg:%s] libmodmgr 未加载", tag); return; }
    const char *root = (const char *)(base + 0xB7DE14ULL);
    size_t before = strlen(root);
    NSString *mods = dstm_mods_root();
    const char *cmods = [mods UTF8String];
    if (!cmods) { dstm_log(@"[reg:%s] 路径转 UTF8 失败", tag); return; }
    ((void (*)(const char *))((void *)(uintptr_t)(base + 0xE65D0ULL)))(cmods);
    size_t after = strlen(root);
    dstm_log(@"[reg:%s] 调 0xE65D0(%@) 映射根 strlen %zu -> %zu 现值=%.160s",
             tag, mods, before, after, root);
}

static void dstm_do_start(id self, id cb, const char *tag) {
    dstm_log(@"start ALLOWED (%@ day=%@ v=%ld) via %s", @"manifest", g_manifest_day,
             (long)g_manifest_version, tag);
    dstm_manifest_migrate();
    { int al3 = dstm_align_from_disk(); dstm_log(@"启动前对齐本地已装模组与今日清单: %d 个", al3); }
    /* v32：不再调 0xE65D0 —— 它会把原生 unsafedata 映射根(125B)覆盖成 mods(111B) */
    dstm_path_diag();
    NSInteger moved = dstm_migrate_mod_dirs();
    if (moved) dstm_log(@"start: 已把 %ld 个中文目录模组改名为 workshop-*", (long)moved);
    dstm_mods_diag("pre-start");
    uintptr_t base = dstm_libmodmgr_base();
    if (!base) {
        dstm_log(@"start: libmodmgr base NOT FOUND");
        dstm_reply(self, cb, @{@"error": @"启动器组件未就绪，请重启后再试"});
        return;
    }
    dstm_seed_v5_session(base);
    dstm_reply(self, cb, @{});
    /* v17: 启动后定期快照 sha 槽状态与 g_vzip_size，定位 scripts.zip skipped 的层级 */
    if (cm_sha_status() != g_sha_logged_status) dstm_log_sha("pre-start");
    else dstm_log(@"[sha] pre-start %s", cm_sha_diag());
    for (int i = 0; i < 3; i++) {
        double after = (i == 0) ? 2.0 : (i == 1 ? 8.0 : 20.0);
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(after * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            dstm_log(@"[sha] start+%.0fs %s", after, cm_sha_diag());
            if (i == 2) dstm_mods_diag("start+20s");
            if (i == 0) { dstm_try_bundle_mods("2s"); dstm_mods_diag("start+2s"); dstm_path_diag(); }
            if (i == 2) dstm_path_diag();   /* 引擎跑起来后的 CWD 才是真相 */
        });
    }
    ((void (*)(void))(base + 0xa4804UL))();
}

/* v49：五穿服直连（room_join）。
 * 原生 room_join 在写 .dstm_auto_join.lua 前有一层「启动前安全校验」，依赖夸克每日
 * 票据流程留下的状态；我们走云端后该状态永远不成立 —— v48 日志里 9 次 js -> room_join
 * 没有一次出现 room_join armed，容器里也没有 mods/.dstm_auto_join.lua（原版有，109 B）。
 * 这里按原版产出的同样格式写 .dstm_auto_join.lua，然后走与 start 相同的原生启动管线
 * （dstm_do_start 会 reply 空包并调用 0xa4804 启动 + ktex prelaunch 预扫）。
 * 原版格式：return { ip="…", port=…, password="", ts=…, nonce="<16位hex>", is_pc=false } */
static void dstm_room_join(id self, id cb, NSDictionary *m) {
    NSString *ip = [m[@"ip"] isKindOfClass:[NSString class]]
        ? [(NSString *)m[@"ip"] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] : @"";
    NSInteger port = [m[@"port"] respondsToSelector:@selector(integerValue)] ? [m[@"port"] integerValue] : 10999;
    NSString *pwd = [m[@"password"] isKindOfClass:[NSString class]] ? (NSString *)m[@"password"] : @"";
    NSInteger tprof = [m[@"target_profile"] isKindOfClass:[NSNumber class]] ? [m[@"target_profile"] integerValue] : 0;
    if (!ip.length) {
        dstm_log(@"room_join: 空 IP 拒绝");
        dstm_reply(self, cb, @{@"ok": @NO, @"error": @"房间 IP 或端口无效"});
        return;
    }
    if (port <= 0 || port > 65535) port = 10999;
    uint64_t rnd = 0;
    for (int i = 0; i < 8; i++) rnd = (rnd << 8) | (uint64_t)(arc4random() & 0xff);
    NSString *nonce = [NSString stringWithFormat:@"%016llx", (unsigned long long)rnd];
    long long ts = (long long)[[NSDate date] timeIntervalSince1970];
    NSString *lua = [NSString stringWithFormat:
        @"return { ip=\"%@\", port=%ld, password=\"%@\", ts=%lld, nonce=\"%@\", is_pc=%@ }\n",
        ip, (long)port, pwd, ts, nonce, tprof == 1 ? @"true" : @"false"];
    NSString *p = [dstm_mods_root() stringByAppendingPathComponent:@".dstm_auto_join.lua"];
    NSError *we = nil;
    if (![lua writeToFile:p atomically:YES encoding:NSUTF8StringEncoding error:&we]) {
        dstm_log(@"room_join: 写 .dstm_auto_join.lua 失败: %@", we.localizedDescription);
        dstm_reply(self, cb, @{@"ok": @NO, @"error": @"写入自动直连载荷失败"});
        return;
    }
    dstm_log(@"room_join armed %@:%ld nonce=%@ (hook w1=1 w2=1)", ip, (long)port, nonce);
    NSString *reason = nil;
    if (dstm_manifest_valid_today(&reason)) { dstm_do_start(self, cb, "room_join"); return; }
    if (!g_token.length) {
        dstm_log(@"room_join BLOCKED: 清单无效且无 token (%@)", reason);
        dstm_reply(self, cb, @{@"ok": @NO, @"error": @"请先登录云账号并点「同步」，再启动游戏",
                               @"need_sync": @YES, @"need_login": @YES});
        return;
    }
    dstm_log(@"room_join gate stale(%@) -> 自动补同步", reason);
    dstm_fetch_manifest(nil, nil, ^(BOOL ok2, NSDictionary *j2, NSString *err2) {
        dispatch_async(dispatch_get_main_queue(), ^{
            NSString *r2 = nil;
            if (dstm_manifest_valid_today(&r2)) { dstm_do_start(self, cb, "room_join-after-sync"); return; }
            dstm_log(@"room_join BLOCKED after auto sync: %@", err2 ?: r2);
            dstm_reply(self, cb, @{@"ok": @NO, @"error": [NSString stringWithFormat:
                        @"自动同步今日云端清单失败：%@，请手动点「同步」", err2 ?: r2 ?: @"未知原因"], @"need_sync": @YES});
        });
    });
}


/* ============================================================================
 * v52：进房缺模组「一键云端补齐」（DSTM-ModSync）
 * 协议（来自 DSTM 版 scripts/networking.lua，读自 scripts.zip 的 networking.lua）：
 *   - 客户端缺服务器模组时先探 kleifileexists("../mods/.dstm_ms_cmd_ping")，存在才走这条路
 *   - 弹窗「缺少服务器模组 … 一键云端补齐」→ Lua 探 begin_<job> / add_<job>_<hex("mid@名")> /
 *     commit_<job>（commit 必须返回存在当 ack）→ 每 0.15s 探 done_/cancelled_/err_<job>
 *   - 探到 done_ 后：enable_server_mods → TheNet:ServerModsDownloadCompleted(true) 进房
 *     （若预连接已超时则用 __DSTM_LAST_JOIN_INFO 的 ip/port 重连）
 * 原版由 libmodmgr 的夸克补齐负责（所以会出现「尚未登录夸克网盘」）。v52 我们在
 * changmods.c 的 interpose 里抢先接管这些探测，命令进队列，这里按队列执行云端下载。
 * ========================================================================== */
extern int cm_mscmd_pop(char *out, int cap);

static NSMutableArray *g_ms_tokens = nil;
static NSString     *g_ms_job = nil;
static NSMutableSet *g_ms_finished = nil;
static int           g_ms_busy = 0;

/* 在已落盘的今日云端清单里按 mid 选条目；同 mid 多版本时按名字/标题相近优先 */
static NSDictionary *dstm_ms_pick_item(NSString *mid, NSString *title) {
    NSData *d = [NSData dataWithContentsOfFile:dstm_manifest_path()];
    NSDictionary *j = d ? dstm_json(d) : nil;
    NSArray *items = [j[@"items"] isKindOfClass:[NSArray class]] ? j[@"items"] : nil;
    NSDictionary *first = nil;
    for (id it in items) {
        if (![it isKindOfClass:[NSDictionary class]]) continue;
        NSDictionary *di = (NSDictionary *)it;
        NSString *m = [di[@"mid"] isKindOfClass:[NSString class]] ? di[@"mid"] : @"";
        if (![m isEqualToString:mid]) continue;
        if (!first) first = di;
        NSString *nm = [di[@"n"] isKindOfClass:[NSString class]] ? di[@"n"] : @"";
        if (title.length && nm.length &&
            ([nm isEqualToString:title] || [nm rangeOfString:title].location != NSNotFound ||
             [title rangeOfString:nm].location != NSNotFound))
            return di;
    }
    return first;
}

/* 从云服务器下载一个清单条目并导入（与 lib_download 单条同一条链路）；成功返回 nil，失败返回原因 */
static NSString *dstm_ms_install(NSDictionary *d) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *zs = [d[@"zp"] isKindOfClass:[NSString class]] ? d[@"zp"] : @"";
    NSString *um = [d[@"u"] isKindOfClass:[NSString class]] ? d[@"u"] : @"";
    NSString *md = [d[@"mid"] isKindOfClass:[NSString class]] ? d[@"mid"] : @"";
    NSString *nm = [d[@"n"] isKindOfClass:[NSString class]] ? d[@"n"] : (zs.length ? zs : md);
    NSString *tokq = dstm_tok_query();
    NSString *modsRoot = dstm_mods_root();
    [fm createDirectoryAtPath:modsRoot withIntermediateDirectories:YES attributes:nil error:nil];
    NSString *dirName = dstm_dir_name(nm, md, um, zs);
    NSString *dest = [modsRoot stringByAppendingPathComponent:dirName];
    if (dstm_is_mod_dir(modsRoot, dirName)) {
        dstm_log(@"[modsync] %@ 已在本地，跳过下载", dirName);
        return nil;
    }
    NSString *tmpZip = [NSTemporaryDirectory() stringByAppendingPathComponent:@"dstm_ms_mod.dat"];
    NSString *cands[4] = { zs, md, um, nm };
    NSString *dlerr = nil, *usedId = nil;
    int got = 0;
    for (int ci = 0; ci < 4 && !got; ci++) {
        NSString *idv = cands[ci];
        if (![idv isKindOfClass:[NSString class]] || !idv.length) continue;
        int dup = 0;
        for (int pj = 0; pj < ci; pj++)
            if ([idv isEqualToString:cands[pj]]) { dup = 1; break; }
        if (dup) continue;
        NSString *enc = [idv stringByAddingPercentEncodingWithAllowedCharacters:[NSCharacterSet URLPathAllowedCharacterSet]];
        NSString *url = [NSString stringWithFormat:@"%@/api/game_download/%@%@", kBase, enc, tokq];
        [fm removeItemAtPath:tmpZip error:nil];
        if (!dstm_dl_to_file(url, tmpZip, &dlerr)) continue;
        NSDictionary *af = [fm attributesOfItemAtPath:tmpZip error:nil];
        long long got_sz = af ? (long long)[af fileSize] : 0;
        char head[2] = { 0, 0 };
        FILE *hf = fopen([tmpZip fileSystemRepresentation], "rb");
        if (hf) { if (fread(head, 1, 1, hf) != 1) head[0] = 0; fclose(hf); }
        int mg = dstm_dat_magic_ok(tmpZip);
        if (got_sz >= 64 && head[0] != '{' && head[0] != '<') {
            got = 1; usedId = idv;
            if (!mg) dstm_log(@"[modsync] %@ magic 未验通(仍继续) size=%lld", nm, got_sz);
        } else {
            dlerr = [NSString stringWithFormat:@"返回内容不像模组包(size=%lld)", got_sz];
        }
    }
    if (!got) {
        [fm removeItemAtPath:tmpZip error:nil];
        dstm_log(@"[modsync] 下载失败 %@: %@", nm, dlerr ?: @"?");
        return [NSString stringWithFormat:@"下载「%@」失败：%@", nm, dlerr ?: @"未知错误"];
    }
    NSDictionary *fi = [fm attributesOfItemAtPath:tmpZip error:nil];
    long long dsize = fi ? [fi fileSize] : 0;
    NSString *stem = (zs.length ? zs : usedId);
    NSString *docsDir = [modsRoot stringByDeletingLastPathComponent];
    NSString *qkdl = [docsDir stringByAppendingPathComponent:@".modmgr/qk_dl"];
    [fm createDirectoryAtPath:qkdl withIntermediateDirectories:YES attributes:nil error:nil];
    NSString *datFile = [qkdl stringByAppendingPathComponent:[stem stringByAppendingString:@".dat"]];
    [fm removeItemAtPath:datFile error:nil];
    BOOL moved = [fm moveItemAtPath:tmpZip toPath:datFile error:nil];
    if (!moved) { [fm copyItemAtPath:tmpZip toPath:datFile error:nil]; moved = [fm fileExistsAtPath:datFile]; }
    if (!moved) {
        [fm removeItemAtPath:tmpZip error:nil];
        dstm_log(@"[modsync] 落盘失败 %@", nm);
        return [NSString stringWithFormat:@"落盘「%@」失败", nm];
    }
    for (NSString *suf in @[@"", @".disabled", @".off"]) {
        [fm removeItemAtPath:[dest stringByAppendingString:suf] error:nil];
    }
    dstm_native_doimport(@[[NSURL fileURLWithPath:datFile]]);
    [fm removeItemAtPath:tmpZip error:nil];
    int rc = [fm fileExistsAtPath:dest] ? 1 : 0;
    dstm_log(@"[modsync] %@ -> %@ 原生doImport=%d (dat=%lld)", nm, dirName, rc, dsize);
    if (rc <= 0) {
        NSString *inner = [NSTemporaryDirectory() stringByAppendingPathComponent:@"dstm_mod_inner.zip"];
        [fm removeItemAtPath:inner error:nil];
        if (!dstm_dat_unpack(datFile, inner)) {
            [fm removeItemAtPath:datFile error:nil];
            dstm_log(@"[modsync] 解包失败 %@ (%lld)", nm, dsize);
            return [NSString stringWithFormat:@"解包「%@」失败", nm];
        }
        rc = dstm_zip_extract([inner fileSystemRepresentation], [dest fileSystemRepresentation]);
        [fm removeItemAtPath:inner error:nil];
        [fm removeItemAtPath:datFile error:nil];
        dstm_log(@"[modsync] 回退自解包 %@ -> %@ rc=%d", nm, dirName, rc);
        if (rc <= 0) return [NSString stringWithFormat:@"解压「%@」失败", nm];
    }
    dstm_fix_single_root(dest);
    dstm_write_marker(dest, (usedId.length ? usedId : md), nm);
    NSString *muid = dstm_manifest_uid(md, nm, stem);
    dstm_library_add(dirName, nm, md, (muid.length ? muid : um), nil);
    dstm_log(@"[modsync] %@ 安装完成 -> %@", nm, dirName);
    return nil;
}

/* 执行一次补齐任务：tokens = ["mid@title", ...] */
static void dstm_modsync_run(NSString *job, NSArray *toks) {
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
        NSMutableArray *fails = [NSMutableArray array];
        NSFileManager *fm = [NSFileManager defaultManager];
        NSString *modsRoot = dstm_mods_root();
        for (NSString *tok in toks) {
            if (![tok isKindOfClass:[NSString class]] || !tok.length) continue;
            NSString *mid = tok, *title = @"";
            NSRange r = [tok rangeOfString:@"@"];
            if (r.location != NSNotFound) {
                mid = [tok substringToIndex:r.location];
                title = [tok substringFromIndex:r.location + 1];
            }
            NSDictionary *it = dstm_ms_pick_item(mid, title);
            if (!it) {
                dstm_log(@"[modsync] 清单里没有 %@（%@）", mid, title);
                [fails addObject:[NSString stringWithFormat:@"云端清单里没有 %@", mid]];
                continue;
            }
            NSString *err = dstm_ms_install(it);
            if (err) [fails addObject:err];
        }
        if (fails.count == 0) dstm_refresh_modsettings();
        /* 成败都写 done_<job>：成功时 Lua 落盘校验通过直接进房；失败时 Lua 的落盘校验
         * 会给出「模组落盘校验未通过：<名>」的中文提示（不走原生 err_ 文案，避免出现夸克字样）。 */
        NSString *fp = [modsRoot stringByAppendingPathComponent:
                        [NSString stringWithFormat:@".dstm_ms_cmd_done_%@", job]];
        [@"ok" writeToFile:fp atomically:YES encoding:NSUTF8StringEncoding error:nil];
        dstm_log(@"[modsync] job=%@ 结束: tokens=%lu fails=%lu -> %@",
                 job, (unsigned long)toks.count, (unsigned long)fails.count, fp.lastPathComponent);
        if (fails.count) dstm_log(@"[modsync] fails: %@", [fails componentsJoinedByString:@" | "]);
        g_ms_busy = 0;
    });
}

static void dstm_modsync_poll(void) {
    char buf[256];
    while (cm_mscmd_pop(buf, sizeof(buf))) {
        NSString *name = [NSString stringWithUTF8String:buf];
        if (!name.length || name.length <= 13) continue;
        NSString *rest = [name substringFromIndex:13];   /* 去掉 ".dstm_ms_cmd_" */
        if ([rest hasPrefix:@"begin_"]) {
            NSString *job = [rest substringFromIndex:6];
            if (!g_ms_job || ![g_ms_job isEqualToString:job]) {
                g_ms_job = job;
                g_ms_tokens = [NSMutableArray array];
            }
            dstm_log(@"[modsync] begin job=%@", job);
        } else if ([rest hasPrefix:@"add_"]) {
            NSString *tail = [rest substringFromIndex:4];   /* <job>_<hex> */
            NSRange us = [tail rangeOfString:@"_"];
            if (us.location == NSNotFound) continue;
            NSString *job = [tail substringToIndex:us.location];
            NSString *hex = [tail substringFromIndex:us.location + 1];
            if (!g_ms_job || ![g_ms_job isEqualToString:job]) {
                g_ms_job = job;
                g_ms_tokens = [NSMutableArray array];
            }
            NSMutableData *bd = [NSMutableData data];
            for (NSUInteger i = 0; i + 1 < hex.length; i += 2) {
                unsigned b = 0;
                NSScanner *sc = [NSScanner scannerWithString:[hex substringWithRange:NSMakeRange(i, 2)]];
                if (![sc scanHexInt:&b]) b = 0;
                unsigned char c = (unsigned char)b;
                [bd appendBytes:&c length:1];
            }
            NSString *tok = [[NSString alloc] initWithData:bd encoding:NSUTF8StringEncoding];
            if (tok.length && ![g_ms_tokens containsObject:tok]) [g_ms_tokens addObject:tok];
            dstm_log(@"[modsync] add job=%@ token=%@", job, tok ?: @"?");
        } else if ([rest hasPrefix:@"commit_"]) {
            NSString *job = [rest substringFromIndex:7];
            if (!g_ms_finished) g_ms_finished = [NSMutableSet set];
            if ([g_ms_finished containsObject:job]) continue;
            [g_ms_finished addObject:job];
            NSArray *toks = (g_ms_job && [g_ms_job isEqualToString:job]) ? [g_ms_tokens copy] : @[];
            dstm_log(@"[modsync] commit job=%@ tokens=%lu -> 云端补齐", job, (unsigned long)toks.count);
            dstm_modsync_run(job, toks);
        }
    }
}

static void dstm_modsync_timer_start(void) {
    static int started = 0;
    static dispatch_source_t timer = NULL;
    if (started) return;
    started = 1;
    dispatch_queue_t q = dispatch_queue_create("dstm.modsync", DISPATCH_QUEUE_SERIAL);
    timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, q);
    dispatch_source_set_timer(timer, dispatch_time(DISPATCH_TIME_NOW, 0),
                              (uint64_t)250 * NSEC_PER_MSEC, (uint64_t)80 * NSEC_PER_MSEC);
    dispatch_source_set_event_handler(timer, ^{ dstm_modsync_poll(); });
    dispatch_resume(timer);
    dstm_log(@"[modsync] 云端补齐桥已启动 (poll 250ms)");
}

static void dstm_handle(id self, SEL _cmd, id msg) {
    if ([msg isKindOfClass:[NSDictionary class]]) {
        NSDictionary *m = (NSDictionary *)msg;
        id cmdObj = m[@"cmd"];
        NSString *cmd = [cmdObj isKindOfClass:[NSString class]] ? cmdObj : nil;
        id cb = m[@"cb"];
        if (cmd.length) {
            if ([cmd isEqualToString:@"auth_sync"]) { dstm_auth_sync(self, cb, m); return; }
            if ([cmd isEqualToString:@"lib_list"]) { dstm_lib_list(self, cb); return; }
            if ([cmd isEqualToString:@"lib_download"]) { dstm_lib_download(self, cb, m); return; }
            if ([cmd isEqualToString:@"check_updates"]) { dstm_check_updates(self, cb); return; }
            if ([cmd isEqualToString:@"controlled_room_mods"]) { dstm_controlled_room_mods(self, cb, m); return; }
            if ([cmd isEqualToString:@"enable_mods_batch"]) { dstm_enable_mods_batch(self, cb, m); return; }
            if ([cmd isEqualToString:@"et_join_room"] || [cmd isEqualToString:@"nya_join_room"]) {
                /* v52：原生 et_join_room / nya_join_room 在内部用 C 调用再派发一次 room_join，
                 * 绕过本 hook；而 native room_join 的「启动前安全校验」依赖夸克每日票据
                 * （走云服务器后永不成立）→ 调用方只拿到错误，UI 弹「无法秒进组内房间」。
                 * 这里直接拿 vip/port/password/target_profile 走我们自己的 room_join：
                 * 写同格式 .dstm_auto_join.lua → 与 start 相同的原生启动管线。
                 * 原生多做的只是 EasyTier port_forward(127.0.0.1→vip:port)；组网隧道是
                 * L3，直连 vip 即可（v49 五穿外部 IP 直连已验证同一条链路）。 */
                NSMutableDictionary *mj = [NSMutableDictionary dictionary];
                id ipv = m[@"vip"] ?: m[@"ip"];
                mj[@"ip"] = [ipv isKindOfClass:[NSString class]] ? ipv : @"";
                mj[@"port"] = m[@"port"] ?: @10999;
                mj[@"password"] = m[@"password"] ?: @"";
                mj[@"target_profile"] = m[@"target_profile"] ?: @0;
                dstm_log(@"cmd %@ -> hook room_join (vip=%@ port=%@)", cmd, mj[@"ip"], mj[@"port"]);
                dstm_room_join(self, cb, mj);
                return;
            }
            if ([cmd isEqualToString:@"room_join"]) { dstm_room_join(self, cb, m); return; }
            if ([cmd isEqualToString:@"cancel"]) {
                g_cancel_download = 1;
                dstm_log(@"cmd cancel -> stop cloud download after current mod");
                dstm_reply(self, cb, @{@"ok": @YES});
                return;
            }
            if ([cmd isEqualToString:@"start"]) {
                NSString *reason = nil;
                if (dstm_manifest_valid_today(&reason)) { dstm_do_start(self, cb, "gate-ok"); return; }
                /* v23：清单过期时不再直接弹"请先同步"，先自动补一次同步再判定。
                 * 触发场景：重装 App（Documents 被清）或跨天后直接进房间。 */
                if (!g_token.length) {
                    dstm_log(@"start BLOCKED: 清单无效且无云账号 token (%@)", reason);
                    dstm_reply(self, cb, @{@"error": @"请先登录云账号并点「同步」，再启动游戏",
                                           @"need_sync": @YES, @"need_login": @YES});
                    return;
                }
                dstm_log(@"start gate stale(%@) -> 自动补同步", reason);
                dstm_fetch_manifest(nil, nil, ^(BOOL ok2, NSDictionary *j2, NSString *err2) {
                    dispatch_async(dispatch_get_main_queue(), ^{
                        NSString *r2 = nil;
                        if (dstm_manifest_valid_today(&r2)) { dstm_do_start(self, cb, "gate-after-sync"); return; }
                        dstm_log(@"start BLOCKED after auto sync: %@", err2 ?: r2);
                        dstm_reply(self, cb, @{@"error": [NSString stringWithFormat:
                                    @"自动同步今日云端清单失败：%@，请手动点「同步」",
                                    err2 ?: r2 ?: @"未知原因"], @"need_sync": @YES});
                    });
                });
                return;
            }
            if ([cmd hasPrefix:@"qk_"]) {
                /* 夸克登录/打开/复制/登出等命令全部吞掉，只回空包，不拉起夸克 */
                dstm_log(@"swallow quark cmd: %@", cmd);
                dstm_reply(self, cb, @{});
                return;
            }
        }
    }
    if (g_orig_handle) ((void (*)(id, SEL, id))g_orig_handle)(self, _cmd, msg);
}

/* ---------------- v55：设备标识放钥匙串（卸载重装不变） ----------------
 * 登录页 JS 的 device 优先用 window.__DSTM_DEV_ID__（下面的 dstm_start_scheme 把本函数
 * 取到的号注入进 ui.html）；旧版/兜底才用 localStorage 的 dstm_device_id。
 * 钥匙串条目不随 App 卸载清除：删了 App 重装，拿到的还是同一个号。
 * 自助改密不解绑（服务端 v55）；换真机才需要管理员后台「解绑设备」。 */
static NSString *dstm_device_id(void) {
    static NSString *cached = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSDictionary *q = @{ (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
                             (__bridge id)kSecAttrService: @"dstm.cloud.device",
                             (__bridge id)kSecAttrAccount: @"device_id",
                             (__bridge id)kSecReturnData: @YES,
                             (__bridge id)kSecMatchLimit: (__bridge id)kSecMatchLimitOne };
        CFTypeRef res = NULL;
        OSStatus st = SecItemCopyMatching((__bridge CFDictionaryRef)q, &res);
        NSString *v = nil;
        if (st == errSecSuccess && res) {
            NSData *d = (__bridge_transfer NSData *)res;
            v = [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding];
            if (v.length < 8) v = nil;
        }
        if (!v) {
            unsigned char rnd[12];
            arc4random_buf(rnd, sizeof rnd);
            NSMutableString *h = [NSMutableString stringWithString:@"k"];
            for (int i = 0; i < 12; i++) [h appendFormat:@"%02x", rnd[i]];
            v = [h copy];
            NSDictionary *add = @{ (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
                                   (__bridge id)kSecAttrService: @"dstm.cloud.device",
                                   (__bridge id)kSecAttrAccount: @"device_id",
                                   (__bridge id)kSecAttrAccessible: (__bridge id)kSecAttrAccessibleAfterFirstUnlock,
                                   (__bridge id)kSecValueData: [v dataUsingEncoding:NSUTF8StringEncoding] };
            OSStatus a = SecItemAdd((__bridge CFDictionaryRef)add, NULL);
            dstm_log(@"keychain device id: created (SecItemAdd=%ld)", (long)a);
            if (a != errSecSuccess && a != errSecDuplicateItem) {
                /* 钥匙串不可用（极少见）：退回内存号，功能不受阻，只是重装会变 */
            }
        } else {
            dstm_log(@"keychain device id: loaded (%lu chars)", (unsigned long)v.length);
        }
        cached = v ?: @"";
    });
    return cached.length ? cached : nil;
}

/* ---------------- v57：云 UI 本地缓存（断网仍然用云 UI，不回退会弹夸克登录的原版内嵌 UI） ----------------
 * v55 真机事故（23:14:15）：断网 → "cloud ui fetch failed -> fallback embedded ui"
 *   = 原版内嵌 UI（带夸克登录门禁）→ 界面弹「请登录夸克」/ js -> qk_login_app。
 * 修法：每次成功拿到云 UI 就原样落盘 .modmgr/ui_cache.html；断网时优先用缓存副本下发。
 * 缓存也没有（从没联网成功过）才回退原版内嵌 UI。 */
static NSString *dstm_ui_cache_path(void) {
    NSString *docs = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/DoNotStarveTogether"];
    NSString *stage = [docs stringByAppendingPathComponent:@".modmgr"];
    [[NSFileManager defaultManager] createDirectoryAtPath:stage withIntermediateDirectories:YES attributes:nil error:nil];
    return [stage stringByAppendingPathComponent:@"ui_cache.html"];
}
static void dstm_ui_cache_save(NSData *data) {
    if (data.length < 1024) return;
    @try {
        NSError *e = nil;
        if (![data writeToFile:dstm_ui_cache_path() options:NSDataWritingAtomic error:&e])
            dstm_log(@"ui cache save failed: %@", e.localizedDescription ?: @"?");
    } @catch (NSException *ex) { dstm_log(@"ui cache save exception: %@", ex); }
}
static NSData *dstm_ui_cache_load(void) {
    @try { return [NSData dataWithContentsOfFile:dstm_ui_cache_path()]; }
    @catch (NSException *ex) { return nil; }
}

/* ---------------- v58：内建离线兜底页（永远不回退原版内嵌 UI → 夸克登录永不出现） ----------------
 * 下发顺序：云 UI（在线）→ .modmgr/ui_cache.html（上次缓存的云 UI）→ 本页（dylib 内置）。
 * 本页只有：自动重连探测（连上云端即 reload 进云 UI）+ 手动重试 + 直接启动游戏（走 native start 命令）。
 * 原版内嵌 UI（带夸克登录门禁）彻底不走。 */
static NSString *dstm_offline_page(void) {
    static NSString *html = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        html = @"<!DOCTYPE html><html lang='zh-CN'><head><meta charset='utf-8'>"
        @"<meta name='viewport' content='width=device-width,initial-scale=1,user-scalable=no'><title>离线模式</title>"
        @"<style>html,body{margin:0;height:100%;background:#12100e;color:#f3e8d2;font-family:-apple-system,'PingFang SC','Microsoft YaHei',sans-serif}"
        @".wrap{height:100%;display:flex;align-items:center;justify-content:center;padding:24px;box-sizing:border-box}"
        @".card{width:100%;max-width:390px;background:rgba(30,25,18,.92);border:1px solid rgba(229,172,79,.4);border-radius:20px;padding:30px 24px;box-shadow:0 18px 50px rgba(0,0,0,.5);text-align:center}"
        @".badge{display:inline-block;font-size:12px;letter-spacing:2px;color:#e5ac4f;border:1px solid rgba(229,172,79,.45);border-radius:999px;padding:4px 12px;margin-bottom:14px}"
        @"h1{font-size:20px;margin:0 0 10px;letter-spacing:1px}p{font-size:13px;line-height:1.7;color:#cdbfa8;margin:0 0 18px}"
        @".btn{display:block;width:100%;box-sizing:border-box;padding:13px;border:none;border-radius:13px;font-size:15px;font-weight:700;letter-spacing:1px;cursor:pointer;margin-top:10px}"
        @".pri{background:linear-gradient(180deg,#f4cd7d,#dda444 46%,#a86a24);color:#2a1808;box-shadow:0 8px 22px rgba(201,130,50,.4)}"
        @".ghost{background:rgba(255,255,255,.08);color:#e8d9bd;border:1px solid rgba(229,172,79,.35)}"
        @".msg{font-size:12px;color:#c99b5a;margin-top:12px;min-height:16px}"
        @".dot{display:inline-block;width:7px;height:7px;border-radius:50%;background:#e5ac4f;margin-right:6px;animation:bk 1.2s infinite}"
        @"@keyframes bk{0%,100%{opacity:.25}50%{opacity:1}}</style></head><body><div class='wrap'><div class='card'>"
        @"<span class='badge'>离线模式</span><h1>暂时无法连接云端</h1>"
        @"<p><span class='dot'></span>正在自动尝试重新连接云端并加载界面…<br>连上网络后会自动进入；今天已同步过清单时可直接启动游戏。</p>"
        @"<button class='btn pri' id='b-start'>▶  启动游戏</button>"
        @"<button class='btn ghost' id='b-retry'>重试加载界面</button>"
        @"<div class='msg' id='msg'></div></div></div><script>"
        @"var P={},N=0;window.MM={_cb:function(id,d){var f=P[id];delete P[id];if(f)f(d);},_ev:function(){}};"
        @"function mmCall(cmd,args){return new Promise(function(res){var id=++N;P[id]=res;var m={cmd:cmd,cb:id};if(args)for(var k in args)m[k]=args[k];"
        @"try{window.webkit.messageHandlers.mm.postMessage(m);}catch(e){res({ok:false,error:String(e)});}});}"
        @"function show(t){document.getElementById('msg').textContent=t||'';}"
        @"document.getElementById('b-retry').onclick=function(){location.reload();};"
        @"document.getElementById('b-start').onclick=function(){var b=this;b.disabled=true;show('正在启动游戏…');"
        @"mmCall('start',{}).then(function(r){b.disabled=false;if(r&&r.ok===false)show((r&&r.error)||'启动失败');else show('');}).catch(function(e){b.disabled=false;show(String(e));});};"
        @"setInterval(function(){try{fetch('http://116.62.42.84/ui.html?_='+Date.now(),{cache:'no-store'}).then(function(r){return r.text();}).then(function(t){"
        @"if(t&&t.length>1024&&(t.indexOf('<html')>=0||t.indexOf('<!DOCTYPE')>=0||t.indexOf('<!doctype')>=0))location.reload();}).catch(function(){});}catch(e){}},5000);"
        @"</script></body></html>";
    });
    return html;
}

/* 把 window.__DSTM_DEV_ID__ 注入到云 UI 的 </head> 前（只注入到云 UI；失败原样下发不阻断） */
static NSData *dstm_inject_device_id(NSData *data) {
    NSString *did = dstm_device_id();
    if (!did.length || !data.length) return data;
    NSString *html = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
    if (!html.length) return data;
    NSString *inj = [NSString stringWithFormat:@"<script>window.__DSTM_DEV_ID__='%@';</script>", did];
    NSRange hr = [html rangeOfString:@"</head>" options:NSCaseInsensitiveSearch];
    NSString *out = nil;
    if (hr.location != NSNotFound)
        out = [html stringByReplacingCharactersInRange:hr withString:[inj stringByAppendingString:@"</head>"]];
    else
        out = [inj stringByAppendingString:html];
    NSData *nd = [out dataUsingEncoding:NSUTF8StringEncoding];
    return nd.length ? nd : data;
}

/* ---------------- mm:// 资源拦截：ui.html 走云服务器 ---------------- */
static void dstm_start_scheme(id self, SEL _cmd, id webView, id task) {
    @try {
        NSURL *url = [task respondsToSelector:@selector(request)] ? [[task request] URL] : nil;
        NSString *path = url.path ?: @"/";
        if ([path isEqualToString:@"/"] || [path isEqualToString:@"/ui.html"]) {
            NSString *ui = [kBase stringByAppendingString:@"/ui.html"];
            dstm_log(@"scheme ui request -> %@", ui);
            NSURLRequest *req = [NSURLRequest requestWithURL:[NSURL URLWithString:ui]
                                                 cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                                             timeoutInterval:10.0];
            [[[NSURLSession sharedSession] dataTaskWithRequest:req
                completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
                    BOOL good = (!err && data.length > 1024);
                    if (good) {
                        /* 简单确认拿到的是 HTML 而不是错误页 */
                        NSData *head = [data subdataWithRange:NSMakeRange(0, MIN(data.length, 512))];
                        NSString *hs = [[NSString alloc] initWithData:head encoding:NSUTF8StringEncoding] ?: @"";
                        if (!([hs rangeOfString:@"<html" options:NSCaseInsensitiveSearch].location != NSNotFound ||
                              [hs rangeOfString:@"<!doctype" options:NSCaseInsensitiveSearch].location != NSNotFound)) {
                            good = NO;
                        }
                    }
                    if (good) dstm_ui_cache_save(data);   /* v57：云 UI 落盘缓存，断网时用 */
                    dispatch_async(dispatch_get_main_queue(), ^{
                        if (good) {
                            @try {
                                /* v55：把钥匙串设备号注入页面（window.__DSTM_DEV_ID__），登录时优先使用 */
                                NSData *outData = data;
                                int devInj = 0;
                                @try {
                                    NSData *nd = dstm_inject_device_id(data);
                                    if (nd.length) { outData = nd; devInj = (nd.length != data.length); }
                                } @catch (NSException *ie) {
                                    dstm_log(@"device id inject exception: %@", ie);
                                }
                                NSURLResponse *r = [[NSURLResponse alloc] initWithURL:url
                                                                             MIMEType:@"text/html"
                                                                expectedContentLength:(NSInteger)outData.length
                                                                 textEncodingName:@"utf-8"];
                                [task didReceiveResponse:r];
                                [task didReceiveData:outData];
                                [task didFinish];
                                dstm_log(@"cloud ui served: %lu bytes (device=%d)", (unsigned long)outData.length, devInj);
                            } @catch (NSException *e) {
                                dstm_log(@"cloud ui deliver exception: %@", e);
                            }
                        } else {
                            /* v58：断网/拉取失败 → 有缓存用缓存云 UI；没缓存用 dylib 内置离线页。绝不回退原版内嵌 UI（夸克登录永不出现） */
                            NSData *cached = dstm_ui_cache_load();
                            NSData *outData = nil;
                            BOOL fromCache = NO;
                            if (cached.length > 1024) {
                                @try { outData = dstm_inject_device_id(cached) ?: cached; fromCache = YES; } @catch (NSException *ie2) { outData = nil; }
                            }
                            if (!outData.length) {
                                outData = [dstm_offline_page() dataUsingEncoding:NSUTF8StringEncoding];
                                fromCache = NO;
                            }
                            @try {
                                NSURLResponse *r = [[NSURLResponse alloc] initWithURL:url
                                                                             MIMEType:@"text/html"
                                                                expectedContentLength:(NSInteger)outData.length
                                                                 textEncodingName:@"utf-8"];
                                [task didReceiveResponse:r];
                                [task didReceiveData:outData];
                                [task didFinish];
                                if (fromCache)
                                    dstm_log(@"cloud ui fetch failed: %@ -> served CACHED ui: %lu bytes",
                                             err ? err.localizedDescription : @"bad body", (unsigned long)outData.length);
                                else
                                    dstm_log(@"cloud ui fetch failed: %@ -> no cache -> served BUILTIN offline page: %lu bytes (no quark ui)",
                                             err ? err.localizedDescription : @"bad body", (unsigned long)outData.length);
                            } @catch (NSException *e) {
                                dstm_log(@"offline ui deliver exception: %@", e);
                            }
                        }
                    });
                }] resume];
            return;
        }
    } @catch (NSException *e) {
        dstm_log(@"scheme hook exception: %@", e);
    }
    if (g_orig_scheme) ((void (*)(id, SEL, id, id))g_orig_scheme)(self, _cmd, webView, task);
}

/* ---------------- 运行时绕过原生 "hardened gate" 启动检查 ----------------
 * libmodmgr 的启动函数（镜像偏移 0x39024）在真正挂载模组/进入游戏前检查
 * pass(每日票据) / dis(禁用文案) / tok / pair 四个条件，不满足就返回
 * "start blocked by hardened gate"，UI 便弹“请先同步”。
 * 原生票据由夸克流程签发，我们走云服务器后该状态永远不成立，因此在进程内
 * 把这四条跳去 blocked 指令 NOP 掉（只改内存代码页，不改磁盘文件）：
 *   0x39140 cbz  w21, blocked
 *   0x39144 cbnz x22, blocked
 *   0x39148 cbz  w23, blocked
 *   0x3914c cbz  w0,  blocked
 */
static void dstm_patch_start_gate(void) {
    static int patched = 0;
    if (patched) return;
    uintptr_t base = 0;
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char *nm = _dyld_get_image_name(i);
        if (nm && strstr(nm, "libmodmgr.dylib")) {
            base = (uintptr_t)_dyld_get_image_header(i);
            break;
        }
    }
    if (!base) { dstm_log(@"start-gate: libmodmgr image NOT FOUND"); return; }
    uintptr_t addr = base + 0x39140UL;
    uint32_t *p = (uint32_t *)addr;
    /* 2026-12-19 定论：绝不改 libmodmgr 的 __TEXT,__text。
     * 0xeb0b0 会对整个 __text 节算 SHA256，写进 0xeabe0 的 128B 表，
     * 再经 0xea99c 派生 key、0xea5ec 用 HMAC 选出
     * <bundle>/<dir>/<16hex><suffix> 这 31 个加密分片之一来还原虚拟 scripts.zip。
     * 只要 __text 有一个字节不同（运行时 NOP 同样算），SHA256 就变、分片路径全错、
     * 引擎 "Mounting ... scripts.zip skipped." -> main.lua 加载失败 -> 卡住。
     * 磁盘级 NOP 与运行时 vm_protect NOP 都必须停掉（后者还会触发 v6 那种闪退）。 */
    if (p[0] == 0xD503201Fu) {
        dstm_log(@"start-gate: disk NOP present (virtual zip hash CHANGED)");
    } else {
        dstm_log(@"start-gate: original libmodmgr, runtime patch DISABLED (__text kept intact)");
    }
    patched = 1;
}

static int g_harvest_n = 0;
static void dstm_harvest_tick(void) {
    dstm_log(@"[harvest %d] %s", ++g_harvest_n, cm_sha_brief());
    if (g_harvest_n < 45) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(20 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{ dstm_harvest_tick(); });
    } else {
        dstm_log(@"[harvest] done %d snapshots, log is ready to send back", g_harvest_n);
    }
}

/* ---------------- 安装 hook ---------------- */
static int g_install_tries = 0;
static void dstm_install(void) {
    Class cls = objc_getClass("_SDLHostLayerViewController");
    if (!cls) return;
#if DSTM_HARVEST
    static int harvest_on = 0;
    cm_install_sha_hook();
    if (!harvest_on) {
        harvest_on = 1;
        dstm_log(@"HARVEST build: mm:// and UI fully native, keep sha slot patch + periodic snapshot");
        dstm_log(@"[harvest 0] %s", cm_sha_brief());
        dstm_harvest_tick();
    }
    return;
#endif
    Method m = class_getInstanceMethod(cls, sel_registerName("handle:"));
    if (m && !g_orig_handle) {
        g_orig_handle = method_setImplementation(m, (IMP)dstm_handle);
        dstm_log(@"swizzled handle: (orig=%p)", g_orig_handle);
    }
    Method s = class_getInstanceMethod(cls, sel_registerName("webView:startURLSchemeTask:"));
    if (s && !g_orig_scheme) {
        g_orig_scheme = method_setImplementation(s, (IMP)dstm_start_scheme);
        dstm_log(@"swizzled webView:startURLSchemeTask: (orig=%p)", g_orig_scheme);
    }
    if (!m) dstm_log(@"handle: NOT FOUND");
    if (!s) dstm_log(@"webView:startURLSchemeTask: NOT FOUND");
    dstm_patch_start_gate();
    /* 只 patch libmodmgr 内 _CC_SHA256 的 __la_symbol_ptr 槽，纠正 __text 自检哈希 */
    cm_install_sha_hook();
    if (cm_sha_status() != g_sha_logged_status) dstm_log_sha("install@vc");
}

static void dstm_try_install(void) {
    /* 轮询期间顺便重试槽补丁（ctor 时若镜像/槽未就绪也能补上） */
    if (cm_sha_status() != 4) {
        cm_install_sha_hook();
        if (cm_sha_status() != g_sha_logged_status) dstm_log_sha("retry");
    }
    if (objc_getClass("_SDLHostLayerViewController")) { dstm_install(); return; }
    if (++g_install_tries < 100) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.2 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{ dstm_try_install(); });
    } else {
        dstm_log(@"host VC class NOT FOUND after retries");
    }
}

__attribute__((constructor)) static void dstm_hook_ctor(void) {
    dstm_log(@"cloud hook ctor, base=%@", kBase);
    /* v17: 镜像已全部映射， ctor 里立刻先打一次槽（只比 dstm_log_sha 不安装是个漏洞），
     * 别等 _SDLHostLayerViewController 出现，以先于一切虚拟 zip 计筩。 */
    {
        /* v43：v38d 的诊断转储（dstm_scripts_dump.zip, 19MB）是调试遗留，用户设备上要清掉 */
        NSString *dd = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/DoNotStarveTogether"];
        NSFileManager *fmc = [NSFileManager defaultManager];
        for (NSString *n in @[@"dstm_scripts_dump.zip", @"dstm_scripts_dump.part"]) {
            NSString *p = [dd stringByAppendingPathComponent:n];
            if ([fmc fileExistsAtPath:p] && [fmc removeItemAtPath:p error:nil])
                dstm_log(@"v43 清理诊断遗留: 已删除 %@", n);
        }
    }
    cm_install_sha_hook();
    dstm_log_sha("ctor");
    dstm_modsync_timer_start();
    dispatch_async(dispatch_get_main_queue(), ^{ dstm_try_install(); });
}
