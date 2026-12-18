/*
 * DSTM 验证替换 hook —— 编进 ChangMods.dylib（不新增 dylib）
 *
 * 只做一件事：把 QKLoginVC.check 的验证源从夸克换成自有服务器。
 * 服务器下发 {"ok":true} -> 走原来的成功路径（setFinished + dismiss）。
 * 不改登录页、不改网页、不种 cookie、不动 libmodmgr 二进制。
 */
#import <Foundation/Foundation.h>
#import <objc/runtime.h>

static NSString *const kCheckURL = @"http://116.62.42.84/api/game_check";
static IMP g_orig_check = NULL;

#define DSTMLOG(fmt, ...) NSLog(@"[DSTM-HOOK] " fmt, ##__VA_ARGS__)

static void hooked_check(id self, SEL _cmd) {
    /* 状态位：checking/finished 为 YES 就别重复检查 */
    BOOL checking = NO, finished = NO;
    @try {
        checking = [[self valueForKey:@"checking"] boolValue];
        finished = [[self valueForKey:@"finished"] boolValue];
    } @catch (NSException *e) {
        DSTMLOG(@"read state failed: %@", e);
    }
    if (checking || finished) return;

    DSTMLOG(@"check -> asking self-hosted server");

    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:kCheckURL]
                                                       cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                                                   timeoutInterval:10.0];
    [req setHTTPMethod:@"GET"];

    NSURLSessionDataTask *task = [[NSURLSession sharedSession]
        dataTaskWithRequest:req
          completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
            if (err) {
                DSTMLOG(@"check network error: %@ -> fallback original", err.localizedDescription);
                dispatch_async(dispatch_get_main_queue(), ^{
                    if (g_orig_check) ((void (*)(id, SEL))g_orig_check)(self, _cmd);
                });
                return;
            }
            NSDictionary *j = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
            BOOL ok = [[j objectForKey:@"ok"] boolValue];
            DSTMLOG(@"check server ok=%d body=%@", ok, j);
            if (!ok) return;   /* 服务器不下发通过 -> 停在登录页，不动 */

            dispatch_async(dispatch_get_main_queue(), ^{
                @try {
                    [self setValue:@YES forKey:@"finished"];
                    DSTMLOG(@"check PASSED -> setFinished=YES, dismiss");
                    [self performSelector:@selector(close)];
                } @catch (NSException *e) {
                    DSTMLOG(@"finalize failed: %@", e);
                }
            });
        }];
    [task resume];
}

static void install_hook(void) {
    DSTMLOG(@"install start");
    Class cls = objc_getClass("QKLoginVC");
    if (!cls) {
        DSTMLOG(@"QKLoginVC NOT FOUND");
        return;
    }
    Method m = class_getInstanceMethod(cls, @selector(check));
    if (m) {
        g_orig_check = method_setImplementation(m, (IMP)hooked_check);
        DSTMLOG(@"swizzled check (orig=%p)", g_orig_check);
    } else {
        DSTMLOG(@"check method NOT FOUND");
    }
}

__attribute__((constructor)) static void dst_hook_ctor(void) {
    install_hook();
}
