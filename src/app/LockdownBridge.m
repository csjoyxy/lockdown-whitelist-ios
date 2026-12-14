/*
 * LockdownBridge.m — Safe Objective-C runtime introspection + ldmctl root helper bridge.
 */

#import "LockdownBridge.h"
#import <WebKit/WebKit.h>
#import <objc/runtime.h>
#import <objc/message.h>
#include <dlfcn.h>
#include <spawn.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <time.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <errno.h>

#define POSIX_SPAWN_PERSONA_FLAGS_OVERRIDE 1
extern int posix_spawnattr_set_persona_np(const posix_spawnattr_t *, uid_t, uint32_t);
extern int posix_spawnattr_set_persona_uid_np(const posix_spawnattr_t *, uid_t);
extern int posix_spawnattr_set_persona_gid_np(const posix_spawnattr_t *, uid_t);
extern char **environ;

typedef void (^LBLSCompletionBlock)(BOOL success, NSError * _Nullable error);

// Pointer-only interface for ARC-safe dynamic CoreServices / MCM SPI dispatch
@interface LBPrivateLSObject : NSObject
- (nullable instancetype)initWithURL:(NSURL *)url error:(NSError * _Nullable * _Nullable)error;
- (nullable id)bundleRecord;
- (nullable NSString *)bundleIdentifier;
- (BOOL)isWebBrowser;
- (BOOL)isEligibleWebBrowser;
- (nullable instancetype)initWithBundleIdentifier:(NSString *)bundleIdentifier
                                 allowPlaceholder:(BOOL)allowPlaceholder
                                            error:(NSError * _Nullable * _Nullable)error;
- (nullable id)applicationForOpeningResource:(NSURL *)url;
- (void)_LSClearSchemaCaches;
- (nullable NSURL *)securePeferencesFileURL;
- (void)setDefaultWebBrowserToApplicationRecord:(id)record
                              completionHandler:(nullable LBLSCompletionBlock)completion;
- (BOOL)registerApplicationDictionary:(NSDictionary *)dict;
+ (nullable instancetype)containerWithIdentifier:(NSString *)identifier
                               createIfNecessary:(BOOL)create
                                         existed:(BOOL * _Nullable)existed
                                           error:(NSError * _Nullable * _Nullable)error;
- (nullable NSURL *)url;
@end

NSString *LBBridgeVersion(void) {
    return @LB_VERSION;
}

NSString *LBBridgeGitCommit(void) {
    return @LB_COMMIT;
}

static uint64_t LBMonotonicMillis(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void LBDrainPipeFD(int fd, NSMutableData *outData) {
    char buf[1024];
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n > 0) {
            [outData appendBytes:buf length:(NSUInteger)n];
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            break;
        }
    }
}

NSString *LBBridgeRunCtl(NSArray<NSString *> *args, int *exitCodeOut) {
    if (exitCodeOut) *exitCodeOut = -1;
    NSString *binPath = [NSBundle.mainBundle.bundlePath stringByAppendingPathComponent:@"ldmctl"];
    const char *cbin = binPath.fileSystemRepresentation;
    if (!cbin || access(cbin, X_OK) != 0) {
        return @"{\"ok\":false,\"error\":\"helper_missing\"}";
    }

    int pipefd[2] = {-1, -1};
    if (pipe(pipefd) != 0) {
        return @"{\"ok\":false,\"error\":\"pipe_failed\"}";
    }

    NSUInteger argc = args.count + 1;
    char **argv = (char **)calloc(argc + 1, sizeof(char *));
    if (!argv) {
        close(pipefd[0]);
        close(pipefd[1]);
        return @"{\"ok\":false,\"error\":\"nomem\"}";
    }
    argv[0] = strdup(cbin);
    for (NSUInteger i = 0; i < args.count; i++) {
        argv[i + 1] = strdup([args[i] UTF8String] ?: "");
    }
    argv[argc] = NULL;

    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    if (pipefd[0] > STDERR_FILENO) {
        posix_spawn_file_actions_addclose(&actions, pipefd[0]);
    }
    posix_spawn_file_actions_adddup2(&actions, pipefd[1], STDOUT_FILENO);
    posix_spawn_file_actions_adddup2(&actions, pipefd[1], STDERR_FILENO);
    if (pipefd[1] > STDERR_FILENO) {
        posix_spawn_file_actions_addclose(&actions, pipefd[1]);
    }

    posix_spawnattr_t attr;
    posix_spawnattr_init(&attr);
    posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSID);
    posix_spawnattr_set_persona_np(&attr, 99, POSIX_SPAWN_PERSONA_FLAGS_OVERRIDE);
    posix_spawnattr_set_persona_uid_np(&attr, 0);
    posix_spawnattr_set_persona_gid_np(&attr, 0);

    pid_t child = 0;
    int rc = posix_spawn(&child, cbin, &actions, &attr, argv, environ);

    posix_spawnattr_destroy(&attr);
    posix_spawn_file_actions_destroy(&actions);
    for (NSUInteger i = 0; i < argc; i++) {
        free(argv[i]);
    }
    free(argv);
    close(pipefd[1]);

    NSMutableData *outData = [NSMutableData data];
    if (rc == 0 && child > 0) {
        fcntl(pipefd[0], F_SETFL, O_NONBLOCK);
        uint64_t deadline = LBMonotonicMillis() + 3500ULL;
        int status = 0;
        BOOL done = NO;

        while (LBMonotonicMillis() < deadline) {
            struct pollfd pfd;
            pfd.fd = pipefd[0];
            pfd.events = POLLIN | POLLHUP;
            pfd.revents = 0;
            (void)poll(&pfd, 1, 35);

            LBDrainPipeFD(pipefd[0], outData);

            pid_t w;
            do {
                w = waitpid(child, &status, WNOHANG);
            } while (w < 0 && errno == EINTR);

            if (w == child) {
                done = YES;
                if (WIFEXITED(status) && exitCodeOut) {
                    *exitCodeOut = WEXITSTATUS(status);
                }
                break;
            } else if (w < 0) {
                done = YES;
                break;
            }
        }
        LBDrainPipeFD(pipefd[0], outData);

        if (!done) {
            kill(child, SIGKILL);
            int status2 = 0;
            while (waitpid(child, &status2, 0) < 0 && errno == EINTR) {}
        }
    }
    close(pipefd[0]);

    if (rc != 0) {
        return [NSString stringWithFormat:@"{\"ok\":false,\"error\":\"spawn_%d\"}", rc];
    }
    NSString *text = [[NSString alloc] initWithData:outData encoding:NSUTF8StringEncoding];
    return text ?: @"";
}

static NSDictionary *LBParseJSONDict(NSString *raw) {
    if (raw.length == 0) return @{};
    NSData *d = [raw dataUsingEncoding:NSUTF8StringEncoding];
    if (!d) return @{};
    id obj = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
    return [obj isKindOfClass:[NSDictionary class]] ? obj : @{};
}

// MARK: - Private Frameworks Dynamic Loading & Safe Invocation

static void *sCoreServicesHandle = NULL;

static void LBEnsurePrivateFrameworksLoaded(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        sCoreServicesHandle = dlopen("/System/Library/Frameworks/CoreServices.framework/CoreServices", RTLD_NOW | RTLD_GLOBAL);
        dlopen("/System/Library/Frameworks/MobileCoreServices.framework/MobileCoreServices", RTLD_NOW | RTLD_GLOBAL);
        dlopen("/System/Library/PrivateFrameworks/MobileContainerManager.framework/MobileContainerManager", RTLD_NOW);
        dlopen("/System/Library/Frameworks/WebKit.framework/WebKit", RTLD_NOW);
        dlopen("/System/Library/PrivateFrameworks/LockdownMode.framework/LockdownMode", RTLD_NOW);
        dlopen("/System/Library/PrivateFrameworks/SafariCore.framework/SafariCore", RTLD_NOW);
        dlopen("/System/Library/PrivateFrameworks/SafariShared.framework/SafariShared", RTLD_NOW);
        dlopen("/System/Library/PrivateFrameworks/SafariSharedUI.framework/SafariSharedUI", RTLD_NOW);
    });
}

static id _Nullable LBSafeInvoke0(id target, NSString *selName) {
    if (!target || selName.length == 0) return nil;
    SEL sel = NSSelectorFromString(selName);
    if (![target respondsToSelector:sel]) return nil;
    @try {
        NSMethodSignature *sig = [target methodSignatureForSelector:sel];
        if (!sig || sig.numberOfArguments != 2) return nil;
        NSInvocation *inv = [NSInvocation invocationWithMethodSignature:sig];
        [inv setSelector:sel];
        [inv setTarget:target];
        [inv invoke];
        const char rt = sig.methodReturnType[0];
        if (rt == '@') {
            __unsafe_unretained id rawObj = nil;
            [inv getReturnValue:&rawObj];
            return rawObj;
        } else if (rt == 'B' || rt == 'c') {
            BOOL b = NO;
            [inv getReturnValue:&b];
            return @(b);
        } else if (rt == 'q' || rt == 'l') {
            long long v = 0;
            [inv getReturnValue:&v];
            return @(v);
        } else if (rt == 'i' || rt == 's') {
            int v = 0;
            [inv getReturnValue:&v];
            return @(v);
        }
    } @catch (__unused NSException *ex) {}
    return nil;
}

static id _Nullable LBSafeInvoke1Obj(id target, NSString *selName, id arg1) {
    if (!target || selName.length == 0) return nil;
    SEL sel = NSSelectorFromString(selName);
    if (![target respondsToSelector:sel]) return nil;
    @try {
        NSMethodSignature *sig = [target methodSignatureForSelector:sel];
        if (!sig || sig.numberOfArguments != 3) return nil;
        NSInvocation *inv = [NSInvocation invocationWithMethodSignature:sig];
        [inv setSelector:sel];
        [inv setTarget:target];
        [inv setArgument:&arg1 atIndex:2];
        [inv invoke];
        const char rt = sig.methodReturnType[0];
        if (rt == '@') {
            __unsafe_unretained id rawObj = nil;
            [inv getReturnValue:&rawObj];
            return rawObj;
        } else if (rt == 'B' || rt == 'c') {
            BOOL b = NO;
            [inv getReturnValue:&b];
            return @(b);
        } else if (rt == 'q' || rt == 'l') {
            long long v = 0;
            [inv getReturnValue:&v];
            return @(v);
        } else if (rt == 'i' || rt == 's') {
            int v = 0;
            [inv getReturnValue:&v];
            return @(v);
        }
    } @catch (__unused NSException *ex) {}
    return nil;
}

// MARK: - _WKSystemPreferences Introspection

static NSArray<NSString *> *LBDiscoverWKSystemPrefsMethods(void) {
    LBEnsurePrivateFrameworksLoaded();
    Class cls = NSClassFromString(@"_WKSystemPreferences");
    if (!cls) return @[];
    NSMutableArray<NSString *> *list = [NSMutableArray array];
    unsigned int count = 0;
    Method *methods = class_copyMethodList(object_getClass(cls), &count);
    if (methods) {
        for (unsigned int i = 0; i < count; i++) {
            SEL s = method_getName(methods[i]);
            if (s) [list addObject:NSStringFromSelector(s)];
        }
        free(methods);
    }
    return list;
}

static BOOL LBInvokeWKSetIgnoredForContainer(NSString *containerPath, BOOL ignore) {
    LBEnsurePrivateFrameworksLoaded();
    Class cls = NSClassFromString(@"_WKSystemPreferences");
    if (!cls || containerPath.length == 0) return NO;

    unsigned int count = 0;
    Method *methods = class_copyMethodList(object_getClass(cls), &count);
    if (!methods) return NO;

    BOOL invoked = NO;
    for (unsigned int i = 0; i < count; i++) {
        SEL sel = method_getName(methods[i]);
        NSString *name = NSStringFromSelector(sel);
        if (([name rangeOfString:@"setCaptivePortalModeIgnored" options:NSCaseInsensitiveSearch].location != NSNotFound ||
             [name rangeOfString:@"setLockdownModeIgnored" options:NSCaseInsensitiveSearch].location != NSNotFound) &&
            method_getNumberOfArguments(methods[i]) == 4) {
            @try {
                NSMethodSignature *sig = [cls methodSignatureForSelector:sel];
                if (sig && sig.numberOfArguments == 4) {
                    const char *t2 = [sig getArgumentTypeAtIndex:2];
                    const char *t3 = [sig getArgumentTypeAtIndex:3];
                    const char a2 = t2 ? t2[0] : '@';
                    const char a3 = t3 ? t3[0] : '@';
                    NSInvocation *inv = [NSInvocation invocationWithMethodSignature:sig];
                    [inv setSelector:sel];
                    [inv setTarget:cls];
                    if (a2 == '@' && (a3 == 'B' || a3 == 'c')) {
                        NSString *cp = containerPath;
                        BOOL ig = ignore;
                        [inv setArgument:&cp atIndex:2];
                        [inv setArgument:&ig atIndex:3];
                        [inv invoke];
                        invoked = YES;
                        break;
                    } else if ((a2 == 'B' || a2 == 'c') && a3 == '@') {
                        BOOL ig = ignore;
                        NSString *cp = containerPath;
                        [inv setArgument:&ig atIndex:2];
                        [inv setArgument:&cp atIndex:3];
                        [inv invoke];
                        invoked = YES;
                        break;
                    }
                }
            } @catch (__unused NSException *ex) {}
        }
    }
    free(methods);
    return invoked;
}

static NSNumber * _Nullable LBQueryWKIsIgnoredForContainer(NSString *containerPath) {
    LBEnsurePrivateFrameworksLoaded();
    Class cls = NSClassFromString(@"_WKSystemPreferences");
    if (!cls || containerPath.length == 0) return nil;
    for (NSString *cand in @[@"isCaptivePortalModeIgnored:",
                             @"_isCaptivePortalModeIgnoredForContainer:",
                             @"isCaptivePortalModeIgnoredForContainer:",
                             @"isLockdownModeIgnored:"]) {
        id res = LBSafeInvoke1Obj(cls, cand, containerPath);
        if ([res isKindOfClass:[NSNumber class]]) return (NSNumber *)res;
    }
    return nil;
}

// MARK: - SafariShared WBSLockdownModePreferenceManager Introspection

static NSString *LBDiscoverSafariDefaultDBPath(void) {
    LBEnsurePrivateFrameworksLoaded();
    Class storeCls = NSClassFromString(@"WBSPerSitePreferencesSQLiteStore");
    if (storeCls) {
        id dbURL = LBSafeInvoke0(storeCls, @"defaultDatabaseURL");
        if ([dbURL isKindOfClass:[NSURL class]]) {
            NSString *p = [(NSURL *)dbURL path];
            if (p.length > 0) return p;
        }
    }
    NSFileManager *fm = [NSFileManager defaultManager];
    id groupURL = LBSafeInvoke0(fm, @"safari_mobileSafariGroupContainerDirectoryURL");
    if ([groupURL isKindOfClass:[NSURL class]]) {
        NSString *p = [[(NSURL *)groupURL URLByAppendingPathComponent:@"Library/Safari/PerSitePreferences.db"] path];
        if (p.length > 0) return p;
    }
    NSURL *stdGroupURL = [fm containerURLForSecurityApplicationGroupIdentifier:@"group.com.apple.safari"];
    if (stdGroupURL) {
        NSString *p = [[stdGroupURL URLByAppendingPathComponent:@"Library/Safari/PerSitePreferences.db"] path];
        if (p.length > 0) return p;
    }
    return @"";
}

static NSDictionary<NSString *, id> *LBDiscoverSafariPreferenceSpec(id _Nullable * _Nullable outMgr,
                                                                    id _Nullable * _Nullable outPref) {
    LBEnsurePrivateFrameworksLoaded();
    NSString *resolvedKey = @"PerSitePreferencesLockdownMode";
    int offVal = 0;
    int onVal = 1;
    NSString *mgrClassName = @"";
    NSString *defaultDBPath = LBDiscoverSafariDefaultDBPath();

    Class storeCls = NSClassFromString(@"WBSPerSitePreferencesSQLiteStore");
    Class mgrCls = NSClassFromString(@"WBSLockdownModePreferenceManager");
    if (!mgrCls) mgrCls = NSClassFromString(@"WBSCaptivePortalModePreferenceManager");

    if (!mgrCls) {
        Class baseCls = NSClassFromString(@"WBSPerSitePreferenceManager");
        int numClasses = objc_getClassList(NULL, 0);
        if (numClasses > 0 && baseCls) {
            Class *classes = (Class *)malloc(sizeof(Class) * (size_t)numClasses);
            if (classes) {
                int got = objc_getClassList(classes, numClasses);
                for (int i = 0; i < got; i++) {
                    const char *cname = class_getName(classes[i]);
                    if (!cname || strncmp(cname, "WBS", 3) != 0) continue;
                    if (strstr(cname, "Lockdown") != NULL || strstr(cname, "CaptivePortal") != NULL) {
                        Class sup = class_getSuperclass(classes[i]);
                        while (sup) {
                            if (sup == baseCls) {
                                mgrCls = classes[i];
                                break;
                            }
                            sup = class_getSuperclass(sup);
                        }
                        if (mgrCls) break;
                    }
                }
                free(classes);
            }
        }
    }

    id mgr = nil;
    id pref = nil;
    if (mgrCls) {
        mgrClassName = NSStringFromClass(mgrCls) ?: @"";
        id store = nil;
        if (storeCls) {
            store = LBSafeInvoke0(storeCls, @"sharedStore") ?: LBSafeInvoke0(storeCls, @"defaultStore");
        }
        @try {
            // Real iOS 16+ selector is initWithPerSitePreferenceStore: (singular); keep plural as fallback
            SEL initSingularSel = NSSelectorFromString(@"initWithPerSitePreferenceStore:");
            SEL initPluralSel = NSSelectorFromString(@"initWithPerSitePreferencesStore:");
            if (store && [mgrCls instancesRespondToSelector:initSingularSel]) {
                mgr = ((id (*)(id, SEL, id))objc_msgSend)([mgrCls alloc], initSingularSel, store);
            } else if (store && [mgrCls instancesRespondToSelector:initPluralSel]) {
                mgr = ((id (*)(id, SEL, id))objc_msgSend)([mgrCls alloc], initPluralSel, store);
            } else {
                mgr = [[mgrCls alloc] init];
            }
        } @catch (__unused NSException *ex) {
            mgr = nil;
        }

        if (mgr) {
            pref = LBSafeInvoke0(mgr, @"lockdownPreference")
                ?: LBSafeInvoke0(mgr, @"lockdownModePreference")
                ?: LBSafeInvoke0(mgr, @"captivePortalPreference");
            if (!pref) {
                id prefsArr = LBSafeInvoke0(mgr, @"preferences");
                if ([prefsArr isKindOfClass:[NSArray class]] && [(NSArray *)prefsArr count] > 0) {
                    pref = [(NSArray *)prefsArr firstObject];
                }
            }
            if (pref) {
                id pName = LBSafeInvoke1Obj(mgr, @"preferenceNameForPreference:", pref)
                        ?: LBSafeInvoke0(pref, @"identifier");
                if ([pName isKindOfClass:[NSString class]] && [(NSString *)pName length] > 0) {
                    resolvedKey = (NSString *)pName;
                }
                id offObj = LBSafeInvoke1Obj(mgr, @"offValueForPreference:", pref);
                if ([offObj isKindOfClass:[NSNumber class]]) {
                    offVal = [(NSNumber *)offObj intValue];
                }
                id onObj = LBSafeInvoke1Obj(mgr, @"onValueForPreference:", pref);
                if ([onObj isKindOfClass:[NSNumber class]]) {
                    onVal = [(NSNumber *)onObj intValue];
                }
            }
        }
    }

    // Cross-check with existing SQLite keys if any exist on disk
    int ec = -1;
    NSArray<NSString *> *listArgs = defaultDBPath.length > 0
        ? @[@"--safari-list", resolvedKey, defaultDBPath]
        : @[@"--safari-list", resolvedKey];
    NSDictionary *dbInfo = LBParseJSONDict(LBBridgeRunCtl(listArgs, &ec));
    NSArray *dbKeys = dbInfo[@"detectedLockdownKeys"];
    if ([mgrClassName length] == 0 && [dbKeys isKindOfClass:[NSArray class]] && dbKeys.count > 0) {
        NSString *firstDbKey = dbKeys.firstObject;
        if ([firstDbKey isKindOfClass:[NSString class]] && firstDbKey.length > 0) {
            resolvedKey = firstDbKey;
        }
    }

    if (outMgr) *outMgr = mgr;
    if (outPref) *outPref = pref;
    return @{
        @"managerClass": mgrClassName,
        @"preferenceKey": resolvedKey,
        @"offVal": @(offVal),
        @"onVal": @(onVal),
        @"defaultDBPath": defaultDBPath ?: @""
    };
}

NSString *LBBridgeHighLevelDomain(NSString *host) {
    LBEnsurePrivateFrameworksLoaded();
    NSString *clean = [[host stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] lowercaseString];
    if ([clean hasSuffix:@"."]) {
        clean = [clean substringToIndex:clean.length - 1];
    }
    if (clean.length == 0) return @"";

    id safariHLD = LBSafeInvoke0(clean, @"safari_highLevelDomainFromHost");
    if ([safariHLD isKindOfClass:[NSString class]] && [(NSString *)safariHLD length] > 0) {
        return [(NSString *)safariHLD lowercaseString];
    }

    NSArray<NSString *> *parts = [clean componentsSeparatedByString:@"."];
    if (parts.count <= 2) return clean;
    NSSet<NSString *> *twoLevelSuffixes = [NSSet setWithArray:@[
        @"com.cn", @"net.cn", @"org.cn", @"gov.cn", @"edu.cn", @"ac.cn",
        @"com.hk", @"com.tw", @"co.jp", @"co.uk", @"co.kr", @"com.sg", @"com.au"
    ]];
    NSString *lastTwo = [NSString stringWithFormat:@"%@.%@", parts[parts.count - 2], parts[parts.count - 1]];
    if ([twoLevelSuffixes containsObject:lastTwo] && parts.count >= 3) {
        return [NSString stringWithFormat:@"%@.%@", parts[parts.count - 3], lastTwo];
    }
    return lastTwo;
}

NSDictionary<NSString *, id> *LBBridgeSystemStatus(void) {
    LBEnsurePrivateFrameworksLoaded();
    BOOL ldmDefaults = [[NSUserDefaults standardUserDefaults] boolForKey:@"LDMGlobalEnabled"];
    CFPropertyListRef cfVal = CFPreferencesCopyValue(
        CFSTR("LDMGlobalEnabled"),
        kCFPreferencesAnyApplication,
        kCFPreferencesCurrentUser,
        kCFPreferencesAnyHost
    );
    if (cfVal) {
        if (CFGetTypeID(cfVal) == CFBooleanGetTypeID() && CFBooleanGetValue((CFBooleanRef)cfVal)) {
            ldmDefaults = YES;
        }
        CFRelease(cfVal);
    }

    BOOL ldmFrameworkEnabled = NO;
    Class ldmMgrCls = NSClassFromString(@"LockdownModeManager");
    if (ldmMgrCls) {
        id sharedMgr = LBSafeInvoke0(ldmMgrCls, @"shared");
        id enObj = sharedMgr ? LBSafeInvoke0(sharedMgr, @"enabled") : nil;
        if ([enObj isKindOfClass:[NSNumber class]]) {
            ldmFrameworkEnabled = [(NSNumber *)enObj boolValue];
        }
    }

    BOOL sysctlEnabled = NO;
    uint64_t ldmState = 0;
    size_t sysCtlLen = sizeof(ldmState);
    if (sysctlbyname("security.mac.lockdown_mode_state", &ldmState, &sysCtlLen, NULL, 0) == 0) {
        sysctlEnabled = (ldmState == 1);
    }

    BOOL wkGlobal = ldmDefaults || ldmFrameworkEnabled || sysctlEnabled;
    Class wkSys = NSClassFromString(@"_WKSystemPreferences");
    if (wkSys) {
        id r1 = LBSafeInvoke0(wkSys, @"isCaptivePortalModeEnabled")
             ?: LBSafeInvoke0(wkSys, @"_isCaptivePortalModeEnabledGlobally");
        if ([r1 isKindOfClass:[NSNumber class]]) {
            wkGlobal = [(NSNumber *)r1 boolValue];
        }
    }

    int ec = -1;
    NSString *probe = [LBBridgeRunCtl(@[@"--probe"], &ec) stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    NSDictionary *safariSpec = LBDiscoverSafariPreferenceSpec(NULL, NULL);

    return @{
        @"lockdownEnabled": @(ldmDefaults || ldmFrameworkEnabled || sysctlEnabled || wkGlobal),
        @"ldmGlobalDefaults": @(ldmDefaults || ldmFrameworkEnabled || sysctlEnabled),
        @"wkCaptivePortalGlobal": @(wkGlobal),
        @"ctlProbe": probe ?: @"",
        @"ctlExitCode": @(ec),
        @"wkSystemPrefsMethods": LBDiscoverWKSystemPrefsMethods(),
        @"safariManagerClass": safariSpec[@"managerClass"] ?: @"",
        @"safariPreferenceKey": safariSpec[@"preferenceKey"] ?: @"PerSitePreferencesLockdownMode",
        @"safariOffValue": safariSpec[@"offVal"] ?: @0,
        @"safariOnValue": safariSpec[@"onVal"] ?: @1,
        @"osVersion": [[UIDevice currentDevice] systemVersion] ?: @""
    };
}

NSDictionary<NSString *, id> *LBBridgeSafariListExcludedSites(void) {
    id mgr = nil;
    id pref = nil;
    NSDictionary *spec = LBDiscoverSafariPreferenceSpec(&mgr, &pref);
    NSString *prefKey = spec[@"preferenceKey"] ?: @"PerSitePreferencesLockdownMode";
    NSString *defaultDBPath = spec[@"defaultDBPath"] ?: @"";
    int offVal = [spec[@"offVal"] intValue];

    int ec = -1;
    NSArray<NSString *> *listArgs = defaultDBPath.length > 0
        ? @[@"--safari-list", prefKey, defaultDBPath]
        : @[@"--safari-list", prefKey];
    NSDictionary *ctlDict = LBParseJSONDict(LBBridgeRunCtl(listArgs, &ec));
    NSArray *rawEntries = [ctlDict[@"entries"] isKindOfClass:[NSArray class]] ? ctlDict[@"entries"] : @[];
    NSArray *dbPaths = [ctlDict[@"dbPaths"] isKindOfClass:[NSArray class]] ? ctlDict[@"dbPaths"] : @[];

    NSMutableDictionary<NSString *, NSDictionary *> *byDomain = [NSMutableDictionary dictionary];
    for (NSDictionary *row in rawEntries) {
        if (![row isKindOfClass:[NSDictionary class]]) continue;
        NSString *dom = [row[@"domain"] isKindOfClass:[NSString class]] ? [row[@"domain"] lowercaseString] : @"";
        int val = [row[@"value"] intValue];
        if (dom.length == 0) continue;
        if (val == offVal) {
            byDomain[dom] = @{
                @"domain": dom,
                @"preference": row[@"preference"] ?: prefKey,
                @"value": @(val),
                @"timestamp": row[@"timestamp"] ?: @"",
                @"dbPath": row[@"dbPath"] ?: @""
            };
        }
    }

    NSArray<NSString *> *sortedDomains = [[byDomain allKeys] sortedArrayUsingSelector:@selector(compare:)];
    NSMutableArray<NSDictionary *> *items = [NSMutableArray arrayWithCapacity:sortedDomains.count];
    for (NSString *d in sortedDomains) {
        [items addObject:byDomain[d]];
    }

    return @{
        @"preferenceKey": prefKey,
        @"offVal": @(offVal),
        @"dbPaths": dbPaths,
        @"allPreferenceKeys": ctlDict[@"allPreferenceKeys"] ?: @[],
        @"items": items
    };
}

NSString *LBBridgeSafariSetDomainExcluded(NSString *domain, BOOL excluded) {
    NSString *clean = [[domain stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] lowercaseString];
    if (clean.length == 0) {
        return @"域名不能为空";
    }

    id mgr = nil;
    id pref = nil;
    NSDictionary *spec = LBDiscoverSafariPreferenceSpec(&mgr, &pref);
    NSString *prefKey = spec[@"preferenceKey"] ?: @"PerSitePreferencesLockdownMode";
    NSString *defaultDBPath = spec[@"defaultDBPath"] ?: @"";
    int offVal = [spec[@"offVal"] intValue];
    int onVal = [spec[@"onVal"] intValue];

    // Tier 1: Call native SafariShared WBSLockdownModePreferenceManager on background queue with timeout
    if (mgr && pref) {
        SEL setSel = NSSelectorFromString(@"setValue:ofPreference:forDomain:completionHandler:");
        SEL rmSel = NSSelectorFromString(@"removePreferenceValuesForDomains:fromPreference:completionHandler:");
        if (excluded && [mgr respondsToSelector:setSel]) {
            dispatch_semaphore_t sem = dispatch_semaphore_create(0);
            dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                @try {
                    void (^handler)(BOOL) = ^(__unused BOOL ok) {
                        dispatch_semaphore_signal(sem);
                    };
                    ((void (*)(id, SEL, id, id, id, void (^)(BOOL)))objc_msgSend)(
                        mgr, setSel, @(offVal), pref, clean, handler);
                } @catch (__unused NSException *ex) {
                    dispatch_semaphore_signal(sem);
                }
            });
            (void)dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(900 * NSEC_PER_MSEC)));
        } else if (!excluded && [mgr respondsToSelector:rmSel]) {
            dispatch_semaphore_t sem = dispatch_semaphore_create(0);
            dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                @try {
                    NSSet *domSet = [NSSet setWithObject:clean];
                    void (^handler)(BOOL) = ^(__unused BOOL ok) {
                        dispatch_semaphore_signal(sem);
                    };
                    ((void (*)(id, SEL, id, id, void (^)(BOOL)))objc_msgSend)(
                        mgr, rmSel, domSet, pref, handler);
                } @catch (__unused NSException *ex) {
                    dispatch_semaphore_signal(sem);
                }
            });
            (void)dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(900 * NSEC_PER_MSEC)));
        } else if (!excluded && [mgr respondsToSelector:setSel]) {
            dispatch_semaphore_t sem = dispatch_semaphore_create(0);
            dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                @try {
                    void (^handler)(BOOL) = ^(__unused BOOL ok) {
                        dispatch_semaphore_signal(sem);
                    };
                    ((void (*)(id, SEL, id, id, id, void (^)(BOOL)))objc_msgSend)(
                        mgr, setSel, @(onVal), pref, clean, handler);
                } @catch (__unused NSException *ex) {
                    dispatch_semaphore_signal(sem);
                }
            });
            (void)dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(900 * NSEC_PER_MSEC)));
        }
    }

    // Tier 2: Guaranteed SQLite persistence across all Safari PerSitePreferences.db files via root helper
    int ec = -1;
    NSMutableArray<NSString *> *ctlArgs = [NSMutableArray arrayWithArray:@[
        @"--safari-set",
        clean,
        prefKey,
        [NSString stringWithFormat:@"%d", offVal],
        excluded ? @"1" : @"0"
    ]];
    if (defaultDBPath.length > 0) {
        [ctlArgs addObject:defaultDBPath];
    }
    NSDictionary *res = LBParseJSONDict(LBBridgeRunCtl(ctlArgs, &ec));
    BOOL ok = [res[@"ok"] boolValue];
    if (!ok) {
        NSArray *errs = res[@"errors"];
        return ([errs isKindOfClass:[NSArray class]] && errs.count > 0)
            ? [errs componentsJoinedByString:@"; "]
            : (res[@"error"] ?: @"写入 PerSitePreferences.db 失败");
    }
    return @"";
}

NSInteger LBBridgeRestartSafari(void) {
    int ec = -1;
    NSDictionary *res = LBParseJSONDict(LBBridgeRunCtl(@[@"--kill-safari"], &ec));
    return [res[@"killed"] integerValue];
}

// MARK: - Installed Applications & Per-App Lockdown Whitelist

NSArray<NSDictionary<NSString *, id> *> *LBBridgeListInstalledApps(void) {
    LBEnsurePrivateFrameworksLoaded();

    int ec = -1;
    NSDictionary *scanDict = LBParseJSONDict(LBBridgeRunCtl(@[@"--scan-containers"], &ec));
    NSArray *rawContainers = [scanDict[@"containers"] isKindOfClass:[NSArray class]] ? scanDict[@"containers"] : @[];

    NSMutableDictionary<NSString *, NSDictionary *> *containerByBundle = [NSMutableDictionary dictionary];
    for (NSDictionary *c in rawContainers) {
        if (![c isKindOfClass:[NSDictionary class]]) continue;
        NSString *bid = c[@"id"];
        if ([bid isKindOfClass:[NSString class]] && bid.length > 0) {
            containerByBundle[bid] = c;
        }
    }

    NSMutableDictionary<NSString *, NSDictionary<NSString *, id> *> *appsByBundle = [NSMutableDictionary dictionary];
    Class wsCls = NSClassFromString(@"LSApplicationWorkspace");
    id ws = wsCls ? LBSafeInvoke0(wsCls, @"defaultWorkspace") : nil;
    id proxies = ws ? LBSafeInvoke0(ws, @"allInstalledApplications") : nil;

    if ([proxies isKindOfClass:[NSArray class]]) {
        for (id proxy in (NSArray *)proxies) {
            id bidObj = LBSafeInvoke0(proxy, @"applicationIdentifier") ?: LBSafeInvoke0(proxy, @"bundleIdentifier");
            if (![bidObj isKindOfClass:[NSString class]]) continue;
            NSString *bid = (NSString *)bidObj;
            if (bid.length == 0 || [bid isEqualToString:@"com.lili.lockdownwhitelist"]) continue;

            id nameObj = LBSafeInvoke0(proxy, @"localizedName") ?: LBSafeInvoke0(proxy, @"itemName");
            NSString *name = ([nameObj isKindOfClass:[NSString class]] && [(NSString *)nameObj length] > 0)
                ? (NSString *)nameObj
                : bid;

            id typeObj = LBSafeInvoke0(proxy, @"applicationType");
            NSString *appType = [typeObj isKindOfClass:[NSString class]] ? (NSString *)typeObj : @"User";
            BOOL isSystem = [appType isEqualToString:@"System"] || [bid hasPrefix:@"com.apple."];

            NSString *containerPath = @"";
            id dcURL = LBSafeInvoke0(proxy, @"dataContainerURL");
            if ([dcURL isKindOfClass:[NSURL class]]) {
                containerPath = [(NSURL *)dcURL path] ?: @"";
            }
            NSDictionary *cInfo = containerByBundle[bid];
            if (containerPath.length == 0 && cInfo) {
                containerPath = cInfo[@"path"] ?: @"";
            }
            if (containerPath.length == 0) continue; // Only apps with a data container can host WKWebView preferences

            NSString *bundleFolder = @"";
            id bURL = LBSafeInvoke0(proxy, @"bundleURL");
            if ([bURL isKindOfClass:[NSURL class]]) {
                NSString *last = [[(NSURL *)bURL path] lastPathComponent];
                if ([last hasSuffix:@".app"]) {
                    bundleFolder = [NSString stringWithFormat:@"/%@/", last];
                }
            }

            BOOL cpmIgnored = [cInfo[@"cpmIgnored"] boolValue];
            NSNumber *wkStat = LBQueryWKIsIgnoredForContainer(containerPath);
            if (wkStat != nil) {
                cpmIgnored = cpmIgnored || [wkStat boolValue];
            }
            BOOL deepIgnored = [cInfo[@"deepIgnored"] boolValue];

            appsByBundle[bid] = @{
                @"bundleId": bid,
                @"name": name,
                @"isSystem": @(isSystem),
                @"containerPath": containerPath,
                @"bundleFolder": bundleFolder,
                @"excluded": @(cpmIgnored),
                @"deepIgnored": @(deepIgnored)
            };
        }
    }

    // Fallback: include any container found by ldmctl that LSApplicationWorkspace didn't yield
    Class proxyCls = NSClassFromString(@"LSApplicationProxy");
    for (NSString *bid in containerByBundle) {
        if (appsByBundle[bid] != nil || [bid isEqualToString:@"com.lili.lockdownwhitelist"]) continue;
        NSDictionary *cInfo = containerByBundle[bid];
        NSString *cpath = cInfo[@"path"] ?: @"";
        if (cpath.length == 0) continue;

        NSString *name = bid;
        BOOL isSystem = [bid hasPrefix:@"com.apple."];
        NSString *bundleFolder = @"";

        if (proxyCls) {
            id prx = LBSafeInvoke1Obj(proxyCls, @"applicationProxyForIdentifier:", bid);
            if (prx) {
                id nm = LBSafeInvoke0(prx, @"localizedName");
                if ([nm isKindOfClass:[NSString class]] && [(NSString *)nm length] > 0) name = nm;
                id tp = LBSafeInvoke0(prx, @"applicationType");
                if ([tp isKindOfClass:[NSString class]] && [(NSString *)tp isEqualToString:@"System"]) isSystem = YES;
                id bURL = LBSafeInvoke0(prx, @"bundleURL");
                if ([bURL isKindOfClass:[NSURL class]]) {
                    NSString *last = [[(NSURL *)bURL path] lastPathComponent];
                    if ([last hasSuffix:@".app"]) bundleFolder = [NSString stringWithFormat:@"/%@/", last];
                }
            }
        }

        appsByBundle[bid] = @{
            @"bundleId": bid,
            @"name": name,
            @"isSystem": @(isSystem),
            @"containerPath": cpath,
            @"bundleFolder": bundleFolder,
            @"excluded": @([cInfo[@"cpmIgnored"] boolValue]),
            @"deepIgnored": @([cInfo[@"deepIgnored"] boolValue])
        };
    }

    NSArray<NSDictionary<NSString *, id> *> *all = [appsByBundle allValues];
    return [all sortedArrayUsingComparator:^NSComparisonResult(NSDictionary *a, NSDictionary *b) {
        BOOL exA = [a[@"excluded"] boolValue];
        BOOL exB = [b[@"excluded"] boolValue];
        if (exA != exB) return exA ? NSOrderedAscending : NSOrderedDescending;
        return [a[@"name"] localizedCaseInsensitiveCompare:b[@"name"]];
    }];
}

NSData *LBBridgeAppIconPNG(NSString *bundleId) {
    if (bundleId.length == 0) return nil;
    @try {
        SEL iconSel = NSSelectorFromString(@"_applicationIconImageForBundleIdentifier:format:scale:");
        if ([UIImage respondsToSelector:iconSel]) {
            CGFloat scale = UIScreen.mainScreen.scale;
            UIImage *img = ((UIImage *(*)(id, SEL, NSString *, int, CGFloat))objc_msgSend)(
                [UIImage class], iconSel, bundleId, 2, scale);
            if (img) {
                return UIImagePNGRepresentation(img);
            }
        }
    } @catch (__unused NSException *ex) {}
    return nil;
}

static void LBSyncAppContainerUserDefaults(NSString *bundleId,
                                           NSString *containerPath,
                                           BOOL excluded,
                                           BOOL deepOverride) {
    @try {
        SEL initSuiteSel = NSSelectorFromString(@"_initWithSuiteName:container:");
        if (![NSUserDefaults instancesRespondToSelector:initSuiteSel]) return;
        NSURL *containerURL = [NSURL fileURLWithPath:containerPath isDirectory:YES];
        if (!containerURL) return;
        NSUserDefaults *suite = ((NSUserDefaults *(*)(id, SEL, NSString *, NSURL *))objc_msgSend)(
            [NSUserDefaults alloc], initSuiteSel, bundleId, containerURL);
        if (!suite) return;
        if (excluded) {
            [suite setBool:YES forKey:@"WebKitCaptivePortalModeAlertShown"];
            if (deepOverride) {
                [suite setBool:NO forKey:@"LDMGlobalEnabled"];
            } else {
                [suite removeObjectForKey:@"LDMGlobalEnabled"];
            }
        } else {
            [suite removeObjectForKey:@"LDMGlobalEnabled"];
        }
        [suite synchronize];
    } @catch (__unused NSException *ex) {}
}

NSString *LBBridgeSetAppExcluded(NSString *bundleId,
                                 NSString *containerPath,
                                 BOOL excluded,
                                 BOOL deepOverride) {
    if (bundleId.length == 0 || containerPath.length == 0) {
        return @"缺少应用容器路径";
    }

    // Tier 1: Call native WebKit _WKSystemPreferences + sync container cfprefsd suite
    (void)LBInvokeWKSetIgnoredForContainer(containerPath, excluded);
    LBSyncAppContainerUserDefaults(bundleId, containerPath, excluded, deepOverride);

    // Tier 2: Persist System/Preferences/com.apple.WebKit.cpmconfig_ignore + optional deep LDMGlobalEnabled=NO via root helper
    int ec = -1;
    NSArray<NSString *> *args = @[
        @"--set-app",
        containerPath,
        bundleId,
        excluded ? @"1" : @"0",
        (excluded && deepOverride) ? @"1" : @"0"
    ];
    NSDictionary *res = LBParseJSONDict(LBBridgeRunCtl(args, &ec));
    BOOL ok = [res[@"ok"] boolValue];
    if (!ok) {
        return res[@"error"] ? [NSString stringWithFormat:@"%@", res[@"error"]] : @"写入应用白名单标记失败";
    }
    return @"";
}

NSInteger LBBridgeRestartApp(NSString *appBundleFolderName) {
    if (appBundleFolderName.length == 0) return 0;
    int ec = -1;
    NSDictionary *res = LBParseJSONDict(LBBridgeRunCtl(@[@"--kill-exec", appBundleFolderName], &ec));
    return [res[@"killed"] integerValue];
}

NSDictionary<NSString *, id> *LBBridgeRunIOCScan(void) {
    int ec = -1;
    return LBParseJSONDict(LBBridgeRunCtl(@[@"--ioc-scan"], &ec));
}

NSDictionary<NSString *, id> *LBBridgeRunSecurityAudit(void) {
    int ec = -1;
    return LBParseJSONDict(LBBridgeRunCtl(@[@"--security-audit"], &ec));
}

NSDictionary<NSString *, id> *LBBridgeDeveloperModeStatus(void) {
    int ec = -1;
    return LBParseJSONDict(LBBridgeRunCtl(@[@"--devmode-status"], &ec));
}

NSDictionary<NSString *, id> *LBBridgeDeveloperModeRevealMenu(void) {
    int ec = -1;
    return LBParseJSONDict(LBBridgeRunCtl(@[@"--devmode-reveal"], &ec));
}

NSDictionary<NSString *, id> *LBBridgeDeveloperModeArm(void) {
    int ec = -1;
    return LBParseJSONDict(LBBridgeRunCtl(@[@"--devmode-arm"], &ec));
}

NSDictionary<NSString *, id> *LBBridgeDeveloperModeDisable(void) {
    int ec = -1;
    return LBParseJSONDict(LBBridgeRunCtl(@[@"--devmode-disable"], &ec));
}

void LBBridgeRebootDevice(void) {
    int ec = -1;
    (void)LBBridgeRunCtl(@[@"--reboot"], &ec);
}

// MARK: - Global Default Browser Switcher (CoreServices C SPI + Plugin-Safe TrollStore Support)

typedef int32_t (*LBLSSetDefaultWebBrowserFn)(CFStringRef _Nullable bundleID, CFStringRef _Nullable version);
typedef struct {
    uint8_t opaque[32];
} LBLSVersionNumber;
typedef int32_t (*LBLSSetSchemeHandlerFn)(CFStringRef scheme, CFStringRef bundleID, const LBLSVersionNumber *version);

static LBPrivateLSObject * _Nullable LBResolveDefaultWorkspace(void) {
    LBEnsurePrivateFrameworksLoaded();
    Class wsCls = NSClassFromString(@"LSApplicationWorkspace");
    SEL defSel = NSSelectorFromString(@"defaultWorkspace");
    if (wsCls && [wsCls respondsToSelector:defSel]) {
        @try {
            return (LBPrivateLSObject *)((id (*)(id, SEL))objc_msgSend)(wsCls, defSel);
        } @catch (__unused NSException *ex) {}
    }
    return nil;
}

static void LBClearLocalLaunchServicesSchemaCaches(void) {
    LBPrivateLSObject *ws = LBResolveDefaultWorkspace();
    if (ws && [ws respondsToSelector:@selector(_LSClearSchemaCaches)]) {
        @try {
            [ws _LSClearSchemaCaches];
        } @catch (__unused NSException *ex) {}
    }
}

static LBPrivateLSObject * _Nullable LBResolveApplicationRecord(NSString *bundleIdentifier, NSMutableArray<NSString *> * _Nullable notes) {
    LBEnsurePrivateFrameworksLoaded();
    Class recCls = NSClassFromString(@"LSApplicationRecord");
    if (!recCls || ![recCls instancesRespondToSelector:@selector(initWithBundleIdentifier:allowPlaceholder:error:)]) {
        return nil;
    }
    @try {
        NSError *recErr = nil;
        LBPrivateLSObject *rec = [(LBPrivateLSObject *)[recCls alloc] initWithBundleIdentifier:bundleIdentifier
                                                                              allowPlaceholder:NO
                                                                                         error:&recErr];
        if (!rec && recErr && notes) {
            [notes addObject:[NSString stringWithFormat:@"recErr=%ld", (long)recErr.code]];
        }
        return rec;
    } @catch (__unused NSException *ex) {
        return nil;
    }
}

NSString *LBBridgeCurrentDefaultBrowserBundleID(void) {
    LBEnsurePrivateFrameworksLoaded();
    NSURL *probeURL = [NSURL URLWithString:@"https://example.com"];

    // 1. Primary on iOS 15/16+: LSClaimBinding for https://example.com
    Class claimCls = NSClassFromString(@"LSClaimBinding");
    if (claimCls && probeURL && [claimCls instancesRespondToSelector:@selector(initWithURL:error:)]) {
        @try {
            NSError *err = nil;
            LBPrivateLSObject *binding = [(LBPrivateLSObject *)[claimCls alloc] initWithURL:probeURL error:&err];
            if (binding && [binding respondsToSelector:@selector(bundleRecord)]) {
                LBPrivateLSObject *rec = (LBPrivateLSObject *)[binding bundleRecord];
                if (rec && [rec respondsToSelector:@selector(bundleIdentifier)]) {
                    NSString *bid = [rec bundleIdentifier];
                    if ([bid isKindOfClass:[NSString class]] && bid.length > 0) {
                        return bid;
                    }
                }
            }
        } @catch (__unused NSException *ex) {}
    }

    // 2. Fallback: LSApplicationWorkspace applicationForOpeningResource:
    LBPrivateLSObject *ws = LBResolveDefaultWorkspace();
    if (ws && probeURL && [ws respondsToSelector:@selector(applicationForOpeningResource:)]) {
        @try {
            LBPrivateLSObject *proxy = (LBPrivateLSObject *)[ws applicationForOpeningResource:probeURL];
            if (proxy && [proxy respondsToSelector:@selector(bundleIdentifier)]) {
                NSString *bid = [proxy bundleIdentifier];
                if ([bid isKindOfClass:[NSString class]] && bid.length > 0) {
                    return bid;
                }
            }
        } @catch (__unused NSException *ex) {}
    }

    return @"";
}

static NSDictionary * _Nullable LBDumpEmbeddedEntitlementsFromExecutable(NSString *execPath) {
    if (execPath.length == 0) return nil;
    NSData *bin = [NSData dataWithContentsOfFile:execPath options:NSDataReadingMappedIfSafe error:nil];
    if (bin.length < 32) return nil;
    const uint8_t *bytes = (const uint8_t *)bin.bytes;
    size_t sliceOff = 0;

    uint32_t firstMagic = 0;
    memcpy(&firstMagic, bytes, 4);
    // Support FAT universal binaries (big-endian 0xCAFEBABE -> little-endian read 0xBEBAFECA)
    if (firstMagic == 0xBEBAFECAU || firstMagic == 0xCAFEBABEU) {
        if (bin.length < 8) return nil;
        uint32_t nfatBE = 0;
        memcpy(&nfatBE, bytes + 4, 4);
        uint32_t nfat = ntohl(nfatBE);
        if (nfat > 16) nfat = 16;
        BOOL foundSlice = NO;
        size_t firstValidOff = 0;
        for (uint32_t i = 0; i < nfat; i++) {
            size_t archOff = 8 + (size_t)i * 20;
            if (archOff + 20 > bin.length) break;
            uint32_t cpuBE = 0, offBE = 0;
            memcpy(&cpuBE, bytes + archOff, 4);
            memcpy(&offBE, bytes + archOff + 8, 4);
            uint32_t cpu = ntohl(cpuBE);
            size_t candOff = (size_t)ntohl(offBE);
            if (candOff + 32 > bin.length) continue;
            if (firstValidOff == 0) firstValidOff = candOff;
            if (cpu == 0x0100000CU) { // CPU_TYPE_ARM64
                sliceOff = candOff;
                foundSlice = YES;
                break;
            }
        }
        if (!foundSlice) {
            if (firstValidOff == 0) return nil;
            sliceOff = firstValidOff;
        }
    }

    if (sliceOff + 32 > bin.length) return nil;
    uint32_t magic = 0;
    uint32_t ncmds = 0;
    memcpy(&magic, bytes + sliceOff, 4);
    memcpy(&ncmds, bytes + sliceOff + 16, 4);
    if (magic != 0xFEEDFACFU) return nil;

    size_t off = sliceOff + 32;
    for (uint32_t i = 0; i < ncmds; i++) {
        if (off + 8 > bin.length) break;
        uint32_t cmd = 0;
        uint32_t cmdsize = 0;
        memcpy(&cmd, bytes + off, 4);
        memcpy(&cmdsize, bytes + off + 4, 4);
        if (cmdsize < 8) break;

        if (cmd == 0x1DU && off + 16 <= bin.length) {
            uint32_t csOffRel = 0;
            uint32_t csSz = 0;
            memcpy(&csOffRel, bytes + off + 8, 4);
            memcpy(&csSz, bytes + off + 12, 4);
            size_t csOff = sliceOff + (size_t)csOffRel;
            if (csOffRel > 0 && csSz >= 12 && csOff + (size_t)csSz <= bin.length) {
                uint32_t sbMagicBE = 0;
                uint32_t sbCountBE = 0;
                memcpy(&sbMagicBE, bytes + csOff, 4);
                memcpy(&sbCountBE, bytes + csOff + 8, 4);
                if (ntohl(sbMagicBE) == 0xFADE0CC0U) {
                    uint32_t count = ntohl(sbCountBE);
                    for (uint32_t b = 0; b < count; b++) {
                        size_t idxOff = csOff + 12 + (size_t)b * 8;
                        if (idxOff + 8 > bin.length) break;
                        uint32_t blobRelBE = 0;
                        memcpy(&blobRelBE, bytes + idxOff + 4, 4);
                        size_t blobAbs = csOff + (size_t)ntohl(blobRelBE);
                        if (blobAbs + 8 > bin.length) continue;
                        uint32_t bMagicBE = 0;
                        uint32_t bLenBE = 0;
                        memcpy(&bMagicBE, bytes + blobAbs, 4);
                        memcpy(&bLenBE, bytes + blobAbs + 4, 4);
                        uint32_t bLen = ntohl(bLenBE);
                        if (ntohl(bMagicBE) == 0xFADE7171U && bLen > 8 && blobAbs + bLen <= bin.length) {
                            NSData *xmlData = [NSData dataWithBytes:bytes + blobAbs + 8 length:bLen - 8];
                            id plist = [NSPropertyListSerialization propertyListWithData:xmlData
                                                                                 options:NSPropertyListImmutable
                                                                                  format:nil
                                                                                   error:nil];
                            if ([plist isKindOfClass:[NSDictionary class]]) {
                                return (NSDictionary *)plist;
                            }
                        }
                    }
                }
            }
        }
        off += cmdsize;
    }
    return nil;
}

static NSString *LBReadSecurePrefsHTTPSHandler(void) {
    NSMutableArray<NSString *> *paths = [NSMutableArray array];
    Class defCls = NSClassFromString(@"_LSDefaults");
    SEL sharedSel = NSSelectorFromString(@"sharedInstance");
    if (defCls && [defCls respondsToSelector:sharedSel]) {
        @try {
            LBPrivateLSObject *defs = (LBPrivateLSObject *)((id (*)(id, SEL))objc_msgSend)(defCls, sharedSel);
            if (defs && [defs respondsToSelector:@selector(securePeferencesFileURL)]) {
                NSURL *u = [defs securePeferencesFileURL];
                if (u.path.length > 0) {
                    [paths addObject:u.path];
                }
            }
        } @catch (__unused NSException *ex) {}
    }
    [paths addObject:@"/var/mobile/Library/Preferences/com.apple.LaunchServices/com.apple.launchservices.secure.plist"];
    [paths addObject:@"/private/var/mobile/Library/Preferences/com.apple.LaunchServices/com.apple.launchservices.secure.plist"];

    for (NSString *p in paths) {
        NSDictionary *root = [NSDictionary dictionaryWithContentsOfFile:p];
        if (![root isKindOfClass:[NSDictionary class]]) continue;
        NSArray *handlers = root[@"LSHandlers"];
        if (![handlers isKindOfClass:[NSArray class]]) continue;
        for (NSDictionary *entry in handlers) {
            if (![entry isKindOfClass:[NSDictionary class]]) continue;
            NSString *scheme = entry[@"LSHandlerURLScheme"];
            if ([scheme isKindOfClass:[NSString class]] && [scheme.lowercaseString isEqualToString:@"https"]) {
                NSString *roleAll = entry[@"LSHandlerRoleAll"] ?: entry[@"LSHandlerRoleViewer"];
                if ([roleAll isKindOfClass:[NSString class]] && roleAll.length > 0) {
                    return roleAll;
                }
            }
        }
        return @"none";
    }
    return @"unreadable";
}

static BOOL LBConstructContainerizationForEntitlements(NSDictionary * _Nullable entitlements, NSString **customContainerOut) {
    if (![entitlements isKindOfClass:[NSDictionary class]]) return YES;
    id noContainer = entitlements[@"com.apple.private.security.no-container"];
    if ([noContainer isKindOfClass:[NSNumber class]] && [(NSNumber *)noContainer boolValue]) {
        return NO;
    }
    id containerReq = entitlements[@"com.apple.private.security.container-required"];
    if ([containerReq isKindOfClass:[NSNumber class]]) {
        if (![(NSNumber *)containerReq boolValue]) return NO;
    } else if ([containerReq isKindOfClass:[NSString class]] && [(NSString *)containerReq length] > 0 && customContainerOut) {
        *customContainerOut = (NSString *)containerReq;
    }
    return YES;
}

static NSString * _Nullable LBResolveMCMContainerPath(NSString *className, NSString *identifier) {
    if (className.length == 0 || identifier.length == 0) return nil;
    Class cls = NSClassFromString(className);
    if (!cls || ![cls respondsToSelector:@selector(containerWithIdentifier:createIfNecessary:existed:error:)]) {
        return nil;
    }
    @try {
        NSError *err = nil;
        LBPrivateLSObject *c = [cls containerWithIdentifier:identifier createIfNecessary:YES existed:NULL error:&err];
        if (c && [c respondsToSelector:@selector(url)]) {
            NSURL *u = [c url];
            if (u.path.length > 0) return u.path;
        }
    } @catch (__unused NSException *ex) {}
    return nil;
}

static NSDictionary<NSString *, NSString *> *LBConstructGroupContainers(NSDictionary * _Nullable entitlements, BOOL systemGroups) {
    if (![entitlements isKindOfClass:[NSDictionary class]]) return @{};
    NSString *key = systemGroups ? @"com.apple.security.system-groups" : @"com.apple.security.application-groups";
    NSString *mcmClass = systemGroups ? @"MCMSystemDataContainer" : @"MCMSharedDataContainer";
    id rawGroups = entitlements[key];
    if (![rawGroups isKindOfClass:[NSArray class]]) return @{};

    NSMutableDictionary<NSString *, NSString *> *out = [NSMutableDictionary dictionary];
    for (id item in (NSArray *)rawGroups) {
        if (![item isKindOfClass:[NSString class]]) continue;
        NSString *gid = (NSString *)item;
        if (gid.length == 0) continue;
        NSString *p = LBResolveMCMContainerPath(mcmClass, gid);
        if (p.length == 0 && !systemGroups) {
            NSURL *u = [[NSFileManager defaultManager] containerURLForSecurityApplicationGroupIdentifier:gid];
            if (u.path.length > 0) p = u.path;
        }
        if (p.length > 0) {
            out[gid] = p;
        }
    }
    return [out copy];
}

static NSDictionary * _Nullable LBBuildTrollStoreRegistrationDictForBundle(NSString *bundlePath,
                                                                           NSString *fallbackContainerPath,
                                                                           NSString *appType,
                                                                           BOOL markProfileValidated,
                                                                           NSMutableArray<NSString *> * _Nullable notes,
                                                                           BOOL * _Nullable pluginFailureOut) {
    if (pluginFailureOut) *pluginFailureOut = NO;
    if (bundlePath.length == 0 || appType.length == 0) return nil;

    NSString *stdBundlePath = [bundlePath.stringByResolvingSymlinksInPath stringByStandardizingPath];
    NSDictionary *infoPlist = [NSDictionary dictionaryWithContentsOfFile:[stdBundlePath stringByAppendingPathComponent:@"Info.plist"]];
    if (![infoPlist isKindOfClass:[NSDictionary class]]) return nil;

    NSString *appBundleID = infoPlist[@"CFBundleIdentifier"];
    NSString *execName = infoPlist[@"CFBundleExecutable"];
    if (![appBundleID isKindOfClass:[NSString class]] || appBundleID.length == 0 ||
        ![execName isKindOfClass:[NSString class]] || execName.length == 0) {
        return nil;
    }

    NSString *execPath = [stdBundlePath stringByAppendingPathComponent:execName];
    NSDictionary *ents = LBDumpEmbeddedEntitlementsFromExecutable(execPath);
    if (ents.count == 0) return nil;

    NSString *dataContainerID = appBundleID;
    BOOL isContainerized = LBConstructContainerizationForEntitlements(ents, &dataContainerID);
    NSString *containerPath = LBResolveMCMContainerPath(@"MCMAppDataContainer", dataContainerID);
    if (containerPath.length == 0 && fallbackContainerPath.length > 0) {
        containerPath = fallbackContainerPath;
    }

    NSString *homeDir = (isContainerized && containerPath.length > 0) ? containerPath : @"/var/mobile";
    NSString *tmpDir = (isContainerized && containerPath.length > 0) ? [containerPath stringByAppendingPathComponent:@"tmp"] : @"/var/tmp";
    NSString *bundleContainerPath = [stdBundlePath stringByDeletingLastPathComponent] ?: @"";

    NSMutableDictionary *dict = [@{
        @"Entitlements": ents,
        @"ApplicationType": appType,
        @"CFBundleIdentifier": appBundleID,
        @"CodeInfoIdentifier": appBundleID,
        @"CompatibilityState": @0,
        @"IsContainerized": @(isContainerized),
        @"EnvironmentVariables": @{
            @"CFFIXED_USER_HOME": homeDir,
            @"HOME": homeDir,
            @"TMPDIR": tmpDir
        },
        @"IsDeletable": @YES,
        @"Path": stdBundlePath,
        @"SignerOrganization": @"Apple Inc.",
        @"SignatureVersion": @132352,
        @"SignerIdentity": @"Apple iPhone OS Application Signing",
        @"IsAdHocSigned": @(markProfileValidated ? NO : YES),
        @"LSInstallType": @1,
        @"HasMIDBasedSINF": @0,
        @"MissingSINF": @0,
        @"FamilyID": @0,
        @"IsOnDemandInstallCapable": @0
    } mutableCopy];

    if (containerPath.length > 0) {
        dict[@"Container"] = containerPath;
    }
    if ([bundleContainerPath hasPrefix:@"/var/containers/Bundle/"] ||
        [bundleContainerPath hasPrefix:@"/private/var/containers/Bundle/"]) {
        dict[@"BundleContainer"] = bundleContainerPath;
    }
    if (markProfileValidated) {
        dict[@"ProfileValidated"] = @YES;
    }

    id teamID = ents[@"com.apple.developer.team-identifier"];
    if ([teamID isKindOfClass:[NSString class]] && [(NSString *)teamID length] > 0) {
        dict[@"TeamIdentifier"] = teamID;
    }

    NSDictionary *appGroups = LBConstructGroupContainers(ents, NO);
    NSDictionary *sysGroups = LBConstructGroupContainers(ents, YES);
    NSMutableDictionary *allGroups = [NSMutableDictionary dictionary];
    [allGroups addEntriesFromDictionary:appGroups];
    [allGroups addEntriesFromDictionary:sysGroups];
    if (allGroups.count > 0) {
        if (appGroups.count > 0) dict[@"HasAppGroupContainers"] = @YES;
        if (sysGroups.count > 0) dict[@"HasSystemGroupContainers"] = @YES;
        dict[@"GroupContainers"] = [allGroups copy];
    }

    // Preserve ALL PlugIns/*.appex registrations (critical for Reynard Helper.appex & OpenIn.appex!)
    NSString *pluginsDir = [stdBundlePath stringByAppendingPathComponent:@"PlugIns"];
    NSArray<NSString *> *entries = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:pluginsDir error:nil];
    NSMutableDictionary<NSString *, NSDictionary *> *bundlePlugins = [NSMutableDictionary dictionary];
    NSInteger expectedAppexCount = 0;

    for (NSString *entryName in entries) {
        if (![entryName.lowercaseString hasSuffix:@".appex"]) continue;
        expectedAppexCount++;
        NSString *pluginPath = [pluginsDir stringByAppendingPathComponent:entryName];
        NSDictionary *pInfo = [NSDictionary dictionaryWithContentsOfFile:[pluginPath stringByAppendingPathComponent:@"Info.plist"]];
        NSString *pBid = [pInfo[@"CFBundleIdentifier"] isKindOfClass:[NSString class]] ? pInfo[@"CFBundleIdentifier"] : nil;
        NSString *pExec = [pInfo[@"CFBundleExecutable"] isKindOfClass:[NSString class]] ? pInfo[@"CFBundleExecutable"] : nil;
        if (pBid.length == 0 || pExec.length == 0) {
            if (pluginFailureOut) *pluginFailureOut = YES;
            return nil;
        }
        NSDictionary *pEnts = LBDumpEmbeddedEntitlementsFromExecutable([pluginPath stringByAppendingPathComponent:pExec]);
        NSString *pContainerID = pBid;
        BOOL pContainerized = LBConstructContainerizationForEntitlements(pEnts, &pContainerID);
        NSString *pContainerPath = LBResolveMCMContainerPath(@"MCMPluginKitPluginDataContainer", pContainerID);

        NSMutableDictionary *pDict = [@{
            @"ApplicationType": @"PluginKitPlugin",
            @"CFBundleIdentifier": pBid,
            @"CodeInfoIdentifier": pBid,
            @"CompatibilityState": @0,
            @"IsContainerized": @(pContainerized),
            @"Path": pluginPath,
            @"PluginOwnerBundleID": appBundleID,
            @"SignerOrganization": @"Apple Inc.",
            @"SignatureVersion": @132352,
            @"SignerIdentity": @"Apple iPhone OS Application Signing",
            @"IsAdHocSigned": @(markProfileValidated ? NO : YES),
            @"LSInstallType": @1
        } mutableCopy];
        if (markProfileValidated) {
            pDict[@"ProfileValidated"] = @YES;
        }

        if (pEnts.count > 0) {
            pDict[@"Entitlements"] = pEnts;
            id pTeam = pEnts[@"com.apple.developer.team-identifier"];
            if ([pTeam isKindOfClass:[NSString class]] && [(NSString *)pTeam length] > 0) {
                pDict[@"TeamIdentifier"] = pTeam;
            }
        }
        if (pContainerPath.length > 0) {
            pDict[@"Container"] = pContainerPath;
            pDict[@"EnvironmentVariables"] = @{
                @"CFFIXED_USER_HOME": pContainerized ? pContainerPath : @"/var/mobile",
                @"HOME": pContainerized ? pContainerPath : @"/var/mobile",
                @"TMPDIR": pContainerized ? [pContainerPath stringByAppendingPathComponent:@"tmp"] : @"/var/tmp"
            };
        }

        NSDictionary *pAppGroups = LBConstructGroupContainers(pEnts, NO);
        NSDictionary *pSysGroups = LBConstructGroupContainers(pEnts, YES);
        NSMutableDictionary *pAllGroups = [NSMutableDictionary dictionary];
        [pAllGroups addEntriesFromDictionary:pAppGroups];
        [pAllGroups addEntriesFromDictionary:pSysGroups];
        if (pAllGroups.count > 0) {
            if (pAppGroups.count > 0) pDict[@"HasAppGroupContainers"] = @YES;
            if (pSysGroups.count > 0) pDict[@"HasSystemGroupContainers"] = @YES;
            pDict[@"GroupContainers"] = [pAllGroups copy];
        }

        bundlePlugins[pBid] = [pDict copy];
    }

    if (expectedAppexCount > 0 && (NSInteger)bundlePlugins.count < expectedAppexCount) {
        if (pluginFailureOut) *pluginFailureOut = YES;
        return nil;
    }
    dict[@"_LSBundlePlugins"] = [bundlePlugins copy];
    if (notes && expectedAppexCount > 0) {
        [notes addObject:[NSString stringWithFormat:@"plugins=%ld", (long)bundlePlugins.count]];
    }
    return [dict copy];
}

static void LBInvokeDefaultBrowserBindings(NSString *bundleIdentifier, NSMutableArray<NSString *> *notes) {
    LBEnsurePrivateFrameworksLoaded();
    void *cs = sCoreServicesHandle ?: RTLD_DEFAULT;

    // 1. Direct CoreServices C SPI: _LSSetDefaultWebBrowserWithBundleIdentifierAndVersion
    LBLSSetDefaultWebBrowserFn setWebFn = (LBLSSetDefaultWebBrowserFn)dlsym(cs, "_LSSetDefaultWebBrowserWithBundleIdentifierAndVersion");
    if (!setWebFn && cs != RTLD_DEFAULT) {
        setWebFn = (LBLSSetDefaultWebBrowserFn)dlsym(RTLD_DEFAULT, "_LSSetDefaultWebBrowserWithBundleIdentifierAndVersion");
    }
    if (setWebFn) {
        if ([bundleIdentifier.lowercaseString isEqualToString:@"com.apple.mobilesafari"]) {
            int32_t clrSt = setWebFn(NULL, NULL);
            [notes addObject:[NSString stringWithFormat:@"cClr=%d", (int)clrSt]];
        }
        int32_t st = setWebFn((__bridge CFStringRef)bundleIdentifier, NULL);
        [notes addObject:[NSString stringWithFormat:@"cWeb=%d", (int)st]];
    } else {
        [notes addObject:@"cWeb=noSym"];
    }

    // 2. Direct CoreServices C SPI: _LSSetSchemeHandler("http"/"https", bundleID, &kLSVersionNumberNull)
    LBLSSetSchemeHandlerFn setSchemeFn = (LBLSSetSchemeHandlerFn)dlsym(cs, "_LSSetSchemeHandler");
    if (!setSchemeFn && cs != RTLD_DEFAULT) {
        setSchemeFn = (LBLSSetSchemeHandlerFn)dlsym(RTLD_DEFAULT, "_LSSetSchemeHandler");
    }
    const LBLSVersionNumber *nullVerSym = (const LBLSVersionNumber *)dlsym(cs, "kLSVersionNumberNull");
    if (!nullVerSym && cs != RTLD_DEFAULT) {
        nullVerSym = (const LBLSVersionNumber *)dlsym(RTLD_DEFAULT, "kLSVersionNumberNull");
    }
    LBLSVersionNumber zeroVer;
    memset(&zeroVer, 0, sizeof(zeroVer));
    const LBLSVersionNumber *verPtr = nullVerSym ?: &zeroVer;

    if (setSchemeFn) {
        int32_t stHttp = setSchemeFn(CFSTR("http"), (__bridge CFStringRef)bundleIdentifier, verPtr);
        int32_t stHttps = setSchemeFn(CFSTR("https"), (__bridge CFStringRef)bundleIdentifier, verPtr);
        [notes addObject:[NSString stringWithFormat:@"cHttp=%d", (int)stHttp]];
        [notes addObject:[NSString stringWithFormat:@"cHttps=%d", (int)stHttps]];
    } else {
        [notes addObject:@"cSch=noSym"];
    }

    LBClearLocalLaunchServicesSchemaCaches();

    // 3. Record inspection & optional high-level LSApplicationWorkspace call ONLY when isWeb == 1
    LBPrivateLSObject *rec = LBResolveApplicationRecord(bundleIdentifier, notes);
    if (!rec) {
        [notes addObject:@"noRec"];
        return;
    }
    BOOL isWeb = NO;
    if ([rec respondsToSelector:@selector(isWebBrowser)]) {
        @try {
            isWeb = [rec isWebBrowser];
            [notes addObject:[NSString stringWithFormat:@"isWeb=%d", isWeb ? 1 : 0]];
        } @catch (__unused NSException *ex) {}
    }
    if ([rec respondsToSelector:@selector(isEligibleWebBrowser)]) {
        @try {
            [notes addObject:[NSString stringWithFormat:@"elig=%d", [rec isEligibleWebBrowser] ? 1 : 0]];
        } @catch (__unused NSException *ex) {}
    }

    LBPrivateLSObject *ws = LBResolveDefaultWorkspace();
    if (isWeb && ws && [ws respondsToSelector:@selector(setDefaultWebBrowserToApplicationRecord:completionHandler:)]) {
        @try {
            NSCondition *cond = [[NSCondition alloc] init];
            __block BOOL done = NO;
            __block BOOL webOK = NO;
            __block NSInteger webErrCode = 0;
            __block NSString *webErrDom = nil;

            [ws setDefaultWebBrowserToApplicationRecord:rec
                                      completionHandler:^(BOOL success, NSError * _Nullable error) {
                [cond lock];
                webOK = success;
                if (error) {
                    webErrCode = error.code;
                    webErrDom = [error.domain copy];
                }
                done = YES;
                [cond signal];
                [cond unlock];
            }];

            [cond lock];
            NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:2.5];
            while (!done && [cond waitUntilDate:deadline]) {}
            BOOL finished = done;
            BOOL okSnap = webOK;
            NSInteger codeSnap = webErrCode;
            NSString *domSnap = webErrDom;
            [cond unlock];

            if (!finished) {
                [notes addObject:@"setWeb=timeout"];
            } else if (okSnap) {
                [notes addObject:@"setWeb=OK"];
            } else if (domSnap.length > 0) {
                [notes addObject:[NSString stringWithFormat:@"setWeb=%@(%ld)", domSnap, (long)codeSnap]];
            } else {
                [notes addObject:@"setWeb=NO"];
            }
        } @catch (NSException *ex) {
            [notes addObject:[NSString stringWithFormat:@"setWeb=ex(%@)", ex.name ?: @"unknown"]];
        }
    }
}

static NSInteger LBBrowserPriorityRank(NSString *bundleIdLower) {
    if ([bundleIdLower isEqualToString:@"com.minh-ton.reynard"]) return 0;
    if ([bundleIdLower isEqualToString:@"com.lili.jetbrowser"]) return 1;
    if ([bundleIdLower isEqualToString:@"com.apple.mobilesafari"]) return 2;
    NSSet<NSString *> *wellKnown = [NSSet setWithArray:@[
        @"com.google.chrome.ios",
        @"com.microsoft.msedge",
        @"org.mozilla.ios.firefox",
        @"com.brave.ios.browser",
        @"com.opera.operatouch",
        @"com.duckduckgo.mobile.ios",
        @"com.alookbrowser.alook",
        @"com.quark.browser",
        @"com.vivaldi.vivaldi",
        @"com.browser.orion",
        @"com.kagi.kagimacos.orion",
        @"com.ucweb.iphone.lowversion"
    ]];
    if ([wellKnown containsObject:bundleIdLower]) return 3;
    return 10;
}

NSArray<NSDictionary<NSString *, id> *> *LBBridgeListInstalledBrowsers(void) {
    LBEnsurePrivateFrameworksLoaded();
    LBPrivateLSObject *ws = LBResolveDefaultWorkspace();
    id proxies = ws ? LBSafeInvoke0(ws, @"allInstalledApplications") : nil;
    if (![proxies isKindOfClass:[NSArray class]]) return @[];

    NSMutableDictionary<NSString *, NSDictionary<NSString *, id> *> *found = [NSMutableDictionary dictionary];
    NSFileManager *fm = [NSFileManager defaultManager];

    for (id proxy in (NSArray *)proxies) {
        id bidObj = LBSafeInvoke0(proxy, @"applicationIdentifier") ?: LBSafeInvoke0(proxy, @"bundleIdentifier");
        if (![bidObj isKindOfClass:[NSString class]]) continue;
        NSString *bid = (NSString *)bidObj;
        NSString *bidLower = bid.lowercaseString;
        if (bid.length == 0 || [bidLower isEqualToString:@"com.lili.lockdownwhitelist"]) continue;
        if ([bidLower hasPrefix:@"com.apple."] && ![bidLower isEqualToString:@"com.apple.mobilesafari"]) continue;

        NSString *bundlePath = @"";
        id bURL = LBSafeInvoke0(proxy, @"bundleURL");
        if ([bURL isKindOfClass:[NSURL class]]) {
            bundlePath = [[(NSURL *)bURL path] stringByResolvingSymlinksInPath] ?: @"";
        }
        NSDictionary *infoPlist = bundlePath.length > 0
            ? [NSDictionary dictionaryWithContentsOfFile:[bundlePath stringByAppendingPathComponent:@"Info.plist"]]
            : nil;

        BOOL claimsHTTP = NO;
        BOOL claimsHTTPS = NO;
        id urlTypes = [infoPlist isKindOfClass:[NSDictionary class]] ? infoPlist[@"CFBundleURLTypes"] : nil;
        if ([urlTypes isKindOfClass:[NSArray class]]) {
            for (id entry in (NSArray *)urlTypes) {
                if (![entry isKindOfClass:[NSDictionary class]]) continue;
                id schemes = entry[@"CFBundleURLSchemes"];
                if (![schemes isKindOfClass:[NSArray class]]) continue;
                for (id sc in (NSArray *)schemes) {
                    if (![sc isKindOfClass:[NSString class]]) continue;
                    NSString *sl = [(NSString *)sc lowercaseString];
                    if ([sl isEqualToString:@"http"]) claimsHTTP = YES;
                    if ([sl isEqualToString:@"https"]) claimsHTTPS = YES;
                }
            }
        }

        BOOL isWeb = NO;
        BOOL isElig = NO;
        LBPrivateLSObject *rec = LBResolveApplicationRecord(bid, nil);
        if (rec) {
            if ([rec respondsToSelector:@selector(isWebBrowser)]) {
                @try { isWeb = [rec isWebBrowser]; } @catch (__unused NSException *ex) {}
            }
            if ([rec respondsToSelector:@selector(isEligibleWebBrowser)]) {
                @try { isElig = [rec isEligibleWebBrowser]; } @catch (__unused NSException *ex) {}
            }
        }

        NSInteger rank = LBBrowserPriorityRank(bidLower);
        BOOL isCandidate = (rank <= 3) || isWeb || isElig || (claimsHTTP && claimsHTTPS);
        if (!isCandidate) continue;

        id nameObj = LBSafeInvoke0(proxy, @"localizedName") ?: LBSafeInvoke0(proxy, @"itemName");
        NSString *name = ([nameObj isKindOfClass:[NSString class]] && [(NSString *)nameObj length] > 0)
            ? (NSString *)nameObj
            : bid;
        id typeObj = LBSafeInvoke0(proxy, @"applicationType");
        NSString *appType = [typeObj isKindOfClass:[NSString class]] ? (NSString *)typeObj : @"User";

        BOOL hasWebEnt = [bidLower isEqualToString:@"com.apple.mobilesafari"];
        if (!hasWebEnt && bundlePath.length > 0 && [infoPlist isKindOfClass:[NSDictionary class]]) {
            NSString *execName = infoPlist[@"CFBundleExecutable"];
            if ([execName isKindOfClass:[NSString class]] && execName.length > 0) {
                NSDictionary *ents = LBDumpEmbeddedEntitlementsFromExecutable([bundlePath stringByAppendingPathComponent:execName]);
                if ([ents[@"com.apple.developer.web-browser"] isKindOfClass:[NSNumber class]] &&
                    [ents[@"com.apple.developer.web-browser"] boolValue]) {
                    hasWebEnt = YES;
                }
            }
        }

        NSInteger pluginCount = 0;
        if (bundlePath.length > 0) {
            NSArray<NSString *> *pEntries = [fm contentsOfDirectoryAtPath:[bundlePath stringByAppendingPathComponent:@"PlugIns"] error:nil];
            for (NSString *pe in pEntries) {
                if ([pe.lowercaseString hasSuffix:@".appex"]) pluginCount++;
            }
        }

        BOOL isTrollStoreSystem = ([bundlePath hasPrefix:@"/var/containers/Bundle/"] ||
                                   [bundlePath hasPrefix:@"/private/var/containers/Bundle/"]) &&
                                  [appType isEqualToString:@"System"];

        found[bid] = @{
            @"bundleId": bid,
            @"name": name,
            @"applicationType": appType,
            @"isWebBrowser": @(isWeb),
            @"hasWebBrowserEntitlement": @(hasWebEnt),
            @"pluginCount": @(pluginCount),
            @"isTrollStoreSystemApp": @(isTrollStoreSystem)
        };
    }

    NSArray<NSDictionary<NSString *, id> *> *all = [found allValues];
    return [all sortedArrayUsingComparator:^NSComparisonResult(NSDictionary *a, NSDictionary *b) {
        NSInteger rA = LBBrowserPriorityRank([a[@"bundleId"] lowercaseString]);
        NSInteger rB = LBBrowserPriorityRank([b[@"bundleId"] lowercaseString]);
        if (rA != rB) return rA < rB ? NSOrderedAscending : NSOrderedDescending;
        return [a[@"name"] localizedCaseInsensitiveCompare:b[@"name"]];
    }];
}

NSDictionary<NSString *, id> *LBBridgeSetDefaultBrowser(NSString *bundleIdentifier,
                                                        BOOL allowTempUserRegistration) {
    NSString *targetID = [bundleIdentifier stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (targetID.length == 0) {
        return @{
            @"ok": @NO,
            @"targetBundleId": @"",
            @"activeBundleId": LBBridgeCurrentDefaultBrowserBundleID(),
            @"usedPass2": @NO,
            @"detail": @"目标浏览器 Bundle ID 不能为空",
            @"notes": @"empty_target"
        };
    }

    LBEnsurePrivateFrameworksLoaded();
    NSMutableArray<NSString *> *notes = [NSMutableArray array];
    BOOL usedPass2 = NO;

    // Pass 1: Direct CoreServices C SPI binding (zero-touch, never alters target app's PlugIns registration)
    LBInvokeDefaultBrowserBindings(targetID, notes);
    usleep(90000);
    LBClearLocalLaunchServicesSchemaCaches();
    NSString *active = LBBridgeCurrentDefaultBrowserBundleID();

    // Pass 2: Plugin-safe temporary User registration ONLY if Pass 1 didn't take effect on a TrollStore System app
    if (![active.lowercaseString isEqualToString:targetID.lowercaseString] &&
        allowTempUserRegistration &&
        ![targetID.lowercaseString isEqualToString:@"com.apple.mobilesafari"]) {
        LBPrivateLSObject *ws = LBResolveDefaultWorkspace();
        Class proxyCls = NSClassFromString(@"LSApplicationProxy");
        id proxy = proxyCls ? LBSafeInvoke1Obj(proxyCls, @"applicationProxyForIdentifier:", targetID) : nil;
        NSString *bundlePath = @"";
        NSString *containerPath = @"";
        NSString *appType = @"";

        if (proxy) {
            id bURL = LBSafeInvoke0(proxy, @"bundleURL");
            if ([bURL isKindOfClass:[NSURL class]]) {
                bundlePath = [[(NSURL *)bURL path] stringByResolvingSymlinksInPath] ?: @"";
            }
            id cURL = LBSafeInvoke0(proxy, @"dataContainerURL");
            if ([cURL isKindOfClass:[NSURL class]]) {
                containerPath = [(NSURL *)cURL path] ?: @"";
            }
            id tp = LBSafeInvoke0(proxy, @"applicationType");
            if ([tp isKindOfClass:[NSString class]]) {
                appType = (NSString *)tp;
            }
        }

        BOOL isTrollBundle = ([bundlePath hasPrefix:@"/var/containers/Bundle/"] ||
                              [bundlePath hasPrefix:@"/private/var/containers/Bundle/"]) &&
                             [appType isEqualToString:@"System"];

        if (isTrollBundle && ws && [ws respondsToSelector:@selector(registerApplicationDictionary:)]) {
            BOOL pluginFail = NO;
            NSDictionary *userDict = LBBuildTrollStoreRegistrationDictForBundle(bundlePath, containerPath, @"User", YES, notes, &pluginFail);
            NSDictionary *sysDict = !pluginFail
                ? LBBuildTrollStoreRegistrationDictForBundle(bundlePath, containerPath, @"System", NO, nil, &pluginFail)
                : nil;

            if (pluginFail) {
                [notes addObject:@"p2Skip=pluginIncomplete"];
            } else if (userDict && sysDict) {
                usedPass2 = YES;
                @try {
                    if ([ws registerApplicationDictionary:userDict]) {
                        [notes addObject:@"uReg=OK"];
                        usleep(70000);
                        LBClearLocalLaunchServicesSchemaCaches();
                        LBInvokeDefaultBrowserBindings(targetID, notes);
                        usleep(90000);
                    } else {
                        [notes addObject:@"uReg=FAIL"];
                    }
                } @catch (__unused NSException *ex) {
                    [notes addObject:@"uReg=EX"];
                } @finally {
                    // Always restore System registration (including full _LSBundlePlugins) so TrollStore & Reynard Helper stay intact!
                    @try {
                        BOOL sOk = [ws registerApplicationDictionary:sysDict];
                        [notes addObject:sOk ? @"sReg=OK" : @"sReg=FAIL"];
                        usleep(60000);
                        LBClearLocalLaunchServicesSchemaCaches();
                        LBInvokeDefaultBrowserBindings(targetID, notes);
                    } @catch (__unused NSException *ex) {
                        [notes addObject:@"sReg=EX"];
                    }
                }
                usleep(90000);
                LBClearLocalLaunchServicesSchemaCaches();
                active = LBBridgeCurrentDefaultBrowserBundleID();
            }
        }
    }

    BOOL matched = [active.lowercaseString isEqualToString:targetID.lowercaseString];
    if (!matched) {
        NSString *secHttps = LBReadSecurePrefsHTTPSHandler();
        [notes addObject:[NSString stringWithFormat:@"secHttps=%@", secHttps]];
    }
    NSString *joinedNotes = [notes componentsJoinedByString:@", "];

    NSString *detailMsg;
    if (matched) {
        if ([targetID.lowercaseString isEqualToString:@"com.apple.mobilesafari"]) {
            detailMsg = @"已恢复系统原厂 Safari 为默认浏览器";
        } else if ([targetID.lowercaseString isEqualToString:@"com.minh-ton.reynard"]) {
            detailMsg = @"已成功将 Reynard（Gecko）设为系统全局默认浏览器（http / https 已接管）";
        } else if ([targetID.lowercaseString isEqualToString:@"com.lili.jetbrowser"]) {
            detailMsg = @"已成功将 JetBrowser 设为系统全局默认浏览器（http / https 已接管）";
        } else {
            detailMsg = [NSString stringWithFormat:@"已成功将 %@ 设为系统全局默认浏览器", targetID];
        }
    } else {
        detailMsg = [NSString stringWithFormat:@"未生效，当前接管者：%@（诊断：%@）",
                     (active.length > 0 ? active : @"未知"),
                     (joinedNotes.length > 0 ? joinedNotes : @"无")];
    }

    return @{
        @"ok": @(matched),
        @"targetBundleId": targetID,
        @"activeBundleId": active ?: @"",
        @"usedPass2": @(usedPass2),
        @"detail": detailMsg,
        @"notes": joinedNotes ?: @""
    };
}

