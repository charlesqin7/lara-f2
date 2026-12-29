//
//  StatusBarLive.m
//  lara StatusBarLive.dylib
//
//  Loaded into SpringBoard by lara's RemoteCall/dlopen installer.
//  After dlopen() it is completely self-contained: GCD timers, local runtime
//  data collection, and a UIKit overlay. It has no lara symbols and no
//  RemoteCall dependency.
//
//  Staging contract (written by StatusBarLiveInstaller.m):
//    - the image filename is StatusBarLive-<sha256-of-dylib>.dylib;
//    - StatusBarLive.json in the same directory contains at least
//      enabled, mode, refresh, celsius, and a "dylib" identity hash;
//    - an instance whose own hash does not match "dylib" disables itself and
//      cancels its sampling timer. This lets a newly installed build take over
//      without overwriting an already-mapped Mach-O image.
//
//  Modes:
//    probe   - no UI; append a 1 Hz heartbeat to StatusBarLive.log
//    statbar - floating pill below the status bar: battery temp + free RAM
//    nsbar   - floating pill below the status bar: network download/upload
//

#import <Foundation/Foundation.h>
#import <CommonCrypto/CommonDigest.h>
#import <UIKit/UIKit.h>
#import <IOKit/IOKitLib.h>
#import <mach/mach.h>
#import <mach/mach_host.h>
#import <ifaddrs.h>
#import <net/if.h>
#import <net/if_dl.h>
#import <dlfcn.h>
#import <dispatch/dispatch.h>
#import <math.h>
#import <stdint.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>
#import <sys/stat.h>
#import <unistd.h>
#import <time.h>

#define SBL_CONFIG_FILE @"StatusBarLive.json"
#define SBL_LOG_FILE @"StatusBarLive.log"
#define SBL_LOG_ROTATE_BYTES (512ULL * 1024ULL)

static void SBLImageAnchor(void) {}

static NSString *SBLImagePath(void) {
    Dl_info info;
    memset(&info, 0, sizeof(info));
    if (dladdr((const void *)&SBLImageAnchor, &info) && info.dli_fname && info.dli_fname[0]) {
        NSString *path = [NSString stringWithUTF8String:info.dli_fname];
        if (path.length) return path;
    }
    return nil;
}

static NSString *SBLDirectoryForImage(void) {
    NSString *path = SBLImagePath();
    return path.length ? path.stringByDeletingLastPathComponent : @"/var/tmp";
}

/// Same SHA-256 identity hash the installer computes over the bundled dylib.
static NSString *SBLImageBuildHash(void) {
    NSString *path = SBLImagePath();
    if (!path.length) return @"";
    NSData *data = [NSData dataWithContentsOfFile:path];
    if (!data.length) return @"";
    unsigned char digest[CC_SHA256_DIGEST_LENGTH] = {0};
    if (!CC_SHA256(data.bytes, (CC_LONG)data.length, digest)) return @"";
    NSMutableString *hex = [NSMutableString stringWithCapacity:CC_SHA256_DIGEST_LENGTH * 2];
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) {
        [hex appendFormat:@"%02x", digest[i]];
    }
    return hex;
}

static double SBLReadBatteryTemperatureC(void) {
    io_service_t service = IOServiceGetMatchingService(MACH_PORT_NULL,
                                                       IOServiceMatching("AppleSmartBattery"));
    if (service == MACH_PORT_NULL) return NAN;

    CFTypeRef prop = IORegistryEntryCreateCFProperty(service, CFSTR("Temperature"),
                                                     kCFAllocatorDefault, 0);
    double result = NAN;
    if (prop) {
        if (CFGetTypeID(prop) == CFNumberGetTypeID()) {
            int64_t raw = 0;
            if (CFNumberGetValue((CFNumberRef)prop, kCFNumberSInt64Type, &raw)) {
                result = (double)raw / 100.0;
            }
        }
        CFRelease(prop);
    }
    IOObjectRelease(service);
    return result;
}

static double SBLReadFreeRAMGB(void) {
    mach_port_t host = mach_host_self();
    vm_statistics64_data_t stat;
    memset(&stat, 0, sizeof(stat));
    mach_msg_type_number_t count = HOST_VM_INFO64_COUNT;
    kern_return_t kr = host_statistics64(host, HOST_VM_INFO64,
                                         (host_info64_t)&stat, &count);
    mach_port_deallocate(mach_task_self(), host);
    if (kr != KERN_SUCCESS) return -1.0;
    long page = sysconf(_SC_PAGESIZE);
    if (page <= 0) page = 16384;
    uint64_t bytes = (uint64_t)stat.free_count * (uint64_t)page;
    return (double)bytes / (1024.0 * 1024.0 * 1024.0);
}

/// Count only the physical Wi-Fi/cellular interfaces. utun/ipsec/awdl and
/// other virtual layers would otherwise double-count VPN traffic.
static BOOL SBLShouldCountInterface(const char *name, unsigned int flags) {
    if (!name) return NO;
    if ((flags & IFF_UP) == 0) return NO;
    if ((flags & IFF_LOOPBACK) != 0) return NO;
    return strncmp(name, "en", 2) == 0 || strncmp(name, "pdp_ip", 6) == 0;
}

static NSMutableDictionary<NSString *, NSNumber *> *SBLNetPrevious = nil;
static double SBLNetPreviousTime = 0.0;
static BOOL SBLNetHavePrevious = NO;

static void SBLResetNetBaseline(void) {
    SBLNetPrevious = nil;
    SBLNetPreviousTime = 0.0;
    SBLNetHavePrevious = NO;
}

/// if_data byte counters are 32-bit. A decrease near the 4 GiB boundary is a
/// wrap; a decrease from mid-range is most likely an interface reset, so count
/// the post-reset value instead of manufacturing a multi-gigabyte spike.
static uint64_t SBLNetCounterDelta(uint32_t now, uint32_t before) {
    if (now >= before) return (uint64_t)(now - before);
    if (before < 0xF0000000U) return (uint64_t)now;
    return (uint64_t)(0x100000000ULL - (uint64_t)before + (uint64_t)now);
}

/// Diff each physical interface separately; never treat a wrap/reset as zero
/// traffic or add virtual interface layers on top of en*/pdp_ip*.
static BOOL SBLReadNetRates(double *downBytesPerSecond, double *upBytesPerSecond) {
    if (downBytesPerSecond) *downBytesPerSecond = 0.0;
    if (upBytesPerSecond) *upBytesPerSecond = 0.0;

    struct ifaddrs *head = NULL;
    if (getifaddrs(&head) != 0 || !head) return NO;

    double now = 0.0;
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        now = (double)ts.tv_sec + (double)ts.tv_nsec / 1000000000.0;
    }
    if (now <= 0.0) {
        freeifaddrs(head);
        return NO;
    }

    NSMutableDictionary<NSString *, NSNumber *> *current = [NSMutableDictionary dictionary];
    uint64_t totalInDelta = 0;
    uint64_t totalOutDelta = 0;
    for (struct ifaddrs *ifa = head; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr || !ifa->ifa_data || !ifa->ifa_name) continue;
        if (ifa->ifa_addr->sa_family != AF_LINK) continue;
        if (!SBLShouldCountInterface(ifa->ifa_name, ifa->ifa_flags)) continue;

        NSString *name = [NSString stringWithUTF8String:ifa->ifa_name];
        if (!name.length) continue;
        const struct if_data *data = (const struct if_data *)ifa->ifa_data;
        uint32_t inNow = data->ifi_ibytes;
        uint32_t outNow = data->ifi_obytes;
        NSNumber *saved = SBLNetPrevious[name];
        if (saved) {
            uint64_t packed = saved.unsignedLongLongValue;
            uint32_t inBefore = (uint32_t)(packed >> 32);
            uint32_t outBefore = (uint32_t)(packed & 0xFFFFFFFFULL);
            totalInDelta += SBLNetCounterDelta(inNow, inBefore);
            totalOutDelta += SBLNetCounterDelta(outNow, outBefore);
        }
        uint64_t packedNow = ((uint64_t)inNow << 32) | (uint64_t)outNow;
        current[name] = [NSNumber numberWithUnsignedLongLong:packedNow];
    }
    freeifaddrs(head);
    SBLNetPrevious = current;

    if (!SBLNetHavePrevious) {
        SBLNetHavePrevious = YES;
        SBLNetPreviousTime = now;
        return NO;
    }
    double dt = now - SBLNetPreviousTime;
    if (dt <= 0.0) dt = 1.0;
    SBLNetPreviousTime = now;
    if (downBytesPerSecond) *downBytesPerSecond = (double)totalInDelta / dt;
    if (upBytesPerSecond) *upBytesPerSecond = (double)totalOutDelta / dt;
    return YES;
}

static NSString *SBLFormatRate(double bytesPerSecond) {
    if (isnan(bytesPerSecond) || isinf(bytesPerSecond) || bytesPerSecond < 0) return @"--";
    if (bytesPerSecond >= 1024.0 * 1024.0) {
        return [NSString stringWithFormat:@"%.2fM/s", bytesPerSecond / (1024.0 * 1024.0)];
    }
    if (bytesPerSecond >= 1024.0) {
        return [NSString stringWithFormat:@"%.1fK/s", bytesPerSecond / 1024.0];
    }
    return [NSString stringWithFormat:@"%.0fB/s", bytesPerSecond];
}

static UIWindowScene *SBLForegroundWindowScene(void) {
    for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
        if (![scene isKindOfClass:UIWindowScene.class]) continue;
        UIWindowScene *windowScene = (UIWindowScene *)scene;
        if (windowScene.activationState == UISceneActivationStateForegroundActive) {
            return windowScene;
        }
    }
    return nil;
}

static UIWindowScene *SBLBestWindowScene(void) {
    UIWindowScene *foreground = SBLForegroundWindowScene();
    if (foreground) return foreground;
    for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
        if ([scene isKindOfClass:UIWindowScene.class]) return (UIWindowScene *)scene;
    }
    return nil;
}

@interface SBLController : NSObject {
    dispatch_source_t _configTimer;
    dispatch_source_t _dataTimer;
    dispatch_queue_t _queue;
    BOOL _started;
    BOOL _configLoaded;
    ino_t _configInode;
    time_t _configMtime;
    long _configNsec;
    off_t _configSize;
    BOOL _identityMatches;
    NSUInteger _tickCount;
    double _lastTempRead;
    double _cachedTempC;
}
@property (nonatomic, copy) NSString *configPath;
@property (nonatomic, copy) NSString *logPath;
@property (nonatomic, copy) NSString *selfHash;
@property (atomic, copy) NSString *mode;
@property (atomic, assign) BOOL enabled;
@property (atomic, assign) double refresh;
@property (atomic, assign) BOOL celsius;
@property (atomic, assign) NSUInteger generation;
@property (nonatomic, strong) UIWindow *overlayWindow;
@property (nonatomic, strong) UILabel *overlayLabel;
@property (nonatomic, copy) NSString *overlayText;
@property (nonatomic, copy) NSString *lastDataMode;
@end

@interface SBLController ()
- (void)start;
- (void)writeLog:(NSString *)message;
- (void)reloadConfigIfChanged;
- (void)syncDataTimer;
- (void)tick;
- (double)batteryTemperatureC;
- (NSString *)networkText;
- (void)installSceneObservers;
- (void)sceneStateChanged:(NSNotification *)note;
- (void)refreshOverlaySceneOnMain;
- (void)applyConfigOnMain;
- (void)ensureOverlayOnMain;
- (void)layoutOverlayOnMain;
- (void)teardownOverlayOnMain;
- (void)applyTextOnMain:(NSString *)text mode:(NSString *)mode generation:(NSUInteger)generation;
@end

@implementation SBLController

+ (instancetype)sharedController {
    static SBLController *controller;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        controller = [[SBLController alloc] init];
    });
    return controller;
}

- (instancetype)init {
    self = [super init];
    if (!self) return nil;

    // The installer always writes the config next to the image. Do not search
    // unrelated directories: a stale config there must not drive this instance.
    NSString *imageDir = SBLDirectoryForImage();
    _configPath = [imageDir stringByAppendingPathComponent:SBL_CONFIG_FILE];
    _logPath = [imageDir stringByAppendingPathComponent:SBL_LOG_FILE];
    _selfHash = SBLImageBuildHash() ?: @"";
    _mode = @"probe";
    _enabled = NO; // fail closed until a matching config is read
    _refresh = 1.0;
    _celsius = YES;
    _identityMatches = NO;
    _configLoaded = NO;
    _tickCount = 0;
    _lastTempRead = 0.0;
    _cachedTempC = NAN;
    _lastDataMode = nil;
    return self;
}

- (void)writeLog:(NSString *)message {
    if (!message.length || !self.logPath.length) return;
    @synchronized (self) {
        struct stat st;
        FILE *fp = NULL;
        if (stat(self.logPath.fileSystemRepresentation, &st) == 0 &&
            (uint64_t)st.st_size > SBL_LOG_ROTATE_BYTES) {
            fp = fopen(self.logPath.fileSystemRepresentation, "w");
        } else {
            fp = fopen(self.logPath.fileSystemRepresentation, "a");
        }
        if (!fp) return;
        time_t now = time(NULL);
        struct tm tm;
        localtime_r(&now, &tm);
        char stamp[32] = {0};
        strftime(stamp, sizeof(stamp), "%Y-%m-%d %H:%M:%S", &tm);
        fprintf(fp, "[%s] %s\n", stamp, message.UTF8String);
        fclose(fp);
    }
}

- (void)start {
    if (_started) return;
    _started = YES;
    _queue = dispatch_queue_create("com.lara.statusbarlive.timer", DISPATCH_QUEUE_SERIAL);

    unlink(self.logPath.fileSystemRepresentation);
    [self writeLog:[NSString stringWithFormat:
                    @"[SBL] loaded pid=%d hash=%@ config=%@",
                    getpid(), self.selfHash.length ? self.selfHash : @"unreadable",
                    self.configPath]];

    [self installSceneObservers];
    [self reloadConfigIfChanged];

    _configTimer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, _queue);
    if (!_configTimer) {
        [self writeLog:@"[SBL] failed to create config timer; instance inactive"];
        return;
    }
    dispatch_source_set_timer(_configTimer,
                              dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC),
                              2 * NSEC_PER_SEC, 200 * NSEC_PER_MSEC);
    __weak SBLController *weakSelf = self;
    dispatch_source_set_event_handler(_configTimer, ^{
        SBLController *strong = weakSelf;
        if (!strong) return;
        [strong reloadConfigIfChanged];
        [strong syncDataTimer];
    });
    dispatch_resume(_configTimer);

    dispatch_async(_queue, ^{
        [weakSelf syncDataTimer];
    });
}

- (void)installSceneObservers {
    NSNotificationCenter *center = [NSNotificationCenter defaultCenter];
    [center addObserver:self
               selector:@selector(sceneStateChanged:)
                   name:UISceneDidActivateNotification
                 object:nil];
    [center addObserver:self
               selector:@selector(sceneStateChanged:)
                   name:UISceneWillDeactivateNotification
                 object:nil];
    [center addObserver:self
               selector:@selector(sceneStateChanged:)
                   name:UISceneDidDisconnectNotification
                 object:nil];
    [center addObserver:self
               selector:@selector(sceneStateChanged:)
                   name:UIApplicationDidBecomeActiveNotification
                 object:nil];
}

- (void)sceneStateChanged:(NSNotification *)note {
    (void)note;
    __weak SBLController *weakSelf = self;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(250 * NSEC_PER_MSEC)),
                   dispatch_get_main_queue(), ^{
        [weakSelf refreshOverlaySceneOnMain];
    });
}

- (void)reloadConfigIfChanged {
    struct stat st;
    memset(&st, 0, sizeof(st));
    BOOL exists = (stat(self.configPath.fileSystemRepresentation, &st) == 0);

    if (_configLoaded) {
        if (!exists && _configMtime == 0) return;
        if (exists &&
            _configInode == st.st_ino &&
            _configMtime == st.st_mtime &&
            _configNsec == st.st_mtimespec.tv_nsec &&
            _configSize == st.st_size) {
            return;
        }
    }
    _configLoaded = YES;
    _configInode = exists ? st.st_ino : 0;
    _configMtime = exists ? st.st_mtime : 0;
    _configNsec = exists ? st.st_mtimespec.tv_nsec : 0;
    _configSize = exists ? st.st_size : 0;

    BOOL newEnabled = NO;
    // Fail closed: StatusBarLiveInstaller always writes "dylib". A config
    // without it (manual/legacy) must not drive an unverified image.
    BOOL newIdentityMatches = NO;
    BOOL parseFailed = NO;
    NSString *newMode = @"probe";
    double newRefresh = 1.0;
    BOOL newCelsius = YES;

    if (exists) {
        NSData *data = [NSData dataWithContentsOfFile:self.configPath];
        if (data.length) {
            NSError *jsonError = nil;
            id object = [NSJSONSerialization JSONObjectWithData:data options:0 error:&jsonError];
            if ([object isKindOfClass:NSDictionary.class]) {
                NSDictionary *dict = (NSDictionary *)object;
                NSNumber *en = dict[@"enabled"];
                if ([en isKindOfClass:NSNumber.class]) newEnabled = en.boolValue;
                NSString *m = dict[@"mode"];
                if ([m isKindOfClass:NSString.class]) newMode = m;
                NSNumber *rf = dict[@"refresh"];
                if ([rf isKindOfClass:NSNumber.class]) newRefresh = rf.doubleValue;
                NSNumber *ce = dict[@"celsius"];
                if ([ce isKindOfClass:NSNumber.class]) newCelsius = ce.boolValue;
                id identity = dict[@"dylib"];
                if ([identity isKindOfClass:NSString.class] &&
                    ((NSString *)identity).length > 0) {
                    newIdentityMatches = self.selfHash.length > 0 &&
                                         [identity isEqualToString:self.selfHash];
                }
            } else {
                parseFailed = YES;
                [self writeLog:[NSString stringWithFormat:@"[SBL] config parse failed: %@",
                                jsonError.localizedDescription ?: @"not a JSON dictionary"]];
            }
        } else {
            parseFailed = YES;
            [self writeLog:@"[SBL] config file could not be read; instance stays disabled"];
        }
    } else {
        [self writeLog:@"[SBL] config file missing; instance stays disabled"];
    }

    if (parseFailed) newEnabled = NO;
    if (!newIdentityMatches) newEnabled = NO;
    if (![@[@"probe", @"statbar", @"nsbar"] containsObject:newMode]) {
        [self writeLog:[NSString stringWithFormat:@"[SBL] unknown mode '%@' -> probe", newMode]];
        newMode = @"probe";
    }
    if (newRefresh < 1.0) newRefresh = 1.0;
    if (newRefresh > 30.0) newRefresh = 30.0;

    BOOL changed = (newEnabled != self.enabled) ||
                   ![newMode isEqualToString:self.mode] ||
                   (fabs(newRefresh - self.refresh) > 0.001) ||
                   (newCelsius != self.celsius) ||
                   (newIdentityMatches != _identityMatches);
    self.enabled = newEnabled;
    self.mode = newMode;
    self.refresh = newRefresh;
    self.celsius = newCelsius;
    _identityMatches = newIdentityMatches;

    if (changed) {
        self.generation = self.generation + 1;
        [self writeLog:[NSString stringWithFormat:
                        @"[SBL] config mode=%@ enabled=%d refresh=%.1f celsius=%d identityMatch=%d",
                        newMode, newEnabled ? 1 : 0, newRefresh, newCelsius ? 1 : 0,
                        newIdentityMatches ? 1 : 0]];
        dispatch_async(dispatch_get_main_queue(), ^{
            [self applyConfigOnMain];
        });
    }
}

- (void)syncDataTimer {
    BOOL shouldRun = self.enabled && _identityMatches;
    if (shouldRun) {
        if (_dataTimer) return;
        _dataTimer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, _queue);
        if (!_dataTimer) {
            [self writeLog:@"[SBL] failed to create data timer; will retry"];
            return;
        }
        dispatch_source_set_timer(_dataTimer,
                                  dispatch_time(DISPATCH_TIME_NOW, 1 * NSEC_PER_SEC),
                                  1 * NSEC_PER_SEC, 100 * NSEC_PER_MSEC);
        __weak SBLController *weakSelf = self;
        dispatch_source_set_event_handler(_dataTimer, ^{
            [weakSelf tick];
        });
        dispatch_resume(_dataTimer);
    } else if (_dataTimer) {
        dispatch_source_cancel(_dataTimer);
        _dataTimer = nil;
        _lastDataMode = nil;
    }
}

- (void)tick {
    @autoreleasepool {
        if (!self.enabled || !_identityMatches) return;
        _tickCount++;

        NSString *mode = self.mode;
        if (![_lastDataMode isEqualToString:mode]) {
            _lastDataMode = mode;
            if ([mode isEqualToString:@"nsbar"]) SBLResetNetBaseline();
        }
        if ([mode isEqualToString:@"probe"]) {
            [self writeLog:[NSString stringWithFormat:@"[probe] tick=%lu",
                            (unsigned long)_tickCount]];
            return;
        }

        if ([mode isEqualToString:@"statbar"]) {
            NSUInteger every = (NSUInteger)MAX(1.0, round(self.refresh));
            if ((_tickCount % every) != 0) return;

            double tempC = [self batteryTemperatureC];
            double ram = SBLReadFreeRAMGB();
            NSString *tempText;
            if (isnan(tempC)) {
                tempText = @"--";
            } else {
                double value = self.celsius ? tempC : (tempC * 9.0 / 5.0 + 32.0);
                tempText = [NSString stringWithFormat:@"%.1f°%@", value, self.celsius ? @"C" : @"F"];
            }
            NSString *ramText = (ram >= 0.0)
                ? [NSString stringWithFormat:@"%.2fGB", ram]
                : @"--GB";
            NSString *text = [NSString stringWithFormat:@"%@ · %@", tempText, ramText];

            if (_tickCount <= every * 3 || (_tickCount % (every * 10)) == 0) {
                [self writeLog:[NSString stringWithFormat:@"[statbar] tick=%lu %@",
                                (unsigned long)_tickCount, text]];
            }
            NSUInteger gen = self.generation;
            dispatch_async(dispatch_get_main_queue(), ^{
                [self applyTextOnMain:text mode:mode generation:gen];
            });
            return;
        }

        if ([mode isEqualToString:@"nsbar"]) {
            NSUInteger every = (NSUInteger)MAX(1.0, round(self.refresh));
            if ((_tickCount % every) != 0) return;

            NSString *text = [self networkText];
            if (_tickCount <= every * 3 || (_tickCount % (every * 10)) == 0) {
                [self writeLog:[NSString stringWithFormat:@"[nsbar] tick=%lu %@",
                                (unsigned long)_tickCount, text]];
            }
            NSUInteger gen = self.generation;
            dispatch_async(dispatch_get_main_queue(), ^{
                [self applyTextOnMain:text mode:mode generation:gen];
            });
            return;
        }
    }
}

- (double)batteryTemperatureC {
    double now = [NSDate timeIntervalSinceReferenceDate];
    if (_lastTempRead != 0.0 && (now - _lastTempRead) < 30.0) {
        return _cachedTempC;
    }
    _lastTempRead = now;
    _cachedTempC = SBLReadBatteryTemperatureC();
    return _cachedTempC;
}

- (NSString *)networkText {
    double down = 0.0;
    double up = 0.0;
    if (!SBLReadNetRates(&down, &up)) return @"D:-- U:--";
    return [NSString stringWithFormat:@"D:%@ U:%@",
            SBLFormatRate(down), SBLFormatRate(up)];
}

- (void)refreshOverlaySceneOnMain {
    if (!self.enabled || [self.mode isEqualToString:@"probe"]) return;
    UIWindowScene *foreground = SBLForegroundWindowScene();
    if (!foreground) {
        UIWindowScene *currentScene = self.overlayWindow.windowScene;
        if (currentScene &&
            ![UIApplication.sharedApplication.connectedScenes containsObject:currentScene]) {
            [self teardownOverlayOnMain];
        }
        return;
    }
    if (self.overlayWindow && self.overlayWindow.windowScene == foreground) return;
    [self teardownOverlayOnMain];
    [self ensureOverlayOnMain];
}

- (void)ensureOverlayOnMain {
    if (self.overlayWindow) {
        UIWindowScene *foreground = SBLForegroundWindowScene();
        if (!foreground || self.overlayWindow.windowScene == foreground) return;
        [self teardownOverlayOnMain];
    }

    UIWindow *window = nil;
    UIWindowScene *scene = SBLBestWindowScene();
    if (scene) {
        window = [[UIWindow alloc] initWithWindowScene:scene];
        window.frame = scene.coordinateSpace.bounds;
    } else {
        window = [[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
    }
    // Below the system status bar window (1000) and above normal app content.
    // The pill also sits below the status bar so it does not cover the clock.
    window.windowLevel = UIWindowLevelStatusBar - 1.0;
    window.backgroundColor = UIColor.clearColor;
    window.userInteractionEnabled = NO;
    window.hidden = NO;

    UIViewController *host = [[UIViewController alloc] init];
    host.view.backgroundColor = UIColor.clearColor;
    host.view.userInteractionEnabled = NO;
    window.rootViewController = host;

    UILabel *label = [[UILabel alloc] initWithFrame:CGRectZero];
    label.font = [UIFont monospacedDigitSystemFontOfSize:11.5 weight:UIFontWeightSemibold];
    label.textColor = UIColor.whiteColor;
    label.backgroundColor = [UIColor colorWithWhite:0.02 alpha:0.62];
    label.textAlignment = NSTextAlignmentCenter;
    label.numberOfLines = 1;
    label.layer.cornerRadius = 9.0;
    label.layer.masksToBounds = YES;
    label.userInteractionEnabled = NO;
    label.text = self.overlayText.length ? self.overlayText : @"StatusBarLive";
    [host.view addSubview:label];

    self.overlayWindow = window;
    self.overlayLabel = label;
    window.hidden = NO;
    [self layoutOverlayOnMain];
}

- (void)layoutOverlayOnMain {
    UILabel *label = self.overlayLabel;
    UIWindow *window = self.overlayWindow;
    if (!label || !window) return;

    UIWindowScene *scene = window.windowScene ?: SBLForegroundWindowScene();
    CGFloat statusHeight = window.safeAreaInsets.top;
    if (scene && scene.statusBarManager) {
        CGRect statusFrame = scene.statusBarManager.statusBarFrame;
        if (statusFrame.size.height > statusHeight) statusHeight = statusFrame.size.height;
    }
    if (statusHeight <= 0.0) statusHeight = 54.0;

    CGSize fit = [label sizeThatFits:CGSizeMake(CGFLOAT_MAX, 18.0)];
    CGFloat width = MAX(64.0, ceil(fit.width) + 16.0);
    CGFloat height = 18.0;
    CGFloat x = 8.0;
    CGFloat y = statusHeight + 4.0;
    CGFloat screenWidth = window.bounds.size.width;
    if (screenWidth > 0.0 && x + width > screenWidth - 8.0) {
        width = MAX(40.0, screenWidth - 16.0 - x);
    }
    label.frame = CGRectMake(x, y, width, height);
}

- (void)teardownOverlayOnMain {
    if (self.overlayWindow) {
        self.overlayWindow.hidden = YES;
        self.overlayWindow.rootViewController = nil;
        self.overlayWindow = nil;
        self.overlayLabel = nil;
    }
}

- (void)applyConfigOnMain {
    if (!self.enabled || [self.mode isEqualToString:@"probe"]) {
        [self teardownOverlayOnMain];
        self.overlayText = @"";
    } else {
        [self ensureOverlayOnMain];
    }
}

- (void)applyTextOnMain:(NSString *)text mode:(NSString *)mode generation:(NSUInteger)generation {
    if (!self.enabled || generation != self.generation || ![self.mode isEqualToString:mode]) {
        return;
    }
    self.overlayText = text;
    [self ensureOverlayOnMain];
    if (!self.overlayLabel) return;
    self.overlayLabel.text = text;
    [self layoutOverlayOnMain];
}

@end

__attribute__((constructor)) static void SBLDylibLoad(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        [[SBLController sharedController] start];
    });
}
