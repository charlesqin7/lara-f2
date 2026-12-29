//
//  StatusBarLiveInstaller.m
//  lara
//
//  Stages StatusBarLive-<content-hash>.dylib and a small JSON config in the
//  SpringBoard sandbox (its own TMPDIR, falling back to /var/tmp), then calls
//  dlopen() through lara's shared SpringBoard RemoteCall session.
//
//  Design constraints:
//  - Never overwrite a dylib path that may already be mapped: the filename is
//    derived from the local bundled dylib's FNV-1a hash. A different build gets
//    a different path; the JSON config's "dylib" field tells older instances to
//    disable themselves.
//  - Every public entry point is wrapped in
//    ch_remote_begin_operation()/ch_remote_end_operation(), so backgrounding,
//    Destroy Remotecall and lifecycle teardown wait for the whole staging
//    operation instead of destroying the session mid-write.
//  - Config and dylib writes use temp file + fsync + rename inside SpringBoard.
//

#import "StatusBarLiveInstaller.h"
#import "cyanide_home/CHRemote.h"

#import <Foundation/Foundation.h>
#import <dlfcn.h>
#import <fcntl.h>
#import <stdint.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>
#import <sys/stat.h>
#import <unistd.h>

#define SBL_TIMEOUT 5
#define SBL_DYLIB_RESOURCE @"StatusBarLive"
#define SBL_CONFIG_FILE @"StatusBarLive.json"
#define SBL_LOG_FILE @"StatusBarLive.log"
#define SBL_LAST_DIR_KEY @"StatusBarLiveLastStagingDir"
#define SBL_MAX_LOG_TAIL 4096
#define SBL_FNV_OFFSET 14695981039346656037ULL
#define SBL_FNV_PRIME 1099511628211ULL

static uint64_t sbl_rc(const char *fn, uint64_t a0, uint64_t a1,
                       uint64_t a2, uint64_t a3) {
    return r_dlsym_call(SBL_TIMEOUT, fn, a0, a1, a2, a3, 0, 0, 0, 0);
}

/// Reads a NUL-terminated remote string. Returns nil on any failed read; a
/// partial result is never treated as a valid string.
static NSString * _Nullable sbl_remote_cstr(uint64_t ptr) {
    if (!ptr) return nil;
    const size_t limit = 2048;
    char buf[limit];
    memset(buf, 0, sizeof(buf));
    size_t got = 0;
    while (got < limit - 1) {
        uint64_t addr = ptr + (uint64_t)got;
        size_t pageRemaining = (size_t)(4096ULL - (addr & 0xFFFULL));
        size_t room = limit - 1 - got;
        size_t chunk = room < pageRemaining ? room : pageRemaining;
        if (chunk > 64) chunk = 64;
        if (chunk == 0) break;
        if (!ch_remote_read(addr, buf + got, (uint64_t)chunk)) return nil;
        void *nul = memchr(buf + got, '\0', chunk);
        if (nul) return [NSString stringWithUTF8String:buf];
        got += chunk;
    }
    return nil;
}

/// Returns -1 when errno itself cannot be read remotely.
static int sbl_remote_errno(void) {
    uint64_t ep = sbl_rc("__error", 0, 0, 0, 0);
    int broken = -1;
    if (ep && ch_remote_read(ep, &broken, sizeof(broken))) return broken;
    return -1;
}

static NSString * _Nullable sbl_data_hash(NSData *data) {
    if (!data.length) return nil;
    const uint8_t *bytes = (const uint8_t *)data.bytes;
    uint64_t hash = SBL_FNV_OFFSET;
    for (NSUInteger i = 0; i < data.length; i++) {
        hash ^= (uint64_t)bytes[i];
        hash *= SBL_FNV_PRIME;
    }
    return [NSString stringWithFormat:@"%016llx", (unsigned long long)hash];
}

static NSArray<NSString *> *sbl_candidate_dirs(NSMutableArray<NSString *> *notes) {
    NSMutableArray<NSString *> *dirs = [NSMutableArray array];

    uint64_t key = r_alloc_str("TMPDIR");
    if (!key) {
        [notes addObject:@"r_alloc_str(TMPDIR) failed"];
    } else {
        uint64_t val = sbl_rc("getenv", key, 0, 0, 0);
        BOOL callOK = r_last_call_ok();
        r_free(key);
        if (!callOK) {
            [notes addObject:@"SpringBoard getenv(TMPDIR) failed; using fallbacks"];
        } else if (val) {
            NSString *tmp = sbl_remote_cstr(val);
            if (tmp.length) {
                [dirs addObject:tmp];
            } else {
                [notes addObject:@"SpringBoard TMPDIR was unreadable; using fallbacks"];
            }
        } else {
            [notes addObject:@"SpringBoard has no TMPDIR; using fallbacks"];
        }
    }

    // Do not use /tmp: it is a world-writable shared directory. /var/tmp is
    // kept only as a fallback for builds where SpringBoard's TMPDIR is not
    // usable by dlopen. Files are still created O_EXCL|O_NOFOLLOW and renamed
    // atomically.
    for (NSString *fallback in @[@"/var/tmp", @"/private/var/tmp"]) {
        if (![dirs containsObject:fallback]) [dirs addObject:fallback];
    }
    return dirs;
}

static BOOL sbl_remote_file_exists(NSString *path) {
    if (path.length == 0) return NO;
    uint64_t p = r_alloc_str(path.fileSystemRepresentation);
    if (!p) return NO;
    uint64_t rc = sbl_rc("access", p, 0 /* F_OK */, 0, 0);
    r_free(p);
    return r_last_call_ok() && rc == 0;
}

/// Writes data atomically inside SpringBoard: temp file -> fsync -> close ->
/// rename. Never follows an existing symlink and never truncates the target.
static NSString * _Nullable sbl_remote_write_file(NSString *path, NSData *data) {
    if (path.length == 0 || data.length == 0) return @"empty path or data";

    NSString *tmpPath = [path stringByAppendingFormat:@".tmp.%08x", arc4random()];
    uint64_t tmpRemote = r_alloc_str(tmpPath.fileSystemRepresentation);
    uint64_t finalRemote = r_alloc_str(path.fileSystemRepresentation);
    uint64_t mem = 0;
    uint64_t fdRaw = 0;
    int32_t fd = -1;
    BOOL tempCreated = NO;
    NSString *failure = nil;
    size_t offset = 0;

    if (!tmpRemote || !finalRemote) {
        failure = @"r_alloc_str failed";
        goto cleanup;
    }

    mem = sbl_rc("malloc", (uint64_t)data.length, 0, 0, 0);
    if (!mem || !r_last_call_ok()) {
        mem = 0;
        failure = @"remote malloc failed";
        goto cleanup;
    }
    while (offset < data.length) {
        uint64_t n = (uint64_t)data.length - (uint64_t)offset;
        if (n > 0x4000) n = 0x4000;
        if (!ch_remote_write(mem + (uint64_t)offset,
                             (const uint8_t *)data.bytes + offset, n)) {
            failure = [NSString stringWithFormat:@"remote_write failed at %lu",
                       (unsigned long)offset];
            goto cleanup;
        }
        offset += (size_t)n;
    }

    fdRaw = sbl_rc("open", tmpRemote,
                   (uint64_t)(O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW),
                   0644, 0);
    if (!r_last_call_ok()) {
        failure = @"remote open call failed";
        goto cleanup;
    }
    fd = (int32_t)(uint32_t)fdRaw;
    if (fd < 0) {
        int e = sbl_remote_errno();
        failure = [NSString stringWithFormat:@"remote open errno %d (%@)", e, tmpPath];
        goto cleanup;
    }
    tempCreated = YES;

    offset = 0;
    while (offset < data.length) {
        uint64_t remaining = (uint64_t)data.length - (uint64_t)offset;
        uint64_t n = sbl_rc("write", fdRaw, mem + (uint64_t)offset, remaining, 0);
        if (!r_last_call_ok() || (int64_t)n <= 0 || n > remaining) {
            int e = sbl_remote_errno();
            failure = [NSString stringWithFormat:@"remote write errno %d at %lu",
                       e, (unsigned long)offset];
            goto cleanup;
        }
        offset += (size_t)n;
    }

    {
        int32_t syncRc = (int32_t)(uint32_t)sbl_rc("fsync", fdRaw, 0, 0, 0);
        if (!r_last_call_ok() || syncRc != 0) {
            int e = sbl_remote_errno();
            failure = [NSString stringWithFormat:@"remote fsync errno %d", e];
            goto cleanup;
        }
    }
    {
        int32_t closeRc = (int32_t)(uint32_t)sbl_rc("close", fdRaw, 0, 0, 0);
        if (!r_last_call_ok() || closeRc != 0) {
            int e = sbl_remote_errno();
            failure = [NSString stringWithFormat:@"remote close errno %d", e];
            goto cleanup;
        }
        fd = -1;
    }
    {
        int32_t renameRc = (int32_t)(uint32_t)sbl_rc("rename", tmpRemote, finalRemote, 0, 0);
        if (!r_last_call_ok() || renameRc != 0) {
            int e = sbl_remote_errno();
            failure = [NSString stringWithFormat:@"remote rename errno %d", e];
            goto cleanup;
        }
        tempCreated = NO;
    }

cleanup:
    if (fd >= 0) sbl_rc("close", fdRaw, 0, 0, 0);
    if (tempCreated && tmpRemote) sbl_rc("unlink", tmpRemote, 0, 0, 0);
    if (mem) sbl_rc("free", mem, 0, 0, 0);
    if (tmpRemote) r_free(tmpRemote);
    if (finalRemote) r_free(finalRemote);
    return failure;
}

static NSString * _Nullable sbl_probe_loaded(NSString *dylibPath, BOOL *loaded) {
    if (loaded) *loaded = NO;
    uint64_t rpath = r_alloc_str(dylibPath.fileSystemRepresentation);
    if (!rpath) return @"r_alloc_str failed for dylib path";
    uint64_t handle = r_dlsym_call(SBL_TIMEOUT, "dlopen", rpath,
                                   (uint64_t)(RTLD_NOW | RTLD_NOLOAD),
                                   0, 0, 0, 0, 0, 0);
    BOOL callOK = r_last_call_ok();
    r_free(rpath);
    if (!callOK) return @"dlopen(RTLD_NOLOAD) call failed";
    if (loaded) *loaded = (handle != 0);
    return nil;
}

static NSString * _Nullable sbl_load_dylib(NSString *dylibPath) {
    uint64_t rpath = r_alloc_str(dylibPath.fileSystemRepresentation);
    if (!rpath) return @"r_alloc_str failed for dylib path";
    uint64_t handle = r_dlsym_call(SBL_TIMEOUT, "dlopen", rpath,
                                   (uint64_t)(RTLD_NOW | RTLD_LOCAL),
                                   0, 0, 0, 0, 0, 0);
    BOOL callOK = r_last_call_ok();
    r_free(rpath);
    if (!callOK) return @"dlopen call failed";
    if (handle != 0) return nil;

    uint64_t errp = sbl_rc("dlerror", 0, 0, 0, 0);
    NSString *why = sbl_remote_cstr(errp);
    return why.length ? why : @"dlopen returned NULL and dlerror was unavailable";
}

/// Verifies a staged file's size and FNV-1a hash by reading it through
/// SpringBoard. Used so a pre-existing file in a shared directory is never
/// trusted or loaded based on filename/size alone.
static NSString * _Nullable sbl_remote_verify_file(NSString *path, uint64_t expectedSize,
                                                   NSString *expectedHash) {
    if (path.length == 0 || expectedSize == 0 || expectedHash.length == 0) {
        return @"invalid verification parameters";
    }
    uint64_t rpath = r_alloc_str(path.fileSystemRepresentation);
    if (!rpath) return @"r_alloc_str failed for verification";
    uint64_t fdRaw = sbl_rc("open", rpath, (uint64_t)(O_RDONLY | O_NOFOLLOW), 0, 0);
    BOOL openOK = r_last_call_ok();
    r_free(rpath);
    int32_t fd = (int32_t)(uint32_t)fdRaw;
    if (!openOK || fd < 0) {
        return [NSString stringWithFormat:@"verify open errno %d", sbl_remote_errno()];
    }

    int64_t end = (int64_t)sbl_rc("lseek", fdRaw, 0, (uint64_t)SEEK_END, 0);
    if (!r_last_call_ok() || end < 0) {
        int e = sbl_remote_errno();
        sbl_rc("close", fdRaw, 0, 0, 0);
        return [NSString stringWithFormat:@"verify lseek errno %d", e];
    }
    if ((uint64_t)end != expectedSize) {
        sbl_rc("close", fdRaw, 0, 0, 0);
        return [NSString stringWithFormat:@"size mismatch (remote %llu, local %llu)",
                (unsigned long long)(uint64_t)end, (unsigned long long)expectedSize];
    }
    int64_t start = (int64_t)sbl_rc("lseek", fdRaw, 0, (uint64_t)SEEK_SET, 0);
    if (!r_last_call_ok() || start != 0) {
        int e = sbl_remote_errno();
        sbl_rc("close", fdRaw, 0, 0, 0);
        return [NSString stringWithFormat:@"verify rewind errno %d", e];
    }

    const size_t chunkSize = 0x4000;
    uint64_t mem = sbl_rc("malloc", (uint64_t)chunkSize, 0, 0, 0);
    if (!mem || !r_last_call_ok()) {
        sbl_rc("close", fdRaw, 0, 0, 0);
        return @"verify remote malloc failed";
    }

    uint8_t chunk[0x4000];
    uint64_t remaining = expectedSize;
    uint64_t hash = SBL_FNV_OFFSET;
    NSString *failure = nil;
    while (remaining > 0) {
        uint64_t want = remaining > (uint64_t)chunkSize ? (uint64_t)chunkSize : remaining;
        int64_t n = (int64_t)sbl_rc("read", fdRaw, mem, want, 0);
        if (!r_last_call_ok() || n <= 0 || (uint64_t)n > want) {
            failure = [NSString stringWithFormat:@"verify read errno %d", sbl_remote_errno()];
            break;
        }
        if (!ch_remote_read(mem, chunk, (uint64_t)n)) {
            failure = @"verify ch_remote_read failed";
            break;
        }
        for (int64_t i = 0; i < n; i++) {
            hash ^= (uint64_t)chunk[i];
            hash *= SBL_FNV_PRIME;
        }
        remaining -= (uint64_t)n;
    }

    sbl_rc("close", fdRaw, 0, 0, 0);
    sbl_rc("free", mem, 0, 0, 0);
    if (failure) return failure;
    NSString *remoteHash = [NSString stringWithFormat:@"%016llx", (unsigned long long)hash];
    if (![remoteHash isEqualToString:expectedHash]) {
        return [NSString stringWithFormat:@"content hash mismatch (remote %@, local %@)",
                remoteHash, expectedHash];
    }
    return nil;
}

static NSData * _Nullable sbl_config_data(NSString *mode, BOOL enabled,
                                          NSString * _Nullable dylibHash) {
    NSMutableDictionary *dict = [NSMutableDictionary dictionaryWithDictionary:@{
        @"enabled": @(enabled),
        @"mode": mode,
        @"refresh": [mode isEqualToString:@"statbar"] ? @2.0 : @1.0,
        @"celsius": @YES,
    }];
    if (dylibHash.length) dict[@"dylib"] = dylibHash;
    NSError *error = nil;
    NSData *data = [NSJSONSerialization dataWithJSONObject:dict options:0 error:&error];
    if (!data) {
        NSLog(@"[SBL] config JSON serialization failed: %@", error);
    }
    return data;
}

static NSData * _Nullable sbl_bundled_dylib(void) {
    NSString *bundlePath = [NSBundle mainBundle].bundlePath;
    // build_ipa.sh places the flat dylib in Frameworks/ (the same place as
    // lara's other embedded dylibs) so side-loading re-sign tools see it as
    // nested code. Keep root/Documents fallbacks for local debug builds.
    NSArray<NSString *> *candidates = @[
        [bundlePath stringByAppendingPathComponent:@"Frameworks/StatusBarLive.dylib"],
        [bundlePath stringByAppendingPathComponent:@"StatusBarLive.dylib"],
    ];
    for (NSString *candidate in candidates) {
        if ([[NSFileManager defaultManager] fileExistsAtPath:candidate]) {
            return [NSData dataWithContentsOfFile:candidate];
        }
    }

    NSString *path = [[NSBundle mainBundle] pathForResource:SBL_DYLIB_RESOURCE
                                                     ofType:@"dylib"];
    if (!path.length) {
        NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory,
                                                             NSUserDomainMask, YES).firstObject;
        if (docs.length) {
            NSString *candidate = [docs stringByAppendingPathComponent:@"StatusBarLive.dylib"];
            if ([[NSFileManager defaultManager] fileExistsAtPath:candidate]) path = candidate;
        }
    }
    if (!path.length) return nil;
    return [NSData dataWithContentsOfFile:path];
}

/// Reads at most maxBytes from the tail of a file inside SpringBoard.
static NSData * _Nullable sbl_remote_read_tail(NSString *path, NSUInteger maxBytes,
                                               NSString * _Nullable * _Nullable errorOut) {
    if (errorOut) *errorOut = nil;
    if (maxBytes == 0) maxBytes = SBL_MAX_LOG_TAIL;
    if (maxBytes > 16384) maxBytes = 16384;
    if (path.length == 0) {
        if (errorOut) *errorOut = @"empty path";
        return nil;
    }

    uint64_t rpath = r_alloc_str(path.fileSystemRepresentation);
    if (!rpath) {
        if (errorOut) *errorOut = @"r_alloc_str failed";
        return nil;
    }
    uint64_t fdRaw = sbl_rc("open", rpath, (uint64_t)(O_RDONLY | O_NOFOLLOW), 0, 0);
    BOOL openOK = r_last_call_ok();
    r_free(rpath);
    int32_t fd = (int32_t)(uint32_t)fdRaw;
    if (!openOK || fd < 0) {
        if (errorOut) {
            *errorOut = [NSString stringWithFormat:@"remote open errno %d", sbl_remote_errno()];
        }
        return nil;
    }

    int64_t end = (int64_t)sbl_rc("lseek", fdRaw, 0, (uint64_t)SEEK_END, 0);
    if (!r_last_call_ok() || end < 0) {
        if (errorOut) {
            *errorOut = [NSString stringWithFormat:@"remote lseek errno %d", sbl_remote_errno()];
        }
        sbl_rc("close", fdRaw, 0, 0, 0);
        return nil;
    }
    uint64_t fileSize = (uint64_t)end;
    uint64_t start = fileSize > (uint64_t)maxBytes ? fileSize - (uint64_t)maxBytes : 0;
    uint64_t remaining = fileSize - start;
    if (remaining > 0) {
        int64_t pos = (int64_t)sbl_rc("lseek", fdRaw, start, (uint64_t)SEEK_SET, 0);
        if (!r_last_call_ok() || pos < 0) {
            if (errorOut) {
                *errorOut = [NSString stringWithFormat:@"remote lseek errno %d", sbl_remote_errno()];
            }
            sbl_rc("close", fdRaw, 0, 0, 0);
            return nil;
        }
    }

    uint64_t mem = sbl_rc("malloc", (uint64_t)maxBytes, 0, 0, 0);
    if (!mem || !r_last_call_ok()) {
        if (errorOut) *errorOut = @"remote malloc failed";
        sbl_rc("close", fdRaw, 0, 0, 0);
        return nil;
    }

    NSMutableData *out = [NSMutableData data];
    NSString *failure = nil;
    while (remaining > 0) {
        uint64_t want = remaining > 1024 ? 1024 : remaining;
        uint64_t nRaw = sbl_rc("read", fdRaw, mem, want, 0);
        int64_t n = (int64_t)nRaw;
        if (!r_last_call_ok() || n <= 0 || (uint64_t)n > want) {
            failure = [NSString stringWithFormat:@"remote read errno %d", sbl_remote_errno()];
            break;
        }
        uint8_t chunk[1024];
        if (!ch_remote_read(mem, chunk, (uint64_t)n)) {
            failure = @"ch_remote_read failed for log data";
            break;
        }
        [out appendBytes:chunk length:(NSUInteger)n];
        remaining -= (uint64_t)n;
    }

    sbl_rc("close", fdRaw, 0, 0, 0);
    sbl_rc("free", mem, 0, 0, 0);
    if (failure) {
        if (errorOut) *errorOut = failure;
        return nil;
    }
    return out;
}

static NSString * _Nullable sbl_session_error(RemoteCall * _Nullable proc) {
    if (!proc) return @"ERR: RemoteCall session is not initialized";
    if (proc.isBroken) return @"ERR: RemoteCall session is broken";
    if (!proc.isTargetAlive) return @"ERR: RemoteCall target is not alive";
    if (![proc.processName isEqualToString:@"SpringBoard"]) {
        return [NSString stringWithFormat:@"ERR: RemoteCall session targets %@, not SpringBoard",
                proc.processName ?: @"unknown"];
    }
    if (ch_remote_get_session() != proc) {
        return @"ERR: RemoteCall session changed";
    }
    return nil;
}

static NSString * _Nonnull sbl_install_locked(NSString *mode) {
    NSData *dylib = sbl_bundled_dylib();
    if (dylib.length == 0) {
        return @"ERR: StatusBarLive.dylib is not bundled in this build";
    }
    NSString *hash = sbl_data_hash(dylib);
    if (hash.length == 0) {
        return @"ERR: could not hash bundled StatusBarLive.dylib";
    }
    NSString *dylibFile = [NSString stringWithFormat:@"StatusBarLive-%@.dylib", hash];

    NSMutableArray<NSString *> *notes = [NSMutableArray array];
    NSArray<NSString *> *dirs = sbl_candidate_dirs(notes);
    if (dirs.count == 0) {
        return [NSString stringWithFormat:@"ERR: no usable SpringBoard staging directory\n%@",
                [notes componentsJoinedByString:@"\n"]];
    }

    for (NSString *dir in dirs) {
        NSString *dylibPath = [dir stringByAppendingPathComponent:dylibFile];
        NSString *configPath = [dir stringByAppendingPathComponent:SBL_CONFIG_FILE];
        NSString *logPath = [dir stringByAppendingPathComponent:SBL_LOG_FILE];

        BOOL loaded = NO;
        NSString *probeErr = sbl_probe_loaded(dylibPath, &loaded);
        if (probeErr) {
            [notes addObject:[NSString stringWithFormat:@"%@ dlopen(NOLOAD): %@", dir, probeErr]];
            continue;
        }
        // Never rewrite an image dlopen already mapped. If the on-disk file no
        // longer matches the expected hash, refuse and let respring clear it.
        NSString *verifyErr = sbl_remote_verify_file(dylibPath, (uint64_t)dylib.length, hash);
        if (loaded) {
            if (verifyErr) {
                [notes addObject:[NSString stringWithFormat:
                                  @"%@: already-loaded dylib failed verification (%@); respring before retrying",
                                  dir, verifyErr]];
                continue;
            }
        } else if (verifyErr) {
            // The path is not mapped. Replace a missing/damaged/tampered file
            // with an atomic temp+rename, then verify what actually landed.
            NSString *writeErr = sbl_remote_write_file(dylibPath, dylib);
            if (writeErr) {
                [notes addObject:[NSString stringWithFormat:@"%@ dylib: %@", dir, writeErr]];
                continue;
            }
            verifyErr = sbl_remote_verify_file(dylibPath, (uint64_t)dylib.length, hash);
            if (verifyErr) {
                [notes addObject:[NSString stringWithFormat:@"%@ dylib verify: %@", dir, verifyErr]];
                continue;
            }
        }

        if (!loaded) {
            NSString *loadErr = sbl_load_dylib(dylibPath);
            if (loadErr) {
                [notes addObject:[NSString stringWithFormat:@"%@ dlopen: %@", dir, loadErr]];
                continue;
            }
        }

        // Write config only after dlopen succeeds. A newly loaded dylib starts
        // disabled until this atomic rename publishes the matching hash/mode.
        NSData *config = sbl_config_data(mode, YES, hash);
        if (!config.length) {
            [notes addObject:[NSString stringWithFormat:@"%@ config: JSON serialization failed", dir]];
            continue;
        }
        NSString *configErr = sbl_remote_write_file(configPath, config);
        if (configErr) {
            [notes addObject:[NSString stringWithFormat:@"%@ config: %@", dir, configErr]];
            continue;
        }

        [[NSUserDefaults standardUserDefaults] setObject:dir forKey:SBL_LAST_DIR_KEY];
        return [NSString stringWithFormat:
            @"OK: StatusBarLive %@ in SpringBoard (%@)\ndylib: %@\nconfig: %@\nlog: %@",
            loaded ? @"was already loaded; config updated" : @"loaded",
            mode, dylibPath, configPath, logPath];
    }

    [notes insertObject:@"StatusBarLive install failed" atIndex:0];
    return [NSString stringWithFormat:@"ERR: %@", [notes componentsJoinedByString:@"\n"]];
}

static NSString * _Nonnull sbl_stop_locked(void) {
    NSData *dylib = sbl_bundled_dylib();
    NSString *hash = dylib.length ? sbl_data_hash(dylib) : nil;
    NSData *disabled = sbl_config_data(@"probe", NO, hash);
    if (!disabled.length) return @"ERR: could not build disabled StatusBarLive config";

    NSMutableArray<NSString *> *targets = [NSMutableArray array];
    NSMutableArray<NSString *> *notes = [NSMutableArray array];
    for (NSString *dir in sbl_candidate_dirs(notes)) {
        NSString *configPath = [dir stringByAppendingPathComponent:SBL_CONFIG_FILE];
        if (![targets containsObject:configPath] && sbl_remote_file_exists(configPath)) {
            [targets addObject:configPath];
        }
    }
    if (targets.count == 0) {
        return @"ERR: no staged StatusBarLive config found; if a dylib is loaded, respring removes it";
    }

    NSMutableArray<NSString *> *errors = [NSMutableArray array];
    NSUInteger okCount = 0;
    for (NSString *configPath in targets) {
        NSString *err = sbl_remote_write_file(configPath, disabled);
        if (err) [errors addObject:[NSString stringWithFormat:@"%@: %@", configPath, err]];
        else okCount++;
    }

    if (errors.count) {
        return [NSString stringWithFormat:
                @"ERR: stop requested for %lu/%lu config(s), but:\n%@",
                (unsigned long)okCount, (unsigned long)targets.count,
                [errors componentsJoinedByString:@"\n"]];
    }
    return [NSString stringWithFormat:
            @"OK: disabled %lu StatusBarLive config(s); overlay and sampling stop. Loaded dylib and its 2 s config watcher remain until respring",
            (unsigned long)okCount];
}

static NSString * _Nullable sbl_default_log_path(void) {
    NSString *lastDir = [[NSUserDefaults standardUserDefaults] stringForKey:SBL_LAST_DIR_KEY];
    if (lastDir.length) {
        NSString *candidate = [lastDir stringByAppendingPathComponent:SBL_LOG_FILE];
        if (sbl_remote_file_exists(candidate)) return candidate;
    }
    NSMutableArray<NSString *> *notes = [NSMutableArray array];
    for (NSString *dir in sbl_candidate_dirs(notes)) {
        NSString *candidate = [dir stringByAppendingPathComponent:SBL_LOG_FILE];
        if (sbl_remote_file_exists(candidate)) return candidate;
    }
    return nil;
}

NSString *StatusBarLiveInstall(NSString *mode) {
    if (mode.length == 0) return @"ERR: empty StatusBarLive mode";
    NSString *m = mode.lowercaseString;
    if (![@[@"probe", @"statbar", @"nsbar"] containsObject:m]) {
        return [NSString stringWithFormat:@"ERR: unknown StatusBarLive mode: %@", mode];
    }
    if (!ch_remote_begin_operation()) {
        return @"ERR: RemoteCall is draining or suspended; retry once lara is active";
    }
    RemoteCall *proc = ch_remote_get_session();
    NSString *sessionError = sbl_session_error(proc);
    if (sessionError) {
        ch_remote_end_operation();
        return sessionError;
    }

    NSString *result = sbl_install_locked(m);
    if ([result hasPrefix:@"OK"] && ch_remote_get_session() != proc) {
        result = @"ERR: RemoteCall session changed during StatusBarLive install";
    }
    ch_remote_end_operation();
    return result;
}

NSString *StatusBarLiveStop(void) {
    if (!ch_remote_begin_operation()) {
        return @"ERR: RemoteCall is draining or suspended; retry once lara is active";
    }
    RemoteCall *proc = ch_remote_get_session();
    NSString *sessionError = sbl_session_error(proc);
    if (sessionError) {
        ch_remote_end_operation();
        return sessionError;
    }

    NSString *result = sbl_stop_locked();
    if ([result hasPrefix:@"OK"] && ch_remote_get_session() != proc) {
        result = @"ERR: RemoteCall session changed during StatusBarLive stop";
    }
    ch_remote_end_operation();
    return result;
}

NSString *StatusBarLiveReadLogTail(NSString * _Nullable logPath) {
    if (logPath.length && ![logPath.lastPathComponent isEqualToString:SBL_LOG_FILE]) {
        return @"ERR: StatusBarLiveReadLogTail only accepts a StatusBarLive.log path";
    }
    if (!ch_remote_begin_operation()) {
        return @"ERR: RemoteCall is draining or suspended; retry once lara is active";
    }
    RemoteCall *proc = ch_remote_get_session();
    NSString *sessionError = sbl_session_error(proc);
    if (sessionError) {
        ch_remote_end_operation();
        return sessionError;
    }

    NSString *path = logPath.length ? logPath : sbl_default_log_path();
    NSString *result = nil;
    if (!path.length) {
        result = @"ERR: no staged StatusBarLive.log path known; install StatusBarLive first";
    } else {
        NSString *readError = nil;
        NSData *tail = sbl_remote_read_tail(path, SBL_MAX_LOG_TAIL, &readError);
        if (!tail) {
            result = [NSString stringWithFormat:@"ERR: %@: %@", path, readError ?: @"read failed"];
        } else {
            NSString *text = [[NSString alloc] initWithData:tail encoding:NSUTF8StringEncoding];
            if (!text) text = [[NSString alloc] initWithData:tail encoding:NSISOLatin1StringEncoding];
            if (!text.length) text = @"(log is empty)";
            result = [NSString stringWithFormat:@"OK: log tail (%lu bytes) %@\n%@",
                      (unsigned long)tail.length, path, text ?: @""];
        }
    }

    ch_remote_end_operation();
    return result;
}
