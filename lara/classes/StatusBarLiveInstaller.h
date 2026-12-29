//
//  StatusBarLiveInstaller.h
//  lara
//
//  Experimental SpringBoard-resident status bar live overlay loader.
//

#import <Foundation/Foundation.h>

/// Installs or updates StatusBarLive in SpringBoard.
///
/// mode: "probe", "statbar" or "nsbar".
/// The returned string starts with "OK:" on success or "ERR:" on failure.
/// Requires an initialized, non-broken SpringBoard RemoteCall session. The
/// implementation is gated by ch_remote_begin_operation/end_operation.
/// Dylibs are staged under content-hashed names and never overwritten.
extern NSString * _Nonnull StatusBarLiveInstall(NSString * _Nonnull mode);

/// Disables the overlay and stops sampling in every staged StatusBarLive
/// instance known to this boot. Loaded images remain resident until a respring.
extern NSString * _Nonnull StatusBarLiveStop(void);

/// Reads the last N bytes of a staged StatusBarLive.log via RemoteCall.
///
/// logPath may be nil/empty to let the installer look up its last staging
/// directory. Returns "OK:\n<tail>" or "ERR: ...". The file read is performed
/// inside SpringBoard, so no Files/Filza access or shared container is needed.
extern NSString * _Nonnull StatusBarLiveReadLogTail(NSString * _Nullable logPath);
