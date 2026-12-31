#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Runs Terminus (KASLR + KRW) if it is not already up, then performs a
/// strictly read-only kernel reconnaissance pass and a same-value write
/// self-test in the KRW scratch page. No kernel state is changed.
/// `done` is called on a background queue; hop to the main queue there.
FOUNDATION_EXPORT void JBLabRun(void (^done)(NSString *summary));

/// The read-only part, separated so it can be called from an existing KRW
/// session. Returns the human-readable report.
FOUNDATION_EXPORT NSString *JBLabReconReadOnly(void);

/// Returns the current on-device lab log. Safe to call while JBLabRun is
/// active; the file is appended with individual writes.
FOUNDATION_EXPORT NSString *JBLabReadLog(void);

/// Returns the URL used by the iOS share sheet for the lab log.
FOUNDATION_EXPORT NSURL *JBLabLogFileURL(void);

NS_ASSUME_NONNULL_END
