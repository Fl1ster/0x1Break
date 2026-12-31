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

NS_ASSUME_NONNULL_END
