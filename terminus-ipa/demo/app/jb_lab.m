// jb_lab.m — read-only post-exploitation recon on top of Terminus.
//
// Safety model for this first lab stage:
//   * every kernel access goes through JBReadExact(), which only accepts
//     canonical kernel pointers and never reads more than the requested field;
//   * the only write ever issued is an identical-value 8-byte write into the
//     KRW profile's own reversible scratch page (a no-op write self-test);
//   * no creds, tasks, code-signing state, page tables, or other processes
//     are touched.
//
// Build-specific facts used here come from the upstream 1.0.4 notes for
// iPhone16,2 / iOS 27.0.1 (24A446):
//   allproc 0xfffffff00b364580 (static), proc.p_pid at proc+0x60,
//   proc.p_comm at proc+0x55c (16 bytes usable), static kernel base
//   0xfffffff00700c000, image size 0x44dc000.

#import "jb_lab.h"
#import "krw.h"

#import <fcntl.h>
#import <string.h>
#import <unistd.h>

// Progress log.  Every line is written to Documents/jb_lab.log with a single
// unbuffered write(2), so it survives the process being jetsam-killed mid-run
// (which is what happened in the KASLR memory squeeze on the first attempt).
static NSString *JBLabLogPath(void)
{
    return [NSHomeDirectory()
        stringByAppendingPathComponent:@"Documents/jb_lab.log"];
}

NSURL *JBLabLogFileURL(void)
{
    return [NSURL fileURLWithPath:JBLabLogPath()];
}

NSString *JBLabReadLog(void)
{
    NSString *path = JBLabLogPath();
    NSString *log = [NSString stringWithContentsOfFile:path
                                               encoding:NSUTF8StringEncoding
                                                  error:nil];
    return log ?: @"Лог пока пуст. Нажмите кнопку лаборатории.";
}

static void JBLabLog(NSString *line)
{
    NSLog(@"[JBLab] %@", line);
    static NSLock *logLock;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ logLock = [NSLock new]; });
    NSData *data = [[line stringByAppendingString:@"\n"]
        dataUsingEncoding:NSUTF8StringEncoding];
    [logLock lock];
    int fd = open(JBLabLogPath().fileSystemRepresentation,
                  O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd >= 0) {
        (void)write(fd, data.bytes, data.length);
        close(fd);
    }
    [logLock unlock];
}

static void JBLabLogReset(void)
{
    int fd = open(JBLabLogPath().fileSystemRepresentation,
                  O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) close(fd);
}

#define JB_ALLPROC_STATIC 0xfffffff00b364580ULL
#define JB_KBASE_STATIC   0xfffffff00700c000ULL
#define JB_KIMAGE_SIZE    0x44dc000ULL
#define JB_PID_OFFSET     0x60ULL
#define JB_COMM_OFFSET    0x55cULL
#define JB_COMM_LEN       16

// Same canonical 39-bit kernel pointer test used by the upstream RemoteCall
// code: bits 63..48 all ones and a top-32 word in the kernel half.
static BOOL JBIsKernelPointer(uint64_t v)
{
    if (!v || (v >> 48) != 0xffff) return NO;
    uint64_t top = v >> 32;
    return top >= 0xffffffc0 && top <= 0xfffffff0;
}

static BOOL JBReadExact(uint64_t address, void *output, size_t size)
{
    if (!output || size == 0 || size > 0x100) return NO;
    if (!krw_is_ready()) return NO;
    if (!JBIsKernelPointer(address)) return NO;
    uint64_t end = 0;
    if (__builtin_add_overflow(address, (uint64_t)size - 1, &end)) return NO;
    if (!JBIsKernelPointer(end)) return NO;

    for (int attempt = 0; attempt < 3; attempt++) {
        if (krw_kreadbuf(address, output, size) == KRWStatusOK) return YES;
        usleep(20000);
    }
    return NO;
}

static NSString *JBPrintableComm(const char *raw)
{
    char clean[JB_COMM_LEN + 1];
    memset(clean, 0, sizeof(clean));
    for (int i = 0; i < JB_COMM_LEN; i++) {
        unsigned char c = (unsigned char)raw[i];
        if (c == 0) break;
        clean[i] = (c >= 0x20 && c < 0x7f) ? (char)c : '?';
    }
    return [NSString stringWithUTF8String:clean] ?: @"?";
}

NSString *JBLabReconReadOnly(void)
{
    if (!krw_is_ready()) {
        return @"KRW is not ready (run the lab button first).";
    }

    KRWInfo info = krw_info();
    NSMutableString *out = [NSMutableString string];
    [out appendFormat:@"slide=%#llx\nkernelBase=%#llx\n",
        info.kernelSlide, info.kernelBase];
    [out appendFormat:@"caps=%#llx\n", info.capabilities];

    uint64_t expectedBase = JB_KBASE_STATIC + info.kernelSlide;
    if (info.kernelBase != expectedBase) {
        [out appendFormat:@"ABORT: kernelBase mismatch (expected %#llx)\n",
            expectedBase];
        return out.copy;
    }

    uint64_t allproc = JB_ALLPROC_STATIC + info.kernelSlide;
    uint64_t imageEnd = info.kernelBase + JB_KIMAGE_SIZE;
    if (allproc < info.kernelBase || allproc + sizeof(uint64_t) > imageEnd) {
        [out appendString:@"ABORT: allproc outside the kernel image\n"];
        return out.copy;
    }
    [out appendFormat:@"allproc=%#llx\n", allproc];

    uint64_t cur = 0;
    if (!JBReadExact(allproc, &cur, sizeof(cur))) {
        [out appendFormat:@"allproc head read failed: %@\n", krw_last_error()];
        return out.copy;
    }

    pid_t selfPid = getpid();
    int count = 0;
    uint64_t selfProc = 0;
    BOOL selfCommOK = NO;
    NSString *selfComm = @"";
    NSMutableArray<NSString *> *first = [NSMutableArray array];

    for (int i = 0; i < 2048 && cur; i++) {
        if (!JBIsKernelPointer(cur)) {
            [out appendFormat:@"stop: non-pointer next=%#llx at #%d\n", cur, i];
            break;
        }
        uint64_t next = 0;
        uint32_t pid = 0;
        if (!JBReadExact(cur, &next, sizeof(next))) {
            [out appendFormat:@"stop: next read failed at %#llx: %@\n",
                cur, krw_last_error()];
            break;
        }
        if (!JBReadExact(cur + JB_PID_OFFSET, &pid, sizeof(pid))) {
            [out appendFormat:@"stop: pid read failed at %#llx: %@\n",
                cur, krw_last_error()];
            break;
        }
        count++;

        if (i < 8 || pid == (uint32_t)selfPid) {
            char raw[JB_COMM_LEN];
            memset(raw, 0, sizeof(raw));
            BOOL commOK = JBReadExact(cur + JB_COMM_OFFSET, raw, sizeof(raw));
            NSString *comm = commOK ? JBPrintableComm(raw) : @"<read-failed>";
            [first addObject:[NSString stringWithFormat:
                @"#%d proc=%#llx pid=%u comm=%@", i, cur, pid, comm]];
            if (pid == (uint32_t)selfPid) {
                selfProc = cur;
                selfCommOK = commOK;
                selfComm = comm;
            }
        }

        if (!next || next == cur) break;
        cur = next;
    }

    for (NSString *line in first) {
        [out appendFormat:@"%@\n", line];
    }
    [out appendFormat:@"walked=%d selfPid=%d selfProc=%#llx selfComm=%@\n",
        count, (int)selfPid, selfProc, selfCommOK ? selfComm : @"<fail>"];
    if (selfProc) {
        // Diagnostic of the candidate task pointer for the next stage only;
        // this is NOT used for any write and is not verified on 24A446 yet.
        uint64_t candidateTask = 0;
        if (JBReadExact(selfProc + 0x768, &candidateTask, sizeof(candidateTask))) {
            [out appendFormat:@"candidate task@proc+0x768 = %#llx (unverified)\n",
                candidateTask];
        }
    }

    // No-op write self-test inside the profile's reversible scratch page:
    // write back the exact value that is already there and verify it.
    uint64_t scratch = info.reversibleScratchBase;
    if (scratch && info.reversibleScratchSize >= sizeof(uint64_t)) {
        uint64_t before = 0, after = 0;
        if (!JBReadExact(scratch, &before, sizeof(before))) {
            [out appendString:@"write self-test: scratch read failed\n"];
        } else {
            int w = krw_kwritebuf(scratch, &before, sizeof(before));
            BOOL readBack = JBReadExact(scratch, &after, sizeof(after));
            [out appendFormat:
                @"write self-test scratch=%#llx rc=%d before=%#llx after=%#llx %@\n",
                scratch, w, before, after,
                (w == KRWStatusOK && readBack && before == after) ?
                    @"PASS" : @"FAIL"];
        }
    } else {
        [out appendString:@"write self-test: no scratch in this profile\n"];
    }

    return out.copy;
}

void JBLabRun(void (^done)(NSString *summary))
{
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        JBLabLogReset();
        JBLabLog([NSString stringWithFormat:@"=== JBLabRun start %@ ===",
            NSDate.date]);
        if (!krw_is_ready()) {
            int status = krw_init(^(NSString *line) {
                JBLabLog(line);
            });
            if (status != KRWStatusOK) {
                NSString *message = [NSString stringWithFormat:
                    @"krw_init failed (status=%d): %@", status,
                    krw_last_error()];
                JBLabLog(message);
                done(message);
                return;
            }
        }
        NSString *report = JBLabReconReadOnly();
        JBLabLog(report);
        done(report);
    });
}
