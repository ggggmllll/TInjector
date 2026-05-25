#include <android/log.h>
#include <dlfcn.h>
#include <jni.h>
#include <pthread.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/ucontext.h>
#include <unistd.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cerrno>

#define TAG "TInjectTest"
#define LOGI(...) ((void)__android_log_print(ANDROID_LOG_INFO, TAG, __VA_ARGS__))
#define LOGE(...) ((void)__android_log_print(ANDROID_LOG_ERROR, TAG, __VA_ARGS__))

// ---- daemon protocol ----
#define KPM_SOCKET_PATH "/data/local/tmp/lspd_kpm.sock"
#define KPM_LINE_MAX    512

// Target package — only trigger tests for this app
#define TARGET_PACKAGE "com.deepseek.chat"

// Control: set to 1 to skip hide-range (verify that crash is from hide-range)
#define CTL_SKIP_HIDE 0

// 48-byte placeholder strings. tinjector replaces leading 16 X's with hex addr.
#define PLACEHOLDER(sentinel) \
    sentinel "XXXXXXXXXXXXXXXX" "XXXXXXXXXXXXXXXX"

static volatile char g_setarg0_slot[48] = PLACEHOLDER("@@TINJECT_SA00_");
static volatile char g_so_start[48]     = PLACEHOLDER("@@TINJECT_SO01_");
static volatile char g_so_end[48]       = PLACEHOLDER("@@TINJECT_SO02_");

static uintptr_t hexstr_to_addr(const char *s) {
    uintptr_t v = 0;
    for (int i = 0; i < 16 && s[i]; i++) {
        v <<= 4;
        char c = s[i];
        if (c >= '0' && c <= '9') v |= c - '0';
        else if (c >= 'a' && c <= 'f') v |= c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') v |= c - 'A' + 10;
    }
    return v;
}

// ---- daemon client (filesystem Unix socket) ----
static int daemon_connect() {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        LOGE("socket() failed: %d", errno);
        return -1;
    }

    struct sockaddr_un addr = {};
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, KPM_SOCKET_PATH, sizeof(addr.sun_path) - 1);

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        LOGE("connect(%s) failed: %d", KPM_SOCKET_PATH, errno);
        close(fd);
        return -1;
    }
    LOGI("connected to daemon %s (fd=%d)", KPM_SOCKET_PATH, fd);
    return fd;
}

static int daemon_send_fd(int fd, const char *cmd) {
    size_t len = strlen(cmd);
    if (send(fd, cmd, len, 0) != (ssize_t)len) {
        LOGE("daemon send(%s) failed", cmd);
        return -1;
    }
    return 0;
}

static int daemon_recv_fd(int fd, char *buf, size_t buf_size) {
    ssize_t nr = recv(fd, buf, buf_size - 1, 0);
    if (nr <= 0) {
        LOGE("daemon recv failed: %zd (errno=%d)", nr, errno);
        return -1;
    }
    buf[nr] = '\0';
    char *nl = strchr(buf, '\n');
    if (nl) *nl = '\0';
    return 0;
}

// Send command, receive response, return 0 on success.
static int daemon_cmd(const char *fmt, ...) {
    char cmd[KPM_LINE_MAX];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(cmd, sizeof(cmd), fmt, ap);
    va_end(ap);

    LOGI("  daemon cmd: %s", cmd);

    int fd = daemon_connect();
    if (fd < 0) return -1;

    int ret = -1;
    char resp[KPM_LINE_MAX] = {};
    if (daemon_send_fd(fd, cmd) != 0) goto out;
    if (daemon_recv_fd(fd, resp, sizeof(resp)) != 0) goto out;

    LOGI("  daemon resp: %s", resp);
    if (strncmp(resp, "OK", 2) == 0) ret = 0;
    else if (strncmp(resp, "PONG", 4) == 0) ret = 0;

out:
    close(fd);
    return ret;
}

// ---- self-hook test functions ----
// Must be on DIFFERENT 4KB pages: UXN marks the target page non-executable,
// so hook_fn must live on a separate page or it would also be blocked.
static int g_target_hit = 0;
static int g_hook_hit   = 0;

__attribute__((noinline, aligned(4096)))
static int test_target(int x) {
    g_target_hit++;
    return x * 2 + 0xDEAD;
}

__attribute__((noinline, aligned(4096)))
static int test_hook(int x) {
    g_hook_hit++;
    LOGI("  [HOOK FIRED] x=%d, target_hit=%d, hook_hit=%d", x, g_target_hit, g_hook_hit);
    return 0xBEEF;
}

// ---- /proc/self/maps helper ----
static int count_maps(const char *name) {
    FILE *fp = fopen("/proc/self/maps", "r");
    if (!fp) return -1;
    char line[512];
    int count = 0;
    while (fgets(line, sizeof(line), fp)) {
        if (strstr(line, name)) count++;
    }
    fclose(fp);
    return count;
}

// ---- segment tracking for crash localization ----
#define MAX_SEGS 16
struct seg_info {
    unsigned long start, end;
    char perms[8];
    char path[256];
};
static seg_info g_segs[MAX_SEGS];
static int g_nseg = 0;

// Manual frame-pointer stack walk (safe in signal handler, no alloc)
__attribute__((noinline))
static void dump_bt_fp(uintptr_t fp, int max_frames) {
    for (int i = 0; i < max_frames && fp != 0; i++) {
        uintptr_t lr = ((uintptr_t *)fp)[1];
        if (lr == 0) break;
        Dl_info info;
        if (dladdr((void *)lr, &info) && info.dli_sname) {
            LOGI("  #%02d %p  %s (%s+%lu)",
                 i, (void *)lr,
                 info.dli_fname ? info.dli_fname : "?",
                 info.dli_sname,
                 (unsigned long)lr - (unsigned long)info.dli_saddr);
        } else {
            LOGI("  #%02d %p  [%s]",
                 i, (void *)lr,
                 info.dli_fname ? info.dli_fname : "?");
        }
        fp = ((uintptr_t *)fp)[0];
    }
}

static void crash_handler(int sig, siginfo_t *si, void *ctx) {
    unsigned long addr = (unsigned long)si->si_addr;
    LOGI("========================================");
    LOGI("CRASH: sig=%d code=%d (SEGV_MAPERR=%d SEGV_ACCERR=%d) addr=0x%lx",
         sig, si->si_code, SEGV_MAPERR, SEGV_ACCERR, addr);
    for (int i = 0; i < g_nseg; i++) {
        if (addr >= g_segs[i].start && addr < g_segs[i].end) {
            LOGI("  MATCH: [0x%lx-0x%lx] %s %s",
                 g_segs[i].start, g_segs[i].end,
                 g_segs[i].perms, g_segs[i].path);
        }
    }

    // Use ucontext_t (struct ucontext) to read ARM64 registers:
    // uc_mcontext.regs[29]=FP, regs[30]=LR, .pc=fault PC
    // struct sigcontext layout in asm/sigcontext.h:
    //   fault_address(8) regs[31](248) sp(8) pc(8) pstate(8)
    uintptr_t fp = 0, lr = 0, pc = 0;
    if (ctx) {
        struct ucontext *uc = (struct ucontext *)ctx;
        fp = (uintptr_t)uc->uc_mcontext.regs[29];
        lr = (uintptr_t)uc->uc_mcontext.regs[30];
        pc = (uintptr_t)uc->uc_mcontext.pc;
        LOGI("Fault PC: 0x%lx  LR: 0x%lx  FP: 0x%lx", pc, lr, fp);
    }
    LOGI("Backtrace:");
    dump_bt_fp(fp, 30);
    LOGI("========================================");
    _exit(1);
}

static void record_segments(const char *name) {
    FILE *fp = fopen("/proc/self/maps", "r");
    if (!fp) { LOGE("record_segments: cannot open maps"); return; }
    char line[512];
    g_nseg = 0;
    while (fgets(line, sizeof(line), fp) && g_nseg < MAX_SEGS) {
        if (!strstr(line, name)) continue;
        seg_info *s = &g_segs[g_nseg];
        s->path[0] = '\0';
        char perms_buf[8];
        unsigned long offset, inode;
        unsigned dev_major, dev_minor;
        int n = sscanf(line, "%lx-%lx %4s %lx %x:%x %lu %255s",
                       &s->start, &s->end, perms_buf,
                       &offset, &dev_major, &dev_minor, &inode, s->path);
        if (n >= 3) {
            memcpy(s->perms, perms_buf, sizeof(s->perms));
            if (n < 8) s->path[0] = '\0';
        }
        LOGI("SEG[%d]: [0x%lx-0x%lx] %s %s",
             g_nseg, s->start, s->end, s->perms,
             s->path[0] ? s->path : "(anon)");
        g_nseg++;
    }
    fclose(fp);
    LOGI("record_segments: %d segments for %s", g_nseg, name);
}

static void *test_thread(void *arg) {
    auto *a = (uintptr_t *)arg;
    uintptr_t start = a[0];
    uintptr_t end   = a[1];

    LOGI("========================================");
    LOGI("test_thread pid=%d uid=%d", getpid(), getuid());
    LOGI("SO range: [%p - %p] (%zu KB)",
         (void *)start, (void *)end, (end - start) / 1024);

    // ---- Test 1: Ping daemon ----
    LOGI("--- Test 1: Ping daemon ---");
    int daemon_ok = (daemon_cmd("ping") == 0);
    LOGI("  ping: %s", daemon_ok ? "OK" : "FAIL");
    if (!daemon_ok) {
        LOGE("Cannot reach daemon — skipping daemon-dependent tests");
        daemon_ok = 0;
    }

    int did_hide_range = 0;

    if (daemon_ok) {
        // ---- Test 2: Hook self (test_target -> test_hook) ----
        LOGI("--- Test 2: Hook test_target -> test_hook ---");
        int hook_ok = (daemon_cmd("uxn-hook %d 0x%lx 0x%lx",
                                   getpid(),
                                   (unsigned long)test_target,
                                   (unsigned long)test_hook) == 0);
        LOGI("  hook: %s", hook_ok ? "OK" : "FAIL");

        if (hook_ok) {
            // ---- Test 3: Verify hook fires ----
            LOGI("--- Test 3: Verify hook ---");
            int before_hit = g_hook_hit;
            int r = test_target(42);
            LOGI("  test_target(42) = 0x%x (expected 0xBEEF)", r);
            LOGI("  hook fired: %s",
                 (r == 0xBEEF && g_hook_hit > before_hit) ? "YES" : "NO");

            // ---- Test 4: Unhook ----
            LOGI("--- Test 4: Unhook ---");
            int unhook_ok = (daemon_cmd("uxn-unhook %d 0x%lx",
                                         getpid(),
                                         (unsigned long)test_target) == 0);
            LOGI("  unhook: %s", unhook_ok ? "OK" : "FAIL");

            // ---- Test 5: Verify original restored ----
            LOGI("--- Test 5: Verify unhook ---");
            before_hit = g_hook_hit;
            r = test_target(42);
            int expected = 42 * 2 + 0xDEAD;
            LOGI("  test_target(42) = 0x%x (expected 0x%x)", r, expected);
            LOGI("  restored: %s",
                 (r == expected && g_hook_hit == before_hit) ? "YES" : "NO");

            // ---- Record segments BEFORE hide ----
            LOGI("--- Record segments ---");
            record_segments("libtestso");

            // ---- Install SIGSEGV handler ----
            struct sigaction sa = {};
            sa.sa_sigaction = crash_handler;
            sa.sa_flags = SA_SIGINFO;
            sigaction(SIGSEGV, &sa, nullptr);
            sigaction(SIGBUS, &sa, nullptr);
            LOGI("SIGSEGV handler installed");

            // ---- Test 6: KPM hide-range ----
#if CTL_SKIP_HIDE
            LOGI("--- Test 6: KPM hide-range SKIPPED (CTL_SKIP_HIDE=1) ---");
            int hide_ok = 1; // pretend success
#else
            LOGI("--- Test 6: KPM hide-range [%p - %p] ---", (void *)start, (void *)end);
            int hide_ok = (daemon_cmd("hide-range %d 0x%lx 0x%lx",
                                       getpid(), start, end) == 0);
            LOGI("  hide-range: %s", hide_ok ? "OK" : "FAIL");
#endif
            did_hide_range = 1;

            // ---- Test 7: Verify hidden ----
#if CTL_SKIP_HIDE
            LOGI("--- Test 7: Verify hidden SKIPPED ---");
#else
            LOGI("--- Test 7: Verify hidden ---");
            int after = count_maps("libtestso");
            LOGI("  maps entries: %d", after);
            LOGI("  hidden: %s", (after == 0) ? "YES" : "NO");
#endif
        }
    }

    // ---- Stability heartbeat (60s) ----
    // When hide-range was tested, keep calling LOGI (goes through PLT)
    // to trigger the crash and catch which segment faults.
    if (did_hide_range) {
        LOGI("--- Stability heartbeat AFTER hide-range (expect crash) ---");
        for (int i = 10; i <= 60; i += 10) {
            sleep(10);
            pid_t mypid = getpid();
            LOGI("Stability: +%ds alive (pid=%d)", i, mypid);
            // Call our own function to exercise code on hidden pages
            int r = test_target(i);
            LOGI("  test_target(%d) = 0x%x", i, r);
        }
        LOGI("Stability check: PASS (no crash — unexpected)");
        goto skip_heartbeat;
    }
    LOGI("--- Stability heartbeat (60s) ---");
    for (int i = 10; i <= 60; i += 10) {
        sleep(10);
        pid_t mypid = getpid();
        char path[64];
        snprintf(path, sizeof(path), "/proc/%d/status", mypid);
        FILE *fp = fopen(path, "r");
        if (!fp) {
            LOGE("Stability: +%ds — process GONE (cannot open /proc/%d/status)", i, mypid);
            LOGI("Stability check: FAIL (crashed at +%ds)", i - 10);
            break;
        }
        fclose(fp);
        LOGI("Stability: +%ds alive (pid=%d)", i, mypid);
    }
    LOGI("Stability check: PASS");

skip_heartbeat:
    LOGI("========================================");
    LOGI("TInjectTest self-test complete");
    LOGI("========================================");
    delete[] a;
    return nullptr;
}

// ---- hook entry point (ArtMethod hook via setArgV0) ----
extern "C" __attribute__((visibility("default")))
void init(JNIEnv *env, jobject clazz, jstring nice_name) {
    const char *name = nullptr;
    if (env && nice_name)
        name = env->GetStringUTFChars(nice_name, nullptr);

    LOGI("========================================");
    LOGI("[ART hook] pid=%d nice_name=%s env=%p", getpid(),
         name ? name : "(null)", (void *)env);

    // Filter by target package
    if (!name || !strstr(name, TARGET_PACKAGE)) {
        LOGI("[ART hook] skipping non-target: %s", name ? name : "(null)");
        if (name) env->ReleaseStringUTFChars(nice_name, name);

        // Forward to original setArgV0
        using setArgV0_t = void (*)(JNIEnv *, jobject, jstring);
        auto orig = (setArgV0_t)dlsym(RTLD_DEFAULT,
            "_Z27android_os_Process_setArgV0P7_JNIEnvP8_jobjectP8_jstring");
        if (orig && orig != (setArgV0_t)init)
            orig(env, clazz, nice_name);
        else if (name)
            prctl(PR_SET_NAME, name, 0, 0, 0);
        return;
    }

    LOGI("[ART hook] target matched! triggering tests...");
    LOGI("========================================");

    // Resolve original setArgV0
    using setArgV0_t = void (*)(JNIEnv *, jobject, jstring);
    auto orig_setArgV0 = (setArgV0_t)dlsym(RTLD_DEFAULT,
        "_Z27android_os_Process_setArgV0P7_JNIEnvP8_jobjectP8_jstring");

    // Call original setArgV0 first (sets the process name properly)
    LOGI("calling original setArgV0...");
    if (orig_setArgV0 && orig_setArgV0 != (setArgV0_t)init)
        orig_setArgV0(env, clazz, nice_name);
    else if (name) {
        prctl(PR_SET_NAME, name, 0, 0, 0);
        env->ReleaseStringUTFChars(nice_name, name);
        name = nullptr;
    }
    if (name) {
        env->ReleaseStringUTFChars(nice_name, name);
    }

    // Read SO range from placeholders (written by tinjector after dlopen)
    uintptr_t so_start = hexstr_to_addr((const char *)g_so_start);
    uintptr_t so_end   = hexstr_to_addr((const char *)g_so_end);

    // Run tests in background thread so init() returns quickly
    auto *a = new uintptr_t[2]{so_start, so_end};
    pthread_t t;
    pthread_create(&t, nullptr, test_thread, a);
    pthread_detach(t);
}
