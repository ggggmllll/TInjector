//
// Minimal zygote ArtMethod patch injector.
//
// Flow:
//   1. ptrace attach zygote / zygote64
//   2. remote dlopen(target so)
//   3. remote dlsym(handle, hook symbol, default: init)
//   4. locate android_os_Process_setArgV0 in libandroid_runtime.so
//   5. scan ART boot heap for the setArgV0 quick-code pointer
//   6. replace that pointer with hook symbol address
//
// The hook symbol should use the same ABI as setArgV0:
//   extern "C" void init(JNIEnv *env, jobject clazz, jstring nice_name);
//

#include <android/log.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/uio.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

#include <string>
#include <type_traits>
#include <vector>

#include "elfio/elfio.hpp"

#ifndef NT_PRSTATUS
#define NT_PRSTATUS 1
#endif

#define TAG "TInject"
#define LOGD(...) ((void)__android_log_print(ANDROID_LOG_DEBUG, TAG, __VA_ARGS__))
#define LOGE(...) do { fprintf(stderr, TAG ": " __VA_ARGS__); fprintf(stderr, "\n"); } while (0)
#define LOGI(...) do { printf(TAG ": " __VA_ARGS__); printf("\n"); } while (0)

#if defined(__aarch64__)
#define REGS_ARG_NUM 8
#define pt_regs user_regs_struct
#define uregs regs
#define ARM_sp sp
#define ARM_lr uregs[30]
#define ARM_pc pc
#define ARM_cpsr pstate
#elif defined(__arm__)
#define REGS_ARG_NUM 4
#define pt_regs user_regs
#define uregs uregs
#define ARM_sp uregs[13]
#define ARM_lr uregs[14]
#define ARM_pc uregs[15]
#define ARM_cpsr uregs[16]
#else
#error "unsupported architecture"
#endif

struct map_info {
    uintptr_t start;
    uintptr_t end;
    uintptr_t offset;
    char perms[5];
    std::string path;
};

static int g_pid = -1;
static bool g_pid_explicit = false;
static const char *g_so_path = nullptr;
static const char *g_symbol_name = "init";
static bool g_zygote64 = false;
static bool g_restore_selinux_enforcing = false;

static int get_selinux_enforce() {
    FILE *fp = fopen("/sys/fs/selinux/enforce", "r");
    if (fp == nullptr) {
        return -1;
    }

    int value = -1;
    if (fscanf(fp, "%d", &value) != 1) {
        value = -1;
    }
    fclose(fp);
    return value;
}

static bool set_selinux_enforce(bool enabled) {
    const char *command = enabled ? "setenforce 1" : "setenforce 0";
    int result = system(command);
    if (result != 0) {
        LOGE("%s failed: %d", command, result);
        return false;
    }
    return true;
}

static void restore_selinux_enforcing_at_exit() {
    if (g_restore_selinux_enforcing) {
        set_selinux_enforce(true);
    }
}

static bool parse_map_line(const char *line, map_info *info) {
    unsigned long start = 0;
    unsigned long end = 0;
    unsigned long offset = 0;
    char perms[5] = {};
    char path[512] = {};

    int count = sscanf(line, "%lx-%lx %4s %lx %*s %*s %511[^\n]", &start, &end, perms, &offset, path);
    if (count < 4) {
        return false;
    }

    info->start = start;
    info->end = end;
    info->offset = offset;
    strncpy(info->perms, perms, sizeof(info->perms) - 1);
    if (count == 5) {
        // Trim leading whitespace from path (maps entries pad with spaces before pathname)
        const char *trimmed = path;
        while (*trimmed == ' ') trimmed++;
        info->path = trimmed;
    }
    return true;
}

static std::vector<map_info> read_maps(pid_t pid) {
    char filename[64] = {};
    snprintf(filename, sizeof(filename), pid == -1 ? "/proc/self/maps" : "/proc/%d/maps", pid);

    FILE *fp = fopen(filename, "r");
    if (fp == nullptr) {
        LOGE("open %s failed: %s", filename, strerror(errno));
        return {};
    }

    std::vector<map_info> maps;
    char line[1024] = {};
    while (fgets(line, sizeof(line), fp) != nullptr) {
        map_info info{};
        if (parse_map_line(line, &info)) {
            maps.push_back(info);
        }
    }
    fclose(fp);
    return maps;
}

static bool path_ends_with(const std::string &path, const char *suffix) {
    size_t suffix_len = strlen(suffix);
    return path.size() >= suffix_len && path.compare(path.size() - suffix_len, suffix_len, suffix) == 0;
}

static bool is_boot_heap(const std::string &path) {
    return path.find("boot.art") != std::string::npos ||
           path.find("boot-") != std::string::npos && path.find(".art") != std::string::npos ||
           path.find("dalvik-LinearAlloc") != std::string::npos;
}

static int get_pid(const char *process_name) {
    DIR *dir = opendir("/proc");
    if (dir == nullptr) {
        return -1;
    }

    dirent *entry = nullptr;
    while ((entry = readdir(dir)) != nullptr) {
        int pid = atoi(entry->d_name);
        if (pid == 0) {
            continue;
        }

        char path[64] = {};
        snprintf(path, sizeof(path), "/proc/%d/cmdline", pid);

        FILE *fp = fopen(path, "r");
        if (fp == nullptr) {
            continue;
        }

        char name[256] = {};
        fgets(name, sizeof(name), fp);
        fclose(fp);

        char *basename = strrchr(name, '/');
        basename = basename == nullptr ? name : basename + 1;
        if (strcmp(process_name, basename) == 0) {
            closedir(dir);
            return pid;
        }
    }

    closedir(dir);
    return -1;
}

static uintptr_t get_module_base(pid_t pid, const char *module_name) {
    for (const auto &info : read_maps(pid)) {
        if (info.path.find(module_name) != std::string::npos) {
            return info.start;
        }
    }
    return 0;
}

static const char *get_module_name(pid_t pid, uintptr_t addr) {
    for (const auto &info : read_maps(pid)) {
        if (addr >= info.start && addr < info.end && !info.path.empty()) {
            return strdup(info.path.c_str());
        }
    }
    return "";
}

static uintptr_t get_remote_addr(pid_t pid, void *func) {
    const char *module = get_module_name(-1, reinterpret_cast<uintptr_t>(func));
    uintptr_t local_base = get_module_base(-1, module);
    uintptr_t remote_base = get_module_base(pid, module);
    if (local_base == 0 || remote_base == 0) {
        LOGE("get module base failed: module=%s local=%lx remote=%lx",
             module, static_cast<unsigned long>(local_base), static_cast<unsigned long>(remote_base));
        exit(1);
    }
    return reinterpret_cast<uintptr_t>(func) - local_base + remote_base;
}

static uintptr_t remote_arg(uintptr_t value) {
    return value;
}

template<typename T>
static uintptr_t remote_arg(T *value) {
    return reinterpret_cast<uintptr_t>(value);
}

template<typename T>
static uintptr_t remote_arg(T value) {
    return static_cast<uintptr_t>(value);
}

static long xptrace(int request, ...) {
    va_list args;
    va_start(args, request);
    pid_t pid = va_arg(args, pid_t);
    void *addr = va_arg(args, void *);
    void *data = va_arg(args, void *);
    va_end(args);

    errno = 0;
    long result = ptrace(request, pid, addr, data);
    if (result == -1 && errno != 0) {
        LOGE("ptrace(%d) failed: %s", request, strerror(errno));
        exit(1);
    }
    return result;
}

static void ptrace_read(pid_t pid, uintptr_t address, void *buffer, size_t size) {
    auto *out = reinterpret_cast<uint8_t *>(buffer);
    size_t word_size = sizeof(unsigned long);
    size_t offset = 0;

    while (offset + word_size <= size) {
        unsigned long word = xptrace(PTRACE_PEEKDATA, pid, reinterpret_cast<void *>(address + offset), nullptr);
        memcpy(out + offset, &word, word_size);
        offset += word_size;
    }

    if (offset < size) {
        unsigned long word = xptrace(PTRACE_PEEKDATA, pid, reinterpret_cast<void *>(address + offset), nullptr);
        memcpy(out + offset, &word, size - offset);
    }
}

static void ptrace_write(pid_t pid, uintptr_t address, const void *data, size_t size) {
    const auto *in = reinterpret_cast<const uint8_t *>(data);
    size_t word_size = sizeof(unsigned long);
    size_t offset = 0;

    while (offset + word_size <= size) {
        unsigned long word = 0;
        memcpy(&word, in + offset, word_size);
        xptrace(PTRACE_POKEDATA, pid, reinterpret_cast<void *>(address + offset), reinterpret_cast<void *>(word));
        offset += word_size;
    }

    if (offset < size) {
        unsigned long word = xptrace(PTRACE_PEEKDATA, pid, reinterpret_cast<void *>(address + offset), nullptr);
        memcpy(&word, in + offset, size - offset);
        xptrace(PTRACE_POKEDATA, pid, reinterpret_cast<void *>(address + offset), reinterpret_cast<void *>(word));
    }
}

template<typename Ret>
static Ret call_remote_raw(pid_t pid, uintptr_t address, int argc, uintptr_t *args) {
    pt_regs backup_regs{};
    pt_regs regs{};
    iovec regs_iov{
            .iov_base = &regs,
            .iov_len = sizeof(pt_regs),
    };
    iovec backup_iov{
            .iov_base = &backup_regs,
            .iov_len = sizeof(pt_regs),
    };

    xptrace(PTRACE_GETREGSET, pid, reinterpret_cast<void *>(NT_PRSTATUS), &regs_iov);
    memcpy(&backup_regs, &regs, sizeof(pt_regs));

    for (int i = 0; i < argc && i < REGS_ARG_NUM; ++i) {
        regs.uregs[i] = args[i];
    }

    if (argc > REGS_ARG_NUM) {
        regs.ARM_sp -= (argc - REGS_ARG_NUM) * sizeof(uintptr_t);
        ptrace_write(pid, regs.ARM_sp, args + REGS_ARG_NUM, (argc - REGS_ARG_NUM) * sizeof(uintptr_t));
    }

    regs.ARM_lr = 0;
    regs.ARM_pc = address;

#define CPSR_T_MASK (1u << 5)
    if (regs.ARM_pc & 1) {
        regs.ARM_pc &= ~1u;
        regs.ARM_cpsr |= CPSR_T_MASK;
    } else {
        regs.ARM_cpsr &= ~CPSR_T_MASK;
    }

    xptrace(PTRACE_SETREGSET, pid, reinterpret_cast<void *>(NT_PRSTATUS), &regs_iov);
    xptrace(PTRACE_CONT, pid, nullptr, nullptr);

    int status = 0;
    waitpid(pid, &status, WUNTRACED);
    while ((status & 0xff) != 0x7f) {
        xptrace(PTRACE_CONT, pid, nullptr, nullptr);
        waitpid(pid, &status, WUNTRACED);
    }

    xptrace(PTRACE_GETREGSET, pid, reinterpret_cast<void *>(NT_PRSTATUS), &regs_iov);
    xptrace(PTRACE_SETREGSET, pid, reinterpret_cast<void *>(NT_PRSTATUS), &backup_iov);

    if constexpr (std::is_void_v<Ret>) {
        return;
    } else {
        return reinterpret_cast<Ret>(regs.uregs[0]);
    }
}

template<typename Ret, typename... Args>
static Ret call_remote_function(Ret (*func)(Args...), pid_t pid, Args... args) {
    uintptr_t remote_addr = get_remote_addr(pid, reinterpret_cast<void *>(func));
    uintptr_t params[sizeof...(Args)] = {remote_arg(args)...};
    return call_remote_raw<Ret>(pid, remote_addr, sizeof...(Args), params);
}

static void *remote_alloc_string(pid_t pid, const char *str) {
    void *remote = call_remote_function<void *, size_t>(malloc, pid, strlen(str) + 1);
    if (remote == nullptr) {
        LOGE("remote malloc failed");
        exit(1);
    }
    ptrace_write(pid, reinterpret_cast<uintptr_t>(remote), str, strlen(str) + 1);
    return remote;
}

static uintptr_t find_set_argv0_address(pid_t pid) {
    uintptr_t runtime_base = 0;
    std::string runtime_path;

    for (const auto &info : read_maps(pid)) {
        // Use the mapping with file offset 0 (the first real loadable segment).
        // Skip guard pages (---p) which have non-zero offset.
        if (info.offset == 0 && path_ends_with(info.path, "/libandroid_runtime.so")) {
            runtime_base = info.start - info.offset;
            runtime_path = info.path;
            break;
        }
    }

    if (runtime_base == 0) {
        LOGE("libandroid_runtime.so not found in target");
        return 0;
    }

    ELFIO::elfio elf;
    if (!elf.load(runtime_path)) {
        LOGE("parse %s failed", runtime_path.c_str());
        return 0;
    }

    const char *target = "_Z27android_os_Process_setArgV0P7_JNIEnvP8_jobjectP8_jstring";
    for (const auto &section : elf.sections) {
        if (section->get_type() != ELFIO::SHT_DYNSYM && section->get_type() != ELFIO::SHT_SYMTAB) {
            continue;
        }

        ELFIO::symbol_section_accessor symbols(elf, section.get());
        for (unsigned int i = 0; i < symbols.get_symbols_num(); ++i) {
            std::string name;
            ELFIO::Elf64_Addr value = 0;
            ELFIO::Elf_Xword size = 0;
            unsigned char bind = 0;
            unsigned char type = 0;
            ELFIO::Elf_Half section_index = 0;
            unsigned char other = 0;

            symbols.get_symbol(i, name, value, size, bind, type, section_index, other);
            if (name == target) {
                return runtime_base + value;
            }
        }
    }

    LOGE("setArgV0 symbol not found in %s", runtime_path.c_str());
    return 0;
}

static bool read_remote_mem(pid_t pid, uintptr_t address, void *buffer, size_t size) {
    ptrace_read(pid, address, buffer, size);
    return true;
}

static uintptr_t scan_remote_mem(pid_t pid, uintptr_t start, size_t size, const char *pattern, size_t pattern_len) {
    std::vector<uint8_t> buf(4096);
    for (size_t off = 0; off < size; off += buf.size()) {
        size_t chunk = std::min(buf.size(), size - off);
        read_remote_mem(pid, start + off, buf.data(), chunk);
        for (size_t i = 0; i + pattern_len <= chunk; i++) {
            if (memcmp(buf.data() + i, pattern, pattern_len) == 0)
                return start + off + i;
        }
    }
    return 0;
}

static void patch_placeholder(pid_t pid, uintptr_t so_start, size_t so_size,
                              const char *marker, uintptr_t value) {
    size_t marker_len = strlen(marker);
    uintptr_t addr = scan_remote_mem(pid, so_start, so_size, marker, marker_len);
    if (addr == 0) {
        LOGE("placeholder marker '%s' not found in SO", marker);
        return;
    }

    // Write 16-char hex address over the sentinel itself.
    // hexstr_to_addr() in the injected SO reads from the beginning of the
    // 48-byte slot, so the hex must start at byte 0 of the slot.
    char hex[17];
    snprintf(hex, sizeof(hex), "%016lx", (unsigned long)value);
    ptrace_write(pid, addr, hex, 16);

    LOGI("patched placeholder at %lx: '%s' -> %s (%lx)",
         (unsigned long)addr, marker, hex, (unsigned long)value);
}

static uintptr_t find_art_method_slot(pid_t pid, uintptr_t original_ptr, uintptr_t replacement_ptr) {
    const auto maps = read_maps(pid);
    std::vector<uint8_t> needle(sizeof(uintptr_t));
    std::vector<uint8_t> replacement(sizeof(uintptr_t));

    memcpy(needle.data(), &original_ptr, needle.size());
    memcpy(replacement.data(), &replacement_ptr, replacement.size());

    int boot_regions = 0, scanned = 0;
    for (const auto &info : maps) {
        if (strcmp(info.perms, "rw-p") != 0 || !is_boot_heap(info.path)) {
            continue;
        }
        boot_regions++;

        size_t size = info.end - info.start;
        LOGI("  boot region[%d]: 0x%lx-0x%lx (%zu KB) path=%s",
             boot_regions, info.start, info.end, size / 1024, info.path.c_str());

        // Skip huge regions (main space, etc)
        if (size > 256 * 1024 * 1024) {
            LOGI("    skipping (too large: %zu MB)", size / 1024 / 1024);
            continue;
        }

        std::vector<uint8_t> heap(size);
        if (!read_remote_mem(pid, info.start, heap.data(), heap.size())) {
            LOGI("    read failed, skipping");
            continue;
        }

        // Debug: show first bytes
        if (size >= 16) {
            LOGI("    first 16 bytes: %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x",
                 heap[0], heap[1], heap[2], heap[3], heap[4], heap[5], heap[6], heap[7],
                 heap[8], heap[9], heap[10], heap[11], heap[12], heap[13], heap[14], heap[15]);
        }

        scanned++;
        for (size_t offset = 0; offset + needle.size() <= heap.size(); offset += sizeof(uintptr_t)) {
            if (memcmp(heap.data() + offset, needle.data(), needle.size()) == 0 ||
                memcmp(heap.data() + offset, replacement.data(), replacement.size()) == 0) {
                LOGI("    MATCH at offset 0x%zx", offset);
                return info.start + offset;
            }
        }
    }

    LOGI("  result: %d boot regions, %d scanned, no match", boot_regions, scanned);
    LOGI("  needle (orig setArgV0):  0x%016lx", original_ptr);
    LOGI("  needle (hook replacement): 0x%016lx", replacement_ptr);
    return 0;
}

static void inject_and_patch() {
    LOGI("Attaching pid=%d", g_pid);
    xptrace(PTRACE_ATTACH, g_pid, nullptr, nullptr);
    waitpid(g_pid, nullptr, WUNTRACED);

    void *remote_so_path = remote_alloc_string(g_pid, g_so_path);
    LOGI("Loading %s into zygote", g_so_path);
    void *handle = call_remote_function<void *, const char *, int>(dlopen, g_pid,
                                                                   reinterpret_cast<const char *>(remote_so_path),
                                                                   RTLD_NOW | RTLD_GLOBAL | RTLD_NODELETE);
    call_remote_function<void, void *>(free, g_pid, remote_so_path);

    if (handle == nullptr) {
        char *error = call_remote_function<char *>(dlerror, g_pid);
        char buffer[256] = {};
        if (error != nullptr) {
            ptrace_read(g_pid, reinterpret_cast<uintptr_t>(error), buffer, sizeof(buffer) - 1);
        }
        LOGE("remote dlopen failed: %s", buffer);
        xptrace(PTRACE_DETACH, g_pid, nullptr, nullptr);
        exit(1);
    }

    void *remote_symbol_name = remote_alloc_string(g_pid, g_symbol_name);
    auto hook = call_remote_function<void *, void *, const char *>(dlsym, g_pid,
                                                                  handle,
                                                                  reinterpret_cast<const char *>(remote_symbol_name));
    call_remote_function<void, void *>(free, g_pid, remote_symbol_name);

    if (hook == nullptr) {
        LOGE("remote dlsym failed: %s", g_symbol_name);
        xptrace(PTRACE_DETACH, g_pid, nullptr, nullptr);
        exit(1);
    }

    uintptr_t set_argv0 = find_set_argv0_address(g_pid);
    if (set_argv0 == 0) {
        if (g_pid_explicit) {
            LOGI("setArgV0 not found (expected for non-zygote), skipping slot patch");
            xptrace(PTRACE_DETACH, g_pid, nullptr, nullptr);
            return;
        }
        xptrace(PTRACE_DETACH, g_pid, nullptr, nullptr);
        exit(1);
    }

    uintptr_t slot = find_art_method_slot(g_pid, set_argv0, reinterpret_cast<uintptr_t>(hook));
    if (slot == 0) {
        if (g_pid_explicit) {
            LOGI("ArtMethod slot not found (expected for non-zygote), skipping");
            xptrace(PTRACE_DETACH, g_pid, nullptr, nullptr);
            return;
        }
        LOGE("ArtMethod slot for setArgV0 not found");
        xptrace(PTRACE_DETACH, g_pid, nullptr, nullptr);
        exit(1);
    }

    uintptr_t replacement = reinterpret_cast<uintptr_t>(hook);
    ptrace_write(g_pid, slot, &replacement, sizeof(replacement));

    LOGI("Patched setArgV0 slot: %lx -> %lx (%s)",
         static_cast<unsigned long>(slot),
         static_cast<unsigned long>(replacement),
         g_symbol_name);

    // Find the injected SO in remote maps and patch placeholders.
    // SO is split across multiple mappings (r-xp code, r--p rodata, rw-p data).
    // Search each mapping individually — the sentinel may be in any segment.
    {
        uintptr_t so_start = 0, so_end = 0;
        for (const auto &info : read_maps(g_pid)) {
            if (info.path.find(g_so_path) != std::string::npos) {
                if (!so_start || info.start < so_start) so_start = info.start;
                if (info.end > so_end) so_end = info.end;
            }
        }
        if (so_start && so_end) {
            // Try each SO mapping until we find (and patch) the sentinel
            for (const auto &info : read_maps(g_pid)) {
                if (info.path.find(g_so_path) == std::string::npos) continue;
                size_t seg_size = info.end - info.start;
                patch_placeholder(g_pid, info.start, seg_size, "@@TINJECT_SA00_", slot);
                patch_placeholder(g_pid, info.start, seg_size, "@@TINJECT_SO01_", so_start);
                patch_placeholder(g_pid, info.start, seg_size, "@@TINJECT_SO02_", so_end);
            }
        } else {
            LOGE("injected SO not found in remote maps");
        }
    }

    xptrace(PTRACE_DETACH, g_pid, nullptr, nullptr);
}

static void show_help(const char *name) {
    LOGI("Usage: %s [-32|-64] [-s symbol] <so path>", name);
    LOGI("Options:");
    LOGI("  -64             Patch zygote64 (default on arm64 build).");
    LOGI("  -32             Patch zygote.");
    LOGI("  -s <symbol>     Exported hook symbol in target so. Default: init.");
    LOGI("  -p <pid>        Inject into specific PID (skip zygote detection).");
    LOGI("");
    LOGI("Hook ABI:");
    LOGI("  extern \"C\" void init(JNIEnv *env, jobject clazz, jstring nice_name);");
}

int main(int argc, const char *argv[]) {
    if (argc < 2) {
        show_help(argv[0]);
        return 0;
    }

#if defined(__aarch64__)
    g_zygote64 = true;
#endif

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            show_help(argv[0]);
            return 0;
        } else if (strcmp(argv[i], "-64") == 0) {
            g_zygote64 = true;
        } else if (strcmp(argv[i], "-32") == 0) {
            g_zygote64 = false;
        } else if (strcmp(argv[i], "-s") == 0 && i + 1 < argc) {
            g_symbol_name = argv[++i];
        } else if (strcmp(argv[i], "-p") == 0 && i + 1 < argc) {
            g_pid = atoi(argv[++i]);
            g_pid_explicit = true;
        } else {
            g_so_path = argv[i];
        }
    }

    if (g_so_path == nullptr) {
        show_help(argv[0]);
        return 1;
    }

    if (!g_pid_explicit) {
        const char *zygote_name = g_zygote64 ? "zygote64" : "zygote";
        g_pid = get_pid(zygote_name);
        if (g_pid == -1) {
            LOGE("%s process not found", zygote_name);
            return 1;
        }
    }

    int selinux_enforce = get_selinux_enforce();
    if (selinux_enforce == 1) {
        LOGI("SELinux is enforcing, trying setenforce 0 (non-fatal if blocked)");
        if (set_selinux_enforce(false)) {
            g_restore_selinux_enforcing = true;
            atexit(restore_selinux_enforcing_at_exit);
        } else {
            LOGI("setenforce 0 blocked by kernel — relying on file context fixups");
        }
    }

    inject_and_patch();

    if (g_restore_selinux_enforcing) {
        LOGI("Restoring SELinux enforcing");
        if (!set_selinux_enforce(true)) {
            return 1;
        }
        g_restore_selinux_enforcing = false;
    }

    return 0;
}
