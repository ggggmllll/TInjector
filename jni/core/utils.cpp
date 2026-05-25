//
// Created by Mrack on 2024/4/19.
//
#include "utils.h"
#include "elfio/elfio.hpp"
#include <cstdio>
#include <cstring>
#include <cstdlib>

JavaVM *gVm = nullptr;

int get_sdk_level() {
    if (SDK_INT > 0) return SDK_INT;
    char sdk[128] = {0};
    __system_property_get("ro.build.version.sdk", sdk);
    SDK_INT = atoi(sdk);
    return SDK_INT;
}

char *get_linker_path() {
#if defined(__aarch64__)
    if (get_sdk_level() >= ANDROID_R)
        return (char *) "/apex/com.android.runtime/bin/linker64";
    else if (get_sdk_level() >= ANDROID_Q)
        return (char *) "/apex/com.android.runtime/bin/linker64";
    else
        return (char *) "/system/bin/linker64";
#else
    if (get_sdk_level() >= ANDROID_R)
        return (char *) "/apex/com.android.runtime/bin/linker";
    else if (get_sdk_level() >= ANDROID_Q)
        return (char *) "/apex/com.android.runtime/bin/linker";
    else
        return (char *) "/system/bin/linker";
#endif
}

const char *find_path_from_maps(const char *soname) {
    FILE *fp = fopen("/proc/self/maps", "r");
    if (!fp) return nullptr;

    char line[1024];
    while (fgets(line, sizeof(line), fp)) {
        if (strstr(line, soname)) {
            char *start = strchr(line, '/');
            if (!start) continue;
            char *path = strdup(start);
            path[strlen(path) - 1] = '\0';
            fclose(fp);
            return path;
        }
    }
    fclose(fp);
    return nullptr;
}

std::pair<size_t, size_t> find_info_from_maps(const char *soname) {
    FILE *fp = fopen("/proc/self/maps", "r");
    if (!fp) return {0, 0};

    char line[1024];
    while (fgets(line, sizeof(line), fp)) {
        if (strstr(line, soname)) {
            size_t start = strtoul(strtok(line, "-"), nullptr, 16);
            size_t end = strtoul(strtok(nullptr, " "), nullptr, 16);
            fclose(fp);
            return {start, end - start};
        }
    }
    fclose(fp);
    return {0, 0};
}

void *get_address_from_module(const char *module_path, const char *symbol_name) {
    ELFIO::elfio elffile;
    if (!elffile.load(module_path)) return nullptr;

    std::string name;
    ELFIO::Elf64_Addr value = 0;
    ELFIO::Elf_Xword size = 0;
    unsigned char bind, type, other;
    ELFIO::Elf_Half section_index;

    const char *file_name = strrchr(module_path, '/');
    size_t module_base = file_name ? find_info_from_maps(file_name).first : 0;

    size_t offset = 0;
    ELFIO::section *s = elffile.sections[".dynsym"];
    if (s) {
        ELFIO::symbol_section_accessor sym(elffile, s);
        for (int i = 0; i < sym.get_symbols_num(); ++i) {
            sym.get_symbol(i, name, value, size, bind, type, section_index, other);
            if (name.find(symbol_name) != std::string::npos && type == ELFIO::STT_FUNC) {
                offset = value;
                break;
            }
        }
    }

    if (offset == 0) {
        s = elffile.sections[".symtab"];
        if (s) {
            ELFIO::symbol_section_accessor sym(elffile, s);
            for (int i = 0; i < sym.get_symbols_num(); ++i) {
                sym.get_symbol(i, name, value, size, bind, type, section_index, other);
                if (name.find(symbol_name) != std::string::npos) {
                    offset = value;
                    break;
                }
            }
        }
    }

    if (offset == 0) return nullptr;

    for (const auto &seg : elffile.segments) {
        if (offset >= seg->get_offset() &&
            offset <= seg->get_offset() + seg->get_file_size()) {
            return (void *)(module_base + offset);
        }
    }
    return nullptr;
}
