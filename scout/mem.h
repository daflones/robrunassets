// mem.h - process attach, RPM helpers, region scan. C++20, Windows 11, MSVC.
#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#include <optional>

#pragma comment(lib, "psapi.lib")

class Process {
public:
    ~Process() { detach(); }

    bool attach(const wchar_t* exeName) {
        detach();
        DWORD pid = findPid(exeName);
        if (!pid) return false;
        return attachPid(pid);
    }

    bool attachPid(DWORD pid, DWORD access = PROCESS_VM_READ | PROCESS_QUERY_INFORMATION) {
        detach();
        if (!pid) return false;
        HANDLE h = OpenProcess(access, FALSE, pid);
        if (!h) return false;
        pid_ = pid; handle_ = h;
        return true;
    }

    void detach() {
        if (handle_) CloseHandle(handle_);
        handle_ = nullptr; pid_ = 0;
        modules_.clear();
    }

    bool isAttached() const { return handle_ != nullptr; }
    HANDLE handle() const { return handle_; }
    DWORD  pid()    const { return pid_; }

    bool stillAlive() const {
        if (!handle_) return false;
        DWORD code = 0;
        return GetExitCodeProcess(handle_, &code) && code == STILL_ACTIVE;
    }

    // --- modules ---
    struct Module { std::wstring name; uintptr_t base; size_t size; };

    const std::vector<Module>& modules() {
        modules_.clear();
        if (!handle_) return modules_;
        HMODULE mods[2048]; DWORD needed = 0;
        if (EnumProcessModulesEx(handle_, mods, sizeof(mods), &needed, LIST_MODULES_ALL)) {
            for (DWORD i = 0; i < needed / sizeof(HMODULE); ++i) {
                wchar_t name[MAX_PATH]{};
                MODULEINFO info{};
                if (!GetModuleBaseNameW(handle_, mods[i], name, MAX_PATH)) continue;
                if (!GetModuleInformation(handle_, mods[i], &info, sizeof(info))) continue;
                modules_.push_back({ name, (uintptr_t)info.lpBaseOfDll, info.SizeOfImage });
            }
        }
        // Fallback: toolhelp module snapshot (works when EnumProcessModules is
        // stripped but the handle still has QUERY rights)
        if (modules_.empty() && pid_) {
            HANDLE snap = CreateToolhelp32Snapshot(
                TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid_);
            if (snap != INVALID_HANDLE_VALUE) {
                MODULEENTRY32W me{ sizeof(me) };
                if (Module32FirstW(snap, &me)) {
                    do {
                        modules_.push_back({ me.szModule,
                            (uintptr_t)me.modBaseAddr, (size_t)me.modBaseSize });
                    } while (Module32NextW(snap, &me));
                }
                CloseHandle(snap);
            }
        }
        return modules_;
    }

    const Module* findModule(const wchar_t* name) {
        for (auto& m : modules())
            if (_wcsicmp(m.name.c_str(), name) == 0) return &m;
        return nullptr;
    }

    // --- reads ---
    template <typename T>
    bool read(uintptr_t addr, T& out) const {
        static_assert(std::is_trivially_copyable_v<T>);
        if (!handle_ || !addr) return false;
        SIZE_T n = 0;
        return ReadProcessMemory(handle_, (LPCVOID)addr, &out, sizeof(T), &n) && n == sizeof(T);
    }

    template <typename T>
    T readOr(uintptr_t addr, T fb = {}) const {
        T v{}; return read(addr, v) ? v : fb;
    }

    bool readRaw(uintptr_t addr, void* buf, size_t bytes) const {
        if (!handle_ || !addr || !buf) return false;
        SIZE_T n = 0;
        return ReadProcessMemory(handle_, (LPCVOID)addr, buf, bytes, &n) && n == bytes;
    }

    uintptr_t chain(uintptr_t base, std::initializer_list<uintptr_t> offs) const {
        uintptr_t a = base;
        size_t i = 0, n = offs.size();
        for (uintptr_t o : offs) {
            if (++i == n) return a + o;
            if (!read<uintptr_t>(a + o, a) || !a) return 0;
        }
        return a;
    }

    bool readCString(uintptr_t addr, char* out, size_t cap) const {
        if (!handle_ || !addr || !out || !cap) return false;
        size_t got = 0;
        while (got + 1 < cap) {
            char c = 0;
            if (!read(addr + got, c)) break;
            out[got++] = c;
            if (!c) return true;
        }
        out[cap - 1] = 0;
        return got > 0;
    }

    // Il2CppString: klass(8) monitor(8) length(i32 @0x10) utf16 chars @0x14
    std::string readIl2CppString(uintptr_t addr, int maxChars = 64) const {
        if (!addr) return {};
        int len = readOr<int32_t>(addr + 0x10, -1);
        if (len <= 0 || len > 1024) return {};
        if (len > maxChars) len = maxChars;
        std::vector<wchar_t> w(len);
        if (!readRaw(addr + 0x14, w.data(), len * 2)) return {};
        int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), len, nullptr, 0, nullptr, nullptr);
        if (n <= 0) return {};
        std::string s(n, 0);
        WideCharToMultiByte(CP_UTF8, 0, w.data(), len, s.data(), n, nullptr, nullptr);
        return s;
    }

    // --- memory regions ---
    struct Region { uintptr_t base; size_t size; DWORD protect; };

    std::vector<Region> committedRegions(DWORD wantedProtect = PAGE_READWRITE) const {
        std::vector<Region> out;
        if (!handle_) return out;
        MEMORY_BASIC_INFORMATION mbi{};
        uintptr_t addr = 0;
        while (VirtualQueryEx(handle_, (LPCVOID)addr, &mbi, sizeof(mbi))) {
            bool ok = mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE &&
                      (mbi.Protect & wantedProtect) && !(mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS));
            if (ok && mbi.RegionSize > 0 && mbi.RegionSize <= (512ull << 20))
                out.push_back({ (uintptr_t)mbi.BaseAddress, mbi.RegionSize, mbi.Protect });
            addr = (uintptr_t)mbi.BaseAddress + mbi.RegionSize;
            if (addr == 0) break;
        }
        return out;
    }

private:
    static DWORD findPid(const wchar_t* exe) {
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap == INVALID_HANDLE_VALUE) return 0;
        PROCESSENTRY32W pe{ sizeof(pe) };
        DWORD pid = 0;
        if (Process32FirstW(snap, &pe)) {
            do {
                if (!_wcsicmp(pe.szExeFile, exe)) { pid = pe.th32ProcessID; break; }
            } while (Process32NextW(snap, &pe));
        }
        CloseHandle(snap);
        return pid;
    }

    DWORD  pid_ = 0;
    HANDLE handle_ = nullptr;
    std::vector<Module> modules_;
};
