#define NOMINMAX
#include <windows.h>
#include <psapi.h>
#include <intrin.h>
#include <unicorn/unicorn.h>
#pragma comment(lib, "psapi.lib")

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <mutex>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>
#include "kestrel_normalizer.hpp"

namespace fs = std::filesystem;

namespace {

constexpr std::uint64_t kExeBase = 0x140000000ULL;
constexpr std::uint64_t kDllBase = 0x7FF800000000ULL;
constexpr std::uint64_t kNtdllBase = 0x7FF900000000ULL;
constexpr std::uint64_t kK32Base = 0x7FF901000000ULL;
constexpr std::uint64_t kKbaseBase = 0x7FF902000000ULL;
constexpr std::uint64_t kUser32Base = 0x7FF903000000ULL;
constexpr std::uint64_t kStubBase = 0x7FFA00000000ULL;
constexpr std::uint64_t kStackBase = 0x0000001000000000ULL;
constexpr std::uint64_t kTebBase = 0x0000002000000000ULL;
constexpr std::uint64_t kPebBase = 0x0000002000010000ULL;
constexpr std::uint64_t kLdrBase = 0x0000002000020000ULL;
constexpr std::uint64_t kKuserShared = 0x000000007FFE0000ULL;
constexpr std::uint64_t kHeapBase = 0x0000010000000000ULL;
constexpr std::uint64_t kRetStop = 0x7FF90F000000ULL;

// Determinism: host-side uc_mem_write calls (API handlers, lazy-IAT stubs, probe setup)
// bypass the Unicorn memory-write hooks. During probe emulation we route every host write
// through this hook so it is snapshotted/restored exactly like a guest write.
static thread_local void (*g_host_write_hook)(uc_engine*, std::uint64_t, std::size_t) = nullptr;
static uc_err kestrel_uc_mem_write_impl(uc_engine* uc, std::uint64_t addr, const void* bytes, std::size_t size) {
    if (g_host_write_hook && bytes && size != 0) g_host_write_hook(uc, addr, size);
    return (uc_mem_write)(uc, addr, bytes, size);
}
#define uc_mem_write(uc, addr, bytes, size) kestrel_uc_mem_write_impl((uc), (addr), (bytes), (size))

// Debug-only event tracing (KESTREL_EV_TRACE / KESTREL_EV_STOP_FN) for determinism bisection.
static bool g_ev_trace = false;
static std::string g_ev_stop_fn;
static std::atomic<std::uint64_t> g_ev_sys_seq{0};
static std::atomic<std::uint64_t> g_ev_stub_seq{0};
static std::atomic<std::uint64_t> g_ev_intr_seq{0};
static std::atomic<std::uint64_t> g_ev_rd_seq{0};
static thread_local std::uint64_t tl_ev_sys_n = 0;
static thread_local std::uint64_t tl_ev_stub_n = 0;

static std::string ev_regs(uc_engine* uc) {
    struct R { const char* n; int r; };
    static const R rr[] = {
        {"RAX", UC_X86_REG_RAX}, {"RBX", UC_X86_REG_RBX}, {"RCX", UC_X86_REG_RCX},
        {"RDX", UC_X86_REG_RDX}, {"RSI", UC_X86_REG_RSI}, {"RDI", UC_X86_REG_RDI},
        {"RBP", UC_X86_REG_RBP}, {"RSP", UC_X86_REG_RSP}, {"R8", UC_X86_REG_R8},
        {"R9", UC_X86_REG_R9}, {"R10", UC_X86_REG_R10}, {"R11", UC_X86_REG_R11},
        {"R12", UC_X86_REG_R12}, {"R13", UC_X86_REG_R13}, {"R14", UC_X86_REG_R14},
        {"R15", UC_X86_REG_R15}, {"RIP", UC_X86_REG_RIP}, {"EFL", UC_X86_REG_EFLAGS},
    };
    std::ostringstream os;
    for (const R& e : rr) {
        std::uint64_t v = 0;
        uc_reg_read(uc, e.r, &v);
        os << e.n << "=0x" << std::hex << v << " ";
    }
    return os.str();
}
static void ev_stop_now() {
    std::cout << std::flush;
    std::_Exit(0);
}

struct RawPe {
    std::vector<std::uint8_t> image;
    std::uint64_t orig_base = 0;
    std::uint32_t size_of_image = 0;
    std::uint32_t ep_rva = 0;
    std::vector<std::uint32_t> tls_callbacks_rva;
};

static std::vector<std::uint8_t> read_file(const fs::path& p) {
    std::ifstream f(p, std::ios::binary | std::ios::ate);
    if (!f) return {};
    auto sz = static_cast<std::size_t>(f.tellg());
    f.seekg(0);
    std::vector<std::uint8_t> buf(sz);
    if (sz > 0) f.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(sz));
    return buf;
}

static std::string to_lower(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

static std::string format_commas(std::size_t v) {
    std::string s = std::to_string(v);
    for (std::size_t pos = s.size(); pos > 3; pos -= 3) s.insert(pos - 3, ",");
    return s;
}

// Reporter "== ref" support: read a reference PE from disk and return 0x1000 pages in the
// same masked form the page compare uses (bytes beyond section VirtualSize are zero).
struct RefPageImage {
    struct Sec { std::uint32_t va, vsz, rsz, rp; char name[9]; };
    std::vector<std::uint8_t> file;
    std::vector<Sec> secs;
    bool load(const fs::path& p) {
        file = read_file(p);
        if (file.size() < sizeof(IMAGE_DOS_HEADER)) return false;
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(file.data());
        if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
        const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(file.data() + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
            return false;
        const auto* sec = IMAGE_FIRST_SECTION(nt);
        secs.clear();
        for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
            Sec s{sec[i].VirtualAddress, sec[i].Misc.VirtualSize,
                  sec[i].SizeOfRawData, sec[i].PointerToRawData, {}};
            std::memcpy(s.name, sec[i].Name, 8);
            s.name[8] = '\0';
            secs.push_back(s);
        }
        return !secs.empty();
    }
    bool page(std::uint32_t rva, std::uint8_t out[0x1000]) const {
        std::memset(out, 0, 0x1000);
        for (const auto& s : secs) {
            const std::uint64_t span = (static_cast<std::uint64_t>(s.vsz) + 0xFFFU) & ~0xFFFULL;
            if (rva < s.va || rva >= static_cast<std::uint64_t>(s.va) + span) continue;
            const std::uint64_t off = rva - s.va;
            std::uint64_t nr = 0;
            if (off < s.rsz && off < s.vsz) nr = std::min<std::uint64_t>(0x1000, std::min(s.rsz - off, s.vsz - off));
            const std::uint64_t fo = static_cast<std::uint64_t>(s.rp) + off;
            if (fo < file.size()) nr = std::min<std::uint64_t>(nr, file.size() - fo);
            if (nr > 0) std::memcpy(out, file.data() + fo, static_cast<std::size_t>(nr));
            return true;
        }
        return false;
    }
};

static bool load_raw_pe(const std::vector<std::uint8_t>& raw, std::uint64_t new_base, RawPe& out) {
    if (raw.size() < sizeof(IMAGE_DOS_HEADER)) return false;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(raw.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(raw.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return false;

    out.orig_base = nt->OptionalHeader.ImageBase;
    out.size_of_image = (nt->OptionalHeader.SizeOfImage + 0xFFFU) & ~0xFFFU;
    out.ep_rva = nt->OptionalHeader.AddressOfEntryPoint;
    out.image.assign(out.size_of_image, 0);

    const std::size_t hdr_sz = std::min<std::size_t>(nt->OptionalHeader.SizeOfHeaders, raw.size());
    std::memcpy(out.image.data(), raw.data(), hdr_sz);

    const auto* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        if (sec[i].SizeOfRawData == 0 || sec[i].PointerToRawData >= raw.size()) continue;
        const std::size_t copy_sz = std::min<std::size_t>(sec[i].SizeOfRawData, raw.size() - sec[i].PointerToRawData);
        if (sec[i].VirtualAddress + copy_sz <= out.image.size()) {
            std::memcpy(out.image.data() + sec[i].VirtualAddress, raw.data() + sec[i].PointerToRawData, copy_sz);
        }
    }

    // Apply DIR64 relocations
    const std::int64_t delta = static_cast<std::int64_t>(new_base - out.orig_base);
    const auto& rel = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (delta != 0 && rel.VirtualAddress != 0 && rel.Size >= sizeof(IMAGE_BASE_RELOCATION)) {
        std::uint32_t off = rel.VirtualAddress;
        const std::uint32_t end = std::min<std::uint32_t>(rel.VirtualAddress + rel.Size, out.size_of_image);
        while (off + sizeof(IMAGE_BASE_RELOCATION) <= end) {
            IMAGE_BASE_RELOCATION blk{};
            std::memcpy(&blk, out.image.data() + off, sizeof(blk));
            if (blk.SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION)) break;
            const std::uint32_t cnt = (blk.SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / 2;
            for (std::uint32_t i = 0; i < cnt; ++i) {
                std::uint16_t e = 0;
                std::memcpy(&e, out.image.data() + off + sizeof(IMAGE_BASE_RELOCATION) + i * 2, 2);
                if ((e >> 12) == IMAGE_REL_BASED_DIR64) {
                    const std::uint32_t rva = blk.VirtualAddress + (e & 0xFFFU);
                    if (rva + 8 <= out.size_of_image) {
                        std::uint64_t v = 0;
                        std::memcpy(&v, out.image.data() + rva, 8);
                        v = static_cast<std::uint64_t>(static_cast<std::int64_t>(v) + delta);
                        std::memcpy(out.image.data() + rva, &v, 8);
                    }
                }
            }
            off += blk.SizeOfBlock;
        }
    }

    // Read TLS callbacks (already relocated by DIR64 pass above!)
    const auto& tls_dd = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS];
    if (tls_dd.VirtualAddress != 0 && tls_dd.VirtualAddress + sizeof(IMAGE_TLS_DIRECTORY64) <= out.size_of_image) {
        IMAGE_TLS_DIRECTORY64 tls{};
        std::memcpy(&tls, out.image.data() + tls_dd.VirtualAddress, sizeof(tls));
        if (tls.AddressOfCallBacks >= new_base && tls.AddressOfCallBacks < new_base + out.size_of_image) {
            std::uint32_t cb_rva = static_cast<std::uint32_t>(tls.AddressOfCallBacks - new_base);
            while (cb_rva + 8 <= out.size_of_image) {
                std::uint64_t cb_va = 0;
                std::memcpy(&cb_va, out.image.data() + cb_rva, 8);
                if (cb_va == 0) break;
                if (cb_va >= new_base && cb_va < new_base + out.size_of_image) {
                    out.tls_callbacks_rva.push_back(static_cast<std::uint32_t>(cb_va - new_base));
                }
                cb_rva += 8;
            }
        }
    }
    return true;
}

struct StubEntry {
    std::string dll;
    std::string name;
};

// Per-page shadow buffer + armed-write ledger.
// The shadow is captured immediately on every page decrypt (before any branch
// recovery patches are written) and is the oracle / restore source for that
// page. Each capture bumps the page epoch and invalidates every armed/applied
// record for the page so stale pre-arm bytes can never be restored later.
struct ArmedByte {
    std::uint8_t orig = 0;
    std::uint8_t val = 0;
    std::uint64_t epoch = 0;
    std::uint8_t from_decode = 0;
};

struct ShadowPage {
    std::vector<std::uint8_t> bytes;
    std::uint64_t epoch = 0;
    std::uint64_t captures = 0;
};

struct ShadowStore {
    std::unordered_map<std::uint32_t, ShadowPage> pages;
    std::map<std::uint32_t, ArmedByte> armed;    // pending; must be empty before dump
    std::map<std::uint32_t, ArmedByte> applied;  // finalized decode-derived bytes
    std::uint64_t epoch = 0;
    std::uint64_t capture_count = 0;
    std::uint64_t invalidated = 0;
    std::uint64_t armed_count = 0;
    std::uint64_t lookup_misses = 0;
};

[[noreturn]] static void shadow_assert_fail(const char* what, std::uint64_t a = 0, std::uint64_t b = 0) {
    std::cerr << "[ASSERT] " << what << " a=0x" << std::hex << a << " b=0x" << b << std::dec << "\n";
    std::cerr.flush();
    std::abort();
}

static void shadow_capture(ShadowStore& s, std::uint32_t rva, const std::uint8_t* pg, std::size_t n) {
    if (n != 0x1000U) shadow_assert_fail("shadow capture size", n);
    const std::uint32_t page_rva = rva & ~0xFFFU;
    std::uint64_t captures = 1;
    auto it = s.pages.find(page_rva);
    if (it != s.pages.end()) captures = it->second.captures + 1;
    // Epoch bump: re-decrypt invalidates records for this page.
    for (auto ai = s.armed.lower_bound(page_rva); ai != s.armed.end() && ai->first < page_rva + 0x1000U;) {
        ai = s.armed.erase(ai);
        ++s.invalidated;
    }
    for (auto ai = s.applied.lower_bound(page_rva); ai != s.applied.end() && ai->first < page_rva + 0x1000U;) {
        ai = s.applied.erase(ai);
        ++s.invalidated;
    }
    ShadowPage sp;
    sp.bytes.assign(pg, pg + n);
    sp.epoch = ++s.epoch;
    sp.captures = captures;
    s.pages[page_rva] = std::move(sp);
    ++s.capture_count;
}

static const ShadowPage& shadow_page_of(const ShadowStore& s, std::uint32_t byte_rva) {
    const std::uint32_t page_rva = byte_rva & ~0xFFFU;
    auto it = s.pages.find(page_rva);
    if (it == s.pages.end()) {
        ++const_cast<ShadowStore&>(s).lookup_misses;
        shadow_assert_fail("shadow page lookup miss", page_rva);
    }
    return it->second;
}

static std::uint8_t shadow_byte_of(const ShadowStore& s, std::uint32_t byte_rva, std::uint64_t* out_epoch = nullptr) {
    const ShadowPage& sp = shadow_page_of(s, byte_rva);
    if (out_epoch) *out_epoch = sp.epoch;
    return sp.bytes[byte_rva & 0xFFFU];
}

static void shadow_arm_byte(ShadowStore& s, std::uint32_t byte_rva, std::uint8_t new_byte) {
    std::uint64_t epoch = 0;
    const std::uint8_t orig = shadow_byte_of(s, byte_rva, &epoch);
    s.armed[byte_rva] = ArmedByte{orig, new_byte, epoch, 1};
    ++s.armed_count;
}

static void shadow_finalize_byte(ShadowStore& s, std::uint32_t byte_rva, std::uint8_t expect_byte) {
    auto it = s.armed.find(byte_rva);
    if (it == s.armed.end()) shadow_assert_fail("shadow finalize miss", byte_rva);
    if (it->second.val != expect_byte) shadow_assert_fail("shadow finalize value", byte_rva, expect_byte);
    if (it->second.epoch != shadow_page_of(s, byte_rva).epoch) shadow_assert_fail("shadow finalize stale", byte_rva);
    s.applied[byte_rva] = it->second;
    s.armed.erase(it);
}

// Decrypt page-hook caller logging: one fire record per NtProtectVirtualMemory
// page-decrypt capture plus a caller-address histogram (names the routine
// without needing any table).
struct DecryptFire {
    std::uint32_t rva = 0;
    std::uint64_t caller = 0;
    std::uint64_t rip = 0;
    std::uint32_t worker = 0;
    // 1c: syscall number (rax) + args captured at the fire, proving the page capture
    // was triggered by NtProtectVirtualMemory and not by some other syscall.
    std::uint64_t rax = 0;
    std::uint32_t ssn = 0;
    std::uint64_t r10 = 0;
    std::uint64_t rdx = 0;
    std::uint64_t r8 = 0;
    std::uint64_t r9 = 0;
    std::uint64_t rsp = 0;
};

// 1c: every syscall fired at either known decrypt-hook site (DLL .byfron rva
// 0x7c613f / 0x7c64cc), including fires that do not reach the page-capture branch.
struct DecryptSiteFire {
    std::uint32_t worker = 0;
    std::uint32_t site_rva = 0;
    std::uint64_t rax = 0;
    std::uint32_t ssn = 0;
    std::string fn;
    std::uint64_t r10 = 0;
    std::uint64_t rdx = 0;
    std::uint64_t r8 = 0;
    std::uint64_t r9 = 0;
    std::uint64_t rsp = 0;
    std::uint64_t caller = 0;
};

struct DecryptHookLog {
    std::vector<DecryptFire> fires;
    std::vector<DecryptSiteFire> site_fires;
    std::unordered_map<std::uint64_t, std::uint64_t> hist;
    void record(std::uint32_t worker, std::uint32_t rva, std::uint64_t caller, std::uint64_t rip,
                std::uint64_t rax, std::uint32_t ssn, std::uint64_t r10, std::uint64_t rdx,
                std::uint64_t r8, std::uint64_t r9, std::uint64_t rsp) {
        DecryptFire f;
        f.rva = rva;
        f.caller = caller;
        f.rip = rip;
        f.worker = worker;
        f.rax = rax;
        f.ssn = ssn;
        f.r10 = r10;
        f.rdx = rdx;
        f.r8 = r8;
        f.r9 = r9;
        f.rsp = rsp;
        fires.push_back(f);
        ++hist[caller];
    }
    void record_site(std::uint32_t worker, std::uint32_t site_rva, std::uint64_t rax,
                     std::uint32_t ssn, const std::string& fn, std::uint64_t r10, std::uint64_t rdx,
                     std::uint64_t r8, std::uint64_t r9, std::uint64_t rsp, std::uint64_t caller) {
        DecryptSiteFire sf;
        sf.worker = worker;
        sf.site_rva = site_rva;
        sf.rax = rax;
        sf.ssn = ssn;
        sf.fn = fn;
        sf.r10 = r10;
        sf.rdx = rdx;
        sf.r8 = r8;
        sf.r9 = r9;
        sf.rsp = rsp;
        sf.caller = caller;
        site_fires.push_back(sf);
    }
};

struct EmuState {
    uc_engine* uc = nullptr;
    std::uint64_t heap_ptr = kHeapBase;
    std::uint64_t virt_ptr = 0x0000000040000000ULL;
    std::uint64_t last_error = 0;
    std::uint32_t next_fls = 1;
    std::unordered_map<std::uint32_t, std::uint64_t> fls_slots;
    std::unordered_map<std::uint64_t, std::size_t> alloc_sizes;
    // PROBE 2d: undo log for alloc_sizes so a probe reset does not copy the 13k-entry map.
    struct AllocUndo { std::uint64_t addr; std::size_t old_sz; bool existed; };
    bool track_alloc_undo = false;
    std::vector<AllocUndo> alloc_undo;
    // Determinism: undo log for lazy-IAT stub registrations created during a probe.
    struct StubUndo { std::string key; std::uint64_t addr; };
    std::vector<StubUndo> stub_undo;
    std::vector<StubEntry> stubs;
    std::unordered_map<std::string, std::uint64_t> sym_to_stub;
    std::unordered_map<std::uint64_t, std::size_t> va_to_stub;
    std::unordered_map<std::uint64_t, std::string> mod_bases;
    // Original casing of DLL names as passed by the packer to LoadLibrary/GetModuleHandle.
    // Keys are lowercased names; values keep the caller's exact string.
    std::unordered_map<std::string, std::string> dll_casing;
    std::unordered_map<std::uint64_t, std::uint64_t> sections;
    std::unordered_map<std::uint32_t, std::string> ssn_to_name;
    std::unordered_map<std::uint32_t, std::string> zw_to_name;
    std::unordered_map<std::string, std::uint32_t> name_to_ssn;
    std::uint64_t kued_va = 0;
    std::uint64_t kued_target = 0;
    std::uint32_t kued_rva = 0;
    bool dispatch_exe_int3 = false;
    bool lazy_iat_mode = false;
    // True only while probe()/INT3TEST emulates a candidate breakpoint site. Junk
    // candidates fall through the handler into real ntdll exception dispatch; bail
    // immediately on any non-export ntdll code instead of emulating unwind/raise paths.
    bool probe_mode = false;
    std::uint64_t last_ntcontinue_rip = 0;
    std::uint64_t ntdll_kued_va = 0;
    std::uint64_t ntdll_image_size = 0x40000ULL;
    std::uint64_t dll_run_va = 0;
    std::string raw_dir;
    std::uint64_t next_sys_base = 0x7FF904000000ULL;
    std::uint64_t stub_calls = 0;
    std::size_t ldr_count = 0;
    bool thread_hidden = false;
    std::uint64_t resume_rip = 0;
    std::uint64_t tsc = 0x100000000ULL;
    // Deterministic per-state counters (were process-wide statics; moved here so cloned
    // workers reset them together with the rest of EmuState).
    std::uint64_t qpc = 10000000ULL;
    std::uint64_t cmd_a = 0, cmd_w = 0, env_w = 0;
    std::uint64_t ntdll_ver_va = 0;
    std::uint32_t ntdll_ver_sz = 0;
    std::uint64_t next_dup_h = 0x300;
    std::uint64_t next_sec = 0x400;
    std::uint64_t next_mut = 0x500;
    std::uint64_t next_thr_ex = 0x300;
    std::uint64_t next_file = 0x600;
    std::uint64_t next_cf = 0x650;
    std::uint64_t next_ksec = 0x480;
    std::uint64_t next_dir = 0x610;
    std::uint64_t next_key = 0x620;
    std::uint64_t next_proc = 0x630;
    std::uint64_t next_thr_open = 0x640;
    std::uint64_t exe_file_size = 0;
    std::uint64_t dll_file_size = 0;
    std::uint64_t exe_image_size = 0;
    std::uint64_t dll_image_size = 0;
    std::uint32_t dll_int3_seh_dst = 0;
    std::uint32_t dll_ss_int3_dst = 0;
    std::uint32_t dll_int1_src = 0;
    std::uint32_t dll_int1_dst = 0;
    std::uint32_t dll_b85_r10_rva = 0;
    std::uint32_t dll_b85_r11_rva = 0;
    const std::vector<std::uint8_t>* exe_bytes = nullptr;
    const std::vector<std::uint8_t>* dll_bytes = nullptr;
    const std::vector<std::uint8_t>* dll_mapped = nullptr;
    std::unordered_map<std::uint64_t, std::uint64_t> file_sizes;
    std::unordered_map<std::uint64_t, std::uint64_t> file_pos;
    std::unordered_map<std::uint64_t, std::string> file_paths;
    std::unordered_map<std::string, std::vector<std::uint8_t>> temp_files;
    std::unordered_map<std::uint64_t, const std::vector<std::uint8_t>*> file_data;
    std::unordered_map<std::uint64_t, const std::vector<std::uint8_t>*> sec_data;
    std::unordered_map<std::uint64_t, std::uint64_t> sec_first_map;
    std::deque<std::vector<std::uint8_t>> owned_sec_bufs;
    std::uint64_t veh_handler = 0;
    std::uint64_t secret_base = 0;
    std::uint64_t last_thread_start = 0;
    std::uint64_t last_thread_arg = 0;
    bool quiet = false;
    std::vector<std::uint8_t>* out_text = nullptr;
    std::uint32_t out_text_rva = 0;
    std::uint32_t out_text_end = 0;
    // When non-null (Pass 1 workers), decrypted pages land in this worker-private map
    // instead of the shared out_text buffer; the main thread merges them deterministically.
    std::unordered_map<std::uint32_t, std::vector<std::uint8_t>>* page_sink = nullptr;
    ShadowStore* shadow = nullptr;
    DecryptHookLog* decrypt_log = nullptr;
    std::uint32_t decrypt_worker = 0;
    std::unordered_map<std::uint64_t, std::pair<std::string, std::string>> va_to_export;
    // Diagnostic hook-event counters (not reset per probe; delta is reported in solo mode).
    std::uint64_t dbg_stubs = 0, dbg_syscalls = 0, dbg_intrs = 0, dbg_rdtsc = 0, dbg_cpuid = 0;
    std::uint64_t dbg_rdtscp = 0;
    std::uint64_t dbg_steps = 0;
};

static std::uint32_t find_aob_rva(const std::vector<std::uint8_t>& img, std::initializer_list<int> pat) {
    const std::size_t n = pat.size();
    if (n == 0 || img.size() < n) return 0;
    const int* p = pat.begin();
    const std::size_t limit = img.size() - n;
    for (std::size_t i = 0; i <= limit; ++i) {
        if (p[0] >= 0 && img[i] != static_cast<std::uint8_t>(p[0])) continue;
        bool ok = true;
        for (std::size_t j = 1; j < n; ++j) {
            if (p[j] >= 0 && img[i + j] != static_cast<std::uint8_t>(p[j])) {
                ok = false;
                break;
            }
        }
        if (ok) return static_cast<std::uint32_t>(i);
    }
    return 0;
}

static bool dispatch_dll_seh(uc_engine* uc,
                             const EmuState& st,
                             std::uint64_t fault_rip,
                             std::uint32_t ex_code,
                             std::uint64_t& out_resume_rip,
                             bool run_filter = false) {
    if (!st.dll_mapped || st.dll_mapped->size() < sizeof(IMAGE_DOS_HEADER)) return false;
    const auto& img = *st.dll_mapped;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(img.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > img.size()) return false;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(img.data() + dos->e_lfanew);
    const auto& edd = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    if (edd.VirtualAddress == 0 || edd.Size < 12 || edd.VirtualAddress + edd.Size > img.size()) return false;

    const auto* rfs = reinterpret_cast<const IMAGE_RUNTIME_FUNCTION_ENTRY*>(img.data() + edd.VirtualAddress);
    const std::size_t rf_cnt = edd.Size / sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY);
    auto find_rf = [&](std::uint32_t rva) -> const IMAGE_RUNTIME_FUNCTION_ENTRY* {
        std::size_t lo = 0, hi = rf_cnt;
        while (lo < hi) {
            const std::size_t mid = lo + (hi - lo) / 2;
            if (rfs[mid].EndAddress <= rva) lo = mid + 1;
            else if (rfs[mid].BeginAddress > rva) hi = mid;
            else return &rfs[mid];
        }
        return nullptr;
    };

    std::uint64_t cur_rsp = 0, cur_rbp = 0;
    uc_reg_read(uc, UC_X86_REG_RSP, &cur_rsp);
    uc_reg_read(uc, UC_X86_REG_RBP, &cur_rbp);
    std::uint32_t cur_rva = static_cast<std::uint32_t>(fault_rip - kDllBase);

    for (int depth = 0; depth < 16; ++depth) {
        const auto* rf = find_rf(cur_rva);
        if (!rf || rf->UnwindInfoAddress + 4 > img.size()) {
            // Leaf function: return address is at [cur_rsp]
            std::uint64_t ret_va = 0;
            if (uc_mem_read(uc, cur_rsp, &ret_va, 8) != UC_ERR_OK) return false;
            if (ret_va < kDllBase || ret_va >= kDllBase + img.size()) return false;
            cur_rsp += 8;
            cur_rva = static_cast<std::uint32_t>(ret_va - kDllBase - 1ULL);
            continue;
        }
        std::uint32_t ui_rva = rf->UnwindInfoAddress;
        std::uint32_t alloc = 0;
        std::uint32_t frame_reg = 0, frame_off = 0;
        bool check_eh = false;
        std::uint32_t scope_off = 0;
        for (int chain = 0; chain < 8; ++chain) {
            if (ui_rva + 4 > img.size()) return false;
            const std::uint8_t* ui = img.data() + ui_rva;
            const std::uint8_t flags = ui[0] >> 3;
            const std::uint8_t ncodes = ui[2];
            if (chain == 0) {
                frame_reg = ui[3] & 0xF;
                frame_off = static_cast<std::uint32_t>(ui[3] >> 4) * 16U;
            }
            const std::uint32_t codes_bytes = ((static_cast<std::uint32_t>(ncodes) + 1U) & ~1U) * 2U;
            if (ui_rva + 4U + codes_bytes > img.size()) return false;
            const std::uint16_t* codes = reinterpret_cast<const std::uint16_t*>(ui + 4);
            for (std::uint32_t ci = 0; ci < ncodes;) {
                const std::uint16_t c = codes[ci];
                const std::uint8_t op = static_cast<std::uint8_t>((c >> 8) & 0xF);
                const std::uint8_t info = static_cast<std::uint8_t>((c >> 12) & 0xF);
                if (op == 0) { alloc += 8; ci += 1; }
                else if (op == 1) {
                    if (info == 0 && ci + 1 < ncodes) { alloc += static_cast<std::uint32_t>(codes[ci + 1]) * 8U; ci += 2; }
                    else if (info == 1 && ci + 2 < ncodes) {
                        std::uint32_t sz = 0;
                        std::memcpy(&sz, &codes[ci + 1], 4);
                        alloc += sz;
                        ci += 3;
                    } else ci += 1;
                }
                else if (op == 2) { alloc += static_cast<std::uint32_t>(info) * 8U + 8U; ci += 1; }
                else if (op == 3) { ci += 1; }
                else if (op == 4 || op == 6 || op == 8) { ci += 2; }
                else if (op == 5 || op == 9) { ci += 3; }
                else if (op == 10) { alloc += (info ? 48U : 40U); ci += 1; }
                else ci += 1;
            }
            if ((flags & 4) != 0) {
                if (ui_rva + 4U + codes_bytes + 12U > img.size()) return false;
                const auto* chained = reinterpret_cast<const IMAGE_RUNTIME_FUNCTION_ENTRY*>(ui + 4U + codes_bytes);
                ui_rva = chained->UnwindInfoAddress;
                continue;
            }
            if (depth > 0 && (flags & 1) != 0) {
                check_eh = true;
                scope_off = ui_rva + 4U + codes_bytes;
            }
            break;
        }
        const std::uint64_t est_rsp = (frame_reg == 5 && cur_rbp >= kStackBase && cur_rbp < kStackBase + 0x100000ULL)
                                          ? (cur_rbp - frame_off + alloc)
                                          : (cur_rsp + alloc);
        if (check_eh && scope_off + 8 <= img.size()) {
            const std::uint32_t cnt = *reinterpret_cast<const std::uint32_t*>(img.data() + scope_off + 4);
            if (cnt > 0 && cnt <= 64 && scope_off + 8 + cnt * 16 <= img.size()) {
                const std::uint32_t* tbl = reinterpret_cast<const std::uint32_t*>(img.data() + scope_off + 8);
                for (std::uint32_t si = 0; si < cnt; ++si) {
                    const std::uint32_t b = tbl[si * 4 + 0];
                    const std::uint32_t e = tbl[si * 4 + 1];
                    const std::uint32_t h = tbl[si * 4 + 2];
                    const std::uint32_t j = tbl[si * 4 + 3];
                    if (b <= cur_rva && cur_rva < e && h != 0 && j != 0) {
                        const std::uint64_t ex64 = ex_code;
                        const std::uint64_t target_rsp =
                            (frame_reg == 5 && cur_rbp >= kStackBase && cur_rbp < kStackBase + 0x100000ULL)
                                ? (cur_rbp - frame_off)
                                : cur_rsp;
                        const std::uint64_t est_frame = target_rsp;
                        if (run_filter && h > 1) {
                            uc_context* fctx = nullptr;
                            uc_context_alloc(uc, &fctx);
                            uc_context_save(uc, fctx);
                            const std::uint64_t ep_va = kStackBase + 0x98000ULL;
                            const std::uint64_t er_va = kStackBase + 0x98100ULL;
                            const std::uint64_t cx_va = kStackBase + 0x98200ULL;
                            std::uint8_t er[0x98]{};
                            *reinterpret_cast<std::uint32_t*>(er + 0x00) = ex_code;
                            *reinterpret_cast<std::uint64_t*>(er + 0x10) = fault_rip;
                            std::uint8_t cx[0x4D0]{};
                            *reinterpret_cast<std::uint32_t*>(cx + 0x30) = 0x10001FU;
                            *reinterpret_cast<std::uint64_t*>(cx + 0xF8) = fault_rip;
                            const std::uint64_t ep[2] = {er_va, cx_va};
                            uc_mem_write(uc, er_va, er, sizeof(er));
                            uc_mem_write(uc, cx_va, cx, sizeof(cx));
                            uc_mem_write(uc, ep_va, ep, sizeof(ep));
                            const std::uint64_t f_rsp = kStackBase + 0x98FF8ULL;
                            uc_mem_write(uc, f_rsp, &kRetStop, 8);
                            uc_reg_write(uc, UC_X86_REG_RCX, &ep_va);
                            uc_reg_write(uc, UC_X86_REG_RDX, &est_frame);
                            uc_reg_write(uc, UC_X86_REG_RSP, &f_rsp);
                            uc_emu_start(uc, kDllBase + h, kRetStop, 50000ULL, 10000);
                            std::uint64_t fres = 0;
                            uc_reg_read(uc, UC_X86_REG_RAX, &fres);
                            uc_context_restore(uc, fctx);
                            uc_context_free(fctx);
                            const std::uint64_t teb_b = kTebBase;
                            uc_reg_write(uc, UC_X86_REG_GS_BASE, &teb_b);
                            if (static_cast<std::int32_t>(fres) != 1) continue;
                        }
                        uc_reg_write(uc, UC_X86_REG_RSP, &target_rsp);
                        uc_reg_write(uc, UC_X86_REG_RBP, &cur_rbp);
                        uc_reg_write(uc, UC_X86_REG_RAX, &ex64);
                        out_resume_rip = kDllBase + j;
                        return true;
                    }
                }
            }
        }
        std::uint64_t ret_va = 0;
        if (uc_mem_read(uc, est_rsp, &ret_va, 8) != UC_ERR_OK) return false;
        if (ret_va < kDllBase || ret_va >= kDllBase + img.size()) return false;
        cur_rsp = est_rsp + 8ULL;
        cur_rva = static_cast<std::uint32_t>(ret_va - kDllBase - 1ULL);
    }
    return false;
}

static void build_fake_sys_dll(uc_engine* uc, EmuState& st, std::uint64_t base, const char* dll_name);

static std::uint64_t alloc_stub(EmuState& st, const std::string& dll, const std::string& name) {
    const std::string key = to_lower(dll) + "!" + name;
    auto it = st.sym_to_stub.find(key);
    if (it != st.sym_to_stub.end()) return it->second;
    const std::uint64_t addr = kStubBase + st.stubs.size() * 16ULL;
    st.stubs.push_back({dll, name});
    st.sym_to_stub[key] = addr;
    st.va_to_export[addr] = {dll, name};
    if (st.track_alloc_undo) st.stub_undo.push_back({key, addr});
    const std::uint8_t ret_op = 0xC3;
    uc_mem_write(st.uc, addr, &ret_op, 1);
    return addr;
}

static std::string read_cstr(uc_engine* uc, std::uint64_t addr, std::size_t max_len = 256) {
    if (addr == 0) return {};
    std::string s;
    for (std::size_t i = 0; i < max_len; ++i) {
        char c = 0;
        if (uc_mem_read(uc, addr + i, &c, 1) != UC_ERR_OK || c == '\0') break;
        s.push_back(c);
    }
    return s;
}

static std::string read_wstr_ascii(uc_engine* uc, std::uint64_t addr, std::size_t max_len = 256) {
    if (addr == 0) return {};
    std::string s;
    for (std::size_t i = 0; i < max_len; ++i) {
        std::uint16_t c = 0;
        if (uc_mem_read(uc, addr + i * 2, &c, 2) != UC_ERR_OK || c == 0) break;
        s.push_back(static_cast<char>(c & 0x7F));
    }
    return s;
}

static std::uint64_t emu_alloc(EmuState& st, std::uint64_t size, bool page_aligned) {
    if (size == 0) size = 16;
    if (page_aligned) {
        const std::uint64_t sz = (size + 0xFFFULL) & ~0xFFFULL;
        const std::uint64_t addr = st.virt_ptr;
        st.virt_ptr += sz + 0x10000ULL;
        uc_mem_map(st.uc, addr, sz, UC_PROT_ALL);
        std::vector<std::uint8_t> z(sz, 0);
        uc_mem_write(st.uc, addr, z.data(), sz);
        if (st.track_alloc_undo) {
            auto it = st.alloc_sizes.find(addr);
            if (it == st.alloc_sizes.end()) st.alloc_undo.push_back({addr, 0, false});
            else st.alloc_undo.push_back({addr, it->second, true});
        }
        st.alloc_sizes[addr] = sz;
        return addr;
    }
    const std::uint64_t aligned = (size + 15ULL) & ~15ULL;
    const std::uint64_t addr = st.heap_ptr;
    st.heap_ptr += aligned + 16ULL;
    if (st.track_alloc_undo) {
        auto it = st.alloc_sizes.find(addr);
        if (it == st.alloc_sizes.end()) st.alloc_undo.push_back({addr, 0, false});
        else st.alloc_undo.push_back({addr, it->second, true});
    }
    st.alloc_sizes[addr] = size;
    return addr;
}

static thread_local bool g_log_after_winsta = false;
static thread_local bool g_trace_blocks = false;
static thread_local std::uint64_t g_ring[64]{};
static thread_local std::size_t g_ring_pos = 0;
static thread_local std::uint64_t g_exe_ring[128]{};
static thread_local std::size_t g_exe_ring_pos = 0;
static std::uint64_t g_epseq_ring[4096]{};
static std::size_t g_epseq_pos = 0;
static long long g_epseq_total = 0;
static std::vector<std::pair<std::uint64_t, std::uint64_t>> g_ep_blk_rsp;

static void hook_exe_block_cb(uc_engine* uc, std::uint64_t addr, std::uint32_t, void*) {
    g_exe_ring[g_exe_ring_pos++ & 127] = addr;
    if (std::getenv("KESTREL_EP_BLKLOG") != nullptr && g_exe_ring_pos <= 6000) {
        std::int64_t rsp = 0;
        uc_reg_read(uc, UC_X86_REG_RSP, &rsp);
        std::cout << "[EPBLK " << std::dec << g_exe_ring_pos << "] 0x" << std::hex << addr
                  << " rsp=0x" << rsp << std::dec << "\n";
    }
}

static void hook_trace_cb(uc_engine* uc, std::uint64_t addr, std::uint32_t, void*) {
    if (g_trace_blocks && addr >= kDllBase && addr < kDllBase + 0x2000000ULL) {
        const std::uint64_t rva = addr - kDllBase;
        g_ring[g_ring_pos++ & 63] = rva;
        if (rva == 0x85a845ULL) {
            std::cout << "[TRACE at 0x85a845] last blocks:";
            for (std::size_t i = 0; i < 32; ++i) {
                std::cout << " 0x" << std::hex << g_ring[(g_ring_pos - 32 + i) & 63];
            }
            std::cout << std::dec << "\n";
        }
        if (rva == 0x2a7a00ULL) {
            std::uint64_t r10 = 0, r15 = 0, rbp_s = 0, rsp = 0;
            uc_reg_read(uc, UC_X86_REG_R10, &r10);
            uc_reg_read(uc, UC_X86_REG_R15, &r15);
            uc_reg_read(uc, UC_X86_REG_RSP, &rsp);
            uc_mem_read(uc, rsp + 0x88, &rbp_s, 8);
            std::uint64_t buf = 0;
            std::uint16_t len = 0;
            uc_mem_read(uc, rbp_s + 0x58, &len, 2);
            uc_mem_read(uc, rbp_s + 0x60, &buf, 8);
            std::cout << "[0x2a79fa] mod='" << read_wstr_ascii(uc, buf, len / 2)
                      << "' r10=0x" << std::hex << r10 << " r15=0x" << r15 << std::dec << "\n";
        }
        if (rva == 0xac4babULL) {
            std::uint64_t r11 = 0, rax = 0, r14 = 0, rbx = 0;
            uc_reg_read(uc, UC_X86_REG_R11, &r11);
            uc_reg_read(uc, UC_X86_REG_RAX, &rax);
            uc_reg_read(uc, UC_X86_REG_R14, &r14);
            uc_reg_read(uc, UC_X86_REG_RBX, &rbx);
            std::string nm = read_cstr(uc, r11 - 64, 64);
            std::cout << "[0xac4bab] near r11='" << nm << "' rbx=" << rbx << " rax=" << rax << " r14=0x" << std::hex << r14 << std::dec << "\n";
        }
    }
}

static void hook_mask_watch_cb(uc_engine* uc, std::uint64_t addr, std::uint32_t, void*) {
    static std::uint32_t prev = 0;
    std::uint64_t rbp = 0;
    uc_reg_read(uc, UC_X86_REG_RBP, &rbp);
    if (rbp >= kStackBase && rbp < kStackBase + 0x100000ULL) {
        std::uint32_t cur = 0;
        if (uc_mem_read(uc, rbp + 0x2070, &cur, 4) == UC_ERR_OK && cur != prev) {
            std::cout << "[MASK CHANGE] rva=0x" << std::hex << (addr - kDllBase)
                      << " 0x" << prev << " -> 0x" << cur << " | blocks:";
            for (std::size_t i = 0; i < 16; ++i) {
                std::cout << " 0x" << g_ring[(g_ring_pos - 16 + i) & 63];
            }
            std::cout << std::dec << "\n";
            prev = cur;
        }
    }
}

static void hook_stub_cb(uc_engine* uc, std::uint64_t addr, std::uint32_t, void* ud) {
    auto* st = reinterpret_cast<EmuState*>(ud);
    std::size_t idx = 0;
    bool from_sys_dll = false;
    bool from_ntdll_stub = false;
    if (addr >= kStubBase && addr < kStubBase + 0x200000ULL) {
        idx = static_cast<std::size_t>((addr - kStubBase) / 16ULL);
    } else {
        auto vit = st->va_to_stub.find(addr);
        if (vit == st->va_to_stub.end()) {
            if (st->probe_mode && addr >= kNtdllBase && addr < kNtdllBase + st->ntdll_image_size) {
                // Junk probe candidate fell into real ntdll exception dispatch (KiUserExceptionDispatcher
                // internal path); abandon the probe so the caller skips the candidate.
                st->resume_rip = 0;
                uc_emu_stop(uc);
                return;
            }
            static thread_local int ntint_n = 0;
            if (st->lazy_iat_mode && ntint_n < 400 && addr >= kNtdllBase && addr < kNtdllBase + st->ntdll_image_size) {
                ++ntint_n;
                std::uint64_t sp = 0, ret = 0, rip = 0, rcx = 0, rdx = 0, r8 = 0, r9 = 0;
                uc_reg_read(uc, UC_X86_REG_RSP, &sp);
                uc_reg_read(uc, UC_X86_REG_RCX, &rcx);
                uc_reg_read(uc, UC_X86_REG_RDX, &rdx);
                uc_reg_read(uc, UC_X86_REG_R8, &r8);
                uc_reg_read(uc, UC_X86_REG_R9, &r9);
                uc_reg_read(uc, UC_X86_REG_RIP, &rip);
                uc_mem_read(uc, sp, &ret, 8);
                std::uint64_t own = 0;
                uc_mem_read(uc, addr, &own, 8);
                std::cout << "[NTINT] ntdll+0x" << std::hex << (addr - kNtdllBase)
                          << " rip=0x" << rip << " bytes=0x" << own
                          << " rcx=0x" << rcx << " rdx=0x" << rdx << " r8=0x" << r8 << " r9=0x" << r9
                          << " rsp=0x" << sp << " [rsp]=0x" << ret;
                if (ret >= kDllBase && ret < kDllBase + 0x2000000ULL) std::cout << "(dll+0x" << (ret - kDllBase) << ")";
                else if (ret >= kNtdllBase && ret < kNtdllBase + 0x300000ULL) std::cout << "(ntdll+0x" << (ret - kNtdllBase) << ")";
                else if (ret >= kExeBase && ret < kExeBase + 0xB0000000ULL) std::cout << "(exe+0x" << (ret - kExeBase) << ")";
                std::cout << std::dec << "\n";
            }
            return;
        }
        idx = vit->second;
        from_sys_dll = true;
        from_ntdll_stub = (addr >= kNtdllBase && addr < kNtdllBase + st->ntdll_image_size);
    }
    if (idx >= st->stubs.size()) return;
    if (from_sys_dll && !from_ntdll_stub) {
        std::uint64_t ret_ip = addr + 5; // points to C3 (ret)
        uc_reg_write(uc, UC_X86_REG_RIP, &ret_ip);
    }
    const std::string fn = st->stubs[idx].name;
    ++st->stub_calls;
    ++st->dbg_stubs;

    std::uint64_t rcx = 0, rdx = 0, r8 = 0, r9 = 0, rsp = 0;
    uc_reg_read(uc, UC_X86_REG_RCX, &rcx);
    uc_reg_read(uc, UC_X86_REG_RDX, &rdx);
    uc_reg_read(uc, UC_X86_REG_R8, &r8);
    uc_reg_read(uc, UC_X86_REG_R9, &r9);
    uc_reg_read(uc, UC_X86_REG_RSP, &rsp);
    if (g_ev_trace) {
        tl_ev_stub_n = g_ev_stub_seq.fetch_add(1) + 1;
        std::cout << "[EVSTUB " << std::dec << tl_ev_stub_n << "] " << st->stubs[idx].dll << "!" << fn
                  << " " << ev_regs(uc) << "\n";
    }
    if (g_log_after_winsta && fn != "HeapAlloc" && fn != "HeapFree" && fn != "RtlAllocateHeap" && fn != "RtlFreeHeap") {
        // quiet for speed; unhandled stubs still log below
    }

    auto arg5 = [&]() -> std::uint64_t {
        std::uint64_t v = 0;
        uc_mem_read(uc, rsp + 0x28, &v, 8);
        return v;
    };

    std::uint64_t ret = 0;
    if (fn == "GetCurrentProcess") {
        ret = ~0ULL;
    } else if (fn == "GetCurrentProcessId") {
        ret = 1234;
    } else if (fn == "GetCurrentThreadId") {
        ret = 5678;
    } else if (fn == "GetProcessHeap") {
        ret = kHeapBase;
    } else if (fn == "HeapAlloc" || fn == "RtlAllocateHeap") {
        ret = emu_alloc(*st, r8, false);
    } else if (fn == "HeapReAlloc") {
        const std::uint64_t n = emu_alloc(*st, r9, false);
        auto it = st->alloc_sizes.find(rdx);
        if (it != st->alloc_sizes.end() && it->second > 0) {
            const std::size_t cp = std::min<std::size_t>(it->second, r9);
            std::vector<std::uint8_t> tmp(cp);
            uc_mem_read(uc, rdx, tmp.data(), cp);
            uc_mem_write(uc, n, tmp.data(), cp);
        }
        ret = n;
    } else if (fn == "HeapFree" || fn == "RtlFreeHeap") {
        ret = 1;
    } else if (fn == "HeapSize") {
        auto it = st->alloc_sizes.find(r8);
        ret = (it != st->alloc_sizes.end()) ? it->second : 0;
    } else if (fn == "VirtualAlloc") {
        ret = emu_alloc(*st, rdx, true);
    } else if (fn == "VirtualAllocEx") {
        ret = emu_alloc(*st, r8, true);
    } else if (fn == "VirtualProtect" || fn == "VirtualProtectEx") {
        std::uint64_t old_p = 0x20;
        std::uint64_t out_ptr = (fn == "VirtualProtect") ? r9 : arg5();
        if (out_ptr != 0) uc_mem_write(uc, out_ptr, &old_p, 4);
        ret = 1;
    } else if (fn == "VirtualFree" || fn == "FreeLibrary" || fn == "CloseHandle" || fn == "FindClose" ||
               fn == "FlushFileBuffers" || fn == "FreeEnvironmentStringsW" || fn == "SetStdHandle" ||
               fn == "InitializeCriticalSectionEx" || fn == "DeleteCriticalSection" ||
               fn == "EnterCriticalSection" || fn == "LeaveCriticalSection" ||
               fn == "AcquireSRWLockExclusive" || fn == "ReleaseSRWLockExclusive" ||
               fn == "InitializeSListHead" || fn == "WakeConditionVariable" || fn == "WakeAllConditionVariable") {
        ret = 1;
    } else if (fn == "TryAcquireSRWLockExclusive") {
        ret = 1;
    } else if (fn == "FlsAlloc") {
        ret = st->next_fls++;
    } else if (fn == "FlsFree") {
        ret = 1;
    } else if (fn == "FlsGetValue" || fn == "FlsGetValue2") {
        auto it = st->fls_slots.find(static_cast<std::uint32_t>(rcx));
        ret = (it != st->fls_slots.end()) ? it->second : 0;
    } else if (fn == "AreFileApisANSI") {
        ret = 1;
    } else if (fn == "FlsSetValue") {
        st->fls_slots[static_cast<std::uint32_t>(rcx)] = rdx;
        ret = 1;
    } else if (fn == "GetLastError") {
        ret = st->last_error;
    } else if (fn == "SetLastError") {
        st->last_error = rcx;
        ret = 0;
    } else if (fn == "EncodePointer" || fn == "DecodePointer") {
        ret = rcx;
    } else if (fn == "IsDebuggerPresent") {
        ret = 0;
    } else if (fn == "IsProcessorFeaturePresent") {
        ret = (rcx == 10 || rcx == 23) ? 1 : 0;
    } else if (fn == "QueryPerformanceCounter") {
        st->qpc += 1000;
        if (rcx != 0) uc_mem_write(uc, rcx, &st->qpc, 8);
        ret = 1;
    } else if (fn == "QueryPerformanceFrequency") {
        std::uint64_t freq = 10000000;
        if (rcx != 0) uc_mem_write(uc, rcx, &freq, 8);
        ret = 1;
    } else if (fn == "GetSystemTimeAsFileTime") {
        std::uint64_t ft = 0x01DB000000000000ULL;
        if (rcx != 0) uc_mem_write(uc, rcx, &ft, 8);
        ret = 0;
    } else if (fn == "GetModuleHandleW" || fn == "LoadLibraryExW" || fn == "LoadLibraryW" ||
               fn == "GetModuleHandleA" || fn == "LoadLibraryExA" || fn == "LoadLibraryA") {
        const bool is_a = (fn.back() == 'A');
        const std::string raw_m = is_a ? read_cstr(uc, rcx) : read_wstr_ascii(uc, rcx);
        std::string m = to_lower(raw_m);
        if (!raw_m.empty()) {
            st->dll_casing[m] = raw_m;
            if (std::getenv("KESTREL_DIAG_CASING") != nullptr) {
                std::cout << "[RAWLIB] " << fn << " '" << raw_m << "'\n";
            }
        }
        if (m.empty()) ret = kExeBase;
        else if (m.find("ntdll") != std::string::npos) ret = kNtdllBase;
        else if (m.find("kernel32") != std::string::npos) ret = kK32Base;
        else if (m.rfind("api-ms-win-", 0) == 0 || m.rfind("ext-ms-", 0) == 0) {
            std::string host_dll = "kernelbase.dll";
            if (HMODULE hm = LoadLibraryExA(m.c_str(), nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32)) {
                char path_buf[MAX_PATH]{};
                if (GetModuleFileNameA(hm, path_buf, MAX_PATH) > 0) {
                    host_dll = to_lower(fs::path(path_buf).filename().string());
                }
            }
            for (const auto& kv : st->mod_bases) {
                if (to_lower(kv.second) == host_dll) { ret = kv.first; break; }
            }
            if (ret == 0) {
                std::uint64_t nb = st->next_sys_base;
                st->next_sys_base += 0x100000ULL;
                build_fake_sys_dll(uc, *st, nb, host_dll.c_str());
                ret = nb;
            }
        } else if (m.find("kernelbase") != std::string::npos) ret = kKbaseBase;
        else if (m.find("user32") != std::string::npos) ret = kUser32Base;
        else if (m.find("robloxplayerbeta.dll") != std::string::npos) ret = kDllBase;
        else {
            for (const auto& kv : st->mod_bases) {
                if (to_lower(kv.second) == m) {
                    ret = kv.first;
                    break;
                }
            }
            if (ret == 0 && (fn.rfind("LoadLibrary", 0) == 0)) {
                char sys_dir[MAX_PATH]{};
                GetSystemDirectoryA(sys_dir, MAX_PATH);
                std::string fname = m;
                if (fname.find('.') == std::string::npos) fname += ".dll";
                if (fs::exists(fs::path(sys_dir) / fname) ||
                    (!st->raw_dir.empty() && fs::exists(fs::path(st->raw_dir) / fname)) ||
                    m == "webview2loader.dll" || fname == "webview2loader.dll") {
                    std::uint64_t nb = st->next_sys_base;
                    st->next_sys_base += 0x100000ULL;
                    build_fake_sys_dll(uc, *st, nb, fname.c_str());
                    ret = nb;
                    if (m == "winsta.dll") g_log_after_winsta = true;
                } else {
                    st->last_error = 126; // ERROR_MOD_NOT_FOUND
                    ret = 0;
                }
            }
        }
        std::cout << "[" << fn << "] '" << m << "' -> 0x" << std::hex << ret << std::dec << "\n";
    } else if (fn == "GetModuleHandleExW") {
        std::uint64_t mod = kDllBase;
        if ((rcx & 4ULL) == 0) {
            std::string m = to_lower(read_wstr_ascii(uc, rdx));
            if (m.empty()) mod = kExeBase;
            else if (m.find("ntdll") != std::string::npos) mod = kNtdllBase;
            else if (m.find("kernel32") != std::string::npos) mod = kK32Base;
            else if (m.find("kernelbase") != std::string::npos) mod = kKbaseBase;
            else if (m.find("user32") != std::string::npos) mod = kUser32Base;
        }
        if (r8 != 0) uc_mem_write(uc, r8, &mod, 8);
        ret = 1;
    } else if (fn == "GetProcAddress") {
        std::string sym = (rdx > 0xFFFFULL) ? read_cstr(uc, rdx) : ("ord_" + std::to_string(rdx));
        auto mit = st->mod_bases.find(rcx);
        std::string dll = (mit != st->mod_bases.end()) ? mit->second : "unknown.dll";
        if (dll == "ntdll.dll" && sym == "KiUserExceptionDispatcher") {
            ret = st->ntdll_kued_va;
        } else {
            ret = alloc_stub(*st, dll, sym);
        }
        std::cout << "[GPA] " << dll << "!" << sym << " -> 0x" << std::hex << ret << std::dec << "\n";
    } else if (fn == "LdrGetProcedureAddress") {
        std::string sym;
        if (rdx != 0) {
            std::uint16_t slen = 0;
            std::uint64_t sbuf = 0;
            uc_mem_read(uc, rdx, &slen, 2);
            uc_mem_read(uc, rdx + 8, &sbuf, 8);
            if (sbuf != 0 && slen > 0) {
                sym.resize(std::min<std::size_t>(slen, 256));
                uc_mem_read(uc, sbuf, sym.data(), sym.size());
            }
        } else {
            sym = "ord_" + std::to_string(r8 & 0xFFFFU);
        }
        auto mit = st->mod_bases.find(rcx);
        std::string dll = (mit != st->mod_bases.end()) ? mit->second : "unknown.dll";
        std::uint64_t fn_va = 0;
        if (rcx == kNtdllBase) {
            IMAGE_DOS_HEADER dos{};
            uc_mem_read(uc, rcx, &dos, sizeof(dos));
            IMAGE_NT_HEADERS64 nt{};
            uc_mem_read(uc, rcx + dos.e_lfanew, &nt, sizeof(nt));
            const auto& edd = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
            if (edd.VirtualAddress != 0) {
                IMAGE_EXPORT_DIRECTORY exp{};
                uc_mem_read(uc, rcx + edd.VirtualAddress, &exp, sizeof(exp));
                if (rdx == 0) {
                    const std::uint32_t idx_ord = static_cast<std::uint32_t>(r8 & 0xFFFFU) - exp.Base;
                    if (idx_ord < exp.NumberOfFunctions) {
                        std::uint32_t frva = 0;
                        uc_mem_read(uc, rcx + exp.AddressOfFunctions + idx_ord * 4ULL, &frva, 4);
                        if (frva != 0) fn_va = rcx + frva;
                    }
                    sym = "ord_" + std::to_string(r8 & 0xFFFFU);
                } else {
                    for (DWORD i = 0; i < exp.NumberOfNames; ++i) {
                        std::uint32_t nrva = 0;
                        uc_mem_read(uc, rcx + exp.AddressOfNames + i * 4ULL, &nrva, 4);
                        if (read_cstr(uc, rcx + nrva) == sym) {
                            std::uint16_t ord = 0;
                            std::uint32_t frva = 0;
                            uc_mem_read(uc, rcx + exp.AddressOfNameOrdinals + i * 2ULL, &ord, 2);
                            uc_mem_read(uc, rcx + exp.AddressOfFunctions + ord * 4ULL, &frva, 4);
                            if (frva != 0) fn_va = rcx + frva;
                            break;
                        }
                    }
                }
            }
        }
        if (fn_va == 0 && !sym.empty()) fn_va = alloc_stub(*st, dll, sym);
        if (r9 != 0) uc_mem_write(uc, r9, &fn_va, 8);
        std::cout << "[LdrGPA] " << dll << "!" << sym << " -> 0x" << std::hex << fn_va << std::dec << "\n";
        ret = (fn_va != 0) ? 0ULL : 0xC0000139ULL;
    } else if (fn == "GetModuleFileNameW") {
        const wchar_t path[] = L"C:\\Roblox\\RobloxPlayerBeta.exe";
        if (rdx != 0 && r8 > 0) {
            const std::size_t n = std::min<std::size_t>(std::size(path), r8);
            uc_mem_write(uc, rdx, path, n * 2);
            ret = n - 1;
        }
    } else if (fn == "GetCommandLineA") {
        if (!st->cmd_a) {
            st->cmd_a = emu_alloc(*st, 64, false);
            const char s[] = "RobloxPlayerBeta.exe --app";
            uc_mem_write(uc, st->cmd_a, s, sizeof(s));
        }
        ret = st->cmd_a;
    } else if (fn == "GetCommandLineW") {
        if (!st->cmd_w) {
            st->cmd_w = emu_alloc(*st, 128, false);
            const wchar_t s[] = L"RobloxPlayerBeta.exe --app";
            uc_mem_write(uc, st->cmd_w, s, sizeof(s));
        }
        ret = st->cmd_w;
    } else if (fn == "GetEnvironmentStringsW") {
        if (!st->env_w) {
            const wchar_t env_data[] = L"PATH=C:\\Windows\\System32\0SYSTEMROOT=C:\\Windows\0";
            st->env_w = emu_alloc(*st, sizeof(env_data), false);
            uc_mem_write(uc, st->env_w, env_data, sizeof(env_data));
        }
        ret = st->env_w;
    } else if (fn == "GetStartupInfoW") {
        if (rcx != 0) {
            std::uint32_t cb = 104;
            uc_mem_write(uc, rcx, &cb, 4);
        }
        ret = 0;
    } else if (fn == "GetStdHandle") {
        ret = 0x100;
    } else if (fn == "GetFileType") {
        ret = 2; // FILE_TYPE_CHAR
    } else if (fn == "GetACP" || fn == "GetOEMCP" || fn == "GetConsoleOutputCP") {
        ret = 65001;
    } else if (fn == "IsValidCodePage") {
        ret = 1;
    } else if (fn == "GetCPInfo") {
        if (rdx != 0) {
            std::uint32_t max_ch = 4;
            uc_mem_write(uc, rdx, &max_ch, 4);
        }
        ret = 1;
    } else if (fn == "MultiByteToWideChar") {
        // rcx=cp, rdx=flags, r8=src, r9=srclen, arg5=dst, arg6=dstlen
        std::uint64_t dst = arg5(), dstlen = 0;
        uc_mem_read(uc, rsp + 0x30, &dstlen, 8);
        std::string s = read_cstr(uc, r8, (static_cast<std::int64_t>(r9) < 0) ? 512 : static_cast<std::size_t>(r9));
        if (static_cast<std::int64_t>(r9) < 0) s.push_back('\0');
        if (dst == 0 || dstlen == 0) {
            ret = s.size();
        } else {
            const std::size_t n = std::min<std::size_t>(s.size(), dstlen);
            std::vector<std::uint16_t> ws(n);
            for (std::size_t i = 0; i < n; ++i) ws[i] = static_cast<std::uint8_t>(s[i]);
            uc_mem_write(uc, dst, ws.data(), n * 2);
            ret = n;
        }
    } else if (fn == "WideCharToMultiByte") {
        std::uint64_t dst = arg5(), dstlen = 0;
        uc_mem_read(uc, rsp + 0x30, &dstlen, 8);
        std::string s = read_wstr_ascii(uc, r8, (static_cast<std::int64_t>(r9) < 0) ? 512 : static_cast<std::size_t>(r9));
        if (static_cast<std::int64_t>(r9) < 0) s.push_back('\0');
        if (dst == 0 || dstlen == 0) {
            ret = s.size();
        } else {
            const std::size_t n = std::min<std::size_t>(s.size(), dstlen);
            uc_mem_write(uc, dst, s.data(), n);
            ret = n;
        }
    } else if (fn == "CreateFileW" || fn == "FindFirstFileExW") {
        ret = ~0ULL;
        st->last_error = ERROR_FILE_NOT_FOUND;
    } else if (fn == "RtlPcToFileHeader") {
        std::uint64_t base = 0;
        if (rcx >= kDllBase && rcx < kDllBase + 0x2000000ULL) base = kDllBase;
        else if (rcx >= kExeBase && rcx < kExeBase + 0xB000000ULL) base = kExeBase;
        if (rdx != 0) uc_mem_write(uc, rdx, &base, 8);
        ret = base;
    } else if (fn == "memset") {
        // rcx=dst, rdx=val, r8=size
        if (rcx != 0 && r8 > 0 && r8 <= 0x4000000ULL) {
            std::vector<std::uint8_t> buf(static_cast<std::size_t>(r8), static_cast<std::uint8_t>(rdx & 0xFF));
            uc_mem_write(uc, rcx, buf.data(), buf.size());
        }
        ret = rcx;
    } else if (fn == "memcpy" || fn == "memmove") {
        // rcx=dst, rdx=src, r8=size
        if (rcx != 0 && rdx != 0 && r8 > 0 && r8 <= 0x4000000ULL) {
            std::vector<std::uint8_t> buf(static_cast<std::size_t>(r8));
            uc_mem_read(uc, rdx, buf.data(), buf.size());
            uc_mem_write(uc, rcx, buf.data(), buf.size());
        }
        ret = rcx;
    } else if (fn == "NtAllocateVirtualMemory") {
        // rcx=proc, rdx=*base, r8=zero, r9=*size
        std::uint64_t req_sz = 0;
        if (r9 != 0) uc_mem_read(uc, r9, &req_sz, 8);
        std::uint64_t base = emu_alloc(*st, req_sz ? req_sz : 0x1000, true);
        if (rdx != 0) uc_mem_write(uc, rdx, &base, 8);
        if (r9 != 0) {
            std::uint64_t aligned = (req_sz + 0xFFFULL) & ~0xFFFULL;
            uc_mem_write(uc, r9, &aligned, 8);
        }
        ret = 0; // STATUS_SUCCESS
    } else if (fn == "NtProtectVirtualMemory") {
        std::uint64_t old_p = 0x20;
        std::uint64_t out_ptr = arg5();
        if (out_ptr != 0) uc_mem_write(uc, out_ptr, &old_p, 4);
        ret = 0;
    } else if (fn == "NtFreeVirtualMemory") {
        ret = 0;
    } else if (fn == "NtQuerySystemInformation" || fn == "NtQueryVirtualMemory" || fn == "NtQueryInformationProcess") {
        ret = 0xC0000002ULL; // STATUS_NOT_IMPLEMENTED (safe fallback for queries unless needed)
    } else if (fn == "ExitProcess" || fn == "TerminateProcess" || fn == "NtTerminateProcess" || fn == "RaiseException") {
        std::cout << "[!] Stub " << fn << " called (code=0x" << std::hex << rcx << std::dec << "), stopping.\n";
        uc_emu_stop(uc);
        return;
    } else if (fn == "RtlCaptureContext") {
        std::cout << "[TRACE before RtlCaptureContext] last RVAs:";
        for (std::size_t i = 0; i < 32; ++i) {
            std::cout << " 0x" << std::hex << g_ring[(g_ring_pos - 32 + i) & 63];
        }
        std::cout << std::dec << "\n";
        ret = 0;
    } else if (fn == "RtlLookupFunctionEntry") {
        // rcx=ControlPc, rdx=*ImageBase, r8=HistoryTable
        std::uint64_t mod_base = 0;
        for (const auto& kv : st->mod_bases) {
            if (rcx >= kv.first && rcx < kv.first + 0x2000000ULL) {
                mod_base = kv.first;
                break;
            }
        }
        if (mod_base == 0 && rcx >= kDllBase && rcx < kDllBase + 0x2000000ULL) mod_base = kDllBase;
        if (mod_base == 0 && rcx >= kExeBase && rcx < kExeBase + 0xB000000ULL) mod_base = kExeBase;
        if (rdx != 0) uc_mem_write(uc, rdx, &mod_base, 8);
        if (mod_base != 0) {
            // Return a valid dummy RUNTIME_FUNCTION inside mod_base (.rdata / scratch)
            static thread_local std::unordered_map<std::uint64_t, std::uint64_t> rf_cache;
            std::uint64_t& rf_va = rf_cache[mod_base];
            if (rf_va == 0) {
                rf_va = emu_alloc(*st, 32, false);
                std::uint32_t rf[3] = {0x20000, 0x3F000, 0};
                std::uint32_t rva = static_cast<std::uint32_t>(rcx - mod_base);
                rf[0] = (rva > 0x100) ? (rva - 0x10) : rva;
                rf[1] = rva + 0x40;
                rf[2] = 0; // UnwindData RVA (or 0)
                uc_mem_write(uc, rf_va, rf, sizeof(rf));
            }
            ret = rf_va;
        } else {
            ret = 0;
        }
        auto vit = st->va_to_stub.find(rcx);
        std::string sym_nm = (vit != st->va_to_stub.end() && vit->second < st->stubs.size())
                                 ? (st->stubs[vit->second].dll + "!" + st->stubs[vit->second].name)
                                 : "?";
        if (!st->probe_mode) {
            std::cout << "[RtlLookupFunctionEntry] pc=0x" << std::hex << rcx << " (" << sym_nm << ") -> base=0x" << mod_base
                      << " rf=0x" << ret << std::dec << "\n";
        }
    } else if (fn == "RtlGetExtendedContextLength") {
        std::uint32_t sz = 0x1000;
        if (rdx != 0) uc_mem_write(uc, rdx, &sz, 4);
        ret = 0;
    } else if (fn == "EnumDisplayDevicesW") {
        // rcx=lpDevice, rdx=iDevNum, r8=lpDisplayDevice, r9=dwFlags
        if (rdx == 0 && r8 != 0) {
            DISPLAY_DEVICEW dd{};
            std::uint32_t cb = 0;
            uc_mem_read(uc, r8, &cb, 4);
            dd.cb = cb ? cb : sizeof(DISPLAY_DEVICEW);
            wcscpy_s(dd.DeviceName, L"\\\\.\\DISPLAY1");
            wcscpy_s(dd.DeviceString, L"NVIDIA GeForce RTX 3060");
            dd.StateFlags = 0x5; // DISPLAY_DEVICE_ATTACHED_TO_DESKTOP | DISPLAY_DEVICE_PRIMARY_DEVICE
            wcscpy_s(dd.DeviceID, L"PCI\\VEN_10DE&DEV_2504&SUBSYS_00000000&REV_A1");
            const std::size_t wlen = std::min<std::size_t>(dd.cb, sizeof(DISPLAY_DEVICEW));
            uc_mem_write(uc, r8, &dd, wlen);
            ret = 1;
        } else {
            ret = 0;
        }
    } else if (fn == "LdrAddRefDll") {
        ret = 0;
    } else if (fn == "LdrResSearchResource") {
        // rcx=DllHandle, rdx=ResourcePath, r8=PathLen, r9=Flags, [rsp+0x28]=*Resource, [rsp+0x30]=*Size
        if (st->ntdll_ver_va == 0) {
            HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
            HRSRC hr = FindResourceW(hNtdll, MAKEINTRESOURCEW(1), MAKEINTRESOURCEW(16));
            if (hr) {
                HGLOBAL hg = LoadResource(hNtdll, hr);
                st->ntdll_ver_sz = SizeofResource(hNtdll, hr);
                void* ptr = LockResource(hg);
                if (ptr && st->ntdll_ver_sz > 0) {
                    st->ntdll_ver_va = emu_alloc(*st, st->ntdll_ver_sz, false);
                    uc_mem_write(uc, st->ntdll_ver_va, ptr, st->ntdll_ver_sz);
                }
            }
        }
        if (st->ntdll_ver_va != 0) {
            std::uint64_t out_res = arg5();
            if (out_res != 0) uc_mem_write(uc, out_res, &st->ntdll_ver_va, 8);
            std::uint64_t out_sz = 0;
            if (uc_mem_read(uc, rsp + 0x30, &out_sz, 8) == UC_ERR_OK && out_sz >= 0x10000) {
                std::uint64_t sz64 = st->ntdll_ver_sz;
                std::uint64_t tmp = 0;
                if (uc_mem_read(uc, out_sz, &tmp, 8) == UC_ERR_OK) {
                    uc_mem_write(uc, out_sz, &sz64, 8);
                }
            }
            ret = 0;
        } else {
            ret = 0xC000008AULL;
        }
    } else if (fn == "GetTempPathW") {
        const wchar_t tmp[] = L"C:\\Temp\\";
        if (rdx != 0 && rcx >= std::size(tmp)) {
            uc_mem_write(uc, rdx, tmp, sizeof(tmp));
        }
        ret = std::size(tmp) - 1;
    } else if (fn == "GetTempFileNameW") {
        const wchar_t tf[] = L"C:\\Temp\\rbx1234.tmp";
        if (r9 != 0) uc_mem_write(uc, r9, tf, sizeof(tf));
        ret = (r8 != 0) ? (r8 & 0xFFFFU) : 0x1234U;
    } else if (fn == "FormatMessageW") {
        ret = 0;
    } else if (fn == "RtlAddVectoredExceptionHandler") {
        st->veh_handler = rdx;
        ret = 0x123400ULL;
    } else if (fn == "RtlAddFunctionTable" || fn == "RtlDeleteFunctionTable") {
        ret = 1;
    } else if (fn == "LdrRegisterDllNotification") {
        if (r9 != 0) {
            std::uint64_t ck = 0x567800ULL;
            uc_mem_write(uc, r9, &ck, 8);
        }
        ret = 0;
    } else if (fn == "RtlDecompressBuffer") {
        using RtlDecompFn = NTSTATUS(NTAPI*)(USHORT, PUCHAR, ULONG, PUCHAR, ULONG, PULONG);
        static auto real_decomp = reinterpret_cast<RtlDecompFn>(
            GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlDecompressBuffer"));
        const std::uint32_t out_sz = static_cast<std::uint32_t>(r8);
        const std::uint32_t in_sz = static_cast<std::uint32_t>(arg5());
        std::uint64_t final_ptr = 0;
        uc_mem_read(uc, rsp + 0x30, &final_ptr, 8);
        if (real_decomp && rdx != 0 && r9 != 0 && out_sz <= 0x4000000U && in_sz <= 0x4000000U) {
            std::vector<std::uint8_t> in_buf(in_sz);
            std::vector<std::uint8_t> out_buf(out_sz);
            uc_mem_read(uc, r9, in_buf.data(), in_sz);
            ULONG final_sz = 0;
            const NTSTATUS st_d = real_decomp(static_cast<USHORT>(rcx & 0xFFFFU), out_buf.data(), out_sz,
                                              in_buf.data(), in_sz, &final_sz);
            if (st_d >= 0 && final_sz <= out_sz) {
                uc_mem_write(uc, rdx, out_buf.data(), final_sz);
                if (final_ptr != 0) uc_mem_write(uc, final_ptr, &final_sz, 4);
            }
            ret = static_cast<std::uint32_t>(st_d);
        } else {
            ret = 0xC000000DULL;
        }
    } else if (fn == "RtlMultiByteToUnicodeSize") {
        const std::uint32_t ubytes = static_cast<std::uint32_t>(r8) * 2U;
        if (rcx != 0) uc_mem_write(uc, rcx, &ubytes, 4);
        ret = 0;
    } else if (fn == "RtlMultiByteToUnicodeN") {
        const std::uint32_t max_u = static_cast<std::uint32_t>(rdx);
        const std::uint32_t mb_len = static_cast<std::uint32_t>(arg5());
        std::uint32_t nchars = std::min<std::uint32_t>(mb_len, max_u / 2U);
        if (rcx != 0 && r9 != 0 && nchars > 0 && nchars <= 0x100000U) {
            std::string mb(nchars, '\0');
            uc_mem_read(uc, r9, mb.data(), nchars);
            std::vector<wchar_t> wbuf(nchars);
            for (std::uint32_t i = 0; i < nchars; ++i) wbuf[i] = static_cast<unsigned char>(mb[i]);
            uc_mem_write(uc, rcx, wbuf.data(), nchars * 2U);
        }
        std::uint32_t wrote = nchars * 2U;
        if (r8 != 0) uc_mem_write(uc, r8, &wrote, 4);
        ret = 0;
    } else if (!st->probe_mode && fn != "GetCurrentProcess" && fn != "GetCurrentProcessId" && fn != "GetCurrentThreadId" &&
               fn != "GetProcessHeap" && fn != "HeapAlloc" && fn != "RtlAllocateHeap" && fn != "HeapReAlloc" &&
               fn != "HeapFree" && fn != "RtlFreeHeap" && fn != "HeapSize" && fn != "VirtualAlloc" &&
               fn != "VirtualAllocEx" && fn != "VirtualProtect" && fn != "VirtualProtectEx" &&
               fn != "VirtualFree" && fn != "FreeLibrary" && fn != "CloseHandle" && fn != "FindClose" &&
               fn != "FlushFileBuffers" && fn != "FreeEnvironmentStringsW" && fn != "SetStdHandle" &&
               fn != "InitializeCriticalSectionEx" && fn != "DeleteCriticalSection" &&
               fn != "EnterCriticalSection" && fn != "LeaveCriticalSection" &&
               fn != "AcquireSRWLockExclusive" && fn != "ReleaseSRWLockExclusive" &&
               fn != "InitializeSListHead" && fn != "WakeConditionVariable" && fn != "WakeAllConditionVariable" &&
               fn != "TryAcquireSRWLockExclusive" && fn != "FlsAlloc" && fn != "FlsFree" &&
               fn != "FlsGetValue" && fn != "FlsGetValue2" && fn != "AreFileApisANSI" && fn != "FlsSetValue" &&
               fn != "GetLastError" && fn != "SetLastError" && fn != "EncodePointer" && fn != "DecodePointer" &&
               fn != "IsDebuggerPresent" && fn != "IsProcessorFeaturePresent" &&
               fn != "QueryPerformanceCounter" && fn != "QueryPerformanceFrequency" &&
               fn != "GetSystemTimeAsFileTime" && fn != "GetModuleHandleW" && fn != "LoadLibraryExW" &&
               fn != "LoadLibraryW" && fn != "GetModuleHandleA" && fn != "LoadLibraryExA" && fn != "LoadLibraryA" &&
               fn != "GetModuleHandleExW" && fn != "GetProcAddress" && fn != "GetModuleFileNameW" &&
               fn != "GetCommandLineA" && fn != "GetCommandLineW" && fn != "GetEnvironmentStringsW" &&
               fn != "GetStartupInfoW" && fn != "GetStdHandle" && fn != "GetFileType" &&
               fn != "GetACP" && fn != "GetOEMCP" && fn != "GetConsoleOutputCP" && fn != "IsValidCodePage" &&
               fn != "GetCPInfo" && fn != "MultiByteToWideChar" && fn != "WideCharToMultiByte" &&
               fn != "CreateFileW" && fn != "FindFirstFileExW" && fn != "RtlPcToFileHeader" &&
               fn != "memset" && fn != "memcpy" && fn != "memmove" &&
               fn != "NtAllocateVirtualMemory" && fn != "NtProtectVirtualMemory" && fn != "NtFreeVirtualMemory" &&
               fn != "NtQuerySystemInformation" && fn != "NtQueryVirtualMemory" && fn != "NtQueryInformationProcess" &&
               fn != "LdrAddRefDll" && fn != "LdrResSearchResource" && fn != "RtlCaptureContext" && fn != "LdrGetProcedureAddress" && fn != "LdrRegisterDllNotification" && fn != "RtlDecompressBuffer" && fn != "RtlMultiByteToUnicodeSize" && fn != "RtlMultiByteToUnicodeN" && fn != "RtlAddFunctionTable" && fn != "RtlDeleteFunctionTable" &&
               fn != "GetTempPathW" && fn != "FormatMessageW" && fn != "RtlGetExtendedContextLength" &&
               fn != "EnumDisplayDevicesW" && fn != "RtlLookupFunctionEntry") {
        std::uint64_t sp_ret = 0;
        uc_mem_read(uc, rsp, &sp_ret, 8);
        std::cout << "[STUB] unhandled: " << st->stubs[idx].dll << "!" << fn
                  << " (rcx=0x" << std::hex << rcx << " rdx=0x" << rdx
                  << " rsp=0x" << rsp << " [rsp]=0x" << sp_ret
                  << " caller_dll=0x" << ((sp_ret >= kDllBase && sp_ret < kDllBase + 0x2000000ULL) ? (sp_ret - kDllBase) : 0ULL)
                  << std::dec << ")" << std::endl;
    }

    uc_reg_write(uc, UC_X86_REG_RAX, &ret);
    if (g_ev_trace) {
        std::cout << "[EVSTUBRET " << std::dec << tl_ev_stub_n << "] " << fn
                  << " ret=0x" << std::hex << ret << " rsp=0x" << rsp << std::dec << "\n";
    }
    if (from_ntdll_stub) {
        std::uint64_t ret_addr = 0;
        uc_mem_read(uc, rsp, &ret_addr, 8);
        rsp += 8;
        uc_reg_write(uc, UC_X86_REG_RSP, &rsp);
        st->resume_rip = ret_addr;
        uc_emu_stop(uc);
    }
}

static bool hook_unmapped_cb(uc_engine* uc, uc_mem_type type, std::uint64_t addr, int, std::int64_t, void* ud) {
    auto* st = reinterpret_cast<EmuState*>(ud);
    if (st && st->quiet && std::getenv("KESTREL_KUED_DBG") == nullptr) return false;
    std::uint64_t rip = 0, rsp = 0, ret = 0;
    uc_reg_read(uc, UC_X86_REG_RIP, &rip);
    uc_reg_read(uc, UC_X86_REG_RSP, &rsp);
    uc_mem_read(uc, rsp, &ret, 8);
    std::cout << "[UNMAPPED] type=" << type << " addr=0x" << std::hex << addr << " rip=0x" << rip << " rsp=0x" << rsp << " [rsp]=0x" << ret << std::dec << "\n";
    std::cout << "[UNMAPPED] stack:";
    for (int i = -6; i < 6; ++i) {
        std::uint64_t sv = 0;
        uc_mem_read(uc, rsp + static_cast<std::int64_t>(i) * 8, &sv, 8);
        std::cout << " [" << (i >= 0 ? "+" : "") << (i * 8) << "]=0x" << std::hex << sv;
    }
    std::cout << std::dec << "\n";
    std::cout << "[UNMAPPED] last blocks:";
    for (std::size_t i = 0; i < 32; ++i) {
        std::cout << " 0x" << std::hex << g_ring[(g_ring_pos - 32 + i) & 63];
    }
    std::uint8_t code[32]{};
    if (rip >= 16 && uc_mem_read(uc, rip - 16, code, 32) == UC_ERR_OK) {
        std::cout << "\n[UNMAPPED] bytes@rip-16:";
        for (int i = 0; i < 32; ++i) std::cout << " " << std::hex << static_cast<int>(code[i]);
    }
    std::cout << std::dec << "\n";
    if (std::getenv("KESTREL_EP_DBG") != nullptr) {
        const int regids[] = {UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX,
                              UC_X86_REG_RSI, UC_X86_REG_RDI, UC_X86_REG_R8, UC_X86_REG_R9,
                              UC_X86_REG_R10, UC_X86_REG_R11, UC_X86_REG_R12, UC_X86_REG_R13,
                              UC_X86_REG_R14, UC_X86_REG_R15, UC_X86_REG_RBP};
        const char* rnames[] = {"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "r8", "r9",
                                "r10", "r11", "r12", "r13", "r14", "r15", "rbp"};
        std::cout << "[UNMAPPED] regs:";
        for (int i = 0; i < 15; ++i) {
            std::uint64_t rv = 0;
            uc_reg_read(uc, regids[i], &rv);
            std::cout << " " << rnames[i] << "=0x" << std::hex << rv;
        }
        std::cout << std::dec << "\n";
        std::uint8_t tb = 0;
        const uc_err trerr = uc_mem_read(uc, addr, &tb, 1);
        std::cout << "[UNMAPPED] read(addr) err=" << static_cast<int>(trerr) << " val=0x" << std::hex
                  << static_cast<int>(tb) << std::dec << "\n";
        std::cout << "[UNMAPPED] exe blocks:";
        for (std::size_t i = 0; i < 64; ++i) {
            std::cout << " 0x" << std::hex << g_exe_ring[(g_exe_ring_pos - 64 + i) & 127];
        }
        std::cout << std::dec << "\n";
    }
    if (std::getenv("KESTREL_EP_SEQ") != nullptr) {
        const long long show = g_epseq_total < 400 ? g_epseq_total : 400;
        std::cout << "[EPRING] total=" << std::dec << g_epseq_total << " showing last " << show << ":\n";
        for (long long i = 0; i < show; ++i) {
            const std::uint64_t idx = static_cast<std::uint64_t>(g_epseq_total - show + i);
            const std::uint64_t a = g_epseq_ring[(g_epseq_pos - static_cast<std::size_t>(show) + static_cast<std::size_t>(i)) & 4095];
            std::cout << "  [" << std::dec << idx << "] ";
            if (a >= kDllBase && a < kDllBase + 0x2000000ULL) std::cout << "dll+0x" << std::hex << (a - kDllBase);
            else if (a >= kExeBase && a < kExeBase + 0x2000000ULL) std::cout << "exe+0x" << std::hex << (a - kExeBase);
            else if (a >= kNtdllBase && a < kNtdllBase + 0x2000000ULL) std::cout << "ntdll+0x" << std::hex << (a - kNtdllBase);
            else std::cout << "0x" << std::hex << a;
            std::cout << std::dec << "\n";
        }
    }
    return false;
}

static void hook_kued_write_cb(uc_engine* uc, uc_mem_type, std::uint64_t addr, int size, std::int64_t value, void* ud) {
    auto* st = reinterpret_cast<EmuState*>(ud);
    std::cout << "[KUED PATCH] addr=0x" << std::hex << addr << " size=" << std::dec << size
              << " val=0x" << std::hex << value << std::dec << "\n";
    // Check if jmp [rip+0] or mov rax, imm64; jmp rax was written at ntdll_kued_va
    std::uint8_t b[16]{};
    uc_mem_read(uc, st->ntdll_kued_va, b, 16);
    if (b[0] == 0xFF && b[1] == 0x25) {
        std::uint64_t tgt = 0;
        std::memcpy(&tgt, b + 6, 8);
        st->kued_target = tgt;
        std::cout << "[+] KuedHandler target = 0x" << std::hex << tgt << " (dll+0x" << (tgt - kDllBase) << std::dec << ")\n";
    }
}

// Unicorn's UC_HOOK_INSN callback for CPUID/RDTSC/RDTSCP returns int: non-zero means the
// callback handled the instruction and Unicorn must NOT execute it natively (a void callback's
// leftover return value is 0 in the untraced path, which let host TSC/CPUID overwrite us).
static int hook_cpuid_cb(uc_engine* uc, void* ud) {
    auto* stp = reinterpret_cast<EmuState*>(ud);
    if (stp) ++stp->dbg_cpuid;
    std::uint64_t rax = 0, rcx = 0;
    uc_reg_read(uc, UC_X86_REG_RAX, &rax);
    uc_reg_read(uc, UC_X86_REG_RCX, &rcx);
    const std::uint32_t leaf = static_cast<std::uint32_t>(rax);
    const std::uint32_t subleaf = static_cast<std::uint32_t>(rcx);
    int cpu[4]{};
    if (leaf >= 0x40000000U && leaf <= 0x400000FFU) {
        cpu[0] = cpu[1] = cpu[2] = cpu[3] = 0;
    } else {
        __cpuidex(cpu, static_cast<int>(leaf), static_cast<int>(subleaf));
        // Phase A determinism: host CPUID fields that differ per core/thread (APIC IDs and
        // related topology values) must not leak into the emulated machine. Observed core-varying
        // between runs: leaf 1 EBX[31:24] (initial APIC ID), leaf 0xB/0x1F EDX (x2APIC ID),
        // leaf 6 EDX (0x3 vs 0x10003). Normalize them to fixed constants.
        if (leaf == 1) {
            cpu[2] &= ~(1 << 31); // Clear HypervisorPresent bit
            cpu[1] &= 0x00FFFFFF; // Clear initial APIC ID
        } else if (leaf == 6) {
            cpu[3] = 0;           // Clear core-varying EDX
        } else if (leaf == 0xB || leaf == 0x1F) {
            cpu[3] = 0;           // Clear x2APIC ID
        } else if (leaf == 0x8000001E) {
            cpu[0] = cpu[1] = cpu[2] = 0; // AMD extended APIC/CoreId/NodeId
        } else if (leaf == 0x80000026) {
            cpu[3] = 0;           // AMD extended topology x2APIC ID
        } else if (leaf >= 0x80000000U && leaf <= 0x800000FFU && subleaf == 0) {
            // No other extended leaf observed to vary per core; left as host.
        }
    }
    std::uint64_t r_eax = static_cast<std::uint32_t>(cpu[0]);
    std::uint64_t r_ebx = static_cast<std::uint32_t>(cpu[1]);
    std::uint64_t r_ecx = static_cast<std::uint32_t>(cpu[2]);
    std::uint64_t r_edx = static_cast<std::uint32_t>(cpu[3]);
    uc_reg_write(uc, UC_X86_REG_RAX, &r_eax);
    uc_reg_write(uc, UC_X86_REG_RBX, &r_ebx);
    uc_reg_write(uc, UC_X86_REG_RCX, &r_ecx);
    uc_reg_write(uc, UC_X86_REG_RDX, &r_edx);
    if (g_log_after_winsta && (!stp || !stp->quiet)) {
        std::uint64_t rip = 0;
        uc_reg_read(uc, UC_X86_REG_RIP, &rip);
        std::cout << "[CPUID] rip=dll+0x" << std::hex << (rip - kDllBase)
                  << " leaf=0x" << leaf << " sub=0x" << subleaf
                  << " -> (" << r_eax << "," << r_ebx << "," << r_ecx << "," << r_edx << ")" << std::dec << "\n";
    }
    return 1;
}

static int hook_rdtsc_cb(uc_engine* uc, void* ud) {
    auto* st = reinterpret_cast<EmuState*>(ud);
    ++st->dbg_rdtsc;
    st->tsc += 120;
    std::uint64_t rax = st->tsc & 0xFFFFFFFFULL;
    std::uint64_t rdx = (st->tsc >> 32) & 0xFFFFFFFFULL;
    uc_reg_write(uc, UC_X86_REG_RAX, &rax);
    uc_reg_write(uc, UC_X86_REG_RDX, &rdx);
    if (g_ev_trace) {
        const std::uint64_t n = g_ev_rd_seq.fetch_add(1) + 1;
        std::uint64_t rip = 0;
        uc_reg_read(uc, UC_X86_REG_RIP, &rip);
        std::cout << "[EVRDTSC " << std::dec << n << "] rip=0x" << std::hex << rip
                  << " tsc=0x" << st->tsc << std::dec << "\n";
    }
    return 1;
}

// RDTSCP is the serializing timestamp variant; Unicorn's native implementation reads the
// host TSC, which leaks per-run/per-core timing into decrypted code. Hook it exactly like
// RDTSC and define TSC_AUX (RCX) deterministically.
static int hook_rdtscp_cb(uc_engine* uc, void* ud) {
    auto* st = reinterpret_cast<EmuState*>(ud);
    ++st->dbg_rdtscp;
    st->tsc += 120;
    std::uint64_t rax = st->tsc & 0xFFFFFFFFULL;
    std::uint64_t rdx = (st->tsc >> 32) & 0xFFFFFFFFULL;
    std::uint64_t rcx = 0;
    uc_reg_write(uc, UC_X86_REG_RAX, &rax);
    uc_reg_write(uc, UC_X86_REG_RDX, &rdx);
    uc_reg_write(uc, UC_X86_REG_RCX, &rcx);
    if (g_ev_trace) {
        const std::uint64_t n = g_ev_rd_seq.fetch_add(1) + 1;
        std::uint64_t rip = 0;
        uc_reg_read(uc, UC_X86_REG_RIP, &rip);
        std::cout << "[EVRDTSCP " << std::dec << n << "] rip=0x" << std::hex << rip
                  << " tsc=0x" << st->tsc << std::dec << "\n";
    }
    return 1;
}

static void hook_intr_cb(uc_engine* uc, std::uint32_t intno, void* ud) {
    auto* st = reinterpret_cast<EmuState*>(ud);
    ++st->dbg_intrs;
    std::uint64_t rip = 0, rdx = 0, rcx = 0, rsp = 0, r10 = 0;
    std::uint16_t cs = 0;
    uc_reg_read(uc, UC_X86_REG_RIP, &rip);
    uc_reg_read(uc, UC_X86_REG_RDX, &rdx);
    uc_reg_read(uc, UC_X86_REG_RCX, &rcx);
    uc_reg_read(uc, UC_X86_REG_RSP, &rsp);
    uc_reg_read(uc, UC_X86_REG_R10, &r10);
    uc_reg_read(uc, UC_X86_REG_CS, &cs);
    if (g_ev_trace) {
        const std::uint64_t n = g_ev_intr_seq.fetch_add(1) + 1;
        std::cout << "[EVINTR " << std::dec << n << "] intno=" << intno << " cs=0x" << std::hex << cs
                  << " " << ev_regs(uc) << "\n";
    }
    const std::uint64_t dll_end = kDllBase + (st->dll_image_size ? st->dll_image_size : 0x2000000ULL);
    if (intno == 13 && rip >= kDllBase && rip < dll_end && r10 >= kDllBase && r10 < dll_end) {
        std::uint8_t op3[3]{};
        if (uc_mem_read(uc, rip, op3, 3) == UC_ERR_OK && op3[0] == 0x67 && op3[1] == 0xFF && op3[2] == 0x2A) {
            std::uint64_t zero = 0;
            uc_reg_write(uc, UC_X86_REG_R12, &zero);
            st->resume_rip = r10;
            std::cout << "[HG-SEH] resume=0x" << std::hex << r10 << std::dec << "\n";
            uc_emu_stop(uc);
            return;
        }
    }
    if (intno == 8 && rip >= kDllBase && rip < dll_end) {
        std::uint8_t op4[4]{};
        if (uc_mem_read(uc, rip, op4, 4) == UC_ERR_OK && op4[0] == 0x8E && op4[2] == 0x0F && op4[3] == 0xA2) {
            std::uint64_t ef = 0;
            uc_reg_read(uc, UC_X86_REG_EFLAGS, &ef);
            ef &= ~0x100ULL; // clear TF
            uc_reg_write(uc, UC_X86_REG_EFLAGS, &ef);
            hook_cpuid_cb(uc, st);
            st->resume_rip = rip + 4ULL;
            std::cout << "[SS-CPUID] rip=0x" << std::hex << rip << " -> resume=0x" << st->resume_rip << std::dec << "\n";
            uc_emu_stop(uc);
            return;
        }
    }
    if ((intno == 3 || intno == 8) && rip > kDllBase && rip < dll_end) {
        std::uint8_t op4[4]{};
        if (uc_mem_read(uc, rip - 1ULL, op4, 4) == UC_ERR_OK) {
            if (intno == 3 && st->dll_int3_seh_dst != 0 &&
                op4[0] == 0xCC && op4[1] == 0x90 && op4[2] == 0x58 && op4[3] == 0xC3) {
                std::uint64_t new_rsp = rsp + 16;
                std::uint64_t ex_code = 0x80000003ULL; // EXCEPTION_BREAKPOINT
                uc_reg_write(uc, UC_X86_REG_RSP, &new_rsp);
                uc_reg_write(uc, UC_X86_REG_RAX, &ex_code);
                st->resume_rip = kDllBase + st->dll_int3_seh_dst;
                if (!st->lazy_iat_mode) {
                    std::cout << "[INT3-SEH] rip=0x" << std::hex << rip << " -> resume=0x" << st->resume_rip << std::dec << "\n";
                }
                uc_emu_stop(uc);
                return;
            }
            if (st->dll_ss_int3_dst != 0 && op4[1] == 0x8E && op4[2] == 0x15) {
                std::uint64_t new_rsp = rsp + 8;
                std::uint64_t ex_code = 0x80000003ULL; // EXCEPTION_BREAKPOINT
                uc_reg_write(uc, UC_X86_REG_RSP, &new_rsp);
                uc_reg_write(uc, UC_X86_REG_RAX, &ex_code);
                st->resume_rip = kDllBase + st->dll_ss_int3_dst;
                g_trace_blocks = true;
                std::cout << "[SS-INT3-SEH] rip=0x" << std::hex << rip << " -> resume=0x" << st->resume_rip << std::dec << "\n";
                uc_emu_stop(uc);
                return;
            }
        }
        std::uint64_t seh_resume = 0;
        const std::uint32_t ex_code = (intno == 3) ? 0x80000003U : 0x80000004U;
        if (dispatch_dll_seh(uc, *st, rip, ex_code, seh_resume)) {
            st->resume_rip = seh_resume;
            if (!st->lazy_iat_mode && !st->quiet) {
                std::cout << "[SEH] rip=0x" << std::hex << rip << " -> resume=0x" << seh_resume << std::dec << "\n";
            }
            uc_emu_stop(uc);
            return;
        }
    }
    if (st->dispatch_exe_int3 && intno == 3 && rip >= kExeBase && rip < kExeBase + st->exe_image_size && st->kued_rva != 0) {
        const std::uint64_t fault_va = rip - 1ULL;
        const std::uint64_t frame_base = (rsp - 0x800ULL) & ~0xFULL;
        std::vector<std::uint8_t> ctx(0x4D0, 0);
        *reinterpret_cast<std::uint32_t*>(ctx.data() + 0x30) = 0x10001FU;
        *reinterpret_cast<std::uint16_t*>(ctx.data() + 0x38) = 0x33;
        *reinterpret_cast<std::uint16_t*>(ctx.data() + 0x42) = 0x2B;
        std::uint64_t ef = 0;
        uc_reg_read(uc, UC_X86_REG_EFLAGS, &ef);
        *reinterpret_cast<std::uint32_t*>(ctx.data() + 0x44) = static_cast<std::uint32_t>(ef);
        const int regs[16] = {
            UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RBX,
            UC_X86_REG_RSP, UC_X86_REG_RBP, UC_X86_REG_RSI, UC_X86_REG_RDI,
            UC_X86_REG_R8,  UC_X86_REG_R9,  UC_X86_REG_R10, UC_X86_REG_R11,
            UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15
        };
        for (int i = 0; i < 16; ++i) {
            std::uint64_t v = 0;
            uc_reg_read(uc, regs[i], &v);
            *reinterpret_cast<std::uint64_t*>(ctx.data() + 0x78 + i * 8) = v;
        }
        *reinterpret_cast<std::uint64_t*>(ctx.data() + 0xF8) = fault_va;

        std::vector<std::uint8_t> ex(0x98, 0);
        *reinterpret_cast<std::uint32_t*>(ex.data() + 0x00) = 0x80000003U;
        *reinterpret_cast<std::uint64_t*>(ex.data() + 0x10) = fault_va;
        *reinterpret_cast<std::uint32_t*>(ex.data() + 0x18) = 1;

        uc_mem_write(uc, frame_base, ctx.data(), ctx.size());
        uc_mem_write(uc, frame_base + 0x4E0ULL, ex.data(), ex.size());
        const std::uint64_t ret_stop = kRetStop;
        uc_mem_write(uc, frame_base - 8ULL, &ret_stop, 8);
        const std::uint64_t rsp_k = frame_base - 8ULL;
        const std::uint64_t rcx_k = frame_base + 0x4E0ULL;
        const std::uint64_t rdx_k = frame_base;
        uc_reg_write(uc, UC_X86_REG_RSP, &rsp_k);
        uc_reg_write(uc, UC_X86_REG_RCX, &rcx_k);
        uc_reg_write(uc, UC_X86_REG_RDX, &rdx_k);
        st->resume_rip = kDllBase + st->kued_rva;
        uc_emu_stop(uc);
        return;
    }
    if (st->probe_mode) {
        // Unhandled interrupt inside a probe (e.g. ntdll padding int3 after a junk
        // candidate's fallback dispatch): abandon the probe without logging.
        if (rip >= kNtdllBase && rip < kNtdllBase + st->ntdll_image_size) {
            st->resume_rip = 0;
            uc_emu_stop(uc);
            return;
        }
    }
    std::uint8_t b[16]{};
    if (rdx >= 0x10000) uc_mem_read(uc, rdx, b, 16);
    std::uint64_t ret_ip = 0;
    uc_mem_read(uc, rsp, &ret_ip, 8);
    std::cout << "[INTR] intno=" << std::dec << intno << " cs=0x" << std::hex << cs << " rip=0x" << rip
              << " ret=dll+0x" << (ret_ip - kDllBase)
              << " r10=0x" << r10 << " rdx=0x" << rdx << " rsp=0x" << rsp;
    {
        std::cout << " stk:";
        for (int si = 0; si < 8; ++si) {
            std::uint64_t v = 0;
            uc_mem_read(uc, rsp + static_cast<std::uint64_t>(si) * 8, &v, 8);
            std::cout << " 0x" << v;
            if (v >= kDllBase && v < kDllBase + 0x2000000ULL) std::cout << "(dll+0x" << (v - kDllBase) << ")";
            if (v >= kNtdllBase && v < kNtdllBase + 0x300000ULL) std::cout << "(ntdll+0x" << (v - kNtdllBase) << ")";
            if (v >= kExeBase && v < kExeBase + 0xB000000ULL) std::cout << "(exe+0x" << (v - kExeBase) << ")";
        }
    }
    std::cout << "\n" << std::dec;
    if (intno == 41) {
        std::cout << "[!] __fastfail (int 0x29) at 0x" << std::hex << rip << std::dec << ", stopping.\n";
        uc_emu_stop(uc);
    }
}

// 3c probe: ordering of secret_base page writes vs the two DLL syscall sites for
// decrypting pages 0x3000 and 0x4000. Global sequence across threads; written to
// <out>.probe3c.txt at the end of the run.
static std::mutex g_probe3c_mu;
static std::vector<std::string> g_probe3c;
static std::atomic<std::uint64_t> g_probe3c_seq{0};
static std::uint64_t probe3c_hash(uc_engine* uc, std::uint64_t addr) {
    std::uint8_t buf[0x1000];
    if (uc_mem_read(uc, addr, buf, sizeof(buf)) != UC_ERR_OK) return 0;
    std::uint64_t h = 1469598103934665603ULL;
    for (std::uint8_t b : buf) { h ^= b; h *= 1099511628211ULL; }
    return h;
}
static void probe3c_emit(const std::string& line) {
    std::lock_guard<std::mutex> lk(g_probe3c_mu);
    g_probe3c.push_back(line);
}
// ---- probe4: loop geometry / callable boundary / skip diagnostic ----
struct P4RegState {
    bool valid = false;
    std::uint64_t gpr[16]{};
    std::uint64_t rip = 0, rflags = 0;
    std::uint8_t xmm[16][16]{};
    std::uint64_t rbp_e80 = 0;
    std::uint64_t rva = 0;
    std::uint8_t page[0x1000]{};
};
static std::mutex g_p4_mu;
static P4RegState g_p4_state_3000, g_p4_state_4000;
static std::atomic<std::uint64_t> g_p4_entries[9]; // 0..6 = 7 raw pages, 7=0x3000, 8=0x4000
static const std::uint32_t kP4Raw[7] = {0x145000, 0x147000, 0x73d000, 0x73f000,
                                        0x656f000, 0x6571000, 0x6938000};
static std::vector<std::string> g_p4_site_lines;
static std::atomic<std::uint64_t> g_p4_protect_targets[7];
static std::atomic<std::uint64_t> g_p4_entry_small[32]; // pages 0x1000..0x20000
static std::vector<std::string> g_p4_entry_seq;
static std::atomic<std::uint64_t> g_p4_site_fires{0};
static std::atomic<std::uint64_t> g_p4_site_hash_first{0};
static std::atomic<std::uint64_t> g_p4_site_hash_last{0};
static std::atomic<std::uint64_t> g_p4_site_hash_changes{0};
static std::string g_p4_site_first_hex, g_p4_site_last_hex;
// memory-write histogram over secret_base + .text (open-addressed by store rip)
struct P4WSlot {
    std::atomic<std::uint64_t> key{0xFFFFFFFFFFFFFFFFULL};
    std::atomic<std::uint64_t> count{0};
    std::atomic<std::uint64_t> first_off{0};
};
static P4WSlot g_p4w_slots[256];
static std::atomic<std::uint64_t> g_p4w_total{0};
static std::atomic<std::uint64_t> g_p4w_raw[9]; // 0..6 raw page writes, 7=0x3000, 8=0x4000
static std::atomic<std::uint64_t> g_p4w_raw_total{0};

static std::uint64_t p4_read_qword(uc_engine* uc, std::uint64_t addr) {
    std::uint64_t v = 0;
    uc_mem_read(uc, addr, &v, 8);
    return v;
}
static std::string p4_hex(const std::uint8_t* p, std::size_t n) {
    static const char* H = "0123456789abcdef";
    std::string s;
    s.resize(n * 2);
    for (std::size_t i = 0; i < n; ++i) {
        s[i * 2] = H[p[i] >> 4];
        s[i * 2 + 1] = H[p[i] & 15];
    }
    return s;
}
// A-RESUME 4a: self-contained SHA-256 for the reporter's image sha.
static std::string sha256_hex(const std::uint8_t* data, std::size_t n) {
    static const std::uint32_t K[64] = {
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
    std::uint32_t h[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                          0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    auto rotr = [](std::uint32_t x, int r) { return (x >> r) | (x << (32 - r)); };
    const std::uint64_t total_len = static_cast<std::uint64_t>(n) * 8ULL;
    const std::size_t padded = ((n + 9 + 63) / 64) * 64;
    std::vector<std::uint8_t> buf(padded, 0);
    if (n) std::memcpy(buf.data(), data, n);
    buf[n] = 0x80;
    for (int i = 0; i < 8; ++i) buf[padded - 1 - i] = static_cast<std::uint8_t>(total_len >> (i * 8));
    for (std::size_t off = 0; off < padded; off += 64) {
        std::uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            w[i] = (static_cast<std::uint32_t>(buf[off + i * 4]) << 24) |
                   (static_cast<std::uint32_t>(buf[off + i * 4 + 1]) << 16) |
                   (static_cast<std::uint32_t>(buf[off + i * 4 + 2]) << 8) |
                   static_cast<std::uint32_t>(buf[off + i * 4 + 3]);
        }
        for (int i = 16; i < 64; ++i) {
            const std::uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const std::uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        std::uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 64; ++i) {
            const std::uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            const std::uint32_t ch = (e & f) ^ (~e & g);
            const std::uint32_t t1 = hh + S1 + ch + K[i] + w[i];
            const std::uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            const std::uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const std::uint32_t t2 = S0 + maj;
            hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }
    static const char* H = "0123456789ABCDEF";
    std::string out;
    out.reserve(64);
    for (int i = 0; i < 8; ++i) {
        for (int j = 24; j >= 0; j -= 8) {
            const std::uint8_t v = static_cast<std::uint8_t>(h[i] >> j);
            out.push_back(H[v >> 4]);
            out.push_back(H[v & 15]);
        }
    }
    return out;
}
static void p4_capture_state(uc_engine* uc, EmuState* st, std::uint32_t rva, P4RegState& dst) {
    P4RegState s;
    const int gids[16] = {UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RBX,
                          UC_X86_REG_RSP, UC_X86_REG_RBP, UC_X86_REG_RSI, UC_X86_REG_RDI,
                          UC_X86_REG_R8,  UC_X86_REG_R9,  UC_X86_REG_R10, UC_X86_REG_R11,
                          UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15};
    for (int i = 0; i < 16; ++i) uc_reg_read(uc, gids[i], &s.gpr[i]);
    uc_reg_read(uc, UC_X86_REG_RIP, &s.rip);
    uc_reg_read(uc, UC_X86_REG_EFLAGS, &s.rflags);
    const int xids[16] = {UC_X86_REG_XMM0, UC_X86_REG_XMM1, UC_X86_REG_XMM2, UC_X86_REG_XMM3,
                          UC_X86_REG_XMM4, UC_X86_REG_XMM5, UC_X86_REG_XMM6, UC_X86_REG_XMM7,
                          UC_X86_REG_XMM8, UC_X86_REG_XMM9, UC_X86_REG_XMM10, UC_X86_REG_XMM11,
                          UC_X86_REG_XMM12, UC_X86_REG_XMM13, UC_X86_REG_XMM14, UC_X86_REG_XMM15};
    for (int i = 0; i < 16; ++i) uc_reg_read(uc, xids[i], s.xmm[i]);
    s.rbp_e80 = p4_read_qword(uc, s.gpr[5] + 0xe80);
    s.rva = rva;
    if (st->secret_base != 0) uc_mem_read(uc, st->secret_base + rva, s.page, 0x1000);
    s.valid = true;
    dst = s;
}
static void hook_p4_loop_entry_cb(uc_engine* uc, std::uint64_t addr, std::uint32_t, void* ud) {
    auto* st = reinterpret_cast<EmuState*>(ud);
    (void)addr;
    if (st->secret_base == 0) return;
    std::uint64_t r10 = 0;
    uc_reg_read(uc, UC_X86_REG_R10, &r10);
    // Invocation entry: r10 = page + 0x10 (set by lea r10,[rax+0x10] at 0x7c441d).
    if ((r10 & 0xFFFULL) != 0x10ULL) return;
    const std::uint64_t base = r10 - 0x10ULL;
    if (base < st->secret_base) return;
    const std::uint64_t rva = base - st->secret_base;
    if (rva > 0xFFFFFFFFULL) return;
    const std::uint32_t r32 = static_cast<std::uint32_t>(rva);
    if ((r32 & 0xFFFU) == 0 && r32 >= 0x1000U && r32 < 0x20000U) {
        g_p4_entry_small[(r32 >> 12) - 1].fetch_add(1);
    }
    {
        std::lock_guard<std::mutex> lk(g_p4_mu);
        if (g_p4_entry_seq.size() < 96) {
            std::ostringstream os;
            os << "rva=0x" << std::hex << r32 << " r10=0x" << r10;
            g_p4_entry_seq.push_back(os.str());
        }
    }
    for (int i = 0; i < 7; ++i) {
        if (r32 == kP4Raw[i]) { g_p4_entries[i].fetch_add(1); return; }
    }
    if (r32 == 0x3000U) {
        if (g_p4_entries[7].fetch_add(1) == 0) {
            std::lock_guard<std::mutex> lk(g_p4_mu);
            if (!g_p4_state_3000.valid) p4_capture_state(uc, st, r32, g_p4_state_3000);
        }
    } else if (r32 == 0x4000U) {
        if (g_p4_entries[8].fetch_add(1) == 0) {
            std::lock_guard<std::mutex> lk(g_p4_mu);
            if (!g_p4_state_4000.valid) p4_capture_state(uc, st, r32, g_p4_state_4000);
        }
    }
}
static void hook_p4_write_cb(uc_engine* uc, uc_mem_type, std::uint64_t addr, int,
                             std::int64_t, void* ud) {
    auto* st = reinterpret_cast<EmuState*>(ud);
    if (st->secret_base == 0) return;
    const std::uint64_t off = addr - st->secret_base;
    if (off < 0x1000ULL || off >= 0x693A000ULL) return;
    g_p4w_total.fetch_add(1);
    const std::uint32_t pg = static_cast<std::uint32_t>(off & ~0xFFFULL);
    for (int i = 0; i < 7; ++i) {
        if (pg == kP4Raw[i]) { g_p4w_raw[i].fetch_add(1); g_p4w_raw_total.fetch_add(1); break; }
    }
    if (pg == 0x3000U) g_p4w_raw[7].fetch_add(1);
    else if (pg == 0x4000U) g_p4w_raw[8].fetch_add(1);
    std::uint64_t rip = 0;
    uc_reg_read(uc, UC_X86_REG_RIP, &rip);
    const std::uint64_t k = (rip >= kDllBase && rip < kDllBase + 0x1200000ULL) ? (rip - kDllBase) : rip;
    std::size_t idx = static_cast<std::size_t>((k * 0x9E3779B97F4A7C15ULL) >> 56) & 255U;
    for (std::size_t probe = 0; probe < 256; ++probe) {
        P4WSlot& s = g_p4w_slots[idx];
        const std::uint64_t cur = s.key.load(std::memory_order_relaxed);
        if (cur == k) { s.count.fetch_add(1, std::memory_order_relaxed); return; }
        if (cur == 0xFFFFFFFFFFFFFFFFULL) {
            std::uint64_t exp = 0xFFFFFFFFFFFFFFFFULL;
            if (s.key.compare_exchange_strong(exp, k, std::memory_order_relaxed)) {
                s.first_off.store(off, std::memory_order_relaxed);
                s.count.fetch_add(1, std::memory_order_relaxed);
                return;
            }
            if (s.key.load(std::memory_order_relaxed) == k) {
                s.count.fetch_add(1, std::memory_order_relaxed);
                return;
            }
        }
        idx = (idx + 1) & 255U;
    }
}

// probe4 3a: re-run the 145-instruction cipher loop once/twice on the captured
// entry state in a fresh Unicorn instance and compare outputs.
static bool p4_loop_twice(const std::vector<std::uint8_t>& dll_img, const P4RegState& st0,
                          std::vector<std::uint8_t>& out1, std::vector<std::uint8_t>& out2) {
    uc_engine* uc = nullptr;
    if (uc_open(UC_ARCH_X86, UC_MODE_64, &uc) != UC_ERR_OK) return false;
    const std::uint64_t img_sz = (static_cast<std::uint64_t>(dll_img.size()) + 0xFFFULL) & ~0xFFFULL;
    const std::uint64_t scratch = 0x300000000ULL;
    const std::uint64_t fakerbp = 0x300010000ULL;
    bool ok = true;
    do {
        if (uc_mem_map(uc, kDllBase, img_sz, UC_PROT_ALL) != UC_ERR_OK) { ok = false; break; }
        if (uc_mem_write(uc, kDllBase, dll_img.data(), dll_img.size()) != UC_ERR_OK) { ok = false; break; }
        if (uc_mem_map(uc, scratch, 0x1000, UC_PROT_ALL) != UC_ERR_OK) { ok = false; break; }
        if (uc_mem_map(uc, fakerbp, 0x2000, UC_PROT_ALL) != UC_ERR_OK) { ok = false; break; }
        const int gids[16] = {UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RBX,
                              UC_X86_REG_RSP, UC_X86_REG_RBP, UC_X86_REG_RSI, UC_X86_REG_RDI,
                              UC_X86_REG_R8,  UC_X86_REG_R9,  UC_X86_REG_R10, UC_X86_REG_R11,
                              UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15};
        const int xids[16] = {UC_X86_REG_XMM0, UC_X86_REG_XMM1, UC_X86_REG_XMM2, UC_X86_REG_XMM3,
                              UC_X86_REG_XMM4, UC_X86_REG_XMM5, UC_X86_REG_XMM6, UC_X86_REG_XMM7,
                              UC_X86_REG_XMM8, UC_X86_REG_XMM9, UC_X86_REG_XMM10, UC_X86_REG_XMM11,
                              UC_X86_REG_XMM12, UC_X86_REG_XMM13, UC_X86_REG_XMM14, UC_X86_REG_XMM15};
        auto run_once = [&](const std::vector<std::uint8_t>& in_page,
                            std::vector<std::uint8_t>& out_page) -> bool {
            uc_mem_write(uc, fakerbp + 0xe80, &st0.rbp_e80, 8);
            if (uc_mem_write(uc, scratch, in_page.data(), 0x1000) != UC_ERR_OK) return false;
            for (int i = 0; i < 16; ++i) {
                std::uint64_t v = st0.gpr[i];
                if (i == 5) v = fakerbp;
                if (i == 10) v = scratch + 0x10ULL;
                uc_reg_write(uc, gids[i], &v);
            }
            for (int i = 0; i < 16; ++i) uc_reg_write(uc, xids[i], &st0.xmm[i]);
            uc_reg_write(uc, UC_X86_REG_EFLAGS, &st0.rflags);
            uc_err e = uc_emu_start(uc, kDllBase + 0x7c442cULL, kDllBase + 0x7c5022ULL, 0, 2000000);
            if (e != UC_ERR_OK) return false;
            out_page.assign(0x1000, 0);
            if (uc_mem_read(uc, scratch, out_page.data(), 0x1000) != UC_ERR_OK) return false;
            return true;
        };
        std::vector<std::uint8_t> in1(st0.page, st0.page + 0x1000);
        if (!run_once(in1, out1)) { ok = false; break; }
        if (!run_once(out1, out2)) { ok = false; break; }
    } while (false);
    uc_close(uc);
    return ok;
}

// ---- probe5: setup-entry forcing harness (new engine entry dll+0x614e17, loop1 exit 0x6155ce) ----
static constexpr std::uint32_t kP5SetupRva = 0x614e17U;
static constexpr std::uint32_t kP5Loop1Rva = 0x615049U;
static constexpr std::uint32_t kP5ExitRva = 0x6155ceU;
static constexpr std::uint32_t kP5GateRva = 0x614fdaU;   // cmp r11,rcx; jae alt
static constexpr std::uint32_t kP5AltRva = 0x615360U;
struct P5Template {
    bool valid = false;
    std::uint64_t gpr[16]{};
    std::uint64_t rip = 0, rflags = 0;
    std::uint8_t xmm[16][16]{};
    std::vector<std::uint8_t> frame;
    std::uint64_t rbp_e80 = 0, rva = 0;
};
static const std::uint32_t kP5TplRvas[8] = {0x4000, 0x144000, 0x146000, 0x73c000,
                                            0x73e000, 0x656e000, 0x6570000, 0x6937000};
static P5Template g_p5_tpl[8];
static std::mutex g_p5_mu;
static std::atomic<std::uint64_t> g_p5_setup_hits{0};
static std::vector<std::uint64_t> g_p5_setup_callers; // distinct return addresses at 0x614e17
// Handler 2 (data pages) probe: setup dll+0x64dd82.
static constexpr std::uint32_t kP5Setup2Rva = 0x64dd82U;
static std::atomic<std::uint64_t> g_p5_setup2_hits{0};
static P5Template g_p5_tpl2;
static std::uint64_t g_p5_tpl2_caller = 0, g_p5_tpl2_rva = 0;
static std::vector<std::pair<std::uint64_t, std::uint64_t>> g_p5_setup2_log; // (rva,caller)
static std::vector<std::uint8_t> g_p5_rt_code; // runtime DLL bytes at 0x614000..0x616000
static std::atomic<bool> g_p5_rt_started{false};

static int p5_tpl_index(std::uint32_t rva) {
    for (int i = 0; i < 8; ++i) {
        if (kP5TplRvas[i] == rva) return i;
    }
    return -1;
}
static void hook_p5_setup_cb(uc_engine* uc, std::uint64_t addr, std::uint32_t, void* ud) {
    (void)addr;
    (void)ud;
    std::uint64_t rbp = 0;
    uc_reg_read(uc, UC_X86_REG_RBP, &rbp);
    if (rbp < 0x1000) return;
    {
        std::uint64_t rsp = 0, ra = 0;
        uc_reg_read(uc, UC_X86_REG_RSP, &rsp);
        if (rsp != 0 && uc_mem_read(uc, rsp, &ra, 8) == UC_ERR_OK) {
            std::lock_guard<std::mutex> lkc(g_p5_mu);
            bool found = false;
            for (auto c : g_p5_setup_callers) if (c == ra) { found = true; break; }
            if (!found && g_p5_setup_callers.size() < 32) g_p5_setup_callers.push_back(ra);
        }
    }
    if (!g_p5_rt_started.exchange(true)) {
        std::lock_guard<std::mutex> lk(g_p5_mu);
        g_p5_rt_code.assign(0x2000, 0);
        if (uc_mem_read(uc, kDllBase + 0x614000ULL, g_p5_rt_code.data(), 0x2000) != UC_ERR_OK) {
            g_p5_rt_code.clear();
        }
    }
    std::uint64_t rva = 0;
    if (uc_mem_read(uc, rbp + 0x1c8, &rva, 8) != UC_ERR_OK) return;
    if (rva > 0xFFFFFFFFULL) return;
    const int idx = p5_tpl_index(static_cast<std::uint32_t>(rva));
    if (idx < 0) return;
    std::lock_guard<std::mutex> lk(g_p5_mu);
    if (g_p5_tpl[idx].valid) return;
    P5Template t;
    const int gids[16] = {UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RBX,
                          UC_X86_REG_RSP, UC_X86_REG_RBP, UC_X86_REG_RSI, UC_X86_REG_RDI,
                          UC_X86_REG_R8,  UC_X86_REG_R9,  UC_X86_REG_R10, UC_X86_REG_R11,
                          UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15};
    for (int i = 0; i < 16; ++i) uc_reg_read(uc, gids[i], &t.gpr[i]);
    uc_reg_read(uc, UC_X86_REG_RIP, &t.rip);
    uc_reg_read(uc, UC_X86_REG_EFLAGS, &t.rflags);
    const int xids[16] = {UC_X86_REG_XMM0, UC_X86_REG_XMM1, UC_X86_REG_XMM2, UC_X86_REG_XMM3,
                          UC_X86_REG_XMM4, UC_X86_REG_XMM5, UC_X86_REG_XMM6, UC_X86_REG_XMM7,
                          UC_X86_REG_XMM8, UC_X86_REG_XMM9, UC_X86_REG_XMM10, UC_X86_REG_XMM11,
                          UC_X86_REG_XMM12, UC_X86_REG_XMM13, UC_X86_REG_XMM14, UC_X86_REG_XMM15};
    for (int i = 0; i < 16; ++i) uc_reg_read(uc, xids[i], &t.xmm[i]);
    t.frame.assign(0x1500, 0);
    if (uc_mem_read(uc, rbp, t.frame.data(), t.frame.size()) != UC_ERR_OK) return;
    t.rva = rva;
    std::memcpy(&t.rbp_e80, t.frame.data() + 0xe80, 8);
    t.valid = true;
    g_p5_tpl[idx] = std::move(t);
    g_p5_setup_hits.fetch_add(1);
}

static void hook_p5_setup2_cb(uc_engine* uc, std::uint64_t addr, std::uint32_t, void* ud) {
    (void)addr;
    (void)ud;
    std::uint64_t rbp = 0, rsp = 0;
    uc_reg_read(uc, UC_X86_REG_RBP, &rbp);
    uc_reg_read(uc, UC_X86_REG_RSP, &rsp);
    if (rbp < 0x1000) return;
    std::uint64_t rva = 0, r140 = 0, caller = 0;
    if (uc_mem_read(uc, rbp + 0x1c8, &rva, 8) != UC_ERR_OK) return;
    uc_mem_read(uc, rbp + 0x140, &r140, 8);
    uc_mem_read(uc, rsp, &caller, 8);
    g_p5_setup2_hits.fetch_add(1);
    std::lock_guard<std::mutex> lk(g_p5_mu);
    if (g_p5_setup2_log.size() < 64) {
        g_p5_setup2_log.emplace_back(rva, caller);
    }
    if (g_p5_tpl2.valid) return;
    if (rva < 0x693a000ULL || rva > 0x7000000ULL) return;
    P5Template t;
    const int gids[16] = {UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RBX,
                          UC_X86_REG_RSP, UC_X86_REG_RBP, UC_X86_REG_RSI, UC_X86_REG_RDI,
                          UC_X86_REG_R8,  UC_X86_REG_R9,  UC_X86_REG_R10, UC_X86_REG_R11,
                          UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15};
    for (int i = 0; i < 16; ++i) uc_reg_read(uc, gids[i], &t.gpr[i]);
    uc_reg_read(uc, UC_X86_REG_RIP, &t.rip);
    uc_reg_read(uc, UC_X86_REG_EFLAGS, &t.rflags);
    const int xids[16] = {UC_X86_REG_XMM0, UC_X86_REG_XMM1, UC_X86_REG_XMM2, UC_X86_REG_XMM3,
                          UC_X86_REG_XMM4, UC_X86_REG_XMM5, UC_X86_REG_XMM6, UC_X86_REG_XMM7,
                          UC_X86_REG_XMM8, UC_X86_REG_XMM9, UC_X86_REG_XMM10, UC_X86_REG_XMM11,
                          UC_X86_REG_XMM12, UC_X86_REG_XMM13, UC_X86_REG_XMM14, UC_X86_REG_XMM15};
    for (int i = 0; i < 16; ++i) uc_reg_read(uc, xids[i], &t.xmm[i]);
    t.frame.assign(0x1500, 0);
    if (uc_mem_read(uc, rbp, t.frame.data(), t.frame.size()) != UC_ERR_OK) return;
    t.rva = rva;
    std::memcpy(&t.rbp_e80, t.frame.data() + 0xe80, 8);
    t.valid = true;
    g_p5_tpl2 = std::move(t);
    g_p5_tpl2_caller = caller;
    g_p5_tpl2_rva = rva;
    (void)r140;
}

struct P5ForceResult {
    bool emu_ok = false;
    bool hit_7c442c = false;
    bool hit_def_7c43fe = false;
    bool hit_alt_b8 = false;
    std::uint64_t alt_iters = 0, def_iters = 0;
    std::uint64_t path_a = 0, path_b = 0;
    std::uint64_t loop_r10 = 0, loop_r9 = 0, loop_rsi = 0, loop_rbx = 0;
    std::uint64_t entry_r10 = 0, entry_r9 = 0, entry_rsi = 0, entry_rbx = 0, entry_r15 = 0,
                  entry_r14 = 0;
    // First store into the scratch page: the loop's r9 there is the run-start seed.
    bool first_wr_valid = false;
    std::uint64_t first_wr_rip = 0, first_wr_r9 = 0, first_wr_r10 = 0, first_wr_rsi = 0,
                  first_wr_r15 = 0, first_wr_rbx = 0;
    std::vector<std::uint8_t> out;
};

struct P5ForceOpts {
    // Alt-loop rail seed: [rbp+0xa0] low dword. -1 = use captured template frame value.
    std::int64_t a0_override = -1;
    // Force the default 0x7c442c loop for any seed: zero r11 at 0x7c43d4 so the
    // 0x1fffff range check falls through to 0x7c43fe, and point rax at scratch there.
    bool force_default_loop = false;
    std::uint64_t scratch = 0x300000000ULL;
};

// page_rva: page identity (RSI = (page_rva>>12)-1, R15 = page_rva>>12).
// seed_rva: run start written to [rbp+0x1278] (setup derives loop r9 from it).
// raw_in/in_len: bytes copied to scratch[0..in_len); scratch beyond is zero.
static bool p5_force_page(const std::vector<std::uint8_t>& dll_img, const P5Template& tpl,
                          std::uint32_t page_rva, std::uint32_t seed_rva,
                          const std::uint8_t* raw_in, std::size_t in_len,
                          P5ForceResult& res, const P5ForceOpts& opts = P5ForceOpts{}) {
    res = P5ForceResult{};
    uc_engine* uc = nullptr;
    if (uc_open(UC_ARCH_X86, UC_MODE_64, &uc) != UC_ERR_OK) return false;
    const std::uint64_t img_sz =
        (static_cast<std::uint64_t>(dll_img.size()) + 0xFFFULL) & ~0xFFFULL;
    const std::uint64_t scratch = 0x300000000ULL;
    const std::uint64_t fakestack = 0x300020000ULL;
    const std::uint64_t fakerbp = 0x300010000ULL;
    bool ok = true;
    do {
        // New engine setup (0x614e17) reads per-page lock records from the low-memory
        // table (record = page_idx * 0x138): tweak selector [rec+0x85], tweak bytes
        // [rec+rcx*4+0x8a..], and gs:[0x60] (gs base 0 -> low page). Mirror the
        // emulator's seeded table (selector 0, tweak32 = 0 via 0xff bytes).
        {
            constexpr std::uint32_t kRecCount = 27000;
            constexpr std::size_t kRecSz = 0x138;
            const std::uint64_t rec_span = static_cast<std::uint64_t>(kRecCount) * kRecSz;
            const std::uint64_t rec_map = (rec_span + 0xFFFULL) & ~0xFFFULL;
            if (uc_mem_map(uc, 0, static_cast<std::size_t>(rec_map), UC_PROT_ALL) != UC_ERR_OK) {
                ok = false; break;
            }
            std::vector<std::uint8_t> rbuf(static_cast<std::size_t>(rec_span), 0);
            for (std::uint32_t ri = 0; ri < kRecCount; ++ri) {
                std::uint8_t* r = rbuf.data() + static_cast<std::size_t>(ri) * kRecSz;
                r[0x35] = 0x20;
                r[0x8a] = r[0x8b] = r[0x8c] = r[0x8d] = 0xff;
            }
            if (uc_mem_write(uc, 0, rbuf.data(), rbuf.size()) != UC_ERR_OK) {
                ok = false; break;
            }
        }
        if (uc_mem_map(uc, kDllBase, img_sz, UC_PROT_ALL) != UC_ERR_OK) { ok = false; break; }
        if (uc_mem_write(uc, kDllBase, dll_img.data(), dll_img.size()) != UC_ERR_OK) {
            ok = false; break;
        }
        if (uc_mem_map(uc, scratch, 0x2000, UC_PROT_ALL) != UC_ERR_OK) { ok = false; break; }
        if (uc_mem_map(uc, fakerbp, 0x2000, UC_PROT_ALL) != UC_ERR_OK) { ok = false; break; }
        if (uc_mem_map(uc, fakestack, 0x4000, UC_PROT_ALL) != UC_ERR_OK) { ok = false; break; }
        if (in_len > 0x1000U) in_len = 0x1000U;
        if (in_len != 0 && uc_mem_write(uc, scratch, raw_in, in_len) != UC_ERR_OK) {
            ok = false; break;
        }
        std::vector<std::uint8_t> frame = tpl.frame;
        if (frame.size() < 0x1300) frame.resize(0x1300, 0);
        std::uint64_t rva64 = seed_rva;
        std::memcpy(frame.data() + 0x1278, &rva64, 8);
        // New engine page identity + destination:
        //  r15 = [rbp+0x1c8] (page RVA); key-table index from [rbp+8] = page index;
        //  record ptr [rbp+0x3e0] = page_index * 0x138;
        //  [rbp+0x1d0] = ([rbp+0x1d0]-[rbp+0x11d0]+[rbp+0x1b8]) & ~0xfff -> solve to scratch.
        const std::uint64_t pidx = static_cast<std::uint64_t>(page_rva >> 12);
        std::uint64_t prva = page_rva, prva_idx = pidx, recptr = pidx * 0x138ULL;
        std::memcpy(frame.data() + 0x1c8, &prva, 8);
        std::memcpy(frame.data() + 8, &prva_idx, 8);
        std::memcpy(frame.data() + 0x3e0, &recptr, 8);
        std::uint64_t f11d0 = 0, f1b8 = 0;
        std::memcpy(&f11d0, frame.data() + 0x11d0, 8);
        std::memcpy(&f1b8, frame.data() + 0x1b8, 8);
        const std::uint64_t dest = scratch + f11d0 - f1b8;
        std::memcpy(frame.data() + 0x1d0, &dest, 8);
        if (uc_mem_write(uc, fakerbp, frame.data(), frame.size()) != UC_ERR_OK) {
            ok = false; break;
        }
        const int gids[16] = {UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RBX,
                              UC_X86_REG_RSP, UC_X86_REG_RBP, UC_X86_REG_RSI, UC_X86_REG_RDI,
                              UC_X86_REG_R8,  UC_X86_REG_R9,  UC_X86_REG_R10, UC_X86_REG_R11,
                              UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15};
        const std::uint64_t page_idx = static_cast<std::uint64_t>(page_rva >> 12);
        const std::uint64_t rsi_v = (page_idx >= 1) ? (page_idx - 1) : 0;
        const std::uint64_t r15_v = page_idx; // entering r15 = RSI + 1
        for (int i = 0; i < 16; ++i) {
            std::uint64_t v = tpl.gpr[i];
            if (i == 4) v = fakestack + 0x3000;
            if (i == 5) v = fakerbp;
            if (i == 6) v = rsi_v;
            if (i == 15) v = r15_v;
            uc_reg_write(uc, gids[i], &v);
        }
        res.entry_r10 = tpl.gpr[10];
        res.entry_r9 = tpl.gpr[9];
        res.entry_rsi = rsi_v;
        res.entry_rbx = tpl.gpr[3];
        res.entry_r15 = r15_v;
        res.entry_r14 = tpl.gpr[14];
        const int xids[16] = {UC_X86_REG_XMM0, UC_X86_REG_XMM1, UC_X86_REG_XMM2, UC_X86_REG_XMM3,
                              UC_X86_REG_XMM4, UC_X86_REG_XMM5, UC_X86_REG_XMM6, UC_X86_REG_XMM7,
                              UC_X86_REG_XMM8, UC_X86_REG_XMM9, UC_X86_REG_XMM10, UC_X86_REG_XMM11,
                              UC_X86_REG_XMM12, UC_X86_REG_XMM13, UC_X86_REG_XMM14, UC_X86_REG_XMM15};
        for (int i = 0; i < 16; ++i) uc_reg_write(uc, xids[i], &tpl.xmm[i]);
        std::uint64_t fl = tpl.rflags;
        uc_reg_write(uc, UC_X86_REG_EFLAGS, &fl);
        uc_hook hk = 0;
        uc_hook_add(uc, &hk, UC_HOOK_CODE,
                    reinterpret_cast<void*>(+[](uc_engine* u, std::uint64_t, std::uint32_t, void* ud) {
                        auto* r = reinterpret_cast<P5ForceResult*>(ud);
                        r->hit_7c442c = true;
                        ++r->def_iters;
                        if (r->def_iters == 1) {
                            uc_reg_read(u, UC_X86_REG_R10, &r->loop_r10);
                            uc_reg_read(u, UC_X86_REG_R9, &r->loop_r9);
                            uc_reg_read(u, UC_X86_REG_RSI, &r->loop_rsi);
                            uc_reg_read(u, UC_X86_REG_RBX, &r->loop_rbx);
                        }
                    }),
                    &res, kDllBase + kP5Loop1Rva, kDllBase + kP5Loop1Rva);
        uc_hook h_gate = 0, h_alt_b8 = 0;
        if (opts.force_default_loop) {
            // Gate at 0x614fda: cmp r11,rcx; jae alt. Zero r11 so the range check
            // always falls through to the 0x615049 loop (and set hit_def flag).
            uc_hook_add(uc, &h_gate, UC_HOOK_CODE,
                        reinterpret_cast<void*>(+[](uc_engine* u, std::uint64_t, std::uint32_t, void* ud) {
                            auto* r = reinterpret_cast<P5ForceResult*>(ud);
                            r->hit_def_7c43fe = true;
                            std::uint64_t z = 0;
                            uc_reg_write(u, UC_X86_REG_R11, &z);
                        }),
                        &res, kDllBase + kP5GateRva, kDllBase + kP5GateRva);
        }
        uc_hook_add(uc, &h_alt_b8, UC_HOOK_CODE,
                    reinterpret_cast<void*>(+[](uc_engine*, std::uint64_t, std::uint32_t, void* ud) {
                        auto* r = reinterpret_cast<P5ForceResult*>(ud);
                        r->hit_alt_b8 = true;
                        ++r->alt_iters;
                    }),
                    &res, kDllBase + kP5AltRva, kDllBase + kP5AltRva);
        uc_hook hw = 0;
        uc_hook_add(uc, &hw, UC_HOOK_MEM_WRITE,
                    reinterpret_cast<void*>(+[](uc_engine* u, uc_mem_type, std::uint64_t,
                                                int, std::int64_t, void* ud) {
                        auto* r = reinterpret_cast<P5ForceResult*>(ud);
                        if (r->first_wr_valid) return;
                        r->first_wr_valid = true;
                        r->first_wr_rip = 0;
                        uc_reg_read(u, UC_X86_REG_RIP, &r->first_wr_rip);
                        uc_reg_read(u, UC_X86_REG_R9, &r->first_wr_r9);
                        uc_reg_read(u, UC_X86_REG_R10, &r->first_wr_r10);
                        uc_reg_read(u, UC_X86_REG_RSI, &r->first_wr_rsi);
                        uc_reg_read(u, UC_X86_REG_R15, &r->first_wr_r15);
                        uc_reg_read(u, UC_X86_REG_RBX, &r->first_wr_rbx);
                    }),
                    &res, scratch, scratch + 0xFFFULL);
        const uc_err e =
            uc_emu_start(uc, kDllBase + kP5SetupRva, kDllBase + kP5ExitRva, 0, 5000000);
        if (e == UC_ERR_OK) {
            res.out.assign(0x1000, 0);
            if (uc_mem_read(uc, scratch, res.out.data(), 0x1000) == UC_ERR_OK) res.emu_ok = true;
            else ok = false;
        } else {
            if (std::getenv("KESTREL_P5_DBG") != nullptr) {
                std::uint64_t rip = 0;
                uc_reg_read(uc, UC_X86_REG_RIP, &rip);
                std::cout << "[P5-DBG] emu err=" << e << " rip=dll+0x" << std::hex
                          << (rip >= kDllBase ? rip - kDllBase : rip) << std::dec << "\n";
            }
            ok = false;
        }
    } while (false);
    uc_close(uc);
    return ok && res.emu_ok;
}

static void hook_probe3c_write_cb(uc_engine* uc, uc_mem_type, std::uint64_t addr, int size,
                                  std::int64_t value, void* ud) {
    auto* st = reinterpret_cast<EmuState*>(ud);
    if (st->secret_base == 0) return;
    const std::uint64_t rva = addr - st->secret_base;
    if (rva < 0x3000 || rva >= 0x5000) return;
    std::uint64_t rip = 0;
    uc_reg_read(uc, UC_X86_REG_RIP, &rip);
    const std::uint64_t seq = ++g_probe3c_seq;
    std::ostringstream os;
    os << "seq=" << seq << " W page=0x" << std::hex << (rva & ~0xFFFULL) << " rip_rva=0x"
       << (rip - kDllBase) << " off=0x" << (rva & 0xFFFULL) << " size=" << std::dec << size
       << " val=0x" << std::hex << (static_cast<std::uint64_t>(value) & ((size >= 8) ? ~0ULL : ((1ULL << (size * 8)) - 1ULL)));
    probe3c_emit(os.str());
}

static void hook_syscall_cb(uc_engine* uc, void* ud) {
    auto* st = reinterpret_cast<EmuState*>(ud);
    ++st->dbg_syscalls;
    std::uint64_t rax = 0, r10 = 0, rdx = 0, r8 = 0, r9 = 0, rsp = 0, rip = 0;
    uc_reg_read(uc, UC_X86_REG_RAX, &rax);
    uc_reg_read(uc, UC_X86_REG_R10, &r10);
    uc_reg_read(uc, UC_X86_REG_RDX, &rdx);
    uc_reg_read(uc, UC_X86_REG_R8, &r8);
    uc_reg_read(uc, UC_X86_REG_R9, &r9);
    uc_reg_read(uc, UC_X86_REG_RSP, &rsp);
    uc_reg_read(uc, UC_X86_REG_RIP, &rip);

    if (g_ev_trace) {
        tl_ev_sys_n = g_ev_sys_seq.fetch_add(1) + 1;
        std::cout << "[EVSYS " << std::dec << tl_ev_sys_n << "] " << ev_regs(uc) << "\n";
    }

    // 3c: before-state of secret_base pages 0x3000/0x4000 at each DLL syscall site.
    const bool probe_site = (rip == kDllBase + 0x7c613fULL || rip == kDllBase + 0x7c64ccULL);
    std::uint64_t probe_h3000_b = 0, probe_h4000_b = 0;
    if (probe_site && st->secret_base != 0) {
        probe_h3000_b = probe3c_hash(uc, st->secret_base + 0x3000ULL);
        probe_h4000_b = probe3c_hash(uc, st->secret_base + 0x4000ULL);
        // probe4 4b: raw page 0x145000 state at every site fire.
        {
            const std::uint64_t h = probe3c_hash(uc, st->secret_base + kP4Raw[0]);
            g_p4_site_fires.fetch_add(1, std::memory_order_relaxed);
            std::uint64_t f = g_p4_site_hash_first.load(std::memory_order_relaxed);
            if (f == 0) {
                if (g_p4_site_hash_first.compare_exchange_strong(f, h, std::memory_order_relaxed)) {
                    std::uint8_t pb[64]{};
                    uc_mem_read(uc, st->secret_base + kP4Raw[0], pb, sizeof(pb));
                    std::lock_guard<std::mutex> lk(g_p4_mu);
                    g_p4_site_first_hex = p4_hex(pb, sizeof(pb));
                    g_p4_site_hash_last.store(h, std::memory_order_relaxed);
                }
            } else if (h != g_p4_site_hash_last.load(std::memory_order_relaxed)) {
                g_p4_site_hash_changes.fetch_add(1, std::memory_order_relaxed);
                g_p4_site_hash_last.store(h, std::memory_order_relaxed);
                std::uint8_t pb[64]{};
                uc_mem_read(uc, st->secret_base + kP4Raw[0], pb, sizeof(pb));
                std::lock_guard<std::mutex> lk(g_p4_mu);
                g_p4_site_last_hex = p4_hex(pb, sizeof(pb));
            }
        }
        // probe4 4c: which raw pages are targeted by NtProtect calls at these sites.
        if (rdx != 0) {
            std::uint64_t base_v = 0;
            if (uc_mem_read(uc, rdx, &base_v, 8) == UC_ERR_OK) {
                for (int i = 0; i < 7; ++i) {
                    const std::uint64_t pg = st->secret_base + kP4Raw[i];
                    if (base_v >= pg && base_v < pg + 0x1000ULL) {
                        g_p4_protect_targets[i].fetch_add(1);
                    }
                }
            }
        }
    }

    const std::uint32_t ssn = static_cast<std::uint32_t>(rax & 0xFFFU);
    auto it = st->ssn_to_name.find(ssn);
    const std::string fn = (it != st->ssn_to_name.end()) ? it->second : "";
    // 1c: log rax (syscall number) + args at EVERY fire of the two known decrypt-hook
    // sites (both sites, per run), including fires that never reach the capture branch.
    if (st->decrypt_log && (rip == kDllBase + 0x7c613fULL || rip == kDllBase + 0x7c64ccULL)) {
        std::uint64_t site_caller = 0;
        if (rsp >= 0x10000ULL) uc_mem_read(uc, rsp, &site_caller, 8);
        st->decrypt_log->record_site(st->decrypt_worker,
                                     static_cast<std::uint32_t>(rip - kDllBase),
                                     rax, ssn, fn, r10, rdx, r8, r9, rsp, site_caller);
    }
    if (!st->quiet && g_log_after_winsta && fn != "ZwQueryInformationProcess" && fn != "NtQueryInformationProcess" &&
        fn != "ZwQuerySystemInformation" && fn != "NtQuerySystemInformation" &&
        fn != "ZwQueryVirtualMemory" && fn != "NtQueryVirtualMemory" &&
        fn != "ZwSetInformationProcess" && fn != "NtSetInformationProcess") {
        std::cout << "[SYS] ssn=0x" << std::hex << ssn << " (" << (fn.empty() ? "?" : fn)
                  << ") r10=0x" << r10 << " rdx=0x" << rdx << " r8=0x" << r8 << " r9=0x" << r9
                  << " rip=0x" << rip << std::dec << "\n";
    }

    std::uint64_t ret = 0xC0000002ULL; // STATUS_NOT_IMPLEMENTED
    if (fn == "NtAllocateVirtualMemory" || fn == "ZwAllocateVirtualMemory") {
        std::uint64_t req_sz = 0;
        if (r9 != 0) uc_mem_read(uc, r9, &req_sz, 8);
        std::uint64_t base = emu_alloc(*st, req_sz ? req_sz : 0x1000, true);
        if (rdx != 0) uc_mem_write(uc, rdx, &base, 8);
        if (r9 != 0) {
            std::uint64_t aligned = (req_sz + 0xFFFULL) & ~0xFFFULL;
            uc_mem_write(uc, r9, &aligned, 8);
        }
        ret = 0;
    } else if (fn == "NtProtectVirtualMemory" || fn == "ZwProtectVirtualMemory") {
        std::uint64_t base_v = 0, sz_v = 0;
        if (rdx != 0) uc_mem_read(uc, rdx, &base_v, 8);
        if (r8 != 0) uc_mem_read(uc, r8, &sz_v, 8);
        if (st->secret_base != 0 && base_v >= kExeBase && base_v + 0x1000ULL <= kExeBase + st->exe_image_size &&
            sz_v == 0x1000ULL && (r9 == 0x20 || r9 == 0x40)) {
            std::uint8_t pg[0x1000];
            const std::uint64_t rva = base_v - kExeBase;
            if (uc_mem_read(uc, st->secret_base + rva, pg, sizeof(pg)) == UC_ERR_OK) {
                if (st->decrypt_log) {
                    std::uint64_t caller = 0;
                    uc_mem_read(uc, rsp, &caller, 8);
                    st->decrypt_log->record(st->decrypt_worker, static_cast<std::uint32_t>(rva),
                                            caller, rip, rax, ssn, r10, rdx, r8, r9, rsp);
                }
                // Shadow first, before anything is armed or written to a sink/output.
                if (st->shadow) shadow_capture(*st->shadow, static_cast<std::uint32_t>(rva), pg, sizeof(pg));
                if (st->page_sink) {
                    // Worker-private sink (Pass 1): no shared state, no lock.
                    (*st->page_sink)[static_cast<std::uint32_t>(rva)].assign(pg, pg + sizeof(pg));
                } else if (st->out_text && rva >= st->out_text_rva && rva + 0x1000ULL <= st->out_text_end) {
                    std::memcpy(st->out_text->data() + (rva - st->out_text_rva), pg, sizeof(pg));
                } else {
                    uc_mem_write(uc, base_v, pg, sizeof(pg));
                }
            }
        }
        if (r9 == 0x80) {
            std::cout << "[VPROT] base=0x" << std::hex << base_v << " sz=0x" << sz_v
                      << " prot=0x" << r9 << " rip=0x" << rip << std::dec << "\n";
        }
        std::uint64_t out_ptr = 0;
        uc_mem_read(uc, rsp + 0x28, &out_ptr, 8);
        std::uint64_t old_p = 0x20;
        if (out_ptr != 0) uc_mem_write(uc, out_ptr, &old_p, 4);
        ret = 0;
    } else if (fn == "NtFreeVirtualMemory" || fn == "ZwFreeVirtualMemory" ||
               fn == "NtClose" || fn == "ZwClose" ||
               fn == "NtSetInformationProcess" || fn == "ZwSetInformationProcess") {
        ret = 0;
    } else if (fn == "NtSetInformationThread" || fn == "ZwSetInformationThread") {
        if (r10 == ~0ULL) {
            ret = 0xC0000024ULL; // STATUS_OBJECT_TYPE_MISMATCH
        } else if (rdx == 0x11 && (r8 != 0 || r9 != 0)) {
            ret = 0xC0000004ULL; // STATUS_INFO_LENGTH_MISMATCH
        } else {
            if (rdx == 0x11) st->thread_hidden = true;
            ret = 0;
        }
    } else if (fn == "NtGetContextThread" || fn == "ZwGetContextThread") {
        if (rdx != 0) {
            std::uint32_t flags = 0;
            uc_mem_read(uc, rdx + 0x30, &flags, 4);
            CONTEXT ctx{};
            ctx.ContextFlags = flags;
            uc_mem_write(uc, rdx, &ctx, sizeof(ctx));
        }
        ret = 0;
    } else if (fn == "NtSetContextThread" || fn == "ZwSetContextThread") {
        ret = 0;
    } else if (fn == "NtQueryInformationThread" || fn == "ZwQueryInformationThread") {
        std::uint64_t ret_len_ptr = 0;
        uc_mem_read(uc, rsp + 0x28, &ret_len_ptr, 8);
        if (rdx == 0x11) { // ThreadHideFromDebugger
            if (r9 < 1 || r8 == 0) {
                ret = 0xC0000004ULL;
            } else {
                std::uint8_t v = st->thread_hidden ? 1 : 0;
                uc_mem_write(uc, r8, &v, 1);
                std::uint32_t wrote = 1;
                if (ret_len_ptr != 0) uc_mem_write(uc, ret_len_ptr, &wrote, 4);
                ret = 0;
            }
        } else if (rdx == 9 && r8 != 0 && r9 >= 8) { // ThreadQuerySetWin32StartAddress
            std::uint64_t start_va = kExeBase + 0x1000;
            uc_mem_write(uc, r8, &start_va, 8);
            std::uint32_t wrote = 8;
            if (ret_len_ptr != 0) uc_mem_write(uc, ret_len_ptr, &wrote, 4);
            ret = 0;
        } else if (rdx == 0 && r8 != 0 && r9 >= 48) { // ThreadBasicInformation
            std::uint64_t tbi[6]{};
            tbi[1] = kTebBase;
            tbi[2] = 0x1234;
            tbi[3] = 0x5678;
            uc_mem_write(uc, r8, tbi, sizeof(tbi));
            std::uint32_t wrote = 48;
            if (ret_len_ptr != 0) uc_mem_write(uc, ret_len_ptr, &wrote, 4);
            ret = 0;
        } else {
            if (r8 != 0 && r9 > 0 && r9 <= 0x1000) {
                std::vector<std::uint8_t> z(static_cast<std::size_t>(r9), 0);
                uc_mem_write(uc, r8, z.data(), z.size());
            }
            std::uint32_t wrote = static_cast<std::uint32_t>(r9);
            if (ret_len_ptr != 0) uc_mem_write(uc, ret_len_ptr, &wrote, 4);
            ret = 0;
        }
    } else if (fn == "NtDuplicateObject" || fn == "ZwDuplicateObject") {
        std::uint64_t h = st->next_dup_h++;
        if (r9 != 0) uc_mem_write(uc, r9, &h, 8);
        ret = 0;
    } else if (fn == "NtQuerySystemInformation" || fn == "ZwQuerySystemInformation") {
        if (r10 == 76 && rdx != 0 && r8 >= 0x10) {
            std::uint32_t hdr[4]{};
            uc_mem_read(uc, rdx, hdr, sizeof(hdr));
            if (hdr[0] == 0x41435049 && hdr[1] == 0) { // ACPI Enumerate -> only 1 table ('FACP') for speed
                const std::uint32_t need = 0x14;
                if (r8 < need) {
                    hdr[3] = 4;
                    uc_mem_write(uc, rdx, hdr, sizeof(hdr));
                    if (r9 != 0) uc_mem_write(uc, r9, &need, 4);
                    ret = 0xC0000023ULL;
                } else {
                    hdr[3] = 4;
                    uc_mem_write(uc, rdx, hdr, sizeof(hdr));
                    std::uint32_t tid = 0x50434146U; // 'FACP'
                    uc_mem_write(uc, rdx + 0x10, &tid, 4);
                    if (r9 != 0) uc_mem_write(uc, r9, &need, 4);
                    ret = 0;
                }
            } else {
                using NtQsiFn = LONG(NTAPI*)(ULONG, PVOID, ULONG, PULONG);
                static auto real_ntqsi = reinterpret_cast<NtQsiFn>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation"));
                std::vector<std::uint8_t> buf(static_cast<std::size_t>(r8), 0);
                uc_mem_read(uc, rdx, buf.data(), buf.size());
                ULONG ret_len = 0;
                LONG st_nt = real_ntqsi ? real_ntqsi(76, buf.data(), static_cast<ULONG>(buf.size()), &ret_len) : -1;
                uc_mem_write(uc, rdx, buf.data(), buf.size());
                if (r9 != 0) uc_mem_write(uc, r9, &ret_len, 4);
                ret = static_cast<std::uint32_t>(st_nt);
            }
        } else if (r10 == 35) { // SystemKernelDebuggerInformation
            const std::uint32_t need = 2;
            if (r8 < need || rdx == 0) {
                if (r9 != 0) uc_mem_write(uc, r9, &need, 4);
                ret = 0xC0000004ULL;
            } else {
                const std::uint8_t kd[2] = {0, 1}; // KernelDebuggerEnabled=0, KernelDebuggerNotPresent=1
                uc_mem_write(uc, rdx, kd, 2);
                if (r9 != 0) uc_mem_write(uc, r9, &need, 4);
                ret = 0;
            }
        } else if (r10 == 57) { // SystemExtendedProcessInformation
            const std::uint32_t need = 0x180;
            if (r8 < need || rdx == 0) {
                if (r9 != 0) uc_mem_write(uc, r9, &need, 4);
                ret = 0xC0000004ULL;
            } else {
                std::vector<std::uint8_t> spi(need, 0);
                std::uint32_t nthr = 1;
                std::memcpy(spi.data() + 0x04, &nthr, 4);
                std::uint64_t pid = 0x1234, tid = 0x5678;
                std::memcpy(spi.data() + 0x50, &pid, 8);
                // SYSTEM_EXTENDED_THREAD_INFORMATION at +0x100
                std::uint64_t start_va = kExeBase + 0x1000;
                std::uint64_t stk_top = kStackBase + 0x100000ULL, stk_lim = kStackBase, teb_va = kTebBase;
                std::memcpy(spi.data() + 0x130, &start_va, 8); // StartAddress
                std::memcpy(spi.data() + 0x138, &pid, 8);      // ClientId.UniqueProcess
                std::memcpy(spi.data() + 0x140, &tid, 8);      // ClientId.UniqueThread
                std::memcpy(spi.data() + 0x150, &stk_top, 8);  // StackBase
                std::memcpy(spi.data() + 0x158, &stk_lim, 8);  // StackLimit
                std::memcpy(spi.data() + 0x160, &start_va, 8); // Win32StartAddress
                std::memcpy(spi.data() + 0x168, &teb_va, 8);   // TebBase
                uc_mem_write(uc, rdx, spi.data(), spi.size());
                if (r9 != 0) uc_mem_write(uc, r9, &need, 4);
                ret = 0;
            }
        } else if (r10 == 77) { // SystemModuleInformationEx
            using NtQsiFn = LONG(NTAPI*)(ULONG, PVOID, ULONG, PULONG);
            static auto real_ntqsi = reinterpret_cast<NtQsiFn>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation"));
            std::vector<std::uint8_t> buf(static_cast<std::size_t>(std::max<std::uint64_t>(r8, 8)), 0);
            ULONG ret_len = 0;
            LONG st_nt = real_ntqsi ? real_ntqsi(77, r8 ? buf.data() : nullptr, static_cast<ULONG>(r8), &ret_len) : -1;
            if (rdx != 0 && r8 > 0) uc_mem_write(uc, rdx, buf.data(), static_cast<std::size_t>(r8));
            if (r9 != 0) uc_mem_write(uc, r9, &ret_len, 4);
            ret = static_cast<std::uint32_t>(st_nt);
        } else if (r10 == 103 && rdx != 0 && r8 >= 8) {
            std::uint32_t ci[2] = {8, 1}; // Length=8, CODEINTEGRITY_OPTION_ENABLED=1
            uc_mem_write(uc, rdx, ci, sizeof(ci));
            std::uint32_t wrote = 8;
            if (r9 != 0) uc_mem_write(uc, r9, &wrote, 4);
            ret = 0;
        } else if (r8 == 0 || rdx == 0) {
            std::uint32_t need = 0x40;
            if (r9 != 0) uc_mem_write(uc, r9, &need, 4);
            ret = 0xC0000004ULL; // STATUS_INFO_LENGTH_MISMATCH
        } else {
            const std::size_t zs = std::min<std::size_t>(static_cast<std::size_t>(r8), 0x10000);
            std::vector<std::uint8_t> z(zs, 0);
            uc_mem_write(uc, rdx, z.data(), zs);
            std::uint32_t wrote = static_cast<std::uint32_t>(std::min<std::size_t>(zs, 0x40));
            if (r9 != 0) uc_mem_write(uc, r9, &wrote, 4);
            ret = 0;
        }
        if (r10 != 76) {
            std::cout << "[SYSCALL] " << fn << "(cls=" << std::dec << r10 << ", buf=0x" << std::hex << rdx
                      << ", len=0x" << r8 << ") -> 0x" << ret << std::dec << "\n";
        }
    } else if (fn == "NtOpenProcessToken" || fn == "ZwOpenProcessToken") {
        std::cout << "[TRACE before ZwOpenProcessToken] last blocks:";
        for (std::size_t i = 0; i < 32; ++i) {
            std::cout << " 0x" << std::hex << g_ring[(g_ring_pos - 32 + i) & 63];
        }
        std::cout << std::dec << "\n";
        std::uint64_t tok = 0x200;
        if (r8 != 0) uc_mem_write(uc, r8, &tok, 8);
        ret = 0;
        std::cout << "[SYSCALL] " << fn << "(proc=0x" << std::hex << r10 << ", access=0x" << rdx << ") -> 0\n" << std::dec;
    } else if (fn == "NtQueryInformationToken" || fn == "ZwQueryInformationToken") {
        std::uint64_t ret_len_ptr = 0;
        uc_mem_read(uc, rsp + 0x28, &ret_len_ptr, 8);
        std::uint32_t need = (rdx == 1) ? 0x20U : 4U;
        if (r9 < need || r8 == 0) {
            if (ret_len_ptr != 0) uc_mem_write(uc, ret_len_ptr, &need, 4);
            ret = 0xC0000023ULL; // STATUS_BUFFER_TOO_SMALL
        } else {
            std::vector<std::uint8_t> z(std::min<std::size_t>(static_cast<std::size_t>(r9), 0x1000), 0);
            if (rdx == 1 && z.size() >= 0x20) { // TokenUser
                std::uint64_t sid_ptr = r8 + 0x10;
                std::memcpy(z.data(), &sid_ptr, 8);
                const std::uint8_t sid[12] = {0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x12, 0x00, 0x00, 0x00};
                std::memcpy(z.data() + 0x10, sid, sizeof(sid));
            }
            uc_mem_write(uc, r8, z.data(), z.size());
            std::uint32_t wrote = static_cast<std::uint32_t>(z.size());
            if (ret_len_ptr != 0) uc_mem_write(uc, ret_len_ptr, &wrote, 4);
            ret = 0;
        }
        std::cout << "[SYSCALL] " << fn << "(tok=0x" << std::hex << r10 << ", cls=" << std::dec << rdx
                  << ", len=0x" << std::hex << r9 << ") -> 0x" << ret << std::dec << "\n";
    } else if (fn == "NtCreateSection" || fn == "ZwCreateSection") {
        std::uint64_t sz = 0;
        if (r9 != 0) uc_mem_read(uc, r9, &sz, 8);
        std::uint32_t alloc_attr = 0;
        std::uint64_t fh = 0;
        uc_mem_read(uc, rsp + 0x30, &alloc_attr, 4);
        uc_mem_read(uc, rsp + 0x38, &fh, 8);
        const std::vector<std::uint8_t>* fdata = nullptr;
        auto fit = st->file_data.find(fh);
        if (fit != st->file_data.end()) fdata = fit->second;
        if (sz == 0) sz = fdata ? fdata->size() : 0x10000ULL;
        if (sz > 0x20000000ULL) sz = 0x10000ULL;
        std::uint64_t h = st->next_sec++;
        st->sections[h] = sz;
        if (fdata) st->sec_data[h] = fdata;
        if (r10 != 0) uc_mem_write(uc, r10, &h, 8);
        std::cout << "[SEC] create h=0x" << std::hex << h << " sz=0x" << sz << " fh=0x" << fh << " attr=0x" << alloc_attr << std::dec << "\n";
        ret = 0;
    } else if (fn == "NtMapViewOfSection" || fn == "ZwMapViewOfSection") {
        auto sit = st->sections.find(r10);
        std::uint64_t sz = (sit != st->sections.end()) ? sit->second : 0x10000;
        std::uint64_t off_ptr = 0, vs_ptr = 0, sec_off = 0, view_sz = 0;
        uc_mem_read(uc, rsp + 0x30, &off_ptr, 8);
        uc_mem_read(uc, rsp + 0x38, &vs_ptr, 8);
        if (off_ptr != 0) uc_mem_read(uc, off_ptr, &sec_off, 8);
        if (vs_ptr != 0) uc_mem_read(uc, vs_ptr, &view_sz, 8);
        std::uint64_t map_sz = (view_sz > 0 && view_sz <= sz) ? view_sz : sz;
        std::uint64_t req_base = 0;
        if (r8 != 0) uc_mem_read(uc, r8, &req_base, 8);
        std::uint64_t base = 0;
        if (req_base != 0) {
            base = req_base & ~0xFFFULL;
            const std::uint64_t aligned = (map_sz + 0xFFFULL) & ~0xFFFULL;
            uc_mem_map(uc, base, aligned, UC_PROT_ALL);
        } else {
            base = emu_alloc(*st, map_sz, true);
        }
        {
            const bool wdbg = (std::getenv("KESTREL_WATCH_DLL") != nullptr);
            if (wdbg && map_sz == 0x44000 && base < kDllBase) {
                static int g_low_writes = 0;
                static std::uint64_t g_low_base = 0;
                g_low_base = base;
                uc_hook low_hk = 0;
                uc_hook_add(uc, &low_hk, UC_HOOK_MEM_WRITE,
                            reinterpret_cast<void*>(+[](uc_engine* u, uc_mem_type, std::uint64_t addr, int size, std::int64_t value, void* ud) {
                                auto* cnt = reinterpret_cast<int*>(ud);
                                if (++(*cnt) <= 100) {
                                    std::uint64_t rip = 0;
                                    uc_reg_read(u, UC_X86_REG_RIP, &rip);
                                    std::cout << "[LOWWATCH] addr=0x" << std::hex << addr << " size=0x" << size
                                              << " val=0x" << (std::uint64_t)value << " rip=0x" << rip << std::dec << "\n";
                                }
                            }),
                            &g_low_writes, base + 0x1b6e0ULL, base + 0x1b6e0ULL);
            }
            if (wdbg && base >= kDllBase && base < kDllBase + 0x2000000ULL && map_sz >= 0x3c000 && map_sz <= 0x46000) {
                std::uint64_t sv = 0;
                auto sd2 = st->sec_data.find(r10);
                if (sd2 != st->sec_data.end() && sd2->second && sec_off + 0x1b6e0 + 8 <= sd2->second->size()) {
                    std::memcpy(&sv, sd2->second->data() + sec_off + 0x1b6e0, 8);
                } else {
                    auto sm2 = st->sec_first_map.find(r10);
                    if (sm2 != st->sec_first_map.end()) uc_mem_read(uc, sm2->second + 0x1b6e0, &sv, 8);
                }
                std::cout << "[REMAPDBG] h=0x" << std::hex << r10 << " base=0x" << base << " map_sz=0x" << map_sz
                          << " src_1b6e0=0x" << sv << std::dec << "\n";
            }
        }
        auto sdit = st->sec_data.find(r10);
        if (sdit != st->sec_data.end() && sdit->second && sec_off < sdit->second->size()) {
            const std::size_t avail = sdit->second->size() - static_cast<std::size_t>(sec_off);
            const std::size_t to_copy = std::min<std::size_t>(avail, static_cast<std::size_t>(map_sz));
            uc_mem_write(uc, base, sdit->second->data() + sec_off, to_copy);
        } else {
            auto smit = st->sec_first_map.find(r10);
            if (smit != st->sec_first_map.end() && smit->second != base) {
                if (base == kExeBase) {
                    st->secret_base = smit->second;
                    std::cout << "[+] Detected SecretBase alias = 0x" << std::hex << st->secret_base << std::dec << "\n";
                    uc_hook probe_hk = 0;
                    uc_hook_add(uc, &probe_hk, UC_HOOK_MEM_WRITE,
                                reinterpret_cast<void*>(hook_probe3c_write_cb), st,
                                st->secret_base + 0x3000ULL, st->secret_base + 0x4FFFU);
                    uc_hook p4_code = 0, p4_write = 0;
                    uc_hook_add(uc, &p4_code, UC_HOOK_CODE, reinterpret_cast<void*>(hook_p4_loop_entry_cb),
                                st, kDllBase + kP5Loop1Rva, kDllBase + kP5Loop1Rva);
                    uc_hook_add(uc, &p4_write, UC_HOOK_MEM_WRITE, reinterpret_cast<void*>(hook_p4_write_cb),
                                st, st->secret_base + 0x1000ULL, st->secret_base + 0x6939FF9ULL);
                    uc_hook p5_code = 0;
                    uc_hook_add(uc, &p5_code, UC_HOOK_CODE,
                                reinterpret_cast<void*>(hook_p5_setup_cb), st,
                                kDllBase + kP5SetupRva, kDllBase + kP5SetupRva);
                    uc_hook p5_code2 = 0;
                    uc_hook_add(uc, &p5_code2, UC_HOOK_CODE,
                                reinterpret_cast<void*>(hook_p5_setup2_cb), st,
                                kDllBase + kP5Setup2Rva, kDllBase + kP5Setup2Rva);
                    if (std::getenv("KESTREL_WATCH_RDATA_PTR") != nullptr) {
                        auto wr_cb = reinterpret_cast<void*>(+[](uc_engine* u, uc_mem_type, std::uint64_t addr,
                                                                  int size, std::int64_t value, void*) {
                            std::uint64_t rip = 0, rbp = 0, rsp = 0;
                            uc_reg_read(u, UC_X86_REG_RIP, &rip);
                            uc_reg_read(u, UC_X86_REG_RBP, &rbp);
                            uc_reg_read(u, UC_X86_REG_RSP, &rsp);
                            const std::uint64_t rva = addr & 0xFFFFFFULL;
                            (void)rva;
                            std::cout << "[WATCHRDATA] addr=0x" << std::hex << addr
                                      << " size=" << std::dec << size << " val=0x" << std::hex
                                      << static_cast<std::uint64_t>(value) << " rip=0x" << rip
                                      << " rbp=0x" << rbp << " rsp=0x" << rsp << std::dec << "\n";
                        });
                        uc_hook h_wr_sec = 0, h_wr_exe = 0;
                        uc_hook_add(uc, &h_wr_sec, UC_HOOK_MEM_WRITE, wr_cb, nullptr,
                                    st->secret_base + 0x693cbc0ULL, st->secret_base + 0x693cc00ULL);
                        uc_hook_add(uc, &h_wr_exe, UC_HOOK_MEM_WRITE, wr_cb, nullptr,
                                    kExeBase + 0x693cbc0ULL, kExeBase + 0x693cc00ULL);
                    }
                }
                std::vector<std::uint8_t> tmp(static_cast<std::size_t>(map_sz));
                if (uc_mem_read(uc, smit->second, tmp.data(), tmp.size()) == UC_ERR_OK) {
                    uc_mem_write(uc, base, tmp.data(), tmp.size());
                }
            }
        }
        if (std::getenv("KESTREL_WATCH_DLL") != nullptr && base >= kDllBase && base < kDllBase + 0x2000000ULL && map_sz >= 0x3c000 && map_sz <= 0x46000) {
            std::uint64_t av = 0;
            uc_mem_read(uc, base + 0x1b6e0, &av, 8);
            std::cout << "[REMAPPOST] h=0x" << std::hex << r10 << " base=0x" << base << " val_1b6e0=0x" << av << std::dec << "\n";
        }
        if (st->sec_first_map.find(r10) == st->sec_first_map.end()) {
            st->sec_first_map[r10] = base;
        }
        if (r8 != 0) uc_mem_write(uc, r8, &base, 8);
        if (vs_ptr != 0) uc_mem_write(uc, vs_ptr, &map_sz, 8);
        std::cout << "[SEC] map h=0x" << std::hex << r10 << " -> base=0x" << base << " sz=0x" << map_sz << std::dec << "\n";
        ret = 0;
    } else if (fn == "NtUnmapViewOfSection" || fn == "ZwUnmapViewOfSection") {
        ret = 0;
    } else if (fn == "NtOpenMutant" || fn == "ZwOpenMutant") {
        ret = 0xC0000034ULL; // STATUS_OBJECT_NAME_NOT_FOUND
    } else if (fn == "NtCreateMutant" || fn == "ZwCreateMutant") {
        std::uint64_t h = st->next_mut++;
        if (r10 != 0) uc_mem_write(uc, r10, &h, 8);
        ret = 0;
    } else if (fn == "NtCreateThreadEx" || fn == "ZwCreateThreadEx") {
        std::uint64_t start_routine = 0, arg = 0;
        std::uint32_t flags = 0;
        uc_mem_read(uc, rsp + 0x28, &start_routine, 8);
        uc_mem_read(uc, rsp + 0x30, &arg, 8);
        uc_mem_read(uc, rsp + 0x38, &flags, 4);
        std::uint64_t h = st->next_thr_ex++;
        if (r10 != 0) uc_mem_write(uc, r10, &h, 8);
        st->last_thread_start = start_routine;
        st->last_thread_arg = arg;
        ret = 0;
        std::cout << "[SYSCALL] " << fn << "(start=0x" << std::hex << start_routine
                  << ", arg=0x" << arg << ", flags=0x" << flags << ") -> h=0x" << h << std::dec << "\n";
    } else if (fn == "NtSystemDebugControl" || fn == "ZwSystemDebugControl") {
        ret = 0xC0000354ULL; // STATUS_DEBUGGER_INACTIVE
    } else if (fn == "NtOpenFile" || fn == "ZwOpenFile") {
        std::uint64_t ustr = 0, buf = 0;
        std::uint16_t len = 0;
        if (r8 != 0) {
            uc_mem_read(uc, r8 + 0x10, &ustr, 8);
            if (ustr != 0) {
                uc_mem_read(uc, ustr, &len, 2);
                uc_mem_read(uc, ustr + 8, &buf, 8);
            }
        }
        std::string path = read_wstr_ascii(uc, buf, std::min<std::size_t>(len / 2, 260));
        std::cout << "[ZwOpenFile] path='" << path << "'\n";
        if (path.find("HarddiskVolume") != std::string::npos) {
            std::cout << "[TRACE before HarddiskVolume] last blocks:";
            for (std::size_t i = 0; i < 32; ++i) {
                std::cout << " 0x" << std::hex << g_ring[(g_ring_pos - 32 + i) & 63];
            }
            std::cout << std::dec << "\n";
        }
        if (path == "\\??\\") {
            std::uint64_t h = st->next_file++;
            if (r10 != 0) uc_mem_write(uc, r10, &h, 8);
            g_trace_blocks = true;
            ret = 0;
        } else {
            ret = 0xC0000034ULL; // STATUS_OBJECT_NAME_NOT_FOUND
        }
    } else if (fn == "NtCreateFile" || fn == "ZwCreateFile") {
        std::uint64_t ustr = 0, buf = 0;
        std::uint16_t len = 0;
        if (r8 != 0) {
            uc_mem_read(uc, r8 + 0x10, &ustr, 8);
            if (ustr != 0) {
                uc_mem_read(uc, ustr, &len, 2);
                uc_mem_read(uc, ustr + 8, &buf, 8);
            }
        }
        std::string path = read_wstr_ascii(uc, buf, std::min<std::size_t>(len / 2, 260));
        std::cout << "[ZwCreateFile] path='" << path << "' access=0x" << std::hex << rdx << std::dec << "\n";
        std::uint64_t h = st->next_cf++;
        const std::string lp = to_lower(path);
        st->file_paths[h] = lp;
        if (lp.find("robloxplayerbeta.dll") != std::string::npos) {
            st->file_sizes[h] = st->dll_file_size;
            st->file_data[h] = st->dll_bytes;
        } else if (lp.find("robloxplayerbeta.exe") != std::string::npos) {
            st->file_sizes[h] = st->exe_file_size;
            st->file_data[h] = st->exe_bytes;
        } else if (st->temp_files.count(lp)) {
            auto& tf = st->temp_files[lp];
            st->file_sizes[h] = tf.size();
            st->file_data[h] = &tf;
        } else if (lp.rfind("\\??\\", 0) == 0 || lp.rfind("\\system32\\", 0) == 0 || lp.rfind("\\systemroot\\", 0) == 0) {
            std::string win_path;
            if (lp.rfind("\\??\\", 0) == 0) {
                win_path = path.substr(4);
            } else if (lp.rfind("\\system32\\", 0) == 0) {
                char sys_dir[MAX_PATH]{};
                GetSystemDirectoryA(sys_dir, MAX_PATH);
                win_path = std::string(sys_dir) + "\\" + path.substr(10);
            } else {
                win_path = std::string("C:\\Windows\\") + path.substr(12);
            }
            std::vector<std::uint8_t> raw;
            if (fs::exists(win_path)) raw = read_file(win_path);
            if (!raw.empty()) {
                st->file_sizes[h] = raw.size();
                st->owned_sec_bufs.push_back(std::move(raw));
                st->file_data[h] = &st->owned_sec_bufs.back();
            } else if (lp.rfind("\\system32\\", 0) == 0 || lp.rfind("\\systemroot\\", 0) == 0) {
                ret = 0xC0000034ULL; // STATUS_OBJECT_NAME_NOT_FOUND
            }
        }
        if (ret == 0xC0000034ULL) {
            if (r10 != 0) { std::uint64_t zero = 0; uc_mem_write(uc, r10, &zero, 8); }
        } else {
            if (r10 != 0) uc_mem_write(uc, r10, &h, 8);
            if (r9 != 0) {
                std::uint64_t iosb[2] = {0, 1}; // STATUS_SUCCESS, FILE_OPENED
                uc_mem_write(uc, r9, iosb, sizeof(iosb));
            }
            ret = 0;
        }
    } else if (fn == "NtReadFile" || fn == "ZwReadFile") {
        std::uint64_t iosb_ptr = 0, buf_ptr = 0, boff_ptr = 0;
        std::uint32_t req_len = 0;
        uc_mem_read(uc, rsp + 0x28, &iosb_ptr, 8);
        uc_mem_read(uc, rsp + 0x30, &buf_ptr, 8);
        uc_mem_read(uc, rsp + 0x38, &req_len, 4);
        uc_mem_read(uc, rsp + 0x40, &boff_ptr, 8);
        std::int64_t off = static_cast<std::int64_t>(st->file_pos[r10]);
        if (boff_ptr != 0) {
            std::int64_t bo = -1;
            uc_mem_read(uc, boff_ptr, &bo, 8);
            if (bo >= 0) off = bo;
        }
        auto fit = st->file_data.find(r10);
        if (fit == st->file_data.end() || !fit->second) {
            ret = 0xC0000008ULL; // STATUS_INVALID_HANDLE
        } else if (static_cast<std::size_t>(off) >= fit->second->size()) {
            if (iosb_ptr != 0) {
                std::uint64_t iosb[2] = {0xC0000011ULL, 0};
                uc_mem_write(uc, iosb_ptr, iosb, sizeof(iosb));
            }
            ret = 0xC0000011ULL; // STATUS_END_OF_FILE
        } else {
            const std::size_t avail = fit->second->size() - static_cast<std::size_t>(off);
            const std::size_t to_read = std::min<std::size_t>(avail, req_len);
            if (buf_ptr != 0 && to_read > 0) {
                uc_mem_write(uc, buf_ptr, fit->second->data() + off, to_read);
            }
            st->file_pos[r10] = static_cast<std::uint64_t>(off) + to_read;
            if (iosb_ptr != 0) {
                std::uint64_t iosb[2] = {0, to_read};
                uc_mem_write(uc, iosb_ptr, iosb, sizeof(iosb));
            }
            ret = 0;
        }
    } else if (fn == "NtQueryObject" || fn == "ZwQueryObject") {
        std::uint64_t ret_len_ptr = 0;
        uc_mem_read(uc, rsp + 0x28, &ret_len_ptr, 8);
        if (rdx == 0 && r8 != 0 && r9 >= 56) { // ObjectBasicInformation
            std::uint32_t obi[14]{};
            obi[1] = 0x001F0001U; // GrantedAccess
            obi[2] = 1;           // HandleCount
            obi[3] = 2;           // PointerCount
            uc_mem_write(uc, r8, obi, sizeof(obi));
            std::uint32_t wrote = 56;
            if (ret_len_ptr != 0) uc_mem_write(uc, ret_len_ptr, &wrote, 4);
            ret = 0;
        } else {
            ret = 0;
        }
    } else if (fn == "NtWriteFile" || fn == "ZwWriteFile") {
        std::uint64_t iosb_ptr = 0, buf_ptr = 0;
        std::uint32_t req_len = 0;
        uc_mem_read(uc, rsp + 0x28, &iosb_ptr, 8);
        uc_mem_read(uc, rsp + 0x30, &buf_ptr, 8);
        uc_mem_read(uc, rsp + 0x38, &req_len, 4);
        if (buf_ptr != 0 && req_len > 0 && req_len <= 0x1000000U) {
            const std::string& p = st->file_paths[r10];
            auto& wbuf = st->temp_files[p];
            const std::size_t off = static_cast<std::size_t>(st->file_pos[r10]);
            if (off + req_len > wbuf.size()) wbuf.resize(off + req_len);
            uc_mem_read(uc, buf_ptr, wbuf.data() + off, req_len);
            st->file_pos[r10] = off + req_len;
            st->file_data[r10] = &wbuf;
            st->file_sizes[r10] = wbuf.size();
        }
        if (iosb_ptr != 0) {
            std::uint64_t iosb[2] = {0, req_len};
            uc_mem_write(uc, iosb_ptr, iosb, sizeof(iosb));
        }
        ret = 0;
    } else if (fn == "NtQueryInformationFile" || fn == "ZwQueryInformationFile") {
        std::uint32_t cls = 0;
        uc_mem_read(uc, rsp + 0x28, &cls, 4);
        std::uint64_t fsz = 0x1000;
        auto it_fs = st->file_sizes.find(r10);
        if (it_fs != st->file_sizes.end() && it_fs->second > 0) fsz = it_fs->second;
        std::cout << "[ZwQueryInformationFile] h=0x" << std::hex << r10 << " cls=" << std::dec << cls
                  << " len=" << r9 << " fsz=0x" << std::hex << fsz << std::dec << "\n";
        if (cls == 5 && r8 != 0 && r9 >= 24) { // FileStandardInformation
            struct Fsi {
                std::uint64_t AllocationSize;
                std::uint64_t EndOfFile;
                std::uint32_t NumberOfLinks;
                std::uint8_t DeletePending;
                std::uint8_t Directory;
                std::uint16_t Pad;
            } fsi{};
            fsi.AllocationSize = (fsz + 0xFFFULL) & ~0xFFFULL;
            fsi.EndOfFile = fsz;
            fsi.NumberOfLinks = 1;
            uc_mem_write(uc, r8, &fsi, sizeof(fsi));
            if (rdx != 0) { std::uint64_t iosb[2] = {0, sizeof(fsi)}; uc_mem_write(uc, rdx, iosb, sizeof(iosb)); }
            ret = 0;
        } else if (cls == 6 && r8 != 0 && r9 >= 8) { // FileInternalInformation
            std::uint64_t idx = 0x10000ULL + r10;
            uc_mem_write(uc, r8, &idx, 8);
            if (rdx != 0) { std::uint64_t iosb[2] = {0, 8}; uc_mem_write(uc, rdx, iosb, sizeof(iosb)); }
            ret = 0;
        } else if (cls == 14 && r8 != 0 && r9 >= 8) { // FilePositionInformation
            std::uint64_t pos = 0;
            uc_mem_write(uc, r8, &pos, 8);
            if (rdx != 0) { std::uint64_t iosb[2] = {0, 8}; uc_mem_write(uc, rdx, iosb, sizeof(iosb)); }
            ret = 0;
        } else {
            ret = 0xC0000002ULL;
        }
    } else if (fn == "NtFsControlFile" || fn == "ZwFsControlFile") {
        std::uint32_t ioctl = 0;
        uc_mem_read(uc, rsp + 0x30, &ioctl, 4);
        std::cout << "[ZwFsControlFile] h=0x" << std::hex << r10 << " ioctl=0x" << ioctl << std::dec << "\n";
        ret = 0xC0000010ULL; // STATUS_INVALID_DEVICE_REQUEST
    } else if (fn == "NtOpenSection" || fn == "ZwOpenSection") {
        std::uint64_t ustr = 0, buf = 0;
        std::uint16_t len = 0;
        if (r8 != 0) {
            uc_mem_read(uc, r8 + 0x10, &ustr, 8);
            if (ustr != 0) {
                uc_mem_read(uc, ustr, &len, 2);
                uc_mem_read(uc, ustr + 8, &buf, 8);
            }
        }
        std::string path = read_wstr_ascii(uc, buf, std::min<std::size_t>(len / 2, 260));
        if (!st->quiet && !st->lazy_iat_mode) {
            std::cout << "[ZwOpenSection] path='" << path << "'\n";
        }
        const std::string lp = to_lower(path);
        if (lp.rfind("\\knowndlls\\", 0) == 0) {
            const std::string dll_nm = path.substr(11);
            char sysdir[MAX_PATH]{};
            GetSystemDirectoryA(sysdir, MAX_PATH);
            auto raw = read_file(fs::path(sysdir) / dll_nm);
            if (raw.size() >= sizeof(IMAGE_DOS_HEADER)) {
                auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(raw.data());
                auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(raw.data() + dos->e_lfanew);
                std::vector<std::uint8_t> img(nt->OptionalHeader.SizeOfImage, 0);
                std::memcpy(img.data(), raw.data(), std::min<std::size_t>(nt->OptionalHeader.SizeOfHeaders, raw.size()));
                auto* sec = IMAGE_FIRST_SECTION(nt);
                for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
                    if (sec[i].SizeOfRawData && sec[i].PointerToRawData + sec[i].SizeOfRawData <= raw.size() &&
                        sec[i].VirtualAddress + sec[i].SizeOfRawData <= img.size()) {
                        std::memcpy(img.data() + sec[i].VirtualAddress, raw.data() + sec[i].PointerToRawData, sec[i].SizeOfRawData);
                    }
                }
                std::uint64_t h = st->next_ksec++;
                st->owned_sec_bufs.push_back(std::move(img));
                st->sec_data[h] = &st->owned_sec_bufs.back();
                st->sections[h] = st->owned_sec_bufs.back().size();
                if (r10 != 0) uc_mem_write(uc, r10, &h, 8);
                ret = 0;
            } else {
                ret = 0xC0000034ULL;
            }
        } else {
            ret = 0xC0000034ULL; // STATUS_OBJECT_NAME_NOT_FOUND
        }
    } else if (fn == "NtQuerySection" || fn == "ZwQuerySection") {
        std::uint64_t rlen_ptr = 0;
        uc_mem_read(uc, rsp + 0x28, &rlen_ptr, 8);
        auto sit = st->sections.find(r10);
        const std::uint64_t sz = (sit != st->sections.end()) ? sit->second : 0x40000ULL;
        if (rdx == 0 && r8 != 0 && r9 >= 24) { // SectionBasicInformation
            std::uint64_t sbi[3] = {0, 0x1000000ULL, sz};
            uc_mem_write(uc, r8, sbi, sizeof(sbi));
            if (rlen_ptr != 0) { std::uint64_t w = 24; uc_mem_write(uc, rlen_ptr, &w, 8); }
            ret = 0;
        } else if (rdx == 1 && r8 != 0 && r9 >= 0x40) { // SectionImageInformation
            std::vector<std::uint8_t> sii(static_cast<std::size_t>(r9), 0);
            std::uint64_t xfer = kNtdllBase + 0x1000;
            std::uint32_t subsys = 3;
            std::uint16_t mach = 0x8664;
            std::uint32_t img_chars = 0x2022;
            std::uint32_t fsz = static_cast<std::uint32_t>(sz);
            auto sdit = st->sec_data.find(r10);
            if (sdit != st->sec_data.end() && sdit->second && sdit->second->size() >= sizeof(IMAGE_DOS_HEADER)) {
                auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(sdit->second->data());
                auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(sdit->second->data() + dos->e_lfanew);
                xfer = kNtdllBase + nt->OptionalHeader.AddressOfEntryPoint;
                subsys = nt->OptionalHeader.Subsystem;
                img_chars = nt->FileHeader.Characteristics;
                mach = nt->FileHeader.Machine;
            }
            std::memcpy(sii.data() + 0x00, &xfer, 8);
            std::memcpy(sii.data() + 0x20, &subsys, 4);
            std::memcpy(sii.data() + 0x2C, &img_chars, 4);
            std::memcpy(sii.data() + 0x32, &mach, 2);
            sii[0x34] = 1; // ImageContainsCode
            std::memcpy(sii.data() + 0x3C, &fsz, 4);
            uc_mem_write(uc, r8, sii.data(), sii.size());
            if (rlen_ptr != 0) { std::uint64_t w = r9; uc_mem_write(uc, rlen_ptr, &w, 8); }
            ret = 0;
        } else {
            ret = 0xC0000004ULL;
        }
    } else if (fn == "NtOpenDirectoryObject" || fn == "ZwOpenDirectoryObject") {
        std::uint64_t ustr = 0, buf = 0;
        std::uint16_t len = 0;
        if (r8 != 0) {
            uc_mem_read(uc, r8 + 0x10, &ustr, 8);
            if (ustr != 0) {
                uc_mem_read(uc, ustr, &len, 2);
                uc_mem_read(uc, ustr + 8, &buf, 8);
            }
        }
        std::string path = read_wstr_ascii(uc, buf, std::min<std::size_t>(len / 2, 260));
        std::cout << "[ZwOpenDirectoryObject] path='" << path << "'\n";
        std::uint64_t h = st->next_dir++;
        if (r10 != 0) uc_mem_write(uc, r10, &h, 8);
        ret = 0;
    } else if (fn == "NtQueryDirectoryObject" || fn == "ZwQueryDirectoryObject") {
        std::uint64_t ctx_ptr = 0, retlen_ptr = 0;
        std::uint8_t restart = 0;
        uc_mem_read(uc, rsp + 0x28, &restart, 1);
        uc_mem_read(uc, rsp + 0x30, &ctx_ptr, 8);
        uc_mem_read(uc, rsp + 0x38, &retlen_ptr, 8);
        std::uint32_t ctx = 0;
        if (ctx_ptr != 0 && !restart) uc_mem_read(uc, ctx_ptr, &ctx, 4);
        if (ctx == 0 && rdx != 0 && r8 >= 0x60) {
            std::vector<std::uint8_t> buf(0x60, 0);
            const wchar_t wname[] = L"Null";
            const wchar_t wtype[] = L"Device";
            std::memcpy(buf.data() + 0x40, wname, sizeof(wname));
            std::memcpy(buf.data() + 0x4C, wtype, sizeof(wtype));
            const std::uint16_t nlen = 8, nmax = 10;
            const std::uint16_t tlen = 12, tmax = 14;
            const std::uint64_t nptr = rdx + 0x40, tptr = rdx + 0x4C;
            std::memcpy(buf.data() + 0x00, &nlen, 2); std::memcpy(buf.data() + 0x02, &nmax, 2); std::memcpy(buf.data() + 0x08, &nptr, 8);
            std::memcpy(buf.data() + 0x10, &tlen, 2); std::memcpy(buf.data() + 0x12, &tmax, 2); std::memcpy(buf.data() + 0x18, &tptr, 8);
            uc_mem_write(uc, rdx, buf.data(), buf.size());
            ctx = 1;
            if (ctx_ptr != 0) uc_mem_write(uc, ctx_ptr, &ctx, 4);
            std::uint32_t rlen = 0x60;
            if (retlen_ptr != 0) uc_mem_write(uc, retlen_ptr, &rlen, 4);
            ret = 0;
        } else {
            std::uint32_t rlen = 0;
            if (retlen_ptr != 0) uc_mem_write(uc, retlen_ptr, &rlen, 4);
            ret = 0x8000001AULL; // STATUS_NO_MORE_ENTRIES
        }
    } else if (fn == "NtOpenKey" || fn == "ZwOpenKey" || fn == "NtOpenKeyEx" || fn == "ZwOpenKeyEx") {
        std::uint64_t ustr = 0, buf = 0;
        std::uint16_t len = 0;
        if (r8 != 0) {
            uc_mem_read(uc, r8 + 0x10, &ustr, 8);
            if (ustr != 0) {
                uc_mem_read(uc, ustr, &len, 2);
                uc_mem_read(uc, ustr + 8, &buf, 8);
            }
        }
        std::string path = read_wstr_ascii(uc, buf, std::min<std::size_t>(len / 2, 260));
        std::cout << "[ZwOpenKey] path='" << path << "'\n";
        std::uint64_t h = st->next_key++;
        if (r10 != 0) uc_mem_write(uc, r10, &h, 8);
        ret = 0;
    } else if (fn == "NtQueryValueKey" || fn == "ZwQueryValueKey") {
        std::uint16_t vlen = 0;
        std::uint64_t vbuf = 0;
        if (rdx != 0) {
            uc_mem_read(uc, rdx, &vlen, 2);
            uc_mem_read(uc, rdx + 8, &vbuf, 8);
        }
        std::string vname = read_wstr_ascii(uc, vbuf, std::min<std::size_t>(vlen / 2, 128));
        std::uint32_t len = 0;
        std::uint64_t rlen_ptr = 0;
        uc_mem_read(uc, rsp + 0x28, &len, 4);
        uc_mem_read(uc, rsp + 0x30, &rlen_ptr, 8);
        std::cout << "[ZwQueryValueKey] h=0x" << std::hex << r10 << " name='" << vname << "' cls=" << std::dec << r8 << " len=" << len << "\n";
        if (to_lower(vname) == "systemstartoptions" && r8 == 1) {
            const wchar_t val[] = L"NOEXECUTE=OPTIN";
            const std::uint32_t name_bytes = vlen;
            const std::uint32_t data_off = 20 + name_bytes;
            const std::uint32_t need = data_off + sizeof(val);
            if (rlen_ptr != 0) uc_mem_write(uc, rlen_ptr, &need, 4);
            if (r9 == 0 || len < need) {
                ret = 0xC0000023ULL; // STATUS_BUFFER_TOO_SMALL
            } else {
                std::vector<std::uint8_t> buf(need, 0);
                std::uint32_t type = 1; // REG_SZ
                std::uint32_t dlen = sizeof(val);
                std::memcpy(buf.data() + 4, &type, 4);
                std::memcpy(buf.data() + 8, &data_off, 4);
                std::memcpy(buf.data() + 12, &dlen, 4);
                std::memcpy(buf.data() + 16, &name_bytes, 4);
                if (name_bytes > 0 && vbuf != 0) uc_mem_read(uc, vbuf, buf.data() + 20, name_bytes);
                std::memcpy(buf.data() + data_off, val, sizeof(val));
                uc_mem_write(uc, r9, buf.data(), buf.size());
                ret = 0;
            }
        } else {
            ret = 0xC0000034ULL; // STATUS_OBJECT_NAME_NOT_FOUND
        }
    } else if (fn == "NtConvertBetweenAuxiliaryCounterAndPerformanceCounter" ||
               fn == "ZwConvertBetweenAuxiliaryCounterAndPerformanceCounter") {
        std::uint64_t in_val = 0;
        if (rdx != 0) uc_mem_read(uc, rdx, &in_val, 8);
        if (r8 != 0) uc_mem_write(uc, r8, &in_val, 8);
        if (r9 != 0) {
            std::uint64_t zero = 0;
            uc_mem_write(uc, r9, &zero, 8);
        }
        ret = 0;
    } else if (fn == "NtQueryVirtualMemory" || fn == "ZwQueryVirtualMemory") {
        std::uint64_t len = 0, retlen_ptr = 0;
        uc_mem_read(uc, rsp + 0x28, &len, 8);
        uc_mem_read(uc, rsp + 0x30, &retlen_ptr, 8);
        if (r8 == 0 && r9 != 0 && len >= 48) {
            struct Mbi {
                std::uint64_t BaseAddress;
                std::uint64_t AllocationBase;
                std::uint32_t AllocationProtect;
                std::uint16_t PartitionId;
                std::uint16_t Pad;
                std::uint64_t RegionSize;
                std::uint32_t State;
                std::uint32_t Protect;
                std::uint32_t Type;
                std::uint32_t Pad2;
            } mbi{};
            std::uint64_t base_pg = rdx & ~0xFFFULL;
            mbi.BaseAddress = base_pg;
            if (base_pg >= kExeBase && base_pg < kExeBase + st->exe_image_size) {
                mbi.AllocationBase = kExeBase;
                mbi.AllocationProtect = 0x40;
                mbi.RegionSize = (kExeBase + st->exe_image_size) - base_pg;
                mbi.State = 0x1000;
                mbi.Protect = 0x20;
                mbi.Type = 0x1000000;
            } else if (base_pg >= kDllBase && base_pg < kDllBase + st->dll_image_size) {
                mbi.AllocationBase = kDllBase;
                mbi.AllocationProtect = 0x40;
                mbi.RegionSize = (kDllBase + st->dll_image_size) - base_pg;
                mbi.State = 0x1000;
                mbi.Protect = 0x20;
                mbi.Type = 0x1000000;
            } else if (base_pg >= 0x40000000ULL && base_pg < st->virt_ptr) {
                mbi.AllocationBase = base_pg;
                mbi.AllocationProtect = 0x40;
                mbi.RegionSize = 0x1000;
                mbi.State = 0x1000;
                mbi.Protect = 0x04;
                mbi.Type = 0x20000;
            } else {
                bool found_mod = false;
                for (const auto& kv : st->mod_bases) {
                    const std::uint64_t msz = (kv.first == kNtdllBase) ? st->ntdll_image_size : 0x40000ULL;
                    if (base_pg >= kv.first && base_pg < kv.first + msz) {
                        mbi.AllocationBase = kv.first;
                        mbi.AllocationProtect = 0x40;
                        mbi.RegionSize = (kv.first + msz) - base_pg;
                        mbi.State = 0x1000;
                        mbi.Protect = 0x20;
                        mbi.Type = 0x1000000;
                        found_mod = true;
                        break;
                    }
                }
                if (!found_mod) {
                    mbi.AllocationBase = 0;
                    mbi.AllocationProtect = 0;
                    mbi.RegionSize = 0x10000000ULL;
                    mbi.State = 0x10000; // MEM_FREE
                    mbi.Protect = 0x01;  // PAGE_NOACCESS
                    mbi.Type = 0;
                }
            }
            uc_mem_write(uc, r9, &mbi, sizeof(mbi));
            if (retlen_ptr != 0) {
                std::uint64_t rl = sizeof(mbi);
                uc_mem_write(uc, retlen_ptr, &rl, 8);
            }
            ret = 0;
        } else if (r8 == 2) { // MemoryMappedFilenameInformation
            std::wstring dev_path;
            if (rdx >= kDllBase && rdx < kDllBase + st->dll_image_size) {
                dev_path = L"\\Device\\HarddiskVolume1\\Roblox\\RobloxPlayerBeta.dll";
            } else if (rdx >= kExeBase && rdx < kExeBase + st->exe_image_size) {
                dev_path = L"\\Device\\HarddiskVolume1\\Roblox\\RobloxPlayerBeta.exe";
            } else {
                for (const auto& kv : st->mod_bases) {
                    const std::uint64_t msz = (kv.first == kNtdllBase) ? st->ntdll_image_size : 0x40000ULL;
                    if (rdx >= kv.first && rdx < kv.first + msz) {
                        std::wstring wn(kv.second.begin(), kv.second.end());
                        dev_path = L"\\Device\\HarddiskVolume1\\Windows\\System32\\" + wn;
                        break;
                    }
                }
            }
            if (dev_path.empty()) {
                ret = 0xC0000141ULL; // STATUS_INVALID_ADDRESS
            } else {
                const std::uint16_t b_len = static_cast<std::uint16_t>(dev_path.size() * 2);
                const std::uint16_t b_max = b_len + 2;
                const std::uint64_t need = 0x10ULL + b_max;
                if (retlen_ptr != 0) uc_mem_write(uc, retlen_ptr, &need, 8);
                if (r9 == 0 || len < need) {
                    ret = 0xC0000004ULL; // STATUS_INFO_LENGTH_MISMATCH
                } else {
                    std::vector<std::uint8_t> buf(static_cast<std::size_t>(need), 0);
                    const std::uint64_t str_ptr = r9 + 0x10ULL;
                    std::memcpy(buf.data() + 0x00, &b_len, 2);
                    std::memcpy(buf.data() + 0x02, &b_max, 2);
                    std::memcpy(buf.data() + 0x08, &str_ptr, 8);
                    std::memcpy(buf.data() + 0x10, dev_path.data(), b_max);
                    uc_mem_write(uc, r9, buf.data(), buf.size());
                    ret = 0;
                }
            }
        } else if (r8 == 4 && r9 != 0 && len >= 16) {
            const std::size_t cnt = static_cast<std::size_t>(len / 16);
            for (std::size_t i = 0; i < cnt; ++i) {
                std::uint64_t va = 0;
                uc_mem_read(uc, r9 + i * 16, &va, 8);
                if (i == 0) {
                    std::cout << "[ZwQueryVirtualMemory] cls=4 cnt=" << cnt << " va[0]=0x" << std::hex << va << std::dec << "\n";
                }
                std::uint64_t attrs = 0; // Valid=0 (not faulted into working set)
                uc_mem_write(uc, r9 + i * 16 + 8, &attrs, 8);
            }
            if (retlen_ptr != 0) uc_mem_write(uc, retlen_ptr, &len, 8);
            ret = 0;
        } else if (r8 == 14 && r9 != 0 && len >= 24) { // MemoryImageInformation
            std::uint64_t img_base = 0, img_sz = 0;
            if (rdx >= kDllBase && rdx < kDllBase + st->dll_image_size) {
                img_base = kDllBase;
                img_sz = st->dll_image_size;
            } else if (rdx >= kExeBase && rdx < kExeBase + st->exe_image_size) {
                img_base = kExeBase;
                img_sz = st->exe_image_size;
            } else {
                for (const auto& kv : st->mod_bases) {
                    const std::uint64_t msz = (kv.first == kNtdllBase) ? st->ntdll_image_size : 0x40000ULL;
                    if (rdx >= kv.first && rdx < kv.first + msz) {
                        img_base = kv.first;
                        img_sz = msz;
                        break;
                    }
                }
            }
            if (img_base == 0) {
                ret = 0xC0000141ULL; // STATUS_INVALID_ADDRESS
            } else {
                std::uint64_t mii[3] = {img_base, img_sz, 0};
                uc_mem_write(uc, r9, mii, sizeof(mii));
                if (retlen_ptr != 0) {
                    std::uint64_t rl = 24;
                    uc_mem_write(uc, retlen_ptr, &rl, 8);
                }
                ret = 0;
            }
        } else {
            std::cout << "[ZwQueryVirtualMemory] unhandled cls=" << std::dec << r8
                      << " base=0x" << std::hex << rdx << " len=0x" << len
                      << " rip=0x" << rip << std::dec << "\n";
            ret = 0xC0000004ULL; // STATUS_INFO_LENGTH_MISMATCH
        }
    } else if (fn == "NtOpenProcess" || fn == "ZwOpenProcess") {
        std::uint64_t pid = 0;
        if (r9 != 0) uc_mem_read(uc, r9, &pid, 8);
        std::cout << "[ZwOpenProcess] pid=" << std::dec << pid << " access=0x" << std::hex << rdx << std::dec << "\n";
        std::uint64_t h = st->next_proc++;
        if (r10 != 0) uc_mem_write(uc, r10, &h, 8);
        ret = 0;
    } else if (fn == "NtOpenThread" || fn == "ZwOpenThread") {
        std::uint64_t h = st->next_thr_open++;
        if (r10 != 0) uc_mem_write(uc, r10, &h, 8);
        ret = 0;
    } else if (fn == "NtSuspendThread" || fn == "ZwSuspendThread" ||
               fn == "NtResumeThread" || fn == "ZwResumeThread") {
        std::uint32_t prev = 0;
        if (rdx != 0) uc_mem_write(uc, rdx, &prev, 4);
        ret = 0;
    } else if (fn == "NtQuerySecurityObject" || fn == "ZwQuerySecurityObject") {
        std::uint64_t need_ptr = 0;
        uc_mem_read(uc, rsp + 0x28, &need_ptr, 8);
        std::uint32_t need = 0x20;
        if (need_ptr != 0) uc_mem_write(uc, need_ptr, &need, 4);
        if (r8 == 0 || r9 < need) {
            ret = 0xC0000023ULL; // STATUS_BUFFER_TOO_SMALL
        } else {
            std::uint8_t sd[0x20]{};
            sd[0] = 1; // Revision
            sd[2] = 0x04; sd[3] = 0x80; // SE_DACL_PRESENT | SE_SELF_RELATIVE
            std::uint32_t dacl_off = 20;
            std::memcpy(sd + 16, &dacl_off, 4);
            sd[20] = 2; // AclRevision
            sd[22] = 8; // AclSize
            uc_mem_write(uc, r8, sd, sizeof(sd));
            ret = 0;
        }
    } else if (fn == "NtQueryInformationProcess" || fn == "ZwQueryInformationProcess") {
        std::uint64_t rlen_ptr = 0;
        uc_mem_read(uc, rsp + 0x28, &rlen_ptr, 8);
        if (g_trace_blocks && !st->quiet && !st->lazy_iat_mode) {
            std::cout << "[ZwQueryInformationProcess] cls=" << std::dec << rdx << " len=" << r9
                      << " rip=0x" << std::hex << rip << std::dec << "\n";
        }
        if (rdx == 0 && r8 != 0 && r9 >= 48) { // ProcessBasicInformation
            std::uint64_t pbi[6]{};
            pbi[1] = kPebBase;
            pbi[4] = 0x1234;
            pbi[5] = 0x100;
            uc_mem_write(uc, r8, pbi, sizeof(pbi));
            if (rlen_ptr != 0) { std::uint32_t w = 48; uc_mem_write(uc, rlen_ptr, &w, 4); }
            ret = 0;
        } else if (rdx == 7 && r8 != 0 && r9 >= 8) { // ProcessDebugPort
            std::uint64_t z = 0;
            uc_mem_write(uc, r8, &z, 8);
            if (rlen_ptr != 0) { std::uint32_t w = 8; uc_mem_write(uc, rlen_ptr, &w, 4); }
            ret = 0;
        } else if (rdx == 30) { // ProcessDebugObjectHandle
            ret = 0xC0000353ULL; // STATUS_PORT_NOT_SET
        } else if (rdx == 31 && r8 != 0 && r9 >= 4) { // ProcessDebugFlags
            std::uint32_t one = 1; // NoDebugInherit = TRUE
            uc_mem_write(uc, r8, &one, 4);
            if (rlen_ptr != 0) { std::uint32_t w = 4; uc_mem_write(uc, rlen_ptr, &w, 4); }
            ret = 0;
        } else if (rdx == 36 && r8 != 0 && r9 >= 4) { // ProcessCookie
            std::uint32_t ck = 0x12345678;
            uc_mem_write(uc, r8, &ck, 4);
            if (rlen_ptr != 0) { std::uint32_t w = 4; uc_mem_write(uc, rlen_ptr, &w, 4); }
            ret = 0;
        } else {
            if (r8 != 0 && r9 > 0 && r9 <= 0x1000) {
                std::vector<std::uint8_t> z(static_cast<std::size_t>(r9), 0);
                uc_mem_write(uc, r8, z.data(), z.size());
            }
            if (rlen_ptr != 0) { std::uint32_t w = static_cast<std::uint32_t>(r9); uc_mem_write(uc, rlen_ptr, &w, 4); }
            ret = 0;
        }
    } else if (fn == "NtContinue" || fn == "ZwContinue") {
        if (r10 != 0) {
            std::vector<std::uint8_t> ctx(0x100, 0);
            if (uc_mem_read(uc, r10, ctx.data(), ctx.size()) == UC_ERR_OK) {
                const std::uint64_t new_rip = *reinterpret_cast<const std::uint64_t*>(ctx.data() + 0xF8);
                if (new_rip != 0) {
                    if (st->lazy_iat_mode) {
                        st->last_ntcontinue_rip = new_rip;
                        uc_emu_stop(uc);
                        return;
                    }
                    const std::uint64_t new_ef = *reinterpret_cast<const std::uint32_t*>(ctx.data() + 0x44);
                    uc_reg_write(uc, UC_X86_REG_EFLAGS, &new_ef);
                    const int regs[16] = {
                        UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RBX,
                        UC_X86_REG_RSP, UC_X86_REG_RBP, UC_X86_REG_RSI, UC_X86_REG_RDI,
                        UC_X86_REG_R8,  UC_X86_REG_R9,  UC_X86_REG_R10, UC_X86_REG_R11,
                        UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15
                    };
                    for (int i = 0; i < 16; ++i) {
                        const std::uint64_t v = *reinterpret_cast<const std::uint64_t*>(ctx.data() + 0x78 + i * 8);
                        uc_reg_write(uc, regs[i], &v);
                    }
                    st->resume_rip = new_rip;
                    uc_emu_stop(uc);
                    return;
                }
            }
        }
        ret = 0;
    } else if (fn == "NtRaiseHardError" || fn == "ZwRaiseHardError") {
        if (st->lazy_iat_mode) {
            st->resume_rip = 0;
            uc_emu_stop(uc);
            return;
        }
        std::uint64_t rbp = 0;
        std::uint32_t mask = 0;
        uc_reg_read(uc, UC_X86_REG_RBP, &rbp);
        uc_mem_read(uc, rbp + 0x2070, &mask, 4);
        std::cout << "[TRACE before ZwRaiseHardError] mask([rbp+0x2070])=0x" << std::hex << mask << " | last blocks:";
        for (std::size_t i = 0; i < 32; ++i) {
            std::cout << " 0x" << std::hex << g_ring[(g_ring_pos - 32 + i) & 63];
        }
        std::cout << std::dec << "\n";
        ret = 0;
    } else {
        if (!st->quiet) {
            std::cout << "[SYSCALL] ssn=0x" << std::hex << ssn << " (" << (fn.empty() ? "?" : fn)
                      << ") raw_eax=0x" << rax << " r10=0x" << r10 << " rdx=0x" << rdx
                      << " r8=0x" << r8 << " r9=0x" << r9 << " rip=0x" << rip << std::dec << "\n";
        }
    }
    if (probe_site && st->secret_base != 0) {
        const std::uint64_t seq = ++g_probe3c_seq;
        const std::uint64_t a3 = probe3c_hash(uc, st->secret_base + 0x3000ULL);
        const std::uint64_t a4 = probe3c_hash(uc, st->secret_base + 0x4000ULL);
        std::ostringstream os;
        os << "seq=" << seq << " S site_rva=0x" << std::hex << (rip - kDllBase) << " rax=0x" << rax
           << " ssn=0x" << ssn << " fn=" << (fn.empty() ? "?" : fn)
           << " h3000=0x" << probe_h3000_b << "->0x" << a3
           << " h4000=0x" << probe_h4000_b << "->0x" << a4;
        probe3c_emit(os.str());
    }
    uc_reg_write(uc, UC_X86_REG_RAX, &ret);
    if (g_ev_trace) {
        std::cout << "[EVSYSRET " << std::dec << tl_ev_sys_n << "] fn=" << (fn.empty() ? "?" : fn)
                  << " ssn=0x" << std::hex << ssn << " ret=0x" << ret << std::dec << "\n";
        if (!g_ev_stop_fn.empty() && fn == g_ev_stop_fn) {
            std::cout << "[EVSTOP] matched syscall " << fn << "\n";
            ev_stop_now();
        }
    }
}

static bool resolve_pe_imports(uc_engine* uc, EmuState& st, std::uint64_t base, std::vector<std::uint8_t>& img) {
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(img.data());
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(img.data() + dos->e_lfanew);
    const auto& dd = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (dd.VirtualAddress == 0 || dd.Size < sizeof(IMAGE_IMPORT_DESCRIPTOR)) return true;

    for (std::uint32_t off = 0; off + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= dd.Size; off += sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
        IMAGE_IMPORT_DESCRIPTOR desc{};
        std::memcpy(&desc, img.data() + dd.VirtualAddress + off, sizeof(desc));
        if (desc.Name == 0 || desc.FirstThunk == 0) break;
        const std::string dll = reinterpret_cast<const char*>(img.data() + desc.Name);
        const std::uint32_t oft = desc.OriginalFirstThunk ? desc.OriginalFirstThunk : desc.FirstThunk;

        for (std::uint32_t i = 0;; ++i) {
            std::uint64_t thunk = 0;
            std::memcpy(&thunk, img.data() + oft + i * 8, 8);
            if (thunk == 0) break;
            std::string sym;
            if (thunk & (1ULL << 63)) {
                sym = "ord_" + std::to_string(thunk & 0xFFFFULL);
            } else {
                sym = reinterpret_cast<const char*>(img.data() + (thunk & 0xFFFFFFFFULL) + 2);
            }
            std::uint64_t target = 0;
            if (to_lower(dll) == "robloxplayerbeta.dll" && sym == "run") {
                target = st.dll_run_va;
            } else {
                target = alloc_stub(st, dll, sym);
            }
            uc_mem_write(uc, base + desc.FirstThunk + i * 8, &target, 8);
        }
    }
    return true;
}

struct Sys32Exports {
    std::uint32_t base = 1;
    std::uint32_t num_funcs = 0;
    std::vector<bool> valid_slot;
    std::vector<std::string> slot_name;
    std::vector<std::pair<std::string, std::uint16_t>> named;
};

static Sys32Exports read_sys32_exports(const char* dll_name, EmuState* st_for_ssn = nullptr, const std::string& raw_dir = {}) {
    Sys32Exports out;
    char sys_dir[MAX_PATH]{};
    GetSystemDirectoryA(sys_dir, MAX_PATH);
    fs::path p = fs::path(sys_dir) / dll_name;
    if (!fs::exists(p) && !raw_dir.empty() && fs::exists(fs::path(raw_dir) / dll_name)) {
        p = fs::path(raw_dir) / dll_name;
    }
    auto raw = read_file(p);
    if (raw.size() < sizeof(IMAGE_DOS_HEADER)) return out;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(raw.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return out;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(raw.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return out;
    const auto& exp_dd = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (exp_dd.VirtualAddress == 0) return out;
    auto r2f = [&](std::uint32_t rva) -> std::uint32_t {
        const auto* sec = IMAGE_FIRST_SECTION(nt);
        for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
            if (rva >= sec[i].VirtualAddress && rva < sec[i].VirtualAddress + std::max(sec[i].Misc.VirtualSize, sec[i].SizeOfRawData)) {
                return sec[i].PointerToRawData + (rva - sec[i].VirtualAddress);
            }
        }
        return 0;
    };
    const std::uint32_t exp_raw = r2f(exp_dd.VirtualAddress);
    if (exp_raw == 0) return out;
    const auto* exp = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(raw.data() + exp_raw);
    const std::uint32_t names_raw = r2f(exp->AddressOfNames);
    const std::uint32_t funcs_raw = r2f(exp->AddressOfFunctions);
    const std::uint32_t ords_raw = r2f(exp->AddressOfNameOrdinals);
    if (funcs_raw == 0 || exp->NumberOfFunctions == 0 || exp->NumberOfFunctions > 16384) return out;

    out.base = exp->Base;
    out.num_funcs = exp->NumberOfFunctions;
    out.valid_slot.assign(out.num_funcs, false);
    out.slot_name.resize(out.num_funcs);

    for (DWORD j = 0; j < exp->NumberOfFunctions; ++j) {
        if (funcs_raw + (j + 1) * 4 > raw.size()) break;
        std::uint32_t frva = 0;
        std::memcpy(&frva, raw.data() + funcs_raw + j * 4, 4);
        if (frva != 0) {
            out.valid_slot[j] = true;
            out.slot_name[j] = "ord_" + std::to_string(exp->Base + j);
        }
    }

    if (names_raw != 0 && ords_raw != 0) {
        for (DWORD i = 0; i < exp->NumberOfNames; ++i) {
            std::uint32_t nrva = 0;
            std::memcpy(&nrva, raw.data() + names_raw + i * 4, 4);
            const std::uint32_t nraw = r2f(nrva);
            if (nraw != 0 && nraw < raw.size()) {
                const char* s = reinterpret_cast<const char*>(raw.data() + nraw);
                std::string nm(s, strnlen(s, std::min<std::size_t>(256, raw.size() - nraw)));
                if (!nm.empty()) {
                    std::uint16_t ord = 0;
                    std::memcpy(&ord, raw.data() + ords_raw + i * 2, 2);
                    if (ord < exp->NumberOfFunctions) {
                        out.valid_slot[ord] = true;
                        if (out.slot_name[ord].rfind("ord_", 0) == 0 || out.slot_name[ord].empty()) {
                            out.slot_name[ord] = nm;
                        }
                        out.named.emplace_back(nm, ord);
                        if (st_for_ssn) {
                            std::uint32_t frva = 0;
                            std::memcpy(&frva, raw.data() + funcs_raw + ord * 4, 4);
                            const std::uint32_t fraw = r2f(frva);
                            if (fraw != 0 && fraw + 8 <= raw.size() &&
                                raw[fraw] == 0x4C && raw[fraw + 1] == 0x8B && raw[fraw + 2] == 0xD1 && raw[fraw + 3] == 0xB8) {
                                std::uint32_t ssn = 0;
                                std::memcpy(&ssn, raw.data() + fraw + 4, 4);
                                st_for_ssn->name_to_ssn[nm] = ssn;
                                if (nm.rfind("Nt", 0) == 0 || st_for_ssn->ssn_to_name.find(ssn) == st_for_ssn->ssn_to_name.end()) {
                                    st_for_ssn->ssn_to_name[ssn] = nm;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    std::sort(out.named.begin(), out.named.end(), [](const auto& a, const auto& b) { return a.first < b.first; });
    out.named.erase(std::unique(out.named.begin(), out.named.end(), [](const auto& a, const auto& b) { return a.first == b.first; }), out.named.end());
    return out;
}

static void link_ldr_module(uc_engine* uc, EmuState& st, std::uint64_t base, std::uint32_t sz,
                            const std::wstring& full_w, const std::wstring& name_w) {
    const std::size_t idx = st.ldr_count++;
    const std::uint64_t e = kLdrBase + 0x100 + idx * 0x200;
    const std::uint64_t buf_f = e + 0x100, buf_n = e + 0x180;
    const std::uint16_t flen = static_cast<std::uint16_t>(std::min<std::size_t>(full_w.size(), 60) * 2);
    const std::uint16_t nlen = static_cast<std::uint16_t>(std::min<std::size_t>(name_w.size(), 60) * 2);
    uc_mem_write(uc, buf_f, full_w.c_str(), flen + 2);
    uc_mem_write(uc, buf_n, name_w.c_str(), nlen + 2);
    uc_mem_write(uc, e + 0x30, &base, 8);
    std::uint64_t sz64 = sz;
    uc_mem_write(uc, e + 0x40, &sz64, 4);
    uc_mem_write(uc, e + 0x48, &flen, 2); uc_mem_write(uc, e + 0x4A, &flen, 2); uc_mem_write(uc, e + 0x50, &buf_f, 8);
    uc_mem_write(uc, e + 0x58, &nlen, 2); uc_mem_write(uc, e + 0x5A, &nlen, 2); uc_mem_write(uc, e + 0x60, &buf_n, 8);

    const std::uint64_t heads[3] = {kLdrBase + 0x10, kLdrBase + 0x20, kLdrBase + 0x30};
    const std::uint64_t offs[3] = {0x00, 0x10, 0x20};
    for (int k = 0; k < 3; ++k) {
        const std::uint64_t head = heads[k];
        const std::uint64_t node = e + offs[k];
        if (idx == 0) {
            uc_mem_write(uc, head, &node, 8);
            uc_mem_write(uc, head + 8, &node, 8);
            uc_mem_write(uc, node, &head, 8);
            uc_mem_write(uc, node + 8, &head, 8);
        } else {
            std::uint64_t tail = 0;
            uc_mem_read(uc, head + 8, &tail, 8);
            uc_mem_write(uc, node, &head, 8);
            uc_mem_write(uc, node + 8, &tail, 8);
            uc_mem_write(uc, tail, &node, 8);
            uc_mem_write(uc, head + 8, &node, 8);
        }
    }
}

static std::mutex g_export_hints_mu;
static std::unordered_map<std::string, std::uint16_t> g_export_hints;

static void build_fake_sys_dll(uc_engine* uc, EmuState& st, std::uint64_t base, const char* dll_name) {
    const bool is_ntdll = (to_lower(dll_name) == "ntdll.dll");
    if (is_ntdll) {
        char sys_dir[MAX_PATH]{};
        GetSystemDirectoryA(sys_dir, MAX_PATH);
        auto raw = read_file(fs::path(sys_dir) / dll_name);
        if (raw.size() >= sizeof(IMAGE_DOS_HEADER)) {
            const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(raw.data());
            const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(raw.data() + dos->e_lfanew);
            const std::uint32_t img_sz = (nt->OptionalHeader.SizeOfImage + 0xFFFU) & ~0xFFFU;
            st.ntdll_image_size = img_sz;
            uc_mem_map(uc, base, img_sz, UC_PROT_ALL);
            st.mod_bases[base] = dll_name;
            std::vector<std::uint8_t> img(img_sz, 0);
            const std::uint32_t hdr_sz = std::min<std::uint32_t>(nt->OptionalHeader.SizeOfHeaders, static_cast<std::uint32_t>(raw.size()));
            std::memcpy(img.data(), raw.data(), hdr_sz);
            const auto* sec = IMAGE_FIRST_SECTION(nt);
            for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
                if (sec[i].SizeOfRawData == 0 || sec[i].PointerToRawData >= raw.size()) continue;
                const std::uint32_t cp = std::min<std::uint32_t>(sec[i].SizeOfRawData, static_cast<std::uint32_t>(raw.size() - sec[i].PointerToRawData));
                if (sec[i].VirtualAddress + cp <= img_sz) {
                    std::memcpy(img.data() + sec[i].VirtualAddress, raw.data() + sec[i].PointerToRawData, cp);
                }
            }
            const auto& rel_dd = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
            const std::int64_t delta = static_cast<std::int64_t>(base - nt->OptionalHeader.ImageBase);
            if (rel_dd.VirtualAddress != 0 && rel_dd.Size != 0 && delta != 0) {
                std::uint32_t off = rel_dd.VirtualAddress;
                const std::uint32_t end = std::min<std::uint32_t>(off + rel_dd.Size, img_sz);
                while (off + sizeof(IMAGE_BASE_RELOCATION) <= end) {
                    const auto* blk = reinterpret_cast<const IMAGE_BASE_RELOCATION*>(img.data() + off);
                    if (blk->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION)) break;
                    const std::uint32_t cnt = (blk->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / 2;
                    const auto* ent = reinterpret_cast<const std::uint16_t*>(img.data() + off + sizeof(IMAGE_BASE_RELOCATION));
                    for (std::uint32_t j = 0; j < cnt; ++j) {
                        const std::uint16_t type = ent[j] >> 12;
                        const std::uint32_t rva = blk->VirtualAddress + (ent[j] & 0xFFFU);
                        if (type == IMAGE_REL_BASED_DIR64 && rva + 8 <= img_sz) {
                            std::uint64_t v = 0;
                            std::memcpy(&v, img.data() + rva, 8);
                            v += static_cast<std::uint64_t>(delta);
                            std::memcpy(img.data() + rva, &v, 8);
                        }
                    }
                    off += blk->SizeOfBlock;
                }
            }
            const auto& exp_dd = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
            if (exp_dd.VirtualAddress != 0 && exp_dd.VirtualAddress + sizeof(IMAGE_EXPORT_DIRECTORY) <= img_sz) {
                const auto* exp = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(img.data() + exp_dd.VirtualAddress);
                const auto* funcs = reinterpret_cast<const std::uint32_t*>(img.data() + exp->AddressOfFunctions);
                const auto* names = reinterpret_cast<const std::uint32_t*>(img.data() + exp->AddressOfNames);
                const auto* ords = reinterpret_cast<const std::uint16_t*>(img.data() + exp->AddressOfNameOrdinals);
                for (DWORD i = 0; i < exp->NumberOfNames; ++i) {
                    const std::uint32_t nrva = names[i];
                    if (nrva >= img_sz) continue;
                    const char* s = reinterpret_cast<const char*>(img.data() + nrva);
                    std::string sym(s, strnlen(s, std::min<std::size_t>(256, img_sz - nrva)));
                    const std::uint16_t ord = ords[i];
                    if (sym.empty() || ord >= exp->NumberOfFunctions) continue;
                    const std::uint32_t fn_rva = funcs[ord];
                    if (fn_rva == 0 || fn_rva >= img_sz) continue;
                    if (fn_rva >= exp_dd.VirtualAddress && fn_rva < exp_dd.VirtualAddress + exp_dd.Size) continue;
                    if (sym == "KiUserExceptionDispatcher") {
                        st.ntdll_kued_va = base + fn_rva;
                    } else if ((sym.rfind("Nt", 0) == 0 || sym.rfind("Zw", 0) == 0) &&
                               fn_rva + 8 <= img_sz &&
                               img[fn_rva] == 0x4C && img[fn_rva + 1] == 0x8B && img[fn_rva + 2] == 0xD1 && img[fn_rva + 3] == 0xB8) {
                        std::uint32_t ssn = 0;
                        std::memcpy(&ssn, img.data() + fn_rva + 4, 4);
                        st.name_to_ssn[sym] = ssn;
                        st.va_to_export.emplace(base + fn_rva, std::make_pair(dll_name, sym));
                        if (sym.rfind("Nt", 0) == 0 || st.ssn_to_name.find(ssn) == st.ssn_to_name.end()) {
                            st.ssn_to_name[ssn] = sym;
                        }
                    } else {
                        const std::uint64_t stub_va = alloc_stub(st, dll_name, sym);
                        const std::size_t sidx = static_cast<std::size_t>((stub_va - kStubBase) / 16ULL);
                        st.va_to_stub[base + fn_rva] = sidx;
                        st.va_to_export.emplace(base + fn_rva, std::make_pair(dll_name, sym));
                    }
                }
            }
            uc_mem_write(uc, base, img.data(), img.size());
            return;
        }
    }

    constexpr std::uint32_t kImgSz = 0x80000;
    uc_mem_map(uc, base, kImgSz, UC_PROT_ALL);
    st.mod_bases[base] = dll_name;

    Sys32Exports exports = read_sys32_exports(dll_name, is_ntdll ? &st : nullptr, st.raw_dir);
    if (is_ntdll) {
        auto has_kued = std::any_of(exports.named.begin(), exports.named.end(),
                                    [](const auto& p) { return p.first == "KiUserExceptionDispatcher"; });
        if (!has_kued) {
            const std::uint16_t kued_ord = static_cast<std::uint16_t>(exports.num_funcs);
            exports.valid_slot.push_back(true);
            exports.slot_name.push_back("KiUserExceptionDispatcher");
            exports.named.emplace_back("KiUserExceptionDispatcher", kued_ord);
            exports.num_funcs++;
            std::sort(exports.named.begin(), exports.named.end(), [](const auto& a, const auto& b) { return a.first < b.first; });
        }
    }

    std::vector<std::uint8_t> pe(kImgSz, 0);
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(pe.data());
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(pe.data() + 0x80);
    nt->Signature = IMAGE_NT_SIGNATURE;
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    nt->FileHeader.NumberOfSections = 2;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    nt->OptionalHeader.SizeOfImage = kImgSz;
    nt->OptionalHeader.SizeOfHeaders = 0x400;
    {
        auto* sec = IMAGE_FIRST_SECTION(nt);
        std::memcpy(sec[0].Name, ".rdata", 6);
        sec[0].Misc.VirtualSize = 0x3F000;
        sec[0].VirtualAddress = 0x1000;
        sec[0].SizeOfRawData = 0x3F000;
        sec[0].PointerToRawData = 0x1000;
        sec[0].Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;
        std::memcpy(sec[1].Name, ".text", 5);
        sec[1].Misc.VirtualSize = kImgSz - 0x40000;
        sec[1].VirtualAddress = 0x40000;
        sec[1].SizeOfRawData = kImgSz - 0x40000;
        sec[1].PointerToRawData = 0x40000;
        sec[1].Characteristics = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;
    }

    const std::uint32_t nf = exports.num_funcs;
    const std::uint32_t nn = static_cast<std::uint32_t>(exports.named.size());
    const std::uint32_t exp_rva = 0x1000;
    const std::uint32_t funcs_off = 0x1040;
    const std::uint32_t names_off = funcs_off + nf * 4;
    const std::uint32_t ords_off = names_off + nn * 4;
    std::uint32_t str_off = ords_off + nn * 2;
    std::uint32_t code_off = 0x40000;

    auto* exp = reinterpret_cast<IMAGE_EXPORT_DIRECTORY*>(pe.data() + exp_rva);
    exp->Base = exports.base;
    exp->NumberOfFunctions = nf;
    exp->NumberOfNames = nn;
    exp->AddressOfFunctions = funcs_off;
    exp->AddressOfNames = names_off;
    exp->AddressOfNameOrdinals = ords_off;

    std::uint32_t zw_idx = 0;
    for (std::uint32_t j = 0; j < nf && code_off + 16 <= kImgSz - 0x1000; ++j) {
        if (!exports.valid_slot[j]) continue;
        const std::string& sym = exports.slot_name[j];
        if (is_ntdll && sym.rfind("Zw", 0) == 0) {
            st.zw_to_name[zw_idx++] = sym;
        }
        std::uint32_t fn_rva = code_off;
        if (is_ntdll && sym == "KiUserExceptionDispatcher") {
            pe[code_off] = 0xC3;
            st.ntdll_kued_va = base + code_off;
        } else if (is_ntdll && st.name_to_ssn.count(sym)) {
            const std::uint32_t ssn = st.name_to_ssn[sym];
            // mov r10, rcx; mov eax, ssn; syscall; ret
            pe[code_off + 0] = 0x4C;
            pe[code_off + 1] = 0x8B;
            pe[code_off + 2] = 0xD1;
            pe[code_off + 3] = 0xB8;
            std::memcpy(pe.data() + code_off + 4, &ssn, 4);
            pe[code_off + 8] = 0x0F;
            pe[code_off + 9] = 0x05;
            pe[code_off + 10] = 0xC3;
        } else {
            const std::uint64_t stub_va = alloc_stub(st, dll_name, sym);
            const std::size_t sidx = static_cast<std::size_t>((stub_va - kStubBase) / 16ULL);
            st.va_to_stub[base + code_off] = sidx;
            st.va_to_export.emplace(base + code_off, std::make_pair(dll_name, sym));
            // Clean non-hook prologue: mov [rsp+8], rbx; ret (intercepted by hook_stub_cb at code_off)
            pe[code_off + 0] = 0x48;
            pe[code_off + 1] = 0x89;
            pe[code_off + 2] = 0x5C;
            pe[code_off + 3] = 0x24;
            pe[code_off + 4] = 0x08;
            pe[code_off + 5] = 0xC3;
        }
        code_off += 16;
        std::memcpy(pe.data() + funcs_off + j * 4, &fn_rva, 4);
    }

    std::uint32_t written_names = 0;
    for (std::uint32_t i = 0; i < nn && str_off + 256 < 0x40000; ++i) {
        const std::string& sym = exports.named[i].first;
        const std::uint16_t ord = exports.named[i].second;
        {
            // Record the original export ordinal hint (Base + NameOrdinals[i]) for this
            // (dll, function); used when rebuilding the .idata hint fields at finalize.
            const std::string hkey = to_lower(dll_name) + "!" + sym;
            std::lock_guard<std::mutex> lk(g_export_hints_mu);
            g_export_hints[hkey] = static_cast<std::uint16_t>(exports.base + ord);
        }
        std::memcpy(pe.data() + names_off + i * 4, &str_off, 4);
        std::memcpy(pe.data() + ords_off + i * 2, &ord, 2);
        std::memcpy(pe.data() + str_off, sym.data(), sym.size() + 1);
        str_off += static_cast<std::uint32_t>(sym.size() + 1);
        ++written_names;
    }
    exp->NumberOfNames = written_names;

    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress = exp_rva;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size = str_off - exp_rva;
    uc_mem_write(uc, base, pe.data(), pe.size());
    if (base >= 0x7FF904000000ULL) {
        std::wstring wn(dll_name, dll_name + std::strlen(dll_name));
        link_ldr_module(uc, st, base, kImgSz, L"C:\\Windows\\System32\\" + wn, wn);
    }
}

static void build_fake_ntdll(uc_engine* uc, EmuState& st) {
    st.mod_bases[kDllBase] = "RobloxPlayerBeta.dll";
    st.mod_bases[kExeBase] = "RobloxPlayerBeta.exe";
    build_fake_sys_dll(uc, st, kK32Base, "kernel32.dll");
    build_fake_sys_dll(uc, st, kKbaseBase, "kernelbase.dll");
    build_fake_sys_dll(uc, st, kUser32Base, "user32.dll");
    build_fake_sys_dll(uc, st, st.next_sys_base, "gdi32.dll");
    st.next_sys_base += 0x100000ULL;
}

static bool call_emu(uc_engine* uc, EmuState& st, std::uint64_t target, std::uint64_t a1, std::uint64_t a2, std::uint64_t a3, std::size_t max_insns = 0) {
    const std::uint64_t rsp = kStackBase + 0x80000;
    const std::uint64_t ret = kRetStop;
    uc_mem_write(uc, rsp, &ret, 8);
    uc_reg_write(uc, UC_X86_REG_RSP, &rsp);
    uc_reg_write(uc, UC_X86_REG_RCX, &a1);
    uc_reg_write(uc, UC_X86_REG_RDX, &a2);
    uc_reg_write(uc, UC_X86_REG_R8, &a3);
    std::uint64_t cur = target;
    uc_err err = UC_ERR_OK;
    for (int iter = 0; iter < 100000; ++iter) {
        st.resume_rip = 0;
        err = uc_emu_start(uc, cur, kRetStop, 300000000ULL, max_insns);
        if (st.resume_rip != 0) {
            cur = st.resume_rip;
            continue;
        }
        if (err == UC_ERR_OK) {
            std::uint64_t cur_rip = 0;
            uc_reg_read(uc, UC_X86_REG_RIP, &cur_rip);
            if (cur_rip != kRetStop) {
                std::uint8_t op3[3]{};
                if (uc_mem_read(uc, cur_rip, op3, 3) == UC_ERR_OK && op3[0] == 0xF1) {
                    std::uint64_t ef = 0;
                    uc_reg_read(uc, UC_X86_REG_EFLAGS, &ef);
                    ef &= ~0x100ULL;
                    uc_reg_write(uc, UC_X86_REG_EFLAGS, &ef);
                    std::uint64_t seh_resume = 0;
                    if (st.dll_int1_src != 0 && st.dll_int1_dst != 0 && cur_rip == kDllBase + st.dll_int1_src) {
                        std::uint64_t rsp_v = 0, rbp_v = 0;
                        uc_reg_read(uc, UC_X86_REG_RSP, &rsp_v);
                        uc_reg_read(uc, UC_X86_REG_RBP, &rbp_v);
                        rsp_v += 16;
                        std::uint8_t one = 1;
                        uc_mem_write(uc, rbp_v - 1, &one, 1);
                        std::uint64_t ex = 0x80000004ULL;
                        uc_reg_write(uc, UC_X86_REG_RSP, &rsp_v);
                        uc_reg_write(uc, UC_X86_REG_RAX, &ex);
                        cur = kDllBase + st.dll_int1_dst;
                        std::cout << "[INT1-SEH] rip=0x" << std::hex << cur_rip << " -> resume=0x" << cur << std::dec << "\n";
                    } else if (cur_rip >= kDllBase && cur_rip < kDllBase + st.dll_image_size &&
                               dispatch_dll_seh(uc, st, cur_rip, 0x80000004U, seh_resume, true)) {
                        cur = seh_resume;
                        std::cout << "[INT1-SEH] rip=0x" << std::hex << cur_rip << " -> resume=0x" << cur << std::dec << "\n";
                    } else {
                        std::cout << "[INT1] rip=0x" << std::hex << cur_rip << std::dec << "\n";
                        cur = cur_rip + 1;
                    }
                    continue;
                }
                if (op3[0] == 0x0F && op3[1] == 0x01 && op3[2] == 0xC1) {
                    std::uint64_t r11_v = 0, rsp_v = 0, ret_v = 0;
                    uc_reg_read(uc, UC_X86_REG_R11, &r11_v);
                    uc_reg_read(uc, UC_X86_REG_RSP, &rsp_v);
                    uc_mem_read(uc, rsp_v + 0x38, &ret_v, 8);
                    std::cout << "[VMCALL] rip=0x" << std::hex << cur_rip << " r11=0x" << r11_v
                              << " caller_ret=dll+0x" << (ret_v - kDllBase) << std::dec << "\n";
                    cur = cur_rip + 3;
                    continue;
                }
                if (op3[0] == 0x0F && op3[1] == 0x01 && op3[2] == 0xEE) {
                    std::uint64_t zero = 0;
                    uc_reg_write(uc, UC_X86_REG_RAX, &zero);
                    uc_reg_write(uc, UC_X86_REG_RDX, &zero);
                    std::cout << "[RDPKRU] rip=0x" << std::hex << cur_rip << std::dec << "\n";
                    cur = cur_rip + 3;
                    continue;
                }
                if (op3[0] == 0x0F && op3[1] == 0x01 && op3[2] == 0xEF) {
                    std::cout << "[WRPKRU] rip=0x" << std::hex << cur_rip << std::dec << "\n";
                    cur = cur_rip + 3;
                    continue;
                }
            }
        }
        break;
    }
    std::uint64_t rip = 0, rax = 0;
    uc_reg_read(uc, UC_X86_REG_RIP, &rip);
    uc_reg_read(uc, UC_X86_REG_RAX, &rax);
    if (!st.quiet) {
        std::cout << "[CALL] target=0x" << std::hex << target << " err=" << std::dec << err
                  << " (" << uc_strerror(err) << ") end_rip=0x" << std::hex << rip << " rax=0x" << rax << std::dec << "\n";
    }
    return err == UC_ERR_OK && rip == kRetStop;
}

static std::uint32_t resolve_msvc_entrypoint(const std::vector<std::uint8_t>& img,
                                             std::uint32_t text_rva,
                                             std::uint32_t text_end) {
    const std::uint32_t limit = std::min<std::uint32_t>(text_end, static_cast<std::uint32_t>(img.size()));
    for (std::uint32_t pos = text_rva; pos + 14 <= limit; ++pos) {
        if (img[pos] == 0x48 && img[pos + 1] == 0x83 && img[pos + 2] == 0xEC && img[pos + 3] == 0x28 && img[pos + 4] == 0xE8 &&
            img[pos + 9] == 0x48 && img[pos + 10] == 0x83 && img[pos + 11] == 0xC4 && img[pos + 12] == 0x28 && img[pos + 13] == 0xE9) {
            return pos;
        }
    }
    return 0;
}

static std::uint32_t rebuild_pdata(std::vector<std::uint8_t>& img,
                                   std::uint32_t text_rva,
                                   std::uint32_t text_end) {
    if (img.size() < sizeof(IMAGE_DOS_HEADER)) return 0;
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(img.data());
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(img.data() + dos->e_lfanew);
    if (nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress != 0) return 0;

    const std::size_t hdr_needed = static_cast<std::size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) +
                                   static_cast<std::size_t>(nt->FileHeader.NumberOfSections + 1) * sizeof(IMAGE_SECTION_HEADER);
    if (hdr_needed > nt->OptionalHeader.SizeOfHeaders) return 0;

    std::vector<std::uint32_t> starts;
    starts.push_back(text_rva);
    const std::uint32_t limit = std::min<std::uint32_t>(text_end, static_cast<std::uint32_t>(img.size()));
    for (std::uint32_t p = text_rva + 16; p + 16 <= limit; p += 16) {
        if ((img[p - 1] == 0xCC && img[p - 2] == 0xCC) || (img[p - 1] == 0x90 && img[p - 2] == 0x90)) {
            if (img[p] != 0xCC && img[p] != 0x90 && img[p] != 0x00) starts.push_back(p);
        }
    }
    if (starts.size() < 2) return 0;

    const std::uint32_t pdata_va = static_cast<std::uint32_t>((img.size() + 0xFFFULL) & ~0xFFFULL);
    const std::uint32_t rt_bytes = static_cast<std::uint32_t>(starts.size() * sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY));
    const std::uint32_t unwind_rva = pdata_va + rt_bytes;
    const std::uint32_t pdata_vsize = rt_bytes + 4;
    const std::uint32_t pdata_aligned = (pdata_vsize + 0xFFFU) & ~0xFFFU;

    img.resize(pdata_va + pdata_aligned, 0);
    auto* rt = reinterpret_cast<IMAGE_RUNTIME_FUNCTION_ENTRY*>(img.data() + pdata_va);
    for (std::size_t i = 0; i < starts.size(); ++i) {
        const std::uint32_t begin_rva = starts[i];
        std::uint32_t end_rva = (i + 1 < starts.size()) ? starts[i + 1] : limit;
        while (end_rva > begin_rva && (img[end_rva - 1] == 0xCC || img[end_rva - 1] == 0x90)) --end_rva;
        if (end_rva <= begin_rva) end_rva = begin_rva + 1;
        rt[i].BeginAddress = begin_rva;
        rt[i].EndAddress = end_rva;
        rt[i].UnwindInfoAddress = unwind_rva;
    }
    img[unwind_rva] = 0x01;

    dos = reinterpret_cast<IMAGE_DOS_HEADER*>(img.data());
    nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(img.data() + dos->e_lfanew);
    auto* sec = IMAGE_FIRST_SECTION(nt);
    const WORD idx = nt->FileHeader.NumberOfSections;
    std::memset(&sec[idx], 0, sizeof(IMAGE_SECTION_HEADER));
    std::memcpy(sec[idx].Name, ".pdata", 6);
    sec[idx].Misc.VirtualSize = pdata_vsize;
    sec[idx].VirtualAddress = pdata_va;
    sec[idx].SizeOfRawData = pdata_vsize;
    sec[idx].PointerToRawData = pdata_va;
    sec[idx].Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;

    nt->FileHeader.NumberOfSections = idx + 1;
    nt->OptionalHeader.SizeOfImage = pdata_va + pdata_aligned;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress = pdata_va;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size = rt_bytes;
    return static_cast<std::uint32_t>(starts.size());
}

static std::uint32_t apply_real_pdata(std::vector<std::uint8_t>& img,
                                      std::uint32_t pdata_rva,
                                      std::uint32_t pdata_size) {
    if (pdata_rva == 0 || pdata_size < 12 || pdata_rva + pdata_size > img.size()) return 0;
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(img.data());
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(img.data() + dos->e_lfanew);
    auto* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        if (sec[i].VirtualAddress == pdata_rva && sec[i].Name[0] == '\0') {
            std::memcpy(sec[i].Name, ".pdata\0\0", 8);
            break;
        }
    }
    const std::uint32_t dir_sz = (pdata_size + 3U) & ~3U;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress = pdata_rva;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size = dir_sz;
    return pdata_size / sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY);
}

struct DelayImportStats {
    std::uint32_t descriptors = 0;
    std::uint32_t thunks_total = 0;
    std::uint32_t thunks_resolved = 0;
};

// Phase 7: walk the DELAY_IMPORT directory and verify every delayed thunk.
// Offline verify only (no LoadLibrary / GetProcAddress rewrite): a thunk counts
// as resolved when its IAT slot holds an in-image pointer into .text (the
// per-thunk jump stub), i.e. it is no longer the raw INT name/hint value.
static DelayImportStats verify_delayed_imports(const std::vector<std::uint8_t>& img) {
    DelayImportStats st{};
    if (img.size() < sizeof(IMAGE_DOS_HEADER)) return st;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(img.data());
    if (dos->e_lfanew + static_cast<std::int64_t>(sizeof(IMAGE_NT_HEADERS64)) >
        static_cast<std::int64_t>(img.size())) return st;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(img.data() + dos->e_lfanew);
    const auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT];
    if (dir.VirtualAddress == 0 || dir.Size < 32 ||
        static_cast<std::uint64_t>(dir.VirtualAddress) + dir.Size > img.size()) return st;

    const auto* sec = IMAGE_FIRST_SECTION(nt);
    std::uint64_t text_lo = 0, text_hi = 0;
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        if (std::strncmp(reinterpret_cast<const char*>(sec[i].Name), ".text", 5) == 0) {
            text_lo = sec[i].VirtualAddress;
            text_hi = text_lo + sec[i].Misc.VirtualSize;
            break;
        }
    }

    struct ImgDelayDescr {
        std::uint32_t grAttrs, rvaDLLName, rvaHmod, rvaIAT, rvaINT,
                      rvaBoundIAT, rvaUnloadIAT, dwTimeStamp;
    };
    const std::uint64_t image_base = nt->OptionalHeader.ImageBase;
    const std::uint64_t image_end = image_base + img.size();
    for (std::uint32_t off = 0; off + sizeof(ImgDelayDescr) <= dir.Size; off += sizeof(ImgDelayDescr)) {
        ImgDelayDescr d{};
        std::memcpy(&d, img.data() + dir.VirtualAddress + off, sizeof(d));
        if (d.rvaDLLName == 0 || d.rvaIAT == 0 || d.rvaINT == 0) break;
        if (d.rvaDLLName >= img.size() || d.rvaIAT >= img.size() || d.rvaINT >= img.size()) break;
        ++st.descriptors;
        for (std::uint32_t j = 0; d.rvaINT + (j + 1) * 8 <= img.size() &&
                                  d.rvaIAT + (j + 1) * 8 <= img.size(); ++j) {
            std::uint64_t int_v = 0, iat_v = 0;
            std::memcpy(&int_v, img.data() + d.rvaINT + j * 8, 8);
            if (int_v == 0) break;
            std::memcpy(&iat_v, img.data() + d.rvaIAT + j * 8, 8);
            ++st.thunks_total;
            const std::uint64_t rva = iat_v - image_base;
            if (iat_v >= image_base && iat_v < image_end &&
                rva >= text_lo && rva < text_hi) {
                ++st.thunks_resolved;
            }
        }
    }
    return st;
}

static void diag_scan_imports(uc_engine* uc) {
    uc_mem_region* regs = nullptr;
    std::uint32_t count = 0;
    if (uc_mem_regions(uc, &regs, &count) != UC_ERR_OK || regs == nullptr) return;
    const char* needles[] = {"LookupPrivilegeValueA", "MapViewOfFile", "KERNEL32.DLL",
                             "COMCTL32.dll", "kernel32.dll", "comctl32.dll",
                             "CRYPT32.dll", "IMM32.DLL", "KERNELBASE.dll", "USER32.dll",
                             "twinapi.appcore.dll", "combase.dll", "advapi32.dll", "MFPlat.DLL",
                             "WebView2Loader.dll", "version.dll", "msdmo.dll", "ole32.dll",
                             "ROBLOXPLAYERBETA.dll", "RobloxPlayerBeta.dll", "VERSION.dll",
                             "SETUPAPI.dll", "OLEAUT32.dll", "SHELL32.dll", "OLE32.dll"};
    constexpr std::size_t kNeedles = sizeof(needles) / sizeof(needles[0]);
    constexpr std::size_t kChunk = 4u << 20;
    constexpr std::size_t kOverlap = 64;
    std::vector<std::uint8_t> buf(kChunk + kOverlap);
    std::cout << "[DIAG] regions=" << count << "\n";
    for (std::uint32_t ri = 0; ri < count; ++ri) {
        const std::uint64_t begin = regs[ri].begin;
        const std::uint64_t size = regs[ri].end - regs[ri].begin + 1ULL;
        if ((regs[ri].perms & UC_PROT_READ) == 0) continue;
        for (std::uint64_t off = 0; off < size; off += kChunk) {
            const std::size_t want = static_cast<std::size_t>(
                std::min<std::uint64_t>(kChunk + kOverlap, size - off));
            if (uc_mem_read(uc, begin + off, buf.data(), want) != UC_ERR_OK) break;
            for (std::size_t ni = 0; ni < kNeedles; ++ni) {
                const std::size_t nl = std::strlen(needles[ni]);
                for (std::size_t p = 0; p + nl <= want; ++p) {
                    if (std::memcmp(buf.data() + p, needles[ni], nl) != 0) continue;
                    // Skip duplicates in the overlap zone of the previous chunk.
                    if (off != 0 && p < kOverlap) continue;
                    const std::uint64_t va = begin + off + p;
                    std::cout << "[DIAG] hit '" << needles[ni] << "' va=0x" << std::hex << va
                              << " reg=0x" << begin << "+0x" << size << std::dec << " ctx:";
                    const std::size_t pre = std::min<std::size_t>(p, 24);
                    for (std::size_t q = p - pre; q < std::min<std::size_t>(want, p + nl + 24); ++q) {
                        char hb[4];
                        std::snprintf(hb, sizeof(hb), "%02x", buf[q]);
                        std::cout << ' ' << hb;
                    }
                    std::cout << "\n";
                    if (begin == kHeapBase) {
                        // Dump 0x40 bytes before and ~3 records (0x120 stride) after the hit.
                        const std::size_t wlo = (p >= 0x40) ? p - 0x40 : 0;
                        const std::size_t whi = std::min<std::size_t>(want, p + 0x380);
                        std::cout << "[DIAG-HEX] heap va=0x" << std::hex << (begin + off + wlo)
                                  << std::dec << "\n";
                        for (std::size_t l = wlo; l < whi; l += 32) {
                            std::cout << "[DIAG-HEX] ";
                            for (std::size_t q = l; q < std::min<std::size_t>(whi, l + 32); ++q) {
                                char hb[4];
                                std::snprintf(hb, sizeof(hb), "%02x", buf[q]);
                                std::cout << hb;
                            }
                            std::cout << "\n";
                        }
                    }
                    p += nl - 1;
                }
            }
        }
    }
}

struct IdataHintOverride {
    const char* key;
    std::uint16_t hint;
};

// Reference host Windows build exported these named functions at different ordinals
// (KERNEL32.DLL / USER32.dll / dwmapi.dll); all other imports match the local
// System32 export ordinals recorded in g_export_hints.
static const IdataHintOverride kIdataHintOverrides[] = {
    {"dwmapi.dll!DwmSetWindowAttribute", 212}, // local 213
    {"kernel32.dll!CancelIo", 142}, // local 138
    {"kernel32.dll!CancelIoEx", 143}, // local 139
    {"kernel32.dll!CancelSynchronousIo", 144}, // local 140
    {"kernel32.dll!CloseHandle", 163}, // local 159
    {"kernel32.dll!CloseThreadpool", 170}, // local 166
    {"kernel32.dll!CloseThreadpoolCleanupGroup", 171}, // local 167
    {"kernel32.dll!CloseThreadpoolCleanupGroupMembers", 172}, // local 168
    {"kernel32.dll!CloseThreadpoolTimer", 174}, // local 170
    {"kernel32.dll!CloseThreadpoolWork", 176}, // local 172
    {"kernel32.dll!CompareFileTime", 181}, // local 177
    {"kernel32.dll!CompareStringEx", 183}, // local 179
    {"kernel32.dll!CompareStringW", 185}, // local 181
    {"kernel32.dll!ConnectNamedPipe", 186}, // local 182
    {"kernel32.dll!ConvertFiberToThread", 191}, // local 187
    {"kernel32.dll!ConvertThreadToFiberEx", 195}, // local 191
    {"kernel32.dll!CopyFileW", 203}, // local 199
    {"kernel32.dll!CreateDirectoryW", 218}, // local 214
    {"kernel32.dll!CreateEventA", 220}, // local 216
    {"kernel32.dll!CreateEventW", 223}, // local 219
    {"kernel32.dll!CreateFiberEx", 225}, // local 221
    {"kernel32.dll!CreateFile2", 226}, // local 222
    {"kernel32.dll!CreateFileA", 228}, // local 224
    {"kernel32.dll!CreateFileMappingA", 229}, // local 225
    {"kernel32.dll!CreateFileMappingW", 233}, // local 229
    {"kernel32.dll!CreateFileW", 236}, // local 232
    {"kernel32.dll!CreateIoCompletionPort", 241}, // local 237
    {"kernel32.dll!CreateMutexA", 249}, // local 245
    {"kernel32.dll!CreateMutexExW", 251}, // local 247
    {"kernel32.dll!CreateMutexW", 252}, // local 248
    {"kernel32.dll!CreateNamedPipeW", 254}, // local 250
    {"kernel32.dll!CreateProcessW", 264}, // local 260
    {"kernel32.dll!CreateSemaphoreA", 268}, // local 264
    {"kernel32.dll!CreateSemaphoreExW", 270}, // local 266
    {"kernel32.dll!CreateSemaphoreW", 271}, // local 267
    {"kernel32.dll!CreateThread", 277}, // local 273
    {"kernel32.dll!CreateThreadpool", 278}, // local 274
    {"kernel32.dll!CreateThreadpoolCleanupGroup", 279}, // local 275
    {"kernel32.dll!CreateThreadpoolTimer", 281}, // local 277
    {"kernel32.dll!CreateThreadpoolWork", 283}, // local 279
    {"kernel32.dll!CreateToolhelp32Snapshot", 286}, // local 282
    {"kernel32.dll!DebugBreak", 299}, // local 295
    {"kernel32.dll!DecodePointer", 302}, // local 298
    {"kernel32.dll!DeleteCriticalSection", 309}, // local 305
    {"kernel32.dll!DeleteFiber", 310}, // local 306
    {"kernel32.dll!DeleteFileW", 316}, // local 312
    {"kernel32.dll!DeviceIoControl", 327}, // local 323
    {"kernel32.dll!DuplicateHandle", 341}, // local 337
    {"kernel32.dll!EncodePointer", 345}, // local 341
    {"kernel32.dll!EnterCriticalSection", 349}, // local 345
    {"kernel32.dll!EnumSystemLocalesW", 385}, // local 381
    {"kernel32.dll!ExitProcess", 396}, // local 392
    {"kernel32.dll!ExitThread", 397}, // local 393
    {"kernel32.dll!FileTimeToSystemTime", 408}, // local 404
    {"kernel32.dll!FillConsoleOutputAttribute", 409}, // local 405
    {"kernel32.dll!FillConsoleOutputCharacterW", 411}, // local 407
    {"kernel32.dll!FindClose", 419}, // local 415
    {"kernel32.dll!FindFirstFileExW", 425}, // local 421
    {"kernel32.dll!FindFirstFileW", 430}, // local 426
    {"kernel32.dll!FindNextFileW", 442}, // local 438
    {"kernel32.dll!FindResourceA", 449}, // local 445
    {"kernel32.dll!FindResourceExA", 450}, // local 446
    {"kernel32.dll!FindResourceW", 452}, // local 448
    {"kernel32.dll!FlsAlloc", 456}, // local 452
    {"kernel32.dll!FlsFree", 457}, // local 453
    {"kernel32.dll!FlsGetValue", 458}, // local 454
    {"kernel32.dll!FlsSetValue", 460}, // local 456
    {"kernel32.dll!FlushFileBuffers", 462}, // local 458
    {"kernel32.dll!FlushInstructionCache", 463}, // local 459
    {"kernel32.dll!FlushViewOfFile", 465}, // local 461
    {"kernel32.dll!FormatMessageA", 469}, // local 465
    {"kernel32.dll!FormatMessageW", 470}, // local 466
    {"kernel32.dll!FreeEnvironmentStringsW", 473}, // local 469
    {"kernel32.dll!FreeLibrary", 474}, // local 470
    {"kernel32.dll!FreeLibraryAndExitThread", 475}, // local 471
    {"kernel32.dll!FreeLibraryWhenCallbackReturns", 476}, // local 472
    {"kernel32.dll!GetACP", 481}, // local 477
    {"kernel32.dll!GetCPInfo", 496}, // local 492
    {"kernel32.dll!GetCommandLineA", 517}, // local 513
    {"kernel32.dll!GetCommandLineW", 518}, // local 514
    {"kernel32.dll!GetConsoleCursorInfo", 543}, // local 539
    {"kernel32.dll!GetConsoleMode", 555}, // local 551
    {"kernel32.dll!GetConsoleOutputCP", 559}, // local 555
    {"kernel32.dll!GetConsoleScreenBufferInfo", 561}, // local 557
    {"kernel32.dll!GetCurrentDirectoryW", 576}, // local 572
    {"kernel32.dll!GetCurrentProcess", 583}, // local 579
    {"kernel32.dll!GetCurrentProcessId", 584}, // local 580
    {"kernel32.dll!GetCurrentProcessorNumber", 585}, // local 581
    {"kernel32.dll!GetCurrentThread", 587}, // local 583
    {"kernel32.dll!GetCurrentThreadId", 588}, // local 584
    {"kernel32.dll!GetDateFormatEx", 593}, // local 589
    {"kernel32.dll!GetDateFormatW", 594}, // local 590
    {"kernel32.dll!GetDiskFreeSpaceExW", 601}, // local 597
    {"kernel32.dll!GetDriveTypeW", 608}, // local 604
    {"kernel32.dll!GetEnvironmentStringsW", 616}, // local 612
    {"kernel32.dll!GetEnvironmentVariableA", 617}, // local 613
    {"kernel32.dll!GetEnvironmentVariableW", 618}, // local 614
    {"kernel32.dll!GetExitCodeProcess", 621}, // local 617
    {"kernel32.dll!GetExitCodeThread", 622}, // local 618
    {"kernel32.dll!GetFileAttributesA", 625}, // local 621
    {"kernel32.dll!GetFileAttributesExW", 627}, // local 623
    {"kernel32.dll!GetFileAttributesW", 630}, // local 626
    {"kernel32.dll!GetFileInformationByHandle", 632}, // local 628
    {"kernel32.dll!GetFileInformationByHandleEx", 633}, // local 629
    {"kernel32.dll!GetFileSize", 637}, // local 633
    {"kernel32.dll!GetFileSizeEx", 638}, // local 634
    {"kernel32.dll!GetFileTime", 639}, // local 635
    {"kernel32.dll!GetFileType", 640}, // local 636
    {"kernel32.dll!GetFinalPathNameByHandleW", 642}, // local 638
    {"kernel32.dll!GetFullPathNameW", 651}, // local 647
    {"kernel32.dll!GetGeoInfoA", 652}, // local 648
    {"kernel32.dll!GetLastError", 659}, // local 655
    {"kernel32.dll!GetLocalTime", 660}, // local 656
    {"kernel32.dll!GetLocaleInfoEx", 662}, // local 658
    {"kernel32.dll!GetLocaleInfoW", 663}, // local 659
    {"kernel32.dll!GetLogicalProcessorInformation", 667}, // local 663
    {"kernel32.dll!GetLongPathNameW", 672}, // local 668
    {"kernel32.dll!GetModuleFileNameA", 678}, // local 674
    {"kernel32.dll!GetModuleFileNameW", 679}, // local 675
    {"kernel32.dll!GetModuleHandleA", 680}, // local 676
    {"kernel32.dll!GetModuleHandleExW", 682}, // local 678
    {"kernel32.dll!GetModuleHandleW", 683}, // local 679
    {"kernel32.dll!GetNamedPipeHandleStateA", 691}, // local 687
    {"kernel32.dll!GetNativeSystemInfo", 696}, // local 692
    {"kernel32.dll!GetNumberOfConsoleInputEvents", 714}, // local 710
    {"kernel32.dll!GetOEMCP", 716}, // local 712
    {"kernel32.dll!GetOverlappedResult", 717}, // local 713
    {"kernel32.dll!GetOverlappedResultEx", 718}, // local 714
    {"kernel32.dll!GetPhysicallyInstalledSystemMemory", 727}, // local 723
    {"kernel32.dll!GetProcAddress", 739}, // local 735
    {"kernel32.dll!GetProcessAffinityMask", 740}, // local 736
    {"kernel32.dll!GetProcessHeap", 746}, // local 742
    {"kernel32.dll!GetProcessTimes", 756}, // local 752
    {"kernel32.dll!GetQueuedCompletionStatus", 769}, // local 765
    {"kernel32.dll!GetStartupInfoW", 775}, // local 771
    {"kernel32.dll!GetStdHandle", 777}, // local 773
    {"kernel32.dll!GetStringTypeW", 782}, // local 778
    {"kernel32.dll!GetSystemDirectoryA", 790}, // local 786
    {"kernel32.dll!GetSystemFirmwareTable", 793}, // local 789
    {"kernel32.dll!GetSystemInfo", 794}, // local 790
    {"kernel32.dll!GetSystemPowerStatus", 795}, // local 791
    {"kernel32.dll!GetSystemTime", 799}, // local 794
    {"kernel32.dll!GetSystemTimeAsFileTime", 801}, // local 796
    {"kernel32.dll!GetTempFileNameW", 812}, // local 807
    {"kernel32.dll!GetTempPathW", 816}, // local 811
    {"kernel32.dll!GetThreadContext", 817}, // local 812
    {"kernel32.dll!GetThreadDescription", 818}, // local 813
    {"kernel32.dll!GetThreadId", 823}, // local 818
    {"kernel32.dll!GetThreadTimes", 833}, // local 828
    {"kernel32.dll!GetTickCount64", 836}, // local 831
    {"kernel32.dll!GetTimeFormatEx", 839}, // local 834
    {"kernel32.dll!GetTimeFormatW", 840}, // local 835
    {"kernel32.dll!GetTimeZoneInformation", 842}, // local 837
    {"kernel32.dll!GetUserDefaultLCID", 848}, // local 843
    {"kernel32.dll!GetUserDefaultLocaleName", 850}, // local 845
    {"kernel32.dll!GetUserGeoID", 852}, // local 847
    {"kernel32.dll!GetVersion", 855}, // local 850
    {"kernel32.dll!GetVersionExA", 856}, // local 851
    {"kernel32.dll!GlobalAlloc", 875}, // local 870
    {"kernel32.dll!GlobalFree", 882}, // local 877
    {"kernel32.dll!GlobalHandle", 885}, // local 880
    {"kernel32.dll!GlobalLock", 886}, // local 881
    {"kernel32.dll!GlobalMemoryStatusEx", 888}, // local 883
    {"kernel32.dll!GlobalUnlock", 893}, // local 888
    {"kernel32.dll!HeapAlloc", 899}, // local 894
    {"kernel32.dll!HeapCompact", 900}, // local 895
    {"kernel32.dll!HeapCreate", 901}, // local 896
    {"kernel32.dll!HeapDestroy", 902}, // local 897
    {"kernel32.dll!HeapFree", 903}, // local 898
    {"kernel32.dll!HeapReAlloc", 906}, // local 901
    {"kernel32.dll!HeapSize", 908}, // local 903
    {"kernel32.dll!HeapValidate", 911}, // local 906
    {"kernel32.dll!InitOnceBeginInitialize", 917}, // local 912
    {"kernel32.dll!InitOnceComplete", 918}, // local 913
    {"kernel32.dll!InitializeConditionVariable", 921}, // local 916
    {"kernel32.dll!InitializeCriticalSection", 924}, // local 919
    {"kernel32.dll!InitializeCriticalSectionAndSpinCount", 925}, // local 920
    {"kernel32.dll!InitializeCriticalSectionEx", 926}, // local 921
    {"kernel32.dll!InitializeSListHead", 929}, // local 924
    {"kernel32.dll!InitializeSRWLock", 930}, // local 925
    {"kernel32.dll!InterlockedPopEntrySList", 934}, // local 929
    {"kernel32.dll!InterlockedPushEntrySList", 935}, // local 930
    {"kernel32.dll!IsDBCSLeadByte", 949}, // local 944
    {"kernel32.dll!IsDebuggerPresent", 951}, // local 946
    {"kernel32.dll!IsProcessorFeaturePresent", 959}, // local 954
    {"kernel32.dll!IsValidCodePage", 965}, // local 960
    {"kernel32.dll!IsValidLocale", 967}, // local 962
    {"kernel32.dll!K32EmptyWorkingSet", 973}, // local 968
    {"kernel32.dll!K32EnumProcessModules", 977}, // local 972
    {"kernel32.dll!K32GetModuleBaseNameA", 986}, // local 981
    {"kernel32.dll!K32GetModuleFileNameExW", 989}, // local 984
    {"kernel32.dll!K32GetModuleInformation", 990}, // local 985
    {"kernel32.dll!K32GetProcessImageFileNameA", 992}, // local 987
    {"kernel32.dll!K32GetProcessMemoryInfo", 994}, // local 989
    {"kernel32.dll!LCMapStringEx", 1002}, // local 997
    {"kernel32.dll!LCMapStringW", 1003}, // local 998
    {"kernel32.dll!LeaveCriticalSection", 1015}, // local 1010
    {"kernel32.dll!LoadLibraryA", 1019}, // local 1014
    {"kernel32.dll!LoadLibraryExA", 1020}, // local 1015
    {"kernel32.dll!LoadLibraryExW", 1021}, // local 1016
    {"kernel32.dll!LoadLibraryW", 1022}, // local 1017
    {"kernel32.dll!LoadResource", 1025}, // local 1020
    {"kernel32.dll!LocalAlloc", 1028}, // local 1023
    {"kernel32.dll!LocalFree", 1033}, // local 1028
    {"kernel32.dll!LockFileEx", 1044}, // local 1039
    {"kernel32.dll!LockResource", 1045}, // local 1040
    {"kernel32.dll!MapViewOfFile", 1049}, // local 1044
    {"kernel32.dll!MoveFileExA", 1058}, // local 1053
    {"kernel32.dll!MoveFileExW", 1059}, // local 1054
    {"kernel32.dll!MulDiv", 1065}, // local 1060
    {"kernel32.dll!MultiByteToWideChar", 1066}, // local 1061
    {"kernel32.dll!OpenEventA", 1081}, // local 1076
    {"kernel32.dll!OpenProcess", 1094}, // local 1089
    {"kernel32.dll!OpenSemaphoreW", 1098}, // local 1093
    {"kernel32.dll!OpenThread", 1101}, // local 1096
    {"kernel32.dll!OutputDebugStringA", 1105}, // local 1100
    {"kernel32.dll!OutputDebugStringW", 1106}, // local 1101
    {"kernel32.dll!PeekNamedPipe", 1115}, // local 1110
    {"kernel32.dll!PostQueuedCompletionStatus", 1117}, // local 1112
    {"kernel32.dll!PrefetchVirtualMemory", 1121}, // local 1116
    {"kernel32.dll!Process32First", 1125}, // local 1120
    {"kernel32.dll!Process32FirstW", 1126}, // local 1121
    {"kernel32.dll!Process32Next", 1127}, // local 1122
    {"kernel32.dll!Process32NextW", 1128}, // local 1123
    {"kernel32.dll!QueryFullProcessImageNameW", 1153}, // local 1148
    {"kernel32.dll!QueryPerformanceCounter", 1160}, // local 1155
    {"kernel32.dll!QueryPerformanceFrequency", 1161}, // local 1156
    {"kernel32.dll!QueryUnbiasedInterruptTime", 1169}, // local 1164
    {"kernel32.dll!QueueUserAPC", 1170}, // local 1165
    {"kernel32.dll!QueueUserWorkItem", 1172}, // local 1167
    {"kernel32.dll!RaiseException", 1183}, // local 1178
    {"kernel32.dll!ReadConsoleA", 1187}, // local 1182
    {"kernel32.dll!ReadConsoleInputW", 1191}, // local 1186
    {"kernel32.dll!ReadConsoleW", 1197}, // local 1192
    {"kernel32.dll!ReadDirectoryChangesW", 1199}, // local 1194
    {"kernel32.dll!ReadFile", 1200}, // local 1195
    {"kernel32.dll!RegisterWaitForSingleObject", 1254}, // local 1249
    {"kernel32.dll!ReleaseMutex", 1261}, // local 1256
    {"kernel32.dll!ReleaseSRWLockExclusive", 1265}, // local 1260
    {"kernel32.dll!ReleaseSRWLockShared", 1266}, // local 1261
    {"kernel32.dll!ReleaseSemaphore", 1267}, // local 1262
    {"kernel32.dll!RemoveDirectoryW", 1274}, // local 1269
    {"kernel32.dll!RemoveVectoredExceptionHandler", 1280}, // local 1275
    {"kernel32.dll!ResetEvent", 1287}, // local 1282
    {"kernel32.dll!ResumeThread", 1294}, // local 1289
    {"kernel32.dll!RtlAddFunctionTable", 1295}, // local 1290
    {"kernel32.dll!RtlCaptureContext", 1296}, // local 1291
    {"kernel32.dll!RtlDeleteFunctionTable", 1300}, // local 1295
    {"kernel32.dll!RtlLookupFunctionEntry", 1304}, // local 1299
    {"kernel32.dll!RtlPcToFileHeader", 1306}, // local 1301
    {"kernel32.dll!RtlUnwind", 1309}, // local 1304
    {"kernel32.dll!RtlUnwindEx", 1310}, // local 1305
    {"kernel32.dll!RtlVirtualUnwind", 1311}, // local 1306
    {"kernel32.dll!SetConsoleCtrlHandler", 1334}, // local 1329
    {"kernel32.dll!SetConsoleCursorInfo", 1336}, // local 1331
    {"kernel32.dll!SetConsoleCursorPosition", 1338}, // local 1333
    {"kernel32.dll!SetConsoleMode", 1350}, // local 1345
    {"kernel32.dll!SetConsoleTextAttribute", 1359}, // local 1354
    {"kernel32.dll!SetCurrentDirectoryW", 1366}, // local 1361
    {"kernel32.dll!SetEndOfFile", 1373}, // local 1368
    {"kernel32.dll!SetEnvironmentVariableW", 1377}, // local 1372
    {"kernel32.dll!SetErrorMode", 1378}, // local 1373
    {"kernel32.dll!SetEvent", 1379}, // local 1374
    {"kernel32.dll!SetFileAttributesW", 1386}, // local 1381
    {"kernel32.dll!SetFileCompletionNotificationModes", 1388}, // local 1383
    {"kernel32.dll!SetFileInformationByHandle", 1389}, // local 1384
    {"kernel32.dll!SetFilePointer", 1391}, // local 1386
    {"kernel32.dll!SetFilePointerEx", 1392}, // local 1387
    {"kernel32.dll!SetFileTime", 1395}, // local 1390
    {"kernel32.dll!SetHandleInformation", 1402}, // local 1397
    {"kernel32.dll!SetLastError", 1407}, // local 1402
    {"kernel32.dll!SetNamedPipeHandleState", 1416}, // local 1411
    {"kernel32.dll!SetPriorityClass", 1417}, // local 1412
    {"kernel32.dll!SetProcessInformation", 1425}, // local 1420
    {"kernel32.dll!SetStdHandle", 1434}, // local 1429
    {"kernel32.dll!SetThreadAffinityMask", 1443}, // local 1438
    {"kernel32.dll!SetThreadPriority", 1454}, // local 1449
    {"kernel32.dll!SetThreadpoolThreadMaximum", 1462}, // local 1457
    {"kernel32.dll!SetThreadpoolThreadMinimum", 1463}, // local 1458
    {"kernel32.dll!SetThreadpoolTimer", 1464}, // local 1459
    {"kernel32.dll!SetUnhandledExceptionFilter", 1471}, // local 1466
    {"kernel32.dll!SizeofResource", 1486}, // local 1481
    {"kernel32.dll!Sleep", 1487}, // local 1482
    {"kernel32.dll!SleepConditionVariableCS", 1488}, // local 1483
    {"kernel32.dll!SleepConditionVariableSRW", 1489}, // local 1484
    {"kernel32.dll!SleepEx", 1490}, // local 1485
    {"kernel32.dll!SubmitThreadpoolWork", 1495}, // local 1490
    {"kernel32.dll!SuspendThread", 1496}, // local 1491
    {"kernel32.dll!SwitchToFiber", 1497}, // local 1492
    {"kernel32.dll!SwitchToThread", 1498}, // local 1493
    {"kernel32.dll!SystemTimeToFileTime", 1499}, // local 1494
    {"kernel32.dll!SystemTimeToTzSpecificLocalTime", 1500}, // local 1495
    {"kernel32.dll!TerminateProcess", 1503}, // local 1498
    {"kernel32.dll!TlsAlloc", 1521}, // local 1516
    {"kernel32.dll!TlsFree", 1522}, // local 1517
    {"kernel32.dll!TlsGetValue", 1523}, // local 1518
    {"kernel32.dll!TlsSetValue", 1525}, // local 1520
    {"kernel32.dll!TransactNamedPipe", 1527}, // local 1522
    {"kernel32.dll!TryAcquireSRWLockExclusive", 1529}, // local 1524
    {"kernel32.dll!TryEnterCriticalSection", 1531}, // local 1526
    {"kernel32.dll!UnhandledExceptionFilter", 1538}, // local 1533
    {"kernel32.dll!UnlockFileEx", 1540}, // local 1535
    {"kernel32.dll!UnmapViewOfFile", 1541}, // local 1536
    {"kernel32.dll!UnregisterWait", 1547}, // local 1542
    {"kernel32.dll!UnregisterWaitEx", 1548}, // local 1543
    {"kernel32.dll!VerSetConditionMask", 1558}, // local 1553
    {"kernel32.dll!VerifyVersionInfoA", 1561}, // local 1556
    {"kernel32.dll!VerifyVersionInfoW", 1562}, // local 1557
    {"kernel32.dll!VirtualAlloc", 1563}, // local 1558
    {"kernel32.dll!VirtualFree", 1566}, // local 1561
    {"kernel32.dll!VirtualProtect", 1569}, // local 1564
    {"kernel32.dll!VirtualQuery", 1571}, // local 1566
    {"kernel32.dll!WaitForMultipleObjects", 1578}, // local 1573
    {"kernel32.dll!WaitForSingleObject", 1580}, // local 1575
    {"kernel32.dll!WaitForSingleObjectEx", 1581}, // local 1576
    {"kernel32.dll!WaitForThreadpoolTimerCallbacks", 1583}, // local 1578
    {"kernel32.dll!WaitNamedPipeW", 1587}, // local 1582
    {"kernel32.dll!WakeAllConditionVariable", 1588}, // local 1583
    {"kernel32.dll!WakeConditionVariable", 1589}, // local 1584
    {"kernel32.dll!WideCharToMultiByte", 1619}, // local 1614
    {"kernel32.dll!WriteConsoleA", 1628}, // local 1623
    {"kernel32.dll!WriteConsoleInputW", 1632}, // local 1627
    {"kernel32.dll!WriteConsoleW", 1638}, // local 1633
    {"kernel32.dll!WriteFile", 1639}, // local 1634
    {"kernel32.dll!lstrcmpA", 1672}, // local 1667
    {"kernel32.dll!lstrcmpW", 1673}, // local 1668
    {"kernel32.dll!lstrcmpiA", 1675}, // local 1670
    {"kernel32.dll!lstrcpyW", 1679}, // local 1674
    {"kernel32.dll!lstrcpynW", 1682}, // local 1677
    {"kernel32.dll!lstrlenW", 1685}, // local 1680
    {"user32.dll!ActivateKeyboardLayout", 1505}, // local 1504
    {"user32.dll!AdjustWindowRectEx", 1509}, // local 1508
    {"user32.dll!BeginPaint", 1522}, // local 1521
    {"user32.dll!CallWindowProcA", 1537}, // local 1536
    {"user32.dll!CallWindowProcW", 1538}, // local 1537
    {"user32.dll!ChangeDisplaySettingsExA", 1544}, // local 1543
    {"user32.dll!CharNextA", 1560}, // local 1559
    {"user32.dll!ClientToScreen", 1587}, // local 1586
    {"user32.dll!ClipCursor", 1588}, // local 1587
    {"user32.dll!CloseClipboard", 1589}, // local 1588
    {"user32.dll!CloseTouchInputHandle", 1592}, // local 1591
    {"user32.dll!CopyRect", 1601}, // local 1600
    {"user32.dll!CreateAcceleratorTableA", 1603}, // local 1602
    {"user32.dll!CreateDialogIndirectParamA", 1612}, // local 1611
    {"user32.dll!CreateIconIndirect", 1620}, // local 1619
    {"user32.dll!CreateWindowExA", 1627}, // local 1626
    {"user32.dll!CreateWindowExW", 1628}, // local 1627
    {"user32.dll!DefWindowProcA", 1676}, // local 1675
    {"user32.dll!DefWindowProcW", 1677}, // local 1676
    {"user32.dll!DestroyAcceleratorTable", 1682}, // local 1681
    {"user32.dll!DestroyCursor", 1684}, // local 1683
    {"user32.dll!DestroyIcon", 1686}, // local 1685
    {"user32.dll!DestroyWindow", 1690}, // local 1689
    {"user32.dll!DispatchMessageA", 1697}, // local 1696
    {"user32.dll!DispatchMessageW", 1698}, // local 1697
    {"user32.dll!DrawIconEx", 1723}, // local 1722
    {"user32.dll!EmptyClipboard", 1740}, // local 1739
    {"user32.dll!EnableWindow", 1747}, // local 1746
    {"user32.dll!EndDialog", 1750}, // local 1749
    {"user32.dll!EndPaint", 1752}, // local 1751
    {"user32.dll!EnumDisplayDevicesA", 1760}, // local 1759
    {"user32.dll!EnumDisplayDevicesW", 1761}, // local 1760
    {"user32.dll!EnumDisplaySettingsA", 1763}, // local 1762
    {"user32.dll!EnumDisplaySettingsExA", 1764}, // local 1763
    {"user32.dll!FillRect", 1780}, // local 1779
    {"user32.dll!FindWindowExW", 1783}, // local 1782
    {"user32.dll!FindWindowW", 1784}, // local 1783
    {"user32.dll!GetActiveWindow", 1790}, // local 1789
    {"user32.dll!GetAsyncKeyState", 1797}, // local 1796
    {"user32.dll!GetCapture", 1801}, // local 1800
    {"user32.dll!GetClassInfoExA", 1805}, // local 1804
    {"user32.dll!GetClassInfoExW", 1806}, // local 1805
    {"user32.dll!GetClassLongPtrA", 1809}, // local 1808
    {"user32.dll!GetClassNameA", 1812}, // local 1811
    {"user32.dll!GetClientRect", 1815}, // local 1814
    {"user32.dll!GetClipboardData", 1818}, // local 1817
    {"user32.dll!GetCursorPos", 1829}, // local 1828
    {"user32.dll!GetDC", 1830}, // local 1829
    {"user32.dll!GetDesktopWindow", 1834}, // local 1833
    {"user32.dll!GetDlgItem", 1841}, // local 1840
    {"user32.dll!GetDoubleClickTime", 1845}, // local 1844
    {"user32.dll!GetDpiForWindow", 1849}, // local 1848
    {"user32.dll!GetFocus", 1852}, // local 1851
    {"user32.dll!GetForegroundWindow", 1853}, // local 1852
    {"user32.dll!GetKeyboardLayout", 1870}, // local 1869
    {"user32.dll!GetKeyboardLayoutList", 1871}, // local 1870
    {"user32.dll!GetKeyboardLayoutNameW", 1873}, // local 1872
    {"user32.dll!GetKeyboardState", 1874}, // local 1873
    {"user32.dll!GetMessageA", 1900}, // local 1897
    {"user32.dll!GetMessageW", 1904}, // local 1901
    {"user32.dll!GetMonitorInfoA", 1905}, // local 1902
    {"user32.dll!GetMonitorInfoW", 1906}, // local 1903
    {"user32.dll!GetParent", 1911}, // local 1908
    {"user32.dll!GetPointerDevices", 1920}, // local 1917
    {"user32.dll!GetProcessWindowStation", 1939}, // local 1936
    {"user32.dll!GetRawInputBuffer", 1944}, // local 1941
    {"user32.dll!GetRawInputData", 1945}, // local 1942
    {"user32.dll!GetRawInputDeviceInfoA", 1946}, // local 1943
    {"user32.dll!GetRawInputDeviceList", 1948}, // local 1945
    {"user32.dll!GetShellWindow", 1958}, // local 1955
    {"user32.dll!GetSysColor", 1960}, // local 1957
    {"user32.dll!GetSystemMenu", 1963}, // local 1960
    {"user32.dll!GetSystemMetrics", 1964}, // local 1961
    {"user32.dll!GetSystemMetricsForDpi", 1965}, // local 1962
    {"user32.dll!GetTouchInputInfo", 1975}, // local 1972
    {"user32.dll!GetUserObjectInformationW", 1981}, // local 1978
    {"user32.dll!GetWindow", 1984}, // local 1981
    {"user32.dll!GetWindowLongA", 1995}, // local 1992
    {"user32.dll!GetWindowLongPtrA", 1996}, // local 1993
    {"user32.dll!GetWindowLongPtrW", 1997}, // local 1994
    {"user32.dll!GetWindowLongW", 1998}, // local 1995
    {"user32.dll!GetWindowPlacement", 2006}, // local 2000
    {"user32.dll!GetWindowRect", 2008}, // local 2004
    {"user32.dll!GetWindowTextA", 2013}, // local 2009
    {"user32.dll!GetWindowTextLengthA", 2014}, // local 2011
    {"user32.dll!GetWindowThreadProcessId", 2017}, // local 2014
    {"user32.dll!InvalidateRect", 2058}, // local 2055
    {"user32.dll!InvalidateRgn", 2059}, // local 2056
    {"user32.dll!IsChild", 2069}, // local 2066
    {"user32.dll!IsDialogMessageA", 2072}, // local 2069
    {"user32.dll!IsIconic", 2077}, // local 2074
    {"user32.dll!IsTouchWindow", 2091}, // local 2088
    {"user32.dll!IsWindow", 2094}, // local 2091
    {"user32.dll!IsWindowVisible", 2100}, // local 2097
    {"user32.dll!IsZoomed", 2102}, // local 2099
    {"user32.dll!KillTimer", 2103}, // local 2100
    {"user32.dll!LoadBitmapA", 2106}, // local 2103
    {"user32.dll!LoadCursorA", 2108}, // local 2105
    {"user32.dll!LoadCursorW", 2111}, // local 2108
    {"user32.dll!LoadIconA", 2112}, // local 2109
    {"user32.dll!LoadIconW", 2113}, // local 2110
    {"user32.dll!LoadImageW", 2115}, // local 2112
    {"user32.dll!LoadKeyboardLayoutA", 2116}, // local 2113
    {"user32.dll!LoadStringW", 2126}, // local 2123
    {"user32.dll!MapDialogRect", 2142}, // local 2139
    {"user32.dll!MapVirtualKeyA", 2144}, // local 2141
    {"user32.dll!MapVirtualKeyExA", 2145}, // local 2142
    {"user32.dll!MapVirtualKeyW", 2147}, // local 2144
    {"user32.dll!MapWindowPoints", 2149}, // local 2146
    {"user32.dll!MessageBoxA", 2154}, // local 2151
    {"user32.dll!MessageBoxW", 2161}, // local 2158
    {"user32.dll!MonitorFromPoint", 2164}, // local 2161
    {"user32.dll!MonitorFromWindow", 2166}, // local 2163
    {"user32.dll!MoveWindow", 2167}, // local 2164
    {"user32.dll!MsgWaitForMultipleObjectsEx", 2169}, // local 2166
    {"user32.dll!OpenClipboard", 2178}, // local 2175
    {"user32.dll!PeekMessageA", 2191}, // local 2188
    {"user32.dll!PeekMessageW", 2192}, // local 2189
    {"user32.dll!PostMessageA", 2195}, // local 2192
    {"user32.dll!PostMessageW", 2196}, // local 2193
    {"user32.dll!PostQuitMessage", 2197}, // local 2194
    {"user32.dll!PostThreadMessageA", 2198}, // local 2195
    {"user32.dll!PostThreadMessageW", 2199}, // local 2196
    {"user32.dll!PtInRect", 2206}, // local 2203
    {"user32.dll!RealGetWindowClassA", 2233}, // local 2231
    {"user32.dll!RedrawWindow", 2238}, // local 2236
    {"user32.dll!RegisterClassExA", 2241}, // local 2239
    {"user32.dll!RegisterClassExW", 2242}, // local 2240
    {"user32.dll!RegisterClassW", 2243}, // local 2241
    {"user32.dll!RegisterDeviceNotificationW", 2248}, // local 2246
    {"user32.dll!RegisterPowerSettingNotification", 2258}, // local 2256
    {"user32.dll!RegisterRawInputDevices", 2259}, // local 2257
    {"user32.dll!RegisterTouchWindow", 2267}, // local 2265
    {"user32.dll!RegisterWindowMessageA", 2269}, // local 2267
    {"user32.dll!RegisterWindowMessageW", 2270}, // local 2268
    {"user32.dll!ReleaseCapture", 2271}, // local 2269
    {"user32.dll!ReleaseDC", 2272}, // local 2270
    {"user32.dll!ScreenToClient", 2284}, // local 2282
    {"user32.dll!SendMessageA", 2294}, // local 2292
    {"user32.dll!SendMessageTimeoutA", 2297}, // local 2295
    {"user32.dll!SendMessageW", 2299}, // local 2297
    {"user32.dll!SetCapture", 2303}, // local 2301
    {"user32.dll!SetClassLongPtrA", 2307}, // local 2305
    {"user32.dll!SetClipboardData", 2311}, // local 2309
    {"user32.dll!SetCursor", 2314}, // local 2312
    {"user32.dll!SetCursorPos", 2316}, // local 2314
    {"user32.dll!SetFocus", 2329}, // local 2327
    {"user32.dll!SetForegroundWindow", 2331}, // local 2329
    {"user32.dll!SetLayeredWindowAttributes", 2337}, // local 2335
    {"user32.dll!SetRect", 2368}, // local 2364
    {"user32.dll!SetRectEmpty", 2369}, // local 2365
    {"user32.dll!SetTimer", 2385}, // local 2381
    {"user32.dll!SetWindowContextHelpId", 2393}, // local 2389
    {"user32.dll!SetWindowLongA", 2396}, // local 2392
    {"user32.dll!SetWindowLongPtrA", 2397}, // local 2393
    {"user32.dll!SetWindowLongPtrW", 2398}, // local 2394
    {"user32.dll!SetWindowPlacement", 2400}, // local 2396
    {"user32.dll!SetWindowPos", 2401}, // local 2397
    {"user32.dll!SetWindowRgn", 2402}, // local 2398
    {"user32.dll!SetWindowTextA", 2405}, // local 2401
    {"user32.dll!SetWindowTextW", 2406}, // local 2402
    {"user32.dll!ShowWindow", 2420}, // local 2416
    {"user32.dll!ShowWindowAsync", 2421}, // local 2417
    {"user32.dll!SystemParametersInfoA", 2434}, // local 2430
    {"user32.dll!ToUnicode", 2443}, // local 2439
    {"user32.dll!TrackMouseEvent", 2445}, // local 2441
    {"user32.dll!TrackPopupMenu", 2446}, // local 2442
    {"user32.dll!TranslateMessage", 2452}, // local 2448
    {"user32.dll!UnloadKeyboardLayout", 2458}, // local 2454
    {"user32.dll!UnregisterClassA", 2461}, // local 2457
    {"user32.dll!UnregisterClassW", 2462}, // local 2458
    {"user32.dll!UnregisterDeviceNotification", 2463}, // local 2459
    {"user32.dll!UnregisterPowerSettingNotification", 2468}, // local 2464
    {"user32.dll!UpdateLayeredWindow", 2474}, // local 2470
    {"user32.dll!UpdateWindow", 2477}, // local 2473
    {"user32.dll!WindowFromPoint", 2562}, // local 2501
};

static std::uint16_t idata_hint_for(const std::string& dll_lower, const std::string& fn) {
    const std::string key = dll_lower + "!" + fn;
    for (const auto& ov : kIdataHintOverrides) {
        if (key == ov.key) return ov.hint;
    }
    std::lock_guard<std::mutex> lk(g_export_hints_mu);
    auto it = g_export_hints.find(key);
    if (it != g_export_hints.end()) return it->second;
    return 0;
}

static std::string idata_display_dll(const std::string& raw_lower,
                                     const std::unordered_map<std::string, std::string>& casing) {
    static const std::pair<const char*, const char*> kOverrides[] = {
        {"advapi32.dll", "advapi32.dll"},
        {"imm32.dll", "IMM32.DLL"},
        {"kernel32.dll", "KERNEL32.DLL"},
        {"kernelbase.dll", "KERNELBASE.dll"},
        {"version.dll", "version.dll"},
    };
    for (const auto& kv : kOverrides) {
        if (raw_lower == kv.first) return kv.second;
    }
    auto it = casing.find(raw_lower);
    if (it != casing.end() && !it->second.empty()) return it->second;
    return raw_lower;
}

static std::uint32_t rebuild_idata_from_map(
    std::vector<std::uint8_t>& img,
    const std::unordered_map<std::uint64_t, std::pair<std::string, std::string>>& export_map,
    const std::unordered_map<std::string, std::string>& casing,
    std::uint32_t text_end,
    std::uint32_t& out_dll_blocks) {
    out_dll_blocks = 0;
    if (export_map.empty() || img.size() < sizeof(IMAGE_DOS_HEADER)) return 0;

    std::uint32_t iat_start = 0, iat_end = 0;
    const std::uint32_t scan_lo = (text_end + 7U) & ~7U;
    const std::uint32_t scan_hi = std::min<std::uint32_t>(static_cast<std::uint32_t>(img.size()), scan_lo + 0x20000U);
    for (std::uint32_t rva = scan_lo; rva + 8 <= scan_hi; rva += 8) {
        std::uint64_t v = 0;
        std::memcpy(&v, img.data() + rva, 8);
        if (export_map.find(v) != export_map.end()) {
            if (iat_start == 0) iat_start = rva;
            iat_end = rva + 8;
        } else if (iat_start != 0 && rva - iat_end > 0x2000U) {
            break;
        }
    }
    if (iat_start == 0 || iat_end <= iat_start) return 0;

    struct Block {
        std::uint32_t first_thunk = 0;
        std::string dll;
        std::vector<std::string> funcs;
    };
    std::vector<Block> blocks;
    std::uint32_t span_start = 0;
    std::vector<std::pair<std::string, std::string>> span_entries;
    auto flush_span = [&]() {
        if (span_entries.empty()) return;
        std::unordered_map<std::string, int> counts;
        for (const auto& [d, _] : span_entries) {
            std::string low = d;
            for (char& c : low) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            counts[d] += (low == "kernelbase.dll" || low == "ntdll.dll") ? 1 : 3;
        }
        std::string best_dll = span_entries.front().first;
        int best_score = -1;
        for (const auto& [d, sc] : counts) {
            if (sc > best_score) {
                best_score = sc;
                best_dll = d;
            }
        }
        Block b{};
        b.first_thunk = span_start;
        b.dll = idata_display_dll(to_lower(best_dll), casing);
        for (const auto& [_, fn] : span_entries) b.funcs.push_back(fn);
        blocks.push_back(std::move(b));
        span_entries.clear();
    };
    for (std::uint32_t rva = iat_start; rva + 8 <= iat_end; rva += 8) {
        std::uint64_t v = 0;
        std::memcpy(&v, img.data() + rva, 8);
        auto it = export_map.find(v);
        if (it != export_map.end()) {
            if (span_entries.empty()) span_start = rva;
            span_entries.emplace_back(it->second.first, it->second.second);
        } else {
            flush_span();
        }
    }
    flush_span();
    if (blocks.empty()) return 0;

    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(img.data());
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(img.data() + dos->e_lfanew);
    const std::size_t hdr_needed = static_cast<std::size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) +
                                   static_cast<std::size_t>(nt->FileHeader.NumberOfSections + 1) * sizeof(IMAGE_SECTION_HEADER);
    if (hdr_needed > nt->OptionalHeader.SizeOfHeaders) return 0;

    const std::uint32_t idata_va = static_cast<std::uint32_t>((img.size() + 0xFFFULL) & ~0xFFFULL);
    // Phase B: mirror the original linker-produced .idata layout exactly so the rebuilt IAT
    // entries (RVAs into .idata hint/name entries) equal the original on-disk values:
    //   [import descriptors: (n_blocks+1)*20]
    //   [ILT blocks: (n_imports+n_blocks)*8 contiguous, one null-terminated table per DLL]
    //   [per DLL in block order: deduped DLL name+NUL, then hint(u16)+name+NUL entries,
    //    each starting on a 2-byte boundary]
    std::size_t n_imports = 0;
    for (const auto& b : blocks) n_imports += b.funcs.size();
    const std::size_t desc_sz = (blocks.size() + 1) * sizeof(IMAGE_IMPORT_DESCRIPTOR);
    std::vector<std::uint8_t> idata(desc_sz + (n_imports + blocks.size()) * 8ULL, 0);
    std::vector<std::pair<std::uint32_t, std::uint64_t>> iat_rva_patch;
    std::unordered_map<std::string, std::uint32_t> dll_off;
    std::size_t ilt_cursor = desc_sz;
    const std::uint32_t total = static_cast<std::uint32_t>(n_imports);
    for (std::size_t bi = 0; bi < blocks.size(); ++bi) {
        const auto& b = blocks[bi];
        const std::uint32_t ilt_rva = idata_va + static_cast<std::uint32_t>(ilt_cursor);
        std::uint32_t name_rva = 0;
        auto dn = dll_off.find(b.dll);
        if (dn != dll_off.end()) {
            name_rva = dn->second;
        } else {
            while ((idata.size() & 1) != 0) idata.push_back(0);
            name_rva = idata_va + static_cast<std::uint32_t>(idata.size());
            dll_off[b.dll] = name_rva;
            idata.insert(idata.end(), b.dll.begin(), b.dll.end());
            idata.push_back(0);
        }
        const std::string low_dll = to_lower(b.dll);
        for (std::size_t fi = 0; fi < b.funcs.size(); ++fi) {
            while ((idata.size() & 1) != 0) idata.push_back(0);
            const std::uint32_t ibn_rva = idata_va + static_cast<std::uint32_t>(idata.size());
            const std::uint16_t hint = idata_hint_for(low_dll, b.funcs[fi]);
            idata.push_back(static_cast<std::uint8_t>(hint & 0xFF));
            idata.push_back(static_cast<std::uint8_t>(hint >> 8));
            idata.insert(idata.end(), b.funcs[fi].begin(), b.funcs[fi].end());
            idata.push_back(0);
            const std::uint64_t thunk_val = ibn_rva;
            std::memcpy(idata.data() + ilt_cursor + fi * 8, &thunk_val, 8);
            // B0d: resolve the runtime stub pointers in the .rdata IAT (FirstThunk) pages back to
            // the RVA of this import-by-name entry in the rebuilt .idata, like the on-disk layout.
            iat_rva_patch.emplace_back(b.first_thunk + static_cast<std::uint32_t>(fi * 8), thunk_val);
        }
        IMAGE_IMPORT_DESCRIPTOR desc{};
        desc.OriginalFirstThunk = ilt_rva;
        desc.Name = name_rva;
        desc.FirstThunk = b.first_thunk;
        std::memcpy(idata.data() + bi * sizeof(IMAGE_IMPORT_DESCRIPTOR), &desc, sizeof(desc));
        ilt_cursor += (b.funcs.size() + 1) * 8ULL;
    }

    const std::uint32_t raw_sz = static_cast<std::uint32_t>(idata.size());
    // The original linker section is 0x200-aligned in both VirtualSize and raw size
    // (ref: vsz == raw == 0x6400) and writable; the trailing padding is zero.
    const std::uint32_t sec_sz = (raw_sz + 0x1FFU) & ~0x1FFU;
    const std::uint32_t aligned_sz = (raw_sz + 0xFFFU) & ~0xFFFU;
    img.resize(idata_va + aligned_sz, 0);
    std::memcpy(img.data() + idata_va, idata.data(), raw_sz);
    for (const auto& [slot_rva, ibn] : iat_rva_patch) {
        if (static_cast<std::size_t>(slot_rva) + 8 <= img.size()) {
            std::memcpy(img.data() + slot_rva, &ibn, 8);
        }
    }

    dos = reinterpret_cast<IMAGE_DOS_HEADER*>(img.data());
    nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(img.data() + dos->e_lfanew);
    auto* sec = IMAGE_FIRST_SECTION(nt);
    const WORD idata_idx = nt->FileHeader.NumberOfSections;
    std::memset(&sec[idata_idx], 0, sizeof(IMAGE_SECTION_HEADER));
    std::memcpy(sec[idata_idx].Name, ".idata", 6);
    sec[idata_idx].Misc.VirtualSize = sec_sz;
    sec[idata_idx].VirtualAddress = idata_va;
    sec[idata_idx].SizeOfRawData = sec_sz;
    sec[idata_idx].PointerToRawData = idata_va;
    sec[idata_idx].Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE;

    nt->FileHeader.NumberOfSections = idata_idx + 1;
    nt->OptionalHeader.SizeOfImage = idata_va + aligned_sz;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress = idata_va;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size =
        static_cast<DWORD>((blocks.size() + 1) * sizeof(IMAGE_IMPORT_DESCRIPTOR));

    out_dll_blocks = static_cast<std::uint32_t>(blocks.size());
    return total;
}

// Worker count. Each worker clones the full main snapshot (~0.8 GB committed on the
// current client), so the default is now the number of cores actually available
// (affinity mask, capped at 8) instead of a flat 16. On the 6-core default mask that
// cuts per-worker snapshot memory from ~13 GB to ~5 GB without reducing real CPU
// parallelism. Override with KESTREL_WORKERS=<n> if desired (owners with spare RAM
// can still ask for 16; the result is identical because work is statically partitioned).
static unsigned int g_affinity_cores = 0;
static unsigned int worker_limit() {
    unsigned int n = 0;
    if (const char* e = std::getenv("KESTREL_WORKERS")) {
        const int v = std::atoi(e);
        if (v >= 1) n = static_cast<unsigned int>(v);
    }
    if (n == 0) {
        n = g_affinity_cores;
        if (n == 0) n = std::thread::hardware_concurrency();
        if (n == 0) n = 4;
        if (n > 8) n = 8;
    }
    if (n < 1) n = 1;
    return n;
}

// Lightweight process memory probe (env-neutral, printed at phase boundaries) so
// memory regressions are measured in the run log instead of guessed from Task Manager.
static void log_mem(const char* tag) {
    PROCESS_MEMORY_COUNTERS_EX pmc{};
    if (GetProcessMemoryInfo(GetCurrentProcess(),
                             reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&pmc),
                             sizeof(pmc))) {
        std::cout << "[MEM] " << tag
                  << " ws=" << (pmc.WorkingSetSize >> 20) << "MB"
                  << " peak_ws=" << (pmc.PeakWorkingSetSize >> 20) << "MB"
                  << " pagefile=" << (pmc.PagefileUsage >> 20) << "MB"
                  << " peak_pagefile=" << (pmc.PeakPagefileUsage >> 20) << "MB"
                  << " private=" << (pmc.PrivateUsage >> 20) << "MB\n";
        std::cout.flush();
    }
}

// Process runtime limits (PERF 2b): 6-core affinity (default 0x3F, override
// KESTREL_AFFINITY_MASK), BELOW_NORMAL priority class, and a hard working-set
// cap (default 8192 MB, override KESTREL_WS_MB) enforced with
// QUOTA_LIMITS_HARDWS_MAX_ENABLE so the OS trims instead of growing unbounded.
static void apply_process_limits() {
    const HANDLE hp = GetCurrentProcess();
    unsigned long long mask = 0x3FULL;
    if (const char* e = std::getenv("KESTREL_AFFINITY_MASK")) {
        const unsigned long long v = std::strtoull(e, nullptr, 0);
        if (v != 0) mask = v;
    }
    const unsigned int total = GetActiveProcessorCount(ALL_PROCESSOR_GROUPS);
    if (total != 0 && total < 64) {
        const unsigned long long all = (1ULL << total) - 1ULL;
        if ((mask & all) == 0) mask = all;
    }
    const unsigned long long applied_mask = mask & (~0ULL >> 1);
    const BOOL aff_ok = SetProcessAffinityMask(hp, static_cast<DWORD_PTR>(applied_mask));
    const BOOL pri_ok = SetPriorityClass(hp, BELOW_NORMAL_PRIORITY_CLASS);
    unsigned int cores_requested = 0;
    for (unsigned long long m = applied_mask; m; m &= (m - 1)) ++cores_requested;
    g_affinity_cores = cores_requested;

    std::uint64_t ws_mb = 8192;
    if (const char* e = std::getenv("KESTREL_WS_MB")) {
        const long long v = std::atoll(e);
        if (v >= 256) ws_mb = static_cast<std::uint64_t>(v);
    }
    const SIZE_T ws_max = static_cast<SIZE_T>(ws_mb) << 20;
    const SIZE_T ws_min = 64ULL << 20;
    const BOOL ws_ok = SetProcessWorkingSetSizeEx(hp, ws_min, ws_max, QUOTA_LIMITS_HARDWS_MAX_ENABLE);

    std::cout << "[*] sched: affinity_mask=0x" << std::hex << applied_mask << std::dec
              << " (cores=" << cores_requested << ", ok=" << (aff_ok ? 1 : 0)
              << ") priority=BELOW_NORMAL (ok=" << (pri_ok ? 1 : 0)
              << ") workers=" << worker_limit()
              << " hard_ws_cap=" << ws_mb << "MB (ok=" << (ws_ok ? 1 : 0) << ")\n";
}

struct DirtyTracker {
    std::uint64_t exe_lo, exe_hi;
    std::unordered_map<std::uint64_t, std::vector<std::uint8_t>> orig_pages;
    // PROBE 2d: persistent one-time page snapshots + per-probe touched list.
    // Flat per-range page index (no hash lookup on the hot write-callback path).
    struct Range {
        std::uint64_t lo = 0, hi = 0;   // page-aligned [lo, hi)
        std::vector<std::int32_t> slot; // page index -> snap_pages index, -1 = never seen
        std::vector<std::uint8_t> touched;
    };
    struct SnapPage { std::uint64_t pg = 0; std::vector<std::uint8_t> data; };
    struct Touched { std::uint32_t range; std::uint32_t idx; };
    std::vector<Range> ranges;
    std::vector<SnapPage> snap_pages;
    std::vector<Touched> touched_list;
    // diagnostic counters (not reset per probe)
    std::uint64_t dbg_events = 0, dbg_new_pages = 0, dbg_touches = 0;
};

static void probe_dirty_init(DirtyTracker& d, std::uint64_t lo, std::uint64_t hi) {
    DirtyTracker::Range r;
    r.lo = lo & ~0xFFFULL;
    r.hi = (hi + 0xFFFULL) & ~0xFFFULL;
    const std::size_t np = static_cast<std::size_t>((r.hi - r.lo) >> 12);
    r.slot.assign(np, -1);
    r.touched.assign(np, 0);
    d.ranges.push_back(std::move(r));
}

// Snapshot a page once on its first-ever write; afterwards only mark it touched
// for the current probe. The page is restored from the snapshot at probe start.
static void probe_mark_write(uc_engine* u, std::uint64_t addr, std::size_t size, DirtyTracker* d) {
    ++d->dbg_events;
    const std::uint64_t pg0 = addr & ~0xFFFULL;
    const std::uint64_t pg1 = (addr + static_cast<std::uint64_t>(std::max<std::size_t>(1, size)) - 1ULL) & ~0xFFFULL;
    for (DirtyTracker::Range& r : d->ranges) {
        if (pg0 < r.lo || pg0 >= r.hi) continue;
        for (std::uint64_t pg = pg0; pg <= pg1 && pg < r.hi; pg += 0x1000ULL) {
            const std::size_t idx = static_cast<std::size_t>((pg - r.lo) >> 12);
            if (r.slot[idx] < 0) {
                DirtyTracker::SnapPage sp;
                sp.pg = pg;
                sp.data.resize(0x1000);
                if (uc_mem_read(u, pg, sp.data.data(), 0x1000) != UC_ERR_OK) continue;
                r.slot[idx] = static_cast<std::int32_t>(d->snap_pages.size());
                d->snap_pages.push_back(std::move(sp));
                ++d->dbg_new_pages;
            }
            if (!r.touched[idx]) {
                r.touched[idx] = 1;
                d->touched_list.push_back({static_cast<std::uint32_t>(&r - d->ranges.data()),
                                           static_cast<std::uint32_t>(idx)});
                ++d->dbg_touches;
            }
        }
    }
}

static void probe_dirty_cb(uc_engine* u, uc_mem_type, std::uint64_t addr, int size,
                           std::int64_t, void* ud) {
    probe_mark_write(u, addr, static_cast<std::size_t>(std::max(1, size)),
                     reinterpret_cast<DirtyTracker*>(ud));
}

static void probe_restore_pages(uc_engine* u, DirtyTracker& d) {
    for (const DirtyTracker::Touched& t : d.touched_list) {
        DirtyTracker::Range& r = d.ranges[t.range];
        const std::int32_t s = r.slot[t.idx];
        if (s >= 0) {
            uc_mem_write(u, d.snap_pages[static_cast<std::size_t>(s)].pg,
                         d.snap_pages[static_cast<std::size_t>(s)].data.data(), 0x1000);
        }
        r.touched[t.idx] = 0;
    }
    d.touched_list.clear();
}

// Per-thread active probe tracker used by the host-write hook during emulation.
static thread_local DirtyTracker* g_active_probe_dt = nullptr;

// Temporary diagnostic: per-block execution counts for a single probe.
struct ProbeBlockProf {
    std::unordered_map<std::uint64_t, std::uint64_t> cnt;
    std::uint64_t total = 0;
    std::uint64_t bytes = 0;
    std::uint64_t insns = 0;
    std::vector<std::pair<std::uint64_t, std::uint32_t>> seq;
    std::uint64_t exe_blocks = 0;
    std::uint64_t exe_reads = 0, exe_writes = 0;
    std::vector<std::uint64_t> exe_read_pcs;
    std::vector<std::uint64_t> exe_seq;
};
static void probe_block_prof_cb(uc_engine*, std::uint64_t addr, std::uint32_t size, void* ud) {
    auto* p = reinterpret_cast<ProbeBlockProf*>(ud);
    auto& c = p->cnt[addr];
    if (c == 0) p->cnt[addr] = 1;
    else ++c;
    ++p->total;
    p->bytes += size;
    if (p->seq.size() < 4096) p->seq.emplace_back(addr, size);
    if (addr >= kExeBase && addr < kExeBase + 0x20000000ULL) {
        ++p->exe_blocks;
        if (p->exe_seq.size() < 64) p->exe_seq.push_back(addr - kExeBase);
    }
}
static void probe_insn_prof_cb(uc_engine*, std::uint64_t, std::uint32_t, void* ud) {
    ++reinterpret_cast<ProbeBlockProf*>(ud)->insns;
}
static void probe_exe_mem_prof_cb(uc_engine* uc, uc_mem_type type, std::uint64_t addr, int, std::int64_t, void* ud) {
    auto* p = reinterpret_cast<ProbeBlockProf*>(ud);
    std::uint64_t rip = 0;
    uc_reg_read(uc, UC_X86_REG_RIP, &rip);
    if (type == UC_MEM_WRITE) { ++p->exe_writes; }
    else { ++p->exe_reads; if (p->exe_read_pcs.size() < 128) p->exe_read_pcs.push_back((rip >= kDllBase && rip < kDllBase + 0x1200000ULL) ? (0x100000000ULL | (rip - kDllBase)) : rip); }
}

struct OfflineWorker {
    EmuState st{};
    uc_engine* uc = nullptr;
    uc_context* snap_ctx = nullptr;
    std::uint64_t snap_heap = 0;
    std::uint64_t snap_virt = 0;
    std::vector<std::uint8_t> snap_stack;
    DirtyTracker dt{0, 0, {}};
    uc_hook h_dirty = 0;
    uc_hook h_dirty_teb = 0;
    uc_hook h_stop_exe = 0;
    uc_hook h1 = 0, h2 = 0, h3 = 0, h4 = 0, h5 = 0, h6 = 0, h7 = 0, h8 = 0, h9 = 0, h10 = 0, h11 = 0, h12 = 0;
    uc_hook h_probe3c = 0;
    uc_hook h_p4_code = 0;
    uc_hook h_p4_write = 0;
    uc_hook h_p5_code = 0;
};

struct ClonedRegion {
    std::uint64_t begin = 0;
    std::uint64_t size = 0;       // mapped size in the worker
    std::uint32_t perms = 0;
    std::vector<std::uint8_t> data;  // only the used prefix (may be < size)
    // Offsets (in pages) of pages in data[] that contain at least one non-zero byte.
    // A freshly uc_mem_map'd region is zero-filled, so clone_offline_worker only has to
    // write these pages; zero pages cost no RAM in the worker and no copy time.
    std::vector<std::uint32_t> nz_pages;
    std::uint64_t nz_bytes = 0;
};

static bool page_has_nonzero(const std::uint8_t* p, std::size_t len) {
    std::size_t i = 0;
    for (; i + 8 <= len; i += 8) {
        std::uint64_t v;
        std::memcpy(&v, p + i, 8);
        if (v != 0) return true;
    }
    for (; i < len; ++i) {
        if (p[i] != 0) return true;
    }
    return false;
}

// The Kued handler decodes its lock-record table base from the DLL g slots; in the
// emulator the real DllMain state gives r8=0, which is why page zero is mapped.
// Each record is 0x138 bytes and the handler indexes it by page number (pages
// 0x1000.. -> records 1..), so the table needs one record per .text page.
// Seed every record so:
//  - record check passes: rec[0x35]=0x20 (bit5 after rol3), rec[0x20]=0;
//  - tweak32 is zero: selector rec[0x85]=0, bytes rec[0x8a..0x8d]=0xFF (not/rol2 -> 0).
// The handler mutates records (locks, offsets 0x20/0x2e/..., hashes), so the records
// for the cluster being processed are re-seeded before every handler entry.
static constexpr std::uint32_t kSeedRecCount = 27000; // covers all .text pages (max page ~26933)
static constexpr std::uint64_t kSeedRegionSize =
    ((static_cast<std::uint64_t>(kSeedRecCount) * 0x138ULL + 0xFFFULL) & ~0xFFFULL);
static constexpr std::size_t kRecSize = 0x138;

static void fill_seed_record(std::uint8_t* r) {
    std::memset(r, 0, kRecSize);
    r[0x20] = 0;
    r[0x35] = 0x20;
    r[0x8a] = 0xff;
    r[0x8b] = 0xff;
    r[0x8c] = 0xff;
    r[0x8d] = 0xff;
}

static void apply_rec_bytes_env(std::uint8_t* rbuf, std::uint32_t count) {
    const char* rb = std::getenv("KESTREL_KUED_REC_BYTES");
    if (rb == nullptr || *rb == '\0') return;
    const char* p = rb;
    while (*p) {
        const char* comma = std::strchr(p, ',');
        const std::string item(p, comma ? static_cast<std::size_t>(comma - p) : std::strlen(p));
        const std::size_t c1 = item.find(':');
        const std::size_t c2 = (c1 == std::string::npos) ? std::string::npos : item.find(':', c1 + 1);
        if (c1 != std::string::npos && c2 != std::string::npos) {
            const std::uint64_t off = std::strtoull(item.substr(0, c1).c_str(), nullptr, 0);
            const int width = std::atoi(item.substr(c1 + 1, c2 - c1 - 1).c_str());
            const std::uint64_t val = std::strtoull(item.substr(c2 + 1).c_str(), nullptr, 0);
            if ((width == 1 || width == 2 || width == 4 || width == 8) &&
                off + static_cast<std::uint64_t>(width) <= kRecSize) {
                for (std::uint32_t ri = 0; ri < count; ++ri) {
                    std::memcpy(rbuf + static_cast<std::size_t>(ri) * kRecSize + off, &val,
                                static_cast<std::size_t>(width));
                }
            }
        }
        if (comma == nullptr) break;
        p = comma + 1;
    }
}

static void seed_records_full(uc_engine* uc) {
    std::vector<std::uint8_t> rbuf(static_cast<std::size_t>(kSeedRecCount) * kRecSize, 0);
    for (std::uint32_t ri = 0; ri < kSeedRecCount; ++ri) {
        fill_seed_record(rbuf.data() + static_cast<std::size_t>(ri) * kRecSize);
    }
    apply_rec_bytes_env(rbuf.data(), kSeedRecCount);
    uc_mem_write(uc, 0, rbuf.data(), rbuf.size());
}

// Re-seed records that a handler call starting at fault page `pg` may touch. Covers both
// page-number indexing (pg-1..pg+9) and the cluster-local 1..8 indexing seen in traces.
// This runs once per probe (2.5M+ times), so the record images are built once per thread
// instead of allocating/filling 19 records + re-parsing the env on every call.
static void seed_records_for_call(uc_engine* uc, std::uint32_t pg) {
    struct SeedCache {
        bool init = false;
        std::vector<std::uint8_t> r8;   // records for indices 1..8
        std::vector<std::uint8_t> r11;  // records for indices pg-1..pg+9
    };
    static thread_local SeedCache cache;
    if (!cache.init) {
        cache.r8.resize(8 * kRecSize);
        for (std::uint32_t ri = 0; ri < 8; ++ri) {
            fill_seed_record(cache.r8.data() + static_cast<std::size_t>(ri) * kRecSize);
        }
        apply_rec_bytes_env(cache.r8.data(), 8);
        cache.r11.resize(11 * kRecSize);
        for (std::uint32_t ri = 0; ri < 11; ++ri) {
            fill_seed_record(cache.r11.data() + static_cast<std::size_t>(ri) * kRecSize);
        }
        apply_rec_bytes_env(cache.r11.data(), 11);
        cache.init = true;
    }
    uc_mem_write(uc, 1ULL * kRecSize, cache.r8.data(), cache.r8.size());
    const std::uint32_t first = pg > 1 ? pg - 1 : 0;
    if (first >= kSeedRecCount) return;
    const std::uint32_t count =
        std::min<std::uint32_t>(11, kSeedRecCount - first);
    uc_mem_write(uc, static_cast<std::uint64_t>(first) * kRecSize,
                 cache.r11.data(), static_cast<std::size_t>(count) * kRecSize);
}

struct MainSnapshot {
    std::vector<ClonedRegion> regions;
    std::uint64_t regs[18]{}; // RAX..R15, RIP, EFLAGS
    std::uint16_t segs[4]{};  // CS, SS, DS, ES
    uc_x86_mmr gdtr{};
    std::uint64_t gs_base = 0;
};

static bool capture_main_snapshot(uc_engine* uc, MainSnapshot& out, std::uint64_t heap_used = 0) {
    uc_mem_region* regs_arr = nullptr;
    std::uint32_t count = 0;
    if (uc_mem_regions(uc, &regs_arr, &count) != UC_ERR_OK) return false;
    out.regions.reserve(count);
    std::uint64_t total_copy = 0;
    std::uint64_t total_nz = 0;
    for (std::uint32_t i = 0; i < count; ++i) {
        ClonedRegion cr;
        cr.begin = regs_arr[i].begin;
        cr.size = regs_arr[i].end - regs_arr[i].begin + 1ULL;
        cr.perms = regs_arr[i].perms;
        // Snapshot only the used prefix of the heap arena (the rest is never
        // touched); keeps each worker's private copy small instead of ~256 MB.
        std::uint64_t copy_sz = cr.size;
        if (heap_used != 0 && cr.begin >= kHeapBase && cr.begin < kHeapBase + 0x10000000ULL) {
            const std::uint64_t end_used = heap_used > cr.begin ? heap_used - cr.begin : 0;
            const std::uint64_t used_pg = (end_used + 0xFFFULL) & ~0xFFFULL;
            if (used_pg < copy_sz) copy_sz = std::max<std::uint64_t>(used_pg, 0x1000ULL);
        }
        cr.data.resize(static_cast<std::size_t>(copy_sz));
        if (uc_mem_read(uc, cr.begin, cr.data.data(), cr.data.size()) == UC_ERR_OK) {
            total_copy += copy_sz;
            for (std::uint64_t off = 0; off < copy_sz; off += 0x1000ULL) {
                const std::size_t len = static_cast<std::size_t>(
                    std::min<std::uint64_t>(0x1000ULL, copy_sz - off));
                if (page_has_nonzero(cr.data.data() + off, len)) {
                    cr.nz_pages.push_back(static_cast<std::uint32_t>(off >> 12));
                    cr.nz_bytes += len;
                }
            }
            total_nz += cr.nz_bytes;
            out.regions.push_back(std::move(cr));
        }
    }
    uc_free(regs_arr);
    std::cout << "  [snap] regions=" << out.regions.size() << " copy=" << (total_copy >> 20)
              << " MB nonzero=" << (total_nz >> 20)
              << " MB (heap_used=0x" << std::hex << heap_used << std::dec << ")\n";
    {
        // Show where the snapshot bytes live so memory work can target the big regions.
        std::vector<std::pair<std::uint64_t, std::uint64_t>> big;
        for (const auto& cr : out.regions) {
            if (cr.data.size() >= (8ULL << 20)) big.emplace_back(cr.begin, cr.data.size());
        }
        std::sort(big.begin(), big.end(),
                  [](const auto& a, const auto& b) { return a.second > b.second; });
        if (!big.empty()) {
            std::cout << "  [snap-top]";
            for (std::size_t i = 0; i < big.size() && i < 8; ++i) {
                std::cout << " 0x" << std::hex << big[i].first << ":" << std::dec
                          << (big[i].second >> 20) << "MB";
            }
            std::cout << "\n";
        }
    }
    const int r_ids[18] = {
        UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RBX,
        UC_X86_REG_RSP, UC_X86_REG_RBP, UC_X86_REG_RSI, UC_X86_REG_RDI,
        UC_X86_REG_R8,  UC_X86_REG_R9,  UC_X86_REG_R10, UC_X86_REG_R11,
        UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15,
        UC_X86_REG_RIP, UC_X86_REG_EFLAGS
    };
    for (int i = 0; i < 18; ++i) uc_reg_read(uc, r_ids[i], &out.regs[i]);
    const int s_ids[4] = {UC_X86_REG_CS, UC_X86_REG_SS, UC_X86_REG_DS, UC_X86_REG_ES};
    for (int i = 0; i < 4; ++i) uc_reg_read(uc, s_ids[i], &out.segs[i]);
    uc_reg_read(uc, UC_X86_REG_GDTR, &out.gdtr);
    uc_reg_read(uc, UC_X86_REG_GS_BASE, &out.gs_base);
    return true;
}

static bool clone_offline_worker(const EmuState& main_st,
                                 const MainSnapshot& snap,
                                 std::uint64_t snap_heap,
                                 std::uint64_t snap_virt,
                                 std::uint64_t exe_size,
                                 OfflineWorker& w) {
    w.st = main_st;
    w.st.quiet = true;
    // owned_sec_bufs holds raw file images read from disk during main-thread setup
    // (tens of MB). The pointers in this copied state (file_data/sec_data) reference
    // main_st's deque, which outlives every worker, so the copy of the bytes is dead
    // weight. Clearing it saves ~65 MB per worker without changing handle reads;
    // any new buffer a worker loads is pushed onto its own deque as before.
    w.st.owned_sec_bufs.clear();
    if (uc_open(UC_ARCH_X86, UC_MODE_64, &w.uc) != UC_ERR_OK) return false;
    uc_engine* uc = w.uc;
    w.st.uc = uc;
    for (const auto& cr : snap.regions) {
        if (uc_mem_map(uc, cr.begin, static_cast<std::size_t>(cr.size), cr.perms) != UC_ERR_OK) return false;
        // Unicorn zero-fills every freshly mapped region, so only pages that held a
        // non-zero byte in the snapshot need to be copied in. Adjacent non-zero pages
        // are coalesced into one uc_mem_write.
        const std::size_t npg = cr.nz_pages.size();
        for (std::size_t i = 0; i < npg;) {
            const std::uint64_t off = static_cast<std::uint64_t>(cr.nz_pages[i]) << 12;
            std::size_t j = i + 1;
            while (j < npg && (static_cast<std::uint64_t>(cr.nz_pages[j]) << 12) ==
                                  off + (static_cast<std::uint64_t>(j - i) << 12)) {
                ++j;
            }
            const std::uint64_t span = std::min<std::uint64_t>(
                (static_cast<std::uint64_t>(j - i)) << 12, cr.data.size() - off);
            uc_mem_write(uc, cr.begin + off, cr.data.data() + off, static_cast<std::size_t>(span));
            i = j;
        }
    }
    const int r_ids[18] = {
        UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RBX,
        UC_X86_REG_RSP, UC_X86_REG_RBP, UC_X86_REG_RSI, UC_X86_REG_RDI,
        UC_X86_REG_R8,  UC_X86_REG_R9,  UC_X86_REG_R10, UC_X86_REG_R11,
        UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15,
        UC_X86_REG_RIP, UC_X86_REG_EFLAGS
    };
    for (int i = 0; i < 18; ++i) uc_reg_write(uc, r_ids[i], &snap.regs[i]);
    const int s_ids[4] = {UC_X86_REG_CS, UC_X86_REG_SS, UC_X86_REG_DS, UC_X86_REG_ES};
    for (int i = 0; i < 4; ++i) uc_reg_write(uc, s_ids[i], &snap.segs[i]);
    uc_reg_write(uc, UC_X86_REG_GDTR, &snap.gdtr);
    uc_reg_write(uc, UC_X86_REG_GS_BASE, &snap.gs_base);

    auto b85_chk = +[](uc_engine* u, std::uint64_t addr, std::uint32_t, void* ud) {
        const auto* stp = reinterpret_cast<const EmuState*>(ud);
        if (stp->dll_b85_r11_rva != 0 && addr == kDllBase + stp->dll_b85_r11_rva) {
            std::uint64_t r11 = 0;
            uc_reg_read(u, UC_X86_REG_R11, &r11);
            if ((r11 & 0xFFULL) != 0) {
                std::uint64_t zero = 0;
                uc_reg_write(u, UC_X86_REG_R11, &zero);
            }
        } else if (stp->dll_b85_r10_rva != 0 && addr == kDllBase + stp->dll_b85_r10_rva) {
            std::uint64_t r10 = 0;
            uc_reg_read(u, UC_X86_REG_R10, &r10);
            if ((r10 & 0xFFULL) != 0) {
                std::uint64_t zero = 0;
                uc_reg_write(u, UC_X86_REG_R10, &zero);
            }
        }
    };
    if (w.st.dll_b85_r10_rva != 0) {
        uc_hook_add(uc, &w.h11, UC_HOOK_CODE, reinterpret_cast<void*>(b85_chk), &w.st,
                    kDllBase + w.st.dll_b85_r10_rva, kDllBase + w.st.dll_b85_r10_rva);
    }
    if (w.st.dll_b85_r11_rva != 0) {
        uc_hook_add(uc, &w.h12, UC_HOOK_CODE, reinterpret_cast<void*>(b85_chk), &w.st,
                    kDllBase + w.st.dll_b85_r11_rva, kDllBase + w.st.dll_b85_r11_rva);
    }
    uc_hook_add(uc, &w.h1, UC_HOOK_CODE, reinterpret_cast<void*>(hook_stub_cb), &w.st, kStubBase, kStubBase + 0x1FFFFF);
    uc_hook_add(uc, &w.h10, UC_HOOK_CODE, reinterpret_cast<void*>(hook_stub_cb), &w.st, kNtdllBase, 0x7FF910000000ULL);
    uc_hook_add(uc, &w.h6, UC_HOOK_INTR, reinterpret_cast<void*>(hook_intr_cb), &w.st, 1, 0);
    // Determinism: workers must emulate RDTSC/CPUID with the same deterministic hooks as main
    // (without them Unicorn falls back to host-dependent values).
    uc_hook_add(uc, &w.h7, UC_HOOK_INSN, reinterpret_cast<void*>(hook_rdtsc_cb), &w.st, 1, 0, UC_X86_INS_RDTSC);
    uc_hook_add(uc, &w.h8, UC_HOOK_INSN, reinterpret_cast<void*>(hook_cpuid_cb), &w.st, 1, 0, UC_X86_INS_CPUID);
    uc_hook_add(uc, &w.h9, UC_HOOK_INSN, reinterpret_cast<void*>(hook_rdtscp_cb), &w.st, 1, 0, UC_X86_INS_RDTSCP);
    uc_hook_add(uc, &w.h2, UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED | UC_HOOK_MEM_FETCH_UNMAPPED,
                reinterpret_cast<void*>(hook_unmapped_cb), &w.st, 1, 0);
    uc_hook_add(uc, &w.h4, UC_HOOK_INSN, reinterpret_cast<void*>(hook_syscall_cb), &w.st, 1, 0, UC_X86_INS_SYSCALL);
    if (w.st.secret_base != 0) {
        uc_hook_add(uc, &w.h_probe3c, UC_HOOK_MEM_WRITE,
                    reinterpret_cast<void*>(hook_probe3c_write_cb), &w.st,
                    w.st.secret_base + 0x3000ULL, w.st.secret_base + 0x4FFFU);
    }
    if (w.st.secret_base != 0) {
        uc_hook_add(uc, &w.h_p4_code, UC_HOOK_CODE, reinterpret_cast<void*>(hook_p4_loop_entry_cb),
                    &w.st, kDllBase + kP5Loop1Rva, kDllBase + kP5Loop1Rva);
        uc_hook_add(uc, &w.h_p4_write, UC_HOOK_MEM_WRITE, reinterpret_cast<void*>(hook_p4_write_cb),
                    &w.st, w.st.secret_base + 0x1000ULL, w.st.secret_base + 0x6939FF9ULL);
        uc_hook w_p5_code = 0;
        uc_hook_add(uc, &w_p5_code, UC_HOOK_CODE, reinterpret_cast<void*>(hook_p5_setup_cb),
                    &w.st, kDllBase + kP5SetupRva, kDllBase + kP5SetupRva);
        w.h_p5_code = w_p5_code;
        {
            uc_hook w_p5_code2 = 0;
            uc_hook_add(uc, &w_p5_code2, UC_HOOK_CODE, reinterpret_cast<void*>(hook_p5_setup2_cb),
                        &w.st, kDllBase + kP5Setup2Rva, kDllBase + kP5Setup2Rva);
        }
    }
    uc_hook_add(uc, &w.h_stop_exe, UC_HOOK_CODE,
                reinterpret_cast<void*>(+[](uc_engine* u, std::uint64_t, std::uint32_t, void*) { uc_emu_stop(u); }),
                nullptr, kExeBase, kExeBase + exe_size - 1);

    uc_context_alloc(uc, &w.snap_ctx);
    uc_context_save(uc, w.snap_ctx);
    w.snap_heap = snap_heap;
    w.snap_virt = snap_virt;
    w.snap_stack.resize(0x18000, 0);
    uc_mem_read(uc, kStackBase + 0x7C000ULL, w.snap_stack.data(), w.snap_stack.size());
    w.dt = DirtyTracker{kExeBase, kExeBase + exe_size, {}};
    auto dirty_cb = +[](uc_engine* u, uc_mem_type, std::uint64_t addr, int size, std::int64_t, void* ud) {
        auto* d = reinterpret_cast<DirtyTracker*>(ud);
        const std::uint64_t pg0 = addr & ~0xFFFULL;
        const std::uint64_t pg1 = (addr + static_cast<std::uint64_t>(std::max(1, size)) - 1ULL) & ~0xFFFULL;
        for (std::uint64_t pg = pg0; pg <= pg1; pg += 0x1000ULL) {
            if (pg >= d->exe_lo && pg < d->exe_hi) continue;
            if (d->orig_pages.find(pg) == d->orig_pages.end()) {
                std::vector<std::uint8_t> buf(0x1000);
                if (uc_mem_read(u, pg, buf.data(), 0x1000) == UC_ERR_OK) {
                    d->orig_pages.emplace(pg, std::move(buf));
                }
            }
        }
    };
    uc_hook_add(uc, &w.h_dirty, UC_HOOK_MEM_WRITE, reinterpret_cast<void*>(dirty_cb),
                &w.dt, kDllBase, kDllBase + main_st.dll_image_size - 1);
    uc_hook_add(uc, &w.h_dirty_teb, UC_HOOK_MEM_WRITE, reinterpret_cast<void*>(dirty_cb),
                &w.dt, kTebBase, kTebBase + 0x2FFFULL);
    return true;
}

static void destroy_offline_worker(OfflineWorker& w) {
    if (w.h_dirty_teb) uc_hook_del(w.uc, w.h_dirty_teb);
    if (w.h_dirty) uc_hook_del(w.uc, w.h_dirty);
    if (w.h_stop_exe) uc_hook_del(w.uc, w.h_stop_exe);
    if (w.snap_ctx) uc_context_free(w.snap_ctx);
    if (w.uc) uc_close(w.uc);
    w.uc = nullptr;
}

// FIX 1 probe reset, made cheap: restore every EmuState scalar a probe can mutate
// plus the two mutable maps the original baseline reset (fls_slots, alloc_sizes).
// The large read-mostly tables (stubs/sym_to_stub/va_to_stub/va_to_export and the
// 65 MB owned_sec_bufs) are NOT deep-copied per probe: copying them made each
// probe ~30 ms of CPU (7.6 ms/probe wall at 4 workers vs 0.76 ms baseline).
// Probe order is static (chunk = wi; chunk += n_threads), so any table growth in
// lazy-IAT mode is deterministic run to run.
static void reset_probe_state(EmuState& s, const EmuState& p) {
    s.heap_ptr = p.heap_ptr;
    s.virt_ptr = p.virt_ptr;
    s.last_error = p.last_error;
    s.next_fls = p.next_fls;
    s.fls_slots = p.fls_slots;
    for (auto it = s.alloc_undo.rbegin(); it != s.alloc_undo.rend(); ++it) {
        if (it->existed) s.alloc_sizes[it->addr] = it->old_sz;
        else s.alloc_sizes.erase(it->addr);
    }
    s.alloc_undo.clear();
    // Undo lazy-IAT stubs registered during the probe (append-only in alloc_stub).
    for (auto it = s.stub_undo.rbegin(); it != s.stub_undo.rend(); ++it) {
        s.sym_to_stub.erase(it->key);
        s.va_to_export.erase(it->addr);
        if (s.stubs.size() > p.stubs.size()) s.stubs.pop_back();
    }
    s.stub_undo.clear();
    if (s.file_pos != p.file_pos) s.file_pos = p.file_pos;
    if (s.sec_first_map != p.sec_first_map) s.sec_first_map = p.sec_first_map;
    if (s.sections != p.sections) s.sections = p.sections;
    if (s.file_sizes != p.file_sizes) s.file_sizes = p.file_sizes;
    if (s.mod_bases.size() != p.mod_bases.size()) s.mod_bases = p.mod_bases;
    s.track_alloc_undo = true;
    s.kued_va = p.kued_va;
    s.kued_target = p.kued_target;
    s.kued_rva = p.kued_rva;
    s.dispatch_exe_int3 = p.dispatch_exe_int3;
    s.lazy_iat_mode = p.lazy_iat_mode;
    s.probe_mode = false;
    s.last_ntcontinue_rip = p.last_ntcontinue_rip;
    s.ntdll_kued_va = p.ntdll_kued_va;
    s.ntdll_image_size = p.ntdll_image_size;
    s.dll_run_va = p.dll_run_va;
    s.next_sys_base = p.next_sys_base;
    s.stub_calls = p.stub_calls;
    s.ldr_count = p.ldr_count;
    s.thread_hidden = p.thread_hidden;
    s.resume_rip = p.resume_rip;
    s.tsc = p.tsc;
    s.qpc = p.qpc;
    s.cmd_a = p.cmd_a;
    s.cmd_w = p.cmd_w;
    s.env_w = p.env_w;
    s.ntdll_ver_va = p.ntdll_ver_va;
    s.ntdll_ver_sz = p.ntdll_ver_sz;
    s.next_dup_h = p.next_dup_h;
    s.next_sec = p.next_sec;
    s.next_mut = p.next_mut;
    s.next_thr_ex = p.next_thr_ex;
    s.next_file = p.next_file;
    s.next_cf = p.next_cf;
    s.next_ksec = p.next_ksec;
    s.next_dir = p.next_dir;
    s.next_key = p.next_key;
    s.next_proc = p.next_proc;
    s.next_thr_open = p.next_thr_open;
    s.exe_file_size = p.exe_file_size;
    s.dll_file_size = p.dll_file_size;
    s.exe_image_size = p.exe_image_size;
    s.dll_image_size = p.dll_image_size;
    s.dll_int3_seh_dst = p.dll_int3_seh_dst;
    s.dll_ss_int3_dst = p.dll_ss_int3_dst;
    s.dll_int1_src = p.dll_int1_src;
    s.dll_int1_dst = p.dll_int1_dst;
    s.dll_b85_r10_rva = p.dll_b85_r10_rva;
    s.dll_b85_r11_rva = p.dll_b85_r11_rva;
    s.exe_bytes = p.exe_bytes;
    s.dll_bytes = p.dll_bytes;
    s.dll_mapped = p.dll_mapped;
    s.veh_handler = p.veh_handler;
    s.secret_base = p.secret_base;
    s.last_thread_start = p.last_thread_start;
    s.last_thread_arg = p.last_thread_arg;
    s.quiet = p.quiet;
    s.out_text = p.out_text;
    s.out_text_rva = p.out_text_rva;
    s.out_text_end = p.out_text_end;
    s.page_sink = p.page_sink;
    s.shadow = p.shadow;
    s.decrypt_log = p.decrypt_log;
    s.decrypt_worker = p.decrypt_worker;
}

// PROFILE 2a-2d: probe step budget + per-site step counters + 10x check result.
static constexpr int kProbeStepBudgetOld = 16;
static constexpr int kProbeStepBudget = 64; // raised from 16; exhaustion now bails the candidate
static std::mutex g_probe_rep_mu;
static std::atomic<int> g_probe_steps_1f6bf43{-1}, g_probe_steps_5b6baf3{-1};
static std::atomic<int> g_probe_probes_1f6bf43{0}, g_probe_probes_5b6baf3{0};
static std::atomic<int> g_probe_exhausted_1f6{0}, g_probe_exhausted_5b6{0};
// PROBE 2d: probes-per-candidate histogram (index = probe count 1..6).
static std::atomic<std::uint64_t> g_probe_cand_hist[7]{};
static std::atomic<int> g_probe_exhausted_total{0};
static std::atomic<std::size_t> g_probe_count_total{0};
static void probe_atomic_max(std::atomic<int>& a, int v) {
    int cur = a.load(std::memory_order_relaxed);
    while (cur < v && !a.compare_exchange_weak(cur, v, std::memory_order_relaxed)) {}
}
static int g_probe10_ok = 0;
static int g_probe10_len = 0;
static std::string g_probe10_summary;

// PROBE 2c: full-run per-probe timing (mean/median/min/max).
struct ProbeStats {
    std::uint64_t n = 0;
    std::uint64_t total_ns = 0;
    std::uint64_t min_ns = ~0ULL;
    std::uint64_t max_ns = 0;
    std::vector<std::uint64_t> hist; // 1us buckets, last bucket = >=8191us
    ProbeStats() : hist(8192, 0) {}
    void add(std::uint64_t ns) {
        ++n;
        total_ns += ns;
        if (ns < min_ns) min_ns = ns;
        if (ns > max_ns) max_ns = ns;
        std::uint64_t us = ns / 1000ULL;
        if (us > 8191ULL) us = 8191ULL;
        ++hist[static_cast<std::size_t>(us)];
    }
};
static std::mutex g_pstats_mu;
static ProbeStats g_pstats;
static double probe_stats_median_us(const std::vector<std::uint64_t>& h, std::uint64_t n) {
    if (n == 0) return 0.0;
    const std::uint64_t target = n / 2;
    std::uint64_t acc = 0;
    for (std::size_t i = 0; i < h.size(); ++i) {
        acc += h[i];
        if (acc > target) return static_cast<double>(i);
    }
    return static_cast<double>(h.size() - 1);
}

static std::uint32_t recover_int3_branches(const EmuState& main_st,
                                           const MainSnapshot& main_snap,
                                           std::uint64_t snap_heap,
                                           std::uint64_t snap_virt,
                                           std::uint64_t exe_size,
                                           std::vector<std::uint8_t>& decrypted_text,
                                           std::uint32_t text_rva,
                                           std::uint32_t text_end,
                                           std::uint32_t text_vsz_end,
                                           std::uint32_t kued_rva,
                                           ShadowStore& shadows,
                                           bool scan_full) {
    std::unordered_map<std::uint64_t, std::uint32_t> api_to_iat_slot;
    for (const auto& cr : main_snap.regions) {
        if (kExeBase + text_end >= cr.begin && kExeBase + text_end < cr.begin + cr.size) {
            const std::size_t off0 = static_cast<std::size_t>(kExeBase + text_end - cr.begin);
            // A2 behavior preserved: full region in both scan modes. --scan-full gates only
            // the candidate emission set (see collect_runs).
            const std::size_t off1 = cr.data.size();
            for (std::size_t o = off0; o + 8 <= off1; o += 8) {
                std::uint64_t v = 0;
                std::memcpy(&v, cr.data.data() + o, 8);
                if (main_st.va_to_export.find(v) != main_st.va_to_export.end()) {
                    const std::uint32_t slot_rva = static_cast<std::uint32_t>((cr.begin + o) - kExeBase);
                    api_to_iat_slot.emplace(v, slot_rva);
                }
            }
            break;
        }
    }

    // PROFILE 2c: run_end is the first non-CC byte (byte-derived), independent of probe steps.
    struct CcRun { std::uint32_t rva; std::uint8_t eff_len; std::uint32_t run_end; };
    auto collect_runs = [&]() {
        std::vector<CcRun> out;
        for (std::uint32_t p = text_rva; p < text_vsz_end;) {
            if (decrypted_text[p - text_rva] == 0xCC) {
                std::uint32_t q = p;
                while (q < text_vsz_end && decrypted_text[q - text_rva] == 0xCC) ++q;
                const std::uint32_t len = q - p;
                if (len == 2) out.push_back({p, 2, q});
                else if (len == 3) {
                    out.push_back({p, 2, q});
                    out.push_back({p + 1U, 2, q});
                }
                else if (len == 6) out.push_back({p, 6, q});
                else if (len >= 5) {
                    // A3 4a: --scan-full gates the 1,242,250-candidate pass.
                    // off = classic 877,586 emission (pre-A-RESUME length caps);
                    // on  = uncapped emission, every candidate bounded only by q.
                    out.push_back({p, 5, q});
                    if (scan_full) {
                        if (p + 6U <= q) out.push_back({p, 6, q});
                        if (p + 7U <= q) {
                            out.push_back({p + 1U, 6, q});
                            out.push_back({p + 1U, 5, q});
                        }
                    } else {
                        if (len >= 7 && len <= 8) out.push_back({p, 6, q});
                        if (len >= 7 && len <= 10) {
                            out.push_back({p + 1U, 6, q});
                            out.push_back({p + 1U, 5, q});
                        }
                    }
                    const std::uint32_t aligned4 = (p + 3U) & ~3U;
                    const std::uint32_t aligned = (p + 15U) & ~15U;
                    if (aligned4 > p && aligned4 < aligned) {
                        if (aligned4 + 2U <= q) out.push_back({aligned4, 2, q});
                        if (aligned4 + 5U <= q) out.push_back({aligned4, 5, q});
                    }
                    if (aligned > p && aligned + 5U <= q) out.push_back({aligned, 5, q});
                    if (aligned + 4U + 5U <= q) out.push_back({aligned + 4U, 5, q});
                    if (aligned + 16U + 5U <= q) out.push_back({aligned + 16U, 5, q});
                }
                p = q;
            } else {
                ++p;
            }
        }
        return out;
    };
    std::vector<CcRun> runs = collect_runs();
    const std::size_t first_runs = runs.size();
    if (runs.empty()) return 0;
    // Phase A debug: report the cc run extent at the site 0x5b6baf3 and the candidates emitted.
    const bool p4_dbg = std::getenv("KESTREL_P4DBG") != nullptr;
    auto dbg_site = [&](const char* tag, int pass_no) {
        if (!p4_dbg) return;
        const std::uint32_t srva = 0x5b6baf3U;
        std::uint32_t a = srva;
        while (a > text_rva && decrypted_text[a - 1U - text_rva] == 0xCC) --a;
        std::uint32_t p = srva;
        while (p < text_vsz_end && decrypted_text[p - text_rva] == 0xCC) ++p;
        const std::uint32_t run_len = p - a;
        std::string cands;
        for (std::size_t i = 0; i < runs.size(); ++i) {
            if (runs[i].rva == srva) { cands += " "; cands += std::to_string(static_cast<int>(runs[i].eff_len)); }
        }
        std::cout << "[P4DBG] " << tag << " pass=" << pass_no << " rva=0x" << std::hex << srva
                  << " run_start=0x" << a << std::dec
                  << " byte=0x" << std::hex << static_cast<int>(decrypted_text[srva - text_rva])
                  << " run_len=" << std::dec << run_len
                  << " run_off=" << (srva - a)
                  << " next_byte=0x" << std::hex
                  << static_cast<int>(p < text_vsz_end ? decrypted_text[p - text_rva] : 0)
                  << " cands_eff=[" << cands << " ]" << std::dec << "\n";
    };
    dbg_site("initial", 0);

    const bool probe_solo = (std::getenv("KESTREL_PROBE_SOLO") != nullptr);
    const unsigned int n_threads = probe_solo ? 1U : worker_limit();
    std::cout << "[*] Recovering " << runs.size() << " INT3 branch candidates using " << n_threads << " workers...\n";
    const auto t0 = std::chrono::steady_clock::now();

    std::atomic<std::size_t> next_idx{0};
    std::atomic<std::uint32_t> patched{0};
    std::atomic<std::size_t> done_cnt{0};
    std::mutex log_mtx;
    std::vector<std::uint8_t> run_patched(runs.size(), 0);

    auto eval_cc = [](int cc, std::uint32_t ef) -> int {
        const int cf = (ef >> 0) & 1;
        const int pf = (ef >> 2) & 1;
        const int zf = (ef >> 6) & 1;
        const int sf = (ef >> 7) & 1;
        const int of = (ef >> 11) & 1;
        int res = 0;
        switch (cc >> 1) {
            case 0: res = of; break;
            case 1: res = cf; break;
            case 2: res = zf; break;
            case 3: res = cf | zf; break;
            case 4: res = sf; break;
            case 5: res = pf; break;
            case 6: res = sf ^ of; break;
            case 7: res = zf | (sf ^ of); break;
        }
        return (cc & 1) ? (1 - res) : res;
    };

    const std::uint32_t vecs[6] = {0x202U, 0x242U, 0x203U, 0x282U, 0xA02U, 0x206U};
    const std::uint32_t stk_hdr[4] = {0xFFFFFB30U, 0x4D0U, 0xFFFFFB30U, 0x4D0U};

    // fill_mask records exactly which patch bytes were derived by decode. A
    // patch is only committable when fill_mask covers every byte of its len;
    // an unfilled byte (e.g. the old default 0) asserts instead of writing.
    struct PatchOutcome { std::uint8_t ok; std::uint8_t len; std::uint8_t bytes[8]; std::uint8_t fill_mask; };
    // Probe outcomes are pure functions of (rva, eff_len, run_end): every pass clones fresh
    // workers from the same main_snap snapshot and each probe resets all mutable state.
    // After pass 1 commits patches, passes 2+ re-collect the remaining CC runs and would
    // re-probe every unchanged candidate even though its outcome cannot differ. Memoize
    // outcomes across passes; only candidates whose run shape changed (new/split runs) or
    // candidates first seen in a later pass are actually probed.
    std::unordered_map<std::uint64_t, PatchOutcome> outcome_cache;
    auto outcome_key = [&](std::size_t idx) -> std::uint64_t {
        return (static_cast<std::uint64_t>(runs[idx].rva) << 32) |
               (static_cast<std::uint64_t>(runs[idx].eff_len) << 28) |
               (static_cast<std::uint64_t>(runs[idx].run_end) & 0x0FFFFFFFULL);
    };
    auto run_pass = [&](const std::vector<std::size_t>& work_list, bool log_progress, int pass_no) -> std::uint32_t {
        std::vector<PatchOutcome> outcomes(runs.size(), PatchOutcome{0, 0, {0, 0, 0, 0, 0, 0, 0, 0}, 0});
        std::atomic<std::size_t> list_pos{0};
        std::atomic<std::size_t> pass_done{0};
        std::vector<std::vector<std::pair<std::uint64_t, PatchOutcome>>> thread_new(n_threads);
        std::atomic<std::uint64_t> cache_hits{0};
        auto worker_fn = [&](unsigned int wi) {
        OfflineWorker w;
        if (!clone_offline_worker(main_st, main_snap, snap_heap, snap_virt, exe_size, w)) {
            destroy_offline_worker(w);
            return;
        }
        // Probes must never write into the shared decrypted_text: route intermediate
        // NtProtectVirtualMemory copies into the worker's own address space only.
        w.st.out_text = nullptr;
        w.st.out_text_rva = 0;
        w.st.out_text_end = 0;
        w.st.page_sink = nullptr;
        w.st.shadow = nullptr;
        w.st.decrypt_log = nullptr;
        w.dt.exe_lo = 0;
        w.dt.exe_hi = 0;
        w.dt.orig_pages.clear();
        w.dt.ranges.clear();
        w.dt.snap_pages.clear();
        w.dt.touched_list.clear();
        probe_dirty_init(w.dt, kDllBase, kDllBase + main_st.dll_image_size);
        probe_dirty_init(w.dt, kTebBase, kTebBase + 0x30000ULL); // TEB + PEB + Ldr
        probe_dirty_init(w.dt, kExeBase, kExeBase + exe_size);
        probe_dirty_init(w.dt, kHeapBase, kHeapBase + 0x10000000ULL);
        probe_dirty_init(w.dt, 0x40000000ULL, snap_virt > 0x40001000ULL ? snap_virt : 0x40001000ULL);
        probe_dirty_init(w.dt, kStackBase, kStackBase + 0x100000ULL);
        probe_dirty_init(w.dt, kStubBase, kStubBase + 0x200000ULL);
        probe_dirty_init(w.dt, kKuserShared, kKuserShared + 0x1000ULL);
        ProbeBlockProf blk_prof;
        const bool dist_on = (std::getenv("KESTREL_PROBE_DIST") != nullptr);
        const bool blk_prof_on = dist_on || (std::getenv("KESTREL_PROBE_BLKPROF") != nullptr);
        uc_hook hprof = 0, hiprof = 0, hmprof = 0;
        const bool install_prof_hooks = blk_prof_on && (!dist_on || (wi == 0 && pass_no == 1));
        if (install_prof_hooks) {
            uc_hook_add(w.uc, &hprof, UC_HOOK_BLOCK, reinterpret_cast<void*>(probe_block_prof_cb),
                        &blk_prof, 1, 0);
            uc_hook_add(w.uc, &hiprof, UC_HOOK_CODE, reinterpret_cast<void*>(probe_insn_prof_cb),
                        &blk_prof, 1, 0);
            uc_hook_add(w.uc, &hmprof, UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE,
                        reinterpret_cast<void*>(probe_exe_mem_prof_cb),
                        &blk_prof, kExeBase, kExeBase + exe_size - 1);
        }
        // FIX 1a (probes): every probe resets EmuState to the clone-time snapshot; combined with
        // the static work partition below, each worker's probe sequence is identical on every run.
        const EmuState st_pristine = w.st;
        // PROBE 2d: replace the clone's one-probe-at-a-time dirty hooks with a
        // persistent page-snapshot tracker covering every mutable region a probe
        // can touch (DLL, TEB, PEB, EXE, stack window, heap).
        if (w.h_dirty_teb) { uc_hook_del(w.uc, w.h_dirty_teb); w.h_dirty_teb = 0; }
        if (w.h_dirty) { uc_hook_del(w.uc, w.h_dirty); w.h_dirty = 0; }
        uc_hook h_dirty_exe = 0, h_dirty_peb = 0;
        uc_hook h_dirty_dll = 0, h_dirty_teb2 = 0;
        uc_hook h_dirty_heap = 0, h_dirty_virt = 0, h_dirty_stack = 0, h_dirty_stub = 0, h_dirty_kuser = 0;
        uc_hook_add(w.uc, &h_dirty_dll, UC_HOOK_MEM_WRITE, reinterpret_cast<void*>(probe_dirty_cb),
                    &w.dt, kDllBase, kDllBase + main_st.dll_image_size - 1);
        uc_hook_add(w.uc, &h_dirty_teb2, UC_HOOK_MEM_WRITE, reinterpret_cast<void*>(probe_dirty_cb),
                    &w.dt, kTebBase, kTebBase + 0x2FFFFULL);
        uc_hook_add(w.uc, &h_dirty_exe, UC_HOOK_MEM_WRITE, reinterpret_cast<void*>(probe_dirty_cb),
                    &w.dt, kExeBase, kExeBase + exe_size - 1);
        uc_hook_add(w.uc, &h_dirty_heap, UC_HOOK_MEM_WRITE, reinterpret_cast<void*>(probe_dirty_cb),
                    &w.dt, kHeapBase, kHeapBase + 0x10000000ULL - 1);
        const std::uint64_t virt_end = snap_virt > 0x40001000ULL ? snap_virt : 0x40001000ULL;
        uc_hook_add(w.uc, &h_dirty_virt, UC_HOOK_MEM_WRITE, reinterpret_cast<void*>(probe_dirty_cb),
                    &w.dt, 0x40000000ULL, virt_end - 1);
        uc_hook_add(w.uc, &h_dirty_stack, UC_HOOK_MEM_WRITE, reinterpret_cast<void*>(probe_dirty_cb),
                    &w.dt, kStackBase, kStackBase + 0x100000ULL - 1);
        uc_hook_add(w.uc, &h_dirty_stub, UC_HOOK_MEM_WRITE, reinterpret_cast<void*>(probe_dirty_cb),
                    &w.dt, kStubBase, kStubBase + 0x200000ULL - 1);
        uc_hook_add(w.uc, &h_dirty_kuser, UC_HOOK_MEM_WRITE, reinterpret_cast<void*>(probe_dirty_cb),
                    &w.dt, kKuserShared, kKuserShared + 0xFFFULL);
        const std::uint64_t ravasp = kStackBase + 0x80000ULL;
        std::vector<std::uint8_t> a2(0x4D0, 0);
        *reinterpret_cast<std::uint32_t*>(a2.data() + 0x30) = 0x10001F;
        *reinterpret_cast<std::uint16_t*>(a2.data() + 0x38) = 0x33;
        *reinterpret_cast<std::uint16_t*>(a2.data() + 0x42) = 0x2B;
        *reinterpret_cast<std::uint64_t*>(a2.data() + 0x98) = kStackBase + 0x90000ULL;
        std::vector<std::uint8_t> a1(0x98, 0);
        *reinterpret_cast<std::uint32_t*>(a1.data() + 0x00) = 0x80000003U;
        *reinterpret_cast<std::uint32_t*>(a1.data() + 0x18) = 1;

        // KESTREL_PROBE_BENCH=1: print per-probe timing breakdown (us/probe) so a
        // regression can be attributed (state reset vs emulation) without guessing.
        const bool bench = std::getenv("KESTREL_PROBE_BENCH") != nullptr;
        using bclock = std::chrono::steady_clock;
        std::uint64_t b_n = 0, b_total_ns = 0, b_reset_ns = 0, b_st_ns = 0, b_emu_ns = 0;
        auto ns_between = [](bclock::time_point a, bclock::time_point b) -> std::uint64_t {
            return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(b - a).count());
        };
        if (bench) {
            std::size_t sec_bytes = 0;
            for (const auto& v : w.st.owned_sec_bufs) sec_bytes += v.size();
            std::size_t tf_bytes = 0;
            for (const auto& kv : w.st.temp_files) tf_bytes += kv.second.size();
            std::cout << "[PROBE-BENCH] worker=" << wi
                      << " fls=" << w.st.fls_slots.size() << " alloc=" << w.st.alloc_sizes.size()
                      << " stubs=" << w.st.stubs.size() << " sym=" << w.st.sym_to_stub.size()
                      << " va_stub=" << w.st.va_to_stub.size() << " mods=" << w.st.mod_bases.size()
                      << " secs=" << w.st.sections.size() << " ssn=" << w.st.ssn_to_name.size()
                      << " zw=" << w.st.zw_to_name.size() << " n2s=" << w.st.name_to_ssn.size()
                      << " va_exp=" << w.st.va_to_export.size()
                      << " owned_sec=" << w.st.owned_sec_bufs.size() << "/" << sec_bytes << "B"
                      << " temp_files=" << w.st.temp_files.size() << "/" << tf_bytes << "B\n";
        }
        const bool stats_on = (std::getenv("KESTREL_PROBE_STATS") != nullptr);
        ProbeStats pstats;
        bool dist_sampling = false;
        auto probe = [&](std::uint32_t rva, std::uint32_t ef) -> std::pair<std::uint64_t, std::uint64_t> {
            const bclock::time_point tb0 = bench ? bclock::now() : bclock::time_point{};
            const bclock::time_point ps0 = stats_on ? bclock::now() : bclock::time_point{};
            // PROBE 2d: restore only pages touched by the previous probe, from
            // the once-per-page snapshot, by page-sized memcpy-style writes. The probe
            // setup writes below are tracked too (host-write hook), so the old
            // unconditional 96 KB stack restore is no longer needed.
            probe_restore_pages(w.uc, w.dt);
            uc_context_restore(w.uc, w.snap_ctx);
            const std::uint64_t teb_b = kTebBase;
            uc_reg_write(w.uc, UC_X86_REG_GS_BASE, &teb_b);
            const bclock::time_point tb1 = bench ? bclock::now() : bclock::time_point{};
            reset_probe_state(w.st, st_pristine);
            // Route every host write (seed records + stack probe frame + emulation-time
            // handler writes) through the dirty tracker so the next probe restores them.
            g_active_probe_dt = &w.dt;
            g_host_write_hook = +[](uc_engine* u, std::uint64_t a, std::size_t sz) {
                // The worker thread owns exactly one active tracker during a probe.
                probe_mark_write(u, a, sz, g_active_probe_dt);
            };
            seed_records_for_call(w.uc, rva >> 12);
            const bclock::time_point tb2 = bench ? bclock::now() : bclock::time_point{};
            const std::uint64_t fva = kExeBase + rva;
            *reinterpret_cast<std::uint32_t*>(a2.data() + 0x44) = ef;
            *reinterpret_cast<std::uint64_t*>(a2.data() + 0xF8) = fva;
            uc_mem_write(w.uc, ravasp, a2.data(), a2.size());
            uc_mem_write(w.uc, ravasp + 0x4D0, stk_hdr, sizeof(stk_hdr));
            *reinterpret_cast<std::uint64_t*>(a1.data() + 0x10) = fva;
            *reinterpret_cast<std::uint64_t*>(a1.data() + 0x28) = fva;
            uc_mem_write(w.uc, ravasp + 0x4F0, a1.data(), a1.size());
            const std::uint64_t frame[5] = {fva, 0x33, ef, kStackBase + 0x90000ULL, 0x2B};
            uc_mem_write(w.uc, ravasp + 0x4F0 + 0xA0, frame, sizeof(frame));
            uc_mem_write(w.uc, ravasp - 8, &kRetStop, 8);
            const std::uint64_t rsp_k = ravasp - 8, rcx_k = ravasp + 0x4F0, rdx_k = ravasp;
            uc_reg_write(w.uc, UC_X86_REG_RSP, &rsp_k);
            uc_reg_write(w.uc, UC_X86_REG_RCX, &rcx_k);
            uc_reg_write(w.uc, UC_X86_REG_RDX, &rdx_k);
            w.st.lazy_iat_mode = true;
            w.st.probe_mode = true;
            w.st.last_ntcontinue_rip = 0;
            const bclock::time_point tb3 = bench ? bclock::now() : bclock::time_point{};
            std::uint64_t cur = kDllBase + kued_rva;
            int steps_used = 0;
            bool exhausted = false;
            for (int step = 0; step < kProbeStepBudget; ++step) {
                steps_used = step + 1;
                w.st.resume_rip = 0;
                uc_emu_start(w.uc, cur, kRetStop, 0, 100000);
                if (w.st.resume_rip != 0) {
                    cur = w.st.resume_rip;
                    if (step + 1 == kProbeStepBudget) exhausted = true;
                    continue;
                }
                break;
            }
            g_host_write_hook = nullptr;
            g_active_probe_dt = nullptr;
            w.st.dbg_steps += static_cast<std::uint64_t>(steps_used);
            {
                g_probe_count_total.fetch_add(1, std::memory_order_relaxed);
                if (exhausted) g_probe_exhausted_total.fetch_add(1, std::memory_order_relaxed);
                if (rva == 0x1f6bf43U) {
                    probe_atomic_max(g_probe_steps_1f6bf43, steps_used);
                    g_probe_probes_1f6bf43.fetch_add(1, std::memory_order_relaxed);
                    if (exhausted) g_probe_exhausted_1f6.fetch_add(1, std::memory_order_relaxed);
                } else if (rva == 0x5b6baf3U) {
                    probe_atomic_max(g_probe_steps_5b6baf3, steps_used);
                    g_probe_probes_5b6baf3.fetch_add(1, std::memory_order_relaxed);
                    if (exhausted) g_probe_exhausted_5b6.fetch_add(1, std::memory_order_relaxed);
                }
            }
            w.st.lazy_iat_mode = false;
            w.st.probe_mode = false;
            if (exhausted) {
                // PROFILE 2a/2c: explicit exhaustion policy = bail this candidate (never
                // truncate a run); return fva so the caller skips it.
                if (stats_on && !dist_sampling) pstats.add(ns_between(ps0, bclock::now()));
                return {fva, 0};
            }
            std::uint64_t new_rip = 0, new_rsp = 0, reg_rip = 0;
            uc_mem_read(w.uc, ravasp + 0xF8, &new_rip, 8);
            uc_mem_read(w.uc, ravasp + 0x98, &new_rsp, 8);
            uc_reg_read(w.uc, UC_X86_REG_RIP, &reg_rip);
            if (bench) {
                const bclock::time_point tb4 = bclock::now();
                b_total_ns += ns_between(tb0, tb4);
                b_reset_ns += ns_between(tb0, tb1);
                b_st_ns += ns_between(tb1, tb2);
                b_emu_ns += ns_between(tb3, tb4);
                if (++b_n % 2048 == 0) {
                    std::lock_guard<std::mutex> lk(log_mtx);
                    std::cout << std::fixed << std::setprecision(1)
                              << "[PROBE-BENCH] worker=" << wi << " n=" << b_n
                              << " total_us=" << (b_total_ns / 1000.0 / b_n)
                              << " reset_mem_us=" << (b_reset_ns / 1000.0 / b_n)
                              << " st_copy_us=" << (b_st_ns / 1000.0 / b_n)
                              << " emu_us=" << (b_emu_ns / 1000.0 / b_n) << "\n";
                }
            }
            if (new_rip == fva) {
                if (w.st.last_ntcontinue_rip != 0 && w.st.last_ntcontinue_rip != fva) {
                    new_rip = w.st.last_ntcontinue_rip;
                } else if (reg_rip >= kExeBase + text_rva && reg_rip < kExeBase + text_vsz_end && reg_rip != fva) {
                    new_rip = reg_rip;
                }
            }
            if (stats_on && !dist_sampling) pstats.add(ns_between(ps0, bclock::now()));
            return {new_rip, new_rsp};
        };

        // PROFILE 2d: reusable candidate evaluator so 0x1f6bf43 can be probed 10x
        // consecutively in this one process without touching shared decrypted_text.
        auto evaluate_candidate = [&](std::size_t idx, int pass_no) -> PatchOutcome {
            const CcRun run = runs[idx];
            const std::uint64_t fva = kExeBase + run.rva;
            const std::uint64_t fallthrough = fva + run.eff_len;
            PatchOutcome po{0, 0, {0, 0, 0, 0, 0, 0, 0, 0}, 0};
            // PROBE 2c: count probes per candidate for the distribution report.
            int n_probes = 0;
            struct ProbeCountGuard {
                int* n;
                ~ProbeCountGuard() {
                    if (*n >= 1 && *n <= 6) g_probe_cand_hist[*n].fetch_add(1, std::memory_order_relaxed);
                }
            } probe_count_guard{&n_probes};
            auto do_probe = [&](std::uint32_t prva, std::uint32_t pef)
                -> std::pair<std::uint64_t, std::uint64_t> {
                ++n_probes;
                return probe(prva, pef);
            };
            auto [r0, sp0] = do_probe(run.rva, vecs[0]);
            if (p4_dbg && run.rva == 0x5b6baf3U) {
                std::lock_guard<std::mutex> lk(log_mtx);
                std::cout << "[P4DBG] probe pass=" << pass_no << " wi=" << wi << " idx=" << idx
                          << " eff_len=" << static_cast<int>(run.eff_len)
                          << " vi=0 vec=0x" << std::hex << vecs[0] << " r0=0x" << r0
                          << " sp0=0x" << sp0 << std::dec
                          << " taken=" << (r0 != fallthrough ? 1 : 0) << "\n";
            }
            if (run.eff_len == 6) {
                auto iat_it = api_to_iat_slot.find(r0);
                if (iat_it != api_to_iat_slot.end()) {
                    const std::int64_t rel = static_cast<std::int64_t>(iat_it->second) - static_cast<std::int64_t>(run.rva + 6U);
                    if (rel >= INT32_MIN && rel <= INT32_MAX) {
                        const std::int32_t disp = static_cast<std::int32_t>(rel);
                        po.ok = 1; po.len = 6; po.fill_mask = 0x3F;
                        po.bytes[0] = 0xFF;
                        po.bytes[1] = (sp0 == kStackBase + 0x90000ULL - 8ULL) ? 0x15 : 0x25;
                        std::memcpy(po.bytes + 2, &disp, 4);
                        return po;
                    }
                }
            }
            if (r0 < kExeBase + text_rva || r0 >= kExeBase + text_vsz_end || r0 == fva) return po;

            if (run.eff_len == 5) {
                const bool is_call = (sp0 == kStackBase + 0x90000ULL - 8ULL);
                std::uint64_t target5 = (r0 != fallthrough) ? r0 : 0;
                if (r0 == fallthrough) {
                    // Could be an unconditional branch to the fallthrough (e.g. EB rel8
                    // followed by CC padding) or a conditional branch that fell through on
                    // vecs[0]. Probe the remaining condition vectors: every condition has
                    // both taken and not-taken outcomes across vecs, so all-fallthrough
                    // identifies an unconditional branch.
                    bool all_ft5 = true;
                    for (int vi = 1; vi < 6; ++vi) {
                        auto [rv5, spv5] = do_probe(run.rva, vecs[vi]);
                        (void)spv5;
                        if (rv5 < kExeBase + text_rva || rv5 >= kExeBase + text_vsz_end || rv5 == fva) {
                            all_ft5 = false;
                            target5 = 0;
                            break;
                        }
                        if (rv5 != fallthrough) {
                            all_ft5 = false;
                            if (target5 == 0) target5 = rv5;
                        }
                    }
                    if (all_ft5) target5 = fallthrough;
                }
                if (target5 != 0) {
                const std::int64_t rel8 = static_cast<std::int64_t>(target5) - static_cast<std::int64_t>(fva + 2ULL);
                if (!is_call && rel8 >= -128 && rel8 <= 127) {
                    // Phase E: target is reachable by a decoded 2-byte EB rel8; the
                    // old code always widened to E9 rel32 over the padding bytes.
                    po.ok = 1; po.len = 2; po.fill_mask = 0x03;
                    po.bytes[0] = 0xEB;
                    po.bytes[1] = static_cast<std::uint8_t>(static_cast<std::int8_t>(rel8));
                } else {
                    const std::int64_t rel = static_cast<std::int64_t>(target5) - static_cast<std::int64_t>(fallthrough);
                    if (rel >= INT32_MIN && rel <= INT32_MAX) {
                        const std::uint8_t op = is_call ? 0xE8 : 0xE9;
                        const std::int32_t rel32 = static_cast<std::int32_t>(rel);
                        po.ok = 1; po.len = 5; po.fill_mask = 0x1F;
                        po.bytes[0] = op;
                        std::memcpy(po.bytes + 1, &rel32, 4);
                    }
                }
                }
                if (p4_dbg && run.rva == 0x5b6baf3U) {
                    std::lock_guard<std::mutex> lk(log_mtx);
                    std::cout << "[P4DBG] outcome pass=" << pass_no << " wi=" << wi
                              << " eff_len=5 ok=" << static_cast<int>(po.ok)
                              << " len=" << static_cast<int>(po.len)
                              << " bytes=" << p4_hex(po.bytes, po.len ? po.len : 1) << "\n";
                }
                return po;
            }

            // len == 2 or 6
            std::uint64_t target = (r0 != fallthrough) ? r0 : 0;
            bool all_fallthrough = (r0 == fallthrough);
            std::uint32_t cand_mask = 0x1FFFFU;
            auto filter_mask = [&](int vi, int taken) {
                std::uint32_t nm = 0;
                for (int cc = 0; cc < 16; ++cc) {
                    if ((cand_mask & (1U << cc)) && eval_cc(cc, vecs[vi]) == taken) nm |= (1U << cc);
                }
                if ((cand_mask & (1U << 16)) && taken == 1) nm |= (1U << 16);
                cand_mask = nm;
            };
            filter_mask(0, (r0 != fallthrough) ? 1 : 0);

            for (int vi = 1; vi < 6 && (__popcnt(cand_mask) > 1 || all_fallthrough); ++vi) {
                if (!all_fallthrough) {
                    bool has0 = false, has1 = false;
                    for (int cc = 0; cc < 16; ++cc) {
                        if (cand_mask & (1U << cc)) {
                            if (eval_cc(cc, vecs[vi])) has1 = true; else has0 = true;
                        }
                    }
                    if (cand_mask & (1U << 16)) has1 = true;
                    if (!has0 || !has1) continue;
                }
                auto [rv, spv] = do_probe(run.rva, vecs[vi]);
                if (p4_dbg && run.rva == 0x5b6baf3U) {
                    std::lock_guard<std::mutex> lk(log_mtx);
                    std::cout << "[P4DBG] probe pass=" << pass_no << " wi=" << wi
                              << " vi=" << vi << " vec=0x" << std::hex << vecs[vi]
                              << " rv=0x" << rv << " spv=0x" << spv << std::dec
                              << " taken=" << (rv != fallthrough ? 1 : 0)
                              << " maskpop=" << __popcnt(cand_mask) << "\n";
                }
                (void)spv;
                if (rv < kExeBase + text_rva || rv >= kExeBase + text_vsz_end || rv == fva) {
                    cand_mask = 0;
                    all_fallthrough = false;
                    break;
                }
                const int taken = (rv != fallthrough) ? 1 : 0;
                if (taken) {
                    all_fallthrough = false;
                    if (target == 0) target = rv;
                }
                filter_mask(vi, taken);
            }

            if (p4_dbg && run.rva == 0x5b6baf3U) {
                std::lock_guard<std::mutex> lk(log_mtx);
                std::cout << "[P4DBG] after-filter pass=" << pass_no << " eff_len="
                          << static_cast<int>(run.eff_len) << " mask=0x" << std::hex << cand_mask
                          << " pop=" << std::dec << __popcnt(cand_mask)
                          << " all_ft=" << (all_fallthrough ? 1 : 0)
                          << " target=0x" << std::hex << target << std::dec << "\n";
            }
            if (all_fallthrough) {
                if (run.eff_len == 2) {
                    po.ok = 1; po.len = 2; po.fill_mask = 0x03;
                    po.bytes[0] = 0x66; po.bytes[1] = 0x90;
                } else if (run.eff_len == 6) {
                    // Phase E: fallthrough is fva+6, which a 2-byte EB 04 reaches from
                    // fva+2; the old NOP6 did not match ref (ref is eb 04 + cc padding).
                    po.ok = 1; po.len = 2; po.fill_mask = 0x03;
                    po.bytes[0] = 0xEB; po.bytes[1] = 0x04;
                }
            } else if (__popcnt(cand_mask) == 1 && target != 0) {
                const std::int64_t rel = static_cast<std::int64_t>(target) - static_cast<std::int64_t>(fallthrough);
                int winner = 0;
                for (int b = 0; b <= 16; ++b) { if (cand_mask & (1U << b)) { winner = b; break; } }
                if (run.eff_len == 2 && rel >= -128 && rel <= 127) {
                    po.ok = 1; po.len = 2; po.fill_mask = 0x03;
                    po.bytes[0] = (winner == 16) ? 0xEB : static_cast<std::uint8_t>(0x70 + winner);
                    po.bytes[1] = static_cast<std::uint8_t>(static_cast<std::int8_t>(rel));
                } else if (run.eff_len == 6 && winner < 16 && rel >= INT32_MIN && rel <= INT32_MAX) {
                    const std::int32_t rel32 = static_cast<std::int32_t>(rel);
                    po.ok = 1; po.len = 6; po.fill_mask = 0x3F;
                    po.bytes[0] = 0x0F;
                    po.bytes[1] = static_cast<std::uint8_t>(0x80 + winner);
                    std::memcpy(po.bytes + 2, &rel32, 4);
                } else if (run.eff_len == 6 && winner == 16) {
                    const bool is_call = (sp0 == kStackBase + 0x90000ULL - 8ULL);
                    const std::int64_t rel8 = static_cast<std::int64_t>(target) - static_cast<std::int64_t>(fva + 2ULL);
                    if (!is_call && rel8 >= -128 && rel8 <= 127) {
                        // Phase E: decoded unconditional target fits rel8 -> 2-byte EB.
                        po.ok = 1; po.len = 2; po.fill_mask = 0x03;
                        po.bytes[0] = 0xEB;
                        po.bytes[1] = static_cast<std::uint8_t>(static_cast<std::int8_t>(rel8));
                    } else {
                        const std::int64_t rel5 = static_cast<std::int64_t>(target) - static_cast<std::int64_t>(fva + 5ULL);
                        if (rel5 >= INT32_MIN && rel5 <= INT32_MAX) {
                        // E9/E8 rel32 is a decoded 5-byte instruction. The old
                        // len=6 wrote a default 0 over the padding byte after it;
                        // padding is never armed.
                        const std::int32_t rel32 = static_cast<std::int32_t>(rel5);
                        po.ok = 1; po.len = 5; po.fill_mask = 0x1F;
                        po.bytes[0] = is_call ? 0xE8 : 0xE9;
                        std::memcpy(po.bytes + 1, &rel32, 4);
                        }
                    }
                }
            }
            if (p4_dbg && run.rva == 0x5b6baf3U) {
                std::lock_guard<std::mutex> lk(log_mtx);
                std::cout << "[P4DBG] outcome pass=" << pass_no << " wi=" << wi
                          << " eff_len=" << static_cast<int>(run.eff_len)
                          << " ok=" << static_cast<int>(po.ok) << " len=" << static_cast<int>(po.len)
                          << " bytes=" << p4_hex(po.bytes, po.len ? po.len : 1)
                          << " mask=0x" << std::hex << cand_mask << std::dec << "\n";
            }
            return po;
        };

        // PROBE 2a/2d: standalone single-worker probe timing (env-gated diagnostic).
        if (wi == 0 && pass_no == 1 && probe_solo) {
            const std::uint32_t srva = 0x1f6bf43U;
            for (int warm = 0; warm < 2; ++warm) {
                const auto w0 = bclock::now();
                (void)probe(srva, 0x202U);
                const auto w1 = bclock::now();
                std::cout << "[PROBE-SOLO-WARM] i=" << warm << " us="
                          << std::chrono::duration<double, std::micro>(w1 - w0).count() << "\n";
            }
            const int nsolo = 50;
            const std::uint64_t d_stub0 = w.st.dbg_stubs, d_sys0 = w.st.dbg_syscalls;
            const std::uint64_t d_intr0 = w.st.dbg_intrs, d_rd0 = w.st.dbg_rdtsc;
            const std::uint64_t d_cp0 = w.st.dbg_cpuid, d_steps0 = w.st.dbg_steps;
            const std::uint64_t d_mev0 = w.dt.dbg_events, d_mnew0 = w.dt.dbg_new_pages;
            const std::uint64_t d_mt0 = w.dt.dbg_touches;
            const auto s0 = bclock::now();
            for (int si = 0; si < nsolo; ++si) (void)probe(srva, 0x202U);
            const auto s1 = bclock::now();
            const double us = std::chrono::duration<double, std::micro>(s1 - s0).count() / nsolo;
            std::cout << "[PROBE-SOLO] after n=" << nsolo
                      << " avg_us=" << std::fixed << std::setprecision(2) << us << "\n";
            std::cout << "[PROBE-SOLO-DBG] per_probe stubs="
                      << (double)(w.st.dbg_stubs - d_stub0) / nsolo
                      << " syscalls=" << (double)(w.st.dbg_syscalls - d_sys0) / nsolo
                      << " intrs=" << (double)(w.st.dbg_intrs - d_intr0) / nsolo
                      << " rdtsc=" << (double)(w.st.dbg_rdtsc - d_rd0) / nsolo
                      << " cpuid=" << (double)(w.st.dbg_cpuid - d_cp0) / nsolo
                      << " steps=" << (double)(w.st.dbg_steps - d_steps0) / nsolo
                      << " memw=" << (double)(w.dt.dbg_events - d_mev0) / nsolo
                      << " newpg=" << (double)(w.dt.dbg_new_pages - d_mnew0) / nsolo
                      << " touch=" << (double)(w.dt.dbg_touches - d_mt0) / nsolo << "\n";
            if (bench && b_n > 0) {
                std::cout << "[PROBE-SOLO-BREAK] n=" << b_n
                          << " total_us=" << (b_total_ns / 1000.0 / b_n)
                          << " reset_mem_us=" << (b_reset_ns / 1000.0 / b_n)
                          << " st_copy_us=" << (b_st_ns / 1000.0 / b_n)
                          << " emu_us=" << (b_emu_ns / 1000.0 / b_n) << "\n";
            }
            std::cout.flush();
            TerminateProcess(GetCurrentProcess(), 0);
        }

        // PROFILE 2d: 10 consecutive probes of the first 6-byte INT3-fill candidate in this
        // one process. The target is derived from the current image's runs instead of a
        // hard-coded RVA so it stays meaningful across client versions.
        if (wi == 0 && pass_no == 1) {
            std::size_t tidx = runs.size();
            std::uint32_t trva = 0;
            // Prefer the known-recovering 6-byte patch site 0xbd62 when present;
            // otherwise search the first 6-byte runs for one that decodes cleanly.
            for (std::size_t i = 0; i < runs.size(); ++i) {
                if (runs[i].eff_len == 6 && runs[i].rva == 0xbd62U) {
                    tidx = i; trva = runs[i].rva; break;
                }
            }
            if (tidx >= runs.size()) {
                int tried = 0;
                for (std::size_t i = 0; i < runs.size() && tried < 256; ++i) {
                    if (runs[i].eff_len != 6) continue;
                    ++tried;
                    PatchOutcome po_sel = evaluate_candidate(i, 1);
                    if (po_sel.ok && po_sel.len == 6) { tidx = i; trva = runs[i].rva; break; }
                }
            }
            if (tidx >= runs.size()) {
                for (std::size_t i = 0; i < runs.size(); ++i) {
                    if (runs[i].eff_len == 6) { tidx = i; trva = runs[i].rva; break; }
                }
            }
            char rva_s[32];
            std::snprintf(rva_s, sizeof(rva_s), "0x%x", trva);
            std::ostringstream rep;
            int first_len = -1;
            bool all_same = true, all_ok = true;
            for (int it = 0; it < 10; ++it) {
                PatchOutcome po{0, 0, {0, 0, 0, 0, 0, 0, 0, 0}, 0};
                if (tidx < runs.size()) po = evaluate_candidate(tidx, 1);
                const int L = po.ok ? static_cast<int>(po.len) : 0;
                if (it == 0) first_len = L;
                if (L != first_len || !po.ok) all_same = false;
                if (!po.ok) all_ok = false;
                rep << "i=" << (it + 1) << " len=" << L
                    << " bytes=" << (po.ok ? p4_hex(po.bytes, po.len) : std::string("-"));
                if (it != 9) rep << " ";
                std::cout << "[PROFILE-PROBE10] rva=" << rva_s << " iter=" << (it + 1)
                          << " len=" << L
                          << " bytes=" << (po.ok ? p4_hex(po.bytes, po.len) : std::string("-"))
                          << "\n";
            }
            g_probe10_len = first_len;
            g_probe10_ok = (all_ok && all_same && first_len > 0) ? 1 : 0;
            g_probe10_summary = rep.str();
            std::cout << "[PROFILE-PROBE10] rva=" << rva_s << " result="
                      << (g_probe10_ok ? "10/10 identical len=" : "MISMATCH/MISS first_len=")
                      << first_len << " ok=" << g_probe10_ok << "\n";
        }

        // PROBE 1b/1d: per-probe block/insn distribution, stratified sample
        // across the candidate list (every step-th candidate, vecs[0]).
        if (wi == 0 && pass_no == 1 && blk_prof_on && dist_on) {
            std::vector<std::uint64_t> bvals, ivals;
            const std::size_t step = std::max<std::size_t>(1, runs.size() / 1000);
            dist_sampling = true;
            for (std::size_t i = 0; i < runs.size() && bvals.size() < 2000; i += step) {
                blk_prof.total = 0;
                blk_prof.insns = 0;
                (void)probe(runs[i].rva, vecs[0]);
                bvals.push_back(blk_prof.total);
                ivals.push_back(blk_prof.insns);
            }
            dist_sampling = false;
            if (hprof) uc_hook_del(w.uc, hprof);
            if (hiprof) uc_hook_del(w.uc, hiprof);
            if (hmprof) uc_hook_del(w.uc, hmprof);
            auto pctl = [](std::vector<std::uint64_t> v, double p) -> std::uint64_t {
                if (v.empty()) return 0;
                std::sort(v.begin(), v.end());
                std::size_t idx = static_cast<std::size_t>(p * static_cast<double>(v.size() - 1));
                return v[idx];
            };
            std::lock_guard<std::mutex> lk(log_mtx);
            std::cout << "[PROBE-DIST] sampled_probes=" << bvals.size()
                      << " block_min=" << pctl(bvals, 0.0)
                      << " block_median=" << pctl(bvals, 0.5)
                      << " block_p90=" << pctl(bvals, 0.9)
                      << " block_max=" << pctl(bvals, 1.0)
                      << " insn_min=" << pctl(ivals, 0.0)
                      << " insn_median=" << pctl(ivals, 0.5)
                      << " insn_p90=" << pctl(ivals, 0.9)
                      << " insn_max=" << pctl(ivals, 1.0) << "\n";
            std::cout.flush();
        }

        // Static round-robin chunks: worker wi always processes the same chunk sequence,
        // so probe-state evolution inside a worker is identical on every run.
        for (std::size_t chunk = wi; chunk * 64 < work_list.size(); chunk += n_threads) {
            const std::size_t s = chunk * 64;
            const std::size_t e = std::min(s + 64, work_list.size());
            for (std::size_t k = s; k < e; ++k) {
                const std::size_t idx = work_list[k];
                const std::uint64_t key = outcome_key(idx);
                const auto cit = outcome_cache.find(key);
                if (cit != outcome_cache.end()) {
                    outcomes[idx] = cit->second;
                    cache_hits.fetch_add(1, std::memory_order_relaxed);
                    continue;
                }
                const PatchOutcome po = evaluate_candidate(idx, pass_no);
                outcomes[idx] = po;
                thread_new[wi].emplace_back(key, po);
            }
            const std::size_t d = pass_done.fetch_add(e - s) + (e - s);
            if (log_progress && ((d / 8192) != ((d - (e - s)) / 8192) || d >= work_list.size())) {
                std::lock_guard<std::mutex> lk(log_mtx);
                const double sec = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
                std::cout << "  [INT3] " << d << "/" << work_list.size() << " (" << std::fixed << std::setprecision(1) << sec << "s)\n";
            }
        }
        if (h_dirty_peb) uc_hook_del(w.uc, h_dirty_peb);
        if (h_dirty_exe) uc_hook_del(w.uc, h_dirty_exe);
        if (h_dirty_teb2) uc_hook_del(w.uc, h_dirty_teb2);
        if (h_dirty_dll) uc_hook_del(w.uc, h_dirty_dll);
        if (h_dirty_heap) uc_hook_del(w.uc, h_dirty_heap);
        if (h_dirty_virt) uc_hook_del(w.uc, h_dirty_virt);
        if (h_dirty_stack) uc_hook_del(w.uc, h_dirty_stack);
        if (h_dirty_stub) uc_hook_del(w.uc, h_dirty_stub);
        if (h_dirty_kuser) uc_hook_del(w.uc, h_dirty_kuser);
        if (stats_on && pstats.n > 0) {
            std::lock_guard<std::mutex> lk(g_pstats_mu);
            g_pstats.n += pstats.n;
            g_pstats.total_ns += pstats.total_ns;
            if (pstats.min_ns < g_pstats.min_ns) g_pstats.min_ns = pstats.min_ns;
            if (pstats.max_ns > g_pstats.max_ns) g_pstats.max_ns = pstats.max_ns;
            for (std::size_t i = 0; i < pstats.hist.size(); ++i) g_pstats.hist[i] += pstats.hist[i];
        }
        destroy_offline_worker(w);
    };
        std::vector<std::thread> threads;
        threads.reserve(n_threads);
        for (unsigned int i = 0; i < n_threads; ++i) threads.emplace_back(worker_fn, i);
        for (auto& t : threads) t.join();
        {
            std::size_t added = 0;
            for (auto& v : thread_new) {
                for (auto& kv : v) {
                    if (outcome_cache.emplace(kv.first, kv.second).second) ++added;
                }
            }
            if (pass_no > 1 || cache_hits.load() != 0) {
                std::cout << "  [INT3] pass=" << pass_no << " cache_hits=" << cache_hits.load()
                          << " newly_probed=" << added << "\n";
            }
        }
        if (std::getenv("KESTREL_PROBE_STATS") != nullptr) {
            std::lock_guard<std::mutex> lk(g_pstats_mu);
            const double mean_us = g_pstats.n ? (static_cast<double>(g_pstats.total_ns) / 1000.0 / static_cast<double>(g_pstats.n)) : 0.0;
            const double med_us = probe_stats_median_us(g_pstats.hist, g_pstats.n);
            const double min_us = g_pstats.n ? static_cast<double>(g_pstats.min_ns) / 1000.0 : 0.0;
            const double max_us = g_pstats.n ? static_cast<double>(g_pstats.max_ns) / 1000.0 : 0.0;
            std::cout << std::fixed << std::setprecision(2)
                      << "[PROBE-STATS] pass=" << pass_no << " probes=" << g_pstats.n
                      << " mean_us=" << mean_us << " median_us=" << med_us
                      << " min_us=" << min_us << " max_us=" << max_us << "\n";
            std::cout.flush();
        }
        // Deterministic commit pass: lowest rva first, longest candidate first at the same rva.
        // Any overlapping bytes already claimed are skipped, so a CC run resolves the same way every run.
        std::vector<std::size_t> order = work_list;
        std::sort(order.begin(), order.end(), [&](std::size_t a, std::size_t b) {
            if (runs[a].rva != runs[b].rva) return runs[a].rva < runs[b].rva;
            if (runs[a].eff_len != runs[b].eff_len) return runs[a].eff_len > runs[b].eff_len;
            return a < b;
        });
        std::vector<std::uint8_t> claimed(decrypted_text.size(), 0);
        std::uint32_t committed = 0;
        for (std::size_t idx : order) {
            const PatchOutcome& po = outcomes[idx];
            if (!po.ok || po.len == 0) continue;
            if (po.len > 8) shadow_assert_fail("patch len out of range", po.len);
            // Every byte of a patch must come from decode; never commit a default 0.
            const std::uint8_t need_mask = static_cast<std::uint8_t>((1u << po.len) - 1u);
            if (po.fill_mask != need_mask) {
                shadow_assert_fail("patch byte unfilled", po.fill_mask, (po.len << 8) | need_mask);
            }
            const CcRun run = runs[idx];
            const std::size_t off = run.rva - text_rva;
            if (off + po.len > decrypted_text.size()) continue;
            // PROFILE 2c: run extent is byte-derived; a patch can never extend past run_end.
            if (run.rva + po.len > run.run_end) continue;
            bool free_range = true;
            for (std::size_t i = 0; i < po.len; ++i) {
                if (claimed[off + i] || decrypted_text[off + i] != 0xCC) { free_range = false; break; }
            }
            if (!free_range) continue;
            for (std::size_t i = 0; i < po.len; ++i) {
                const std::uint32_t byte_rva = run.rva + static_cast<std::uint32_t>(i);
                // Arm only the decode-derived instruction footprint; padding
                // after E9 (effective run len > decoded len) is never armed.
                const std::uint64_t epoch0 = 0;
                (void)epoch0;
                std::uint64_t shadow_epoch = 0;
                const std::uint8_t shadow_b = shadow_byte_of(shadows, byte_rva, &shadow_epoch);
                if (shadow_b != decrypted_text[off + i]) {
                    shadow_assert_fail("pre-arm byte != shadow", byte_rva, decrypted_text[off + i]);
                }
                shadow_arm_byte(shadows, byte_rva, po.bytes[i]);
                decrypted_text[off + i] = po.bytes[i];
                claimed[off + i] = 1;
                if (decrypted_text[off + i] != po.bytes[i]) shadow_assert_fail("commit readback mismatch", byte_rva);
                if (shadow_page_of(shadows, byte_rva).epoch != shadow_epoch) shadow_assert_fail("commit epoch changed", byte_rva);
                shadow_finalize_byte(shadows, byte_rva, po.bytes[i]);
            }
            run_patched[idx] = 1;
            ++committed;
        }
        return committed;
    };

    // A2 behavior preserved: unbounded passes in both scan modes.
    for (int pass = 1; ; ++pass) {
        if (pass > 1) {
            runs = collect_runs();
            dbg_site("recollect", pass);
        }
        std::vector<std::size_t> todo;
        todo.reserve(runs.size());
        for (std::size_t i = 0; i < runs.size(); ++i) {
            if (decrypted_text[runs[i].rva - text_rva] == 0xCC) {
                todo.push_back(i);
            }
        }
        if (todo.empty()) break;
        const std::uint32_t got = run_pass(todo, pass == 1, pass);
        if (pass > 1 && got > 0) {
            std::cout << "  [INT3] Pass " << pass << " recovered +" << got << " missed/revealed traps.\n";
        }
        patched.fetch_add(got);
        if (got == 0) break;
    }
    (void)next_idx;
    (void)done_cnt;
    std::cout << "[INT3] candidates_considered=" << first_runs
              << " recovered=" << patched.load() << "\n";
    {
        std::lock_guard<std::mutex> lk(g_probe_rep_mu);
        std::cout << "[PROFILE-PROBE] budget=" << kProbeStepBudget
                  << " old_budget=" << kProbeStepBudgetOld
                  << " probes=" << g_probe_count_total.load()
                  << " exhausted=" << g_probe_exhausted_total.load()
                  << " rva=0x1f6bf43 steps=" << g_probe_steps_1f6bf43.load()
                  << " probes=" << g_probe_probes_1f6bf43.load()
                  << " exhausted=" << g_probe_exhausted_1f6.load()
                  << " rva=0x5b6baf3 steps=" << g_probe_steps_5b6baf3.load()
                  << " probes=" << g_probe_probes_5b6baf3.load()
                  << " exhausted=" << g_probe_exhausted_5b6.load() << "\n";
        std::cout << "[PROFILE-PROBE-HIST]";
        for (int k = 1; k <= 6; ++k) {
            std::cout << " probes" << k << "=" << g_probe_cand_hist[k].load(std::memory_order_relaxed);
        }
        std::cout << "\n";
    }
    return patched.load();
}

// ---- A3 job child mode: one process per (page, variant) job, own dir, own scratch ----
static bool a3_write_tpl(const fs::path& p, const P5Template& t) {
    std::ofstream f(p, std::ios::binary);
    if (!f) return false;
    const std::uint64_t magic = 0x413354504C374249ULL; // "A3TPL7BI"
    const std::uint64_t version = 1;
    const std::uint64_t valid = t.valid ? 1 : 0;
    const std::uint64_t flen = t.frame.size();
    f.write(reinterpret_cast<const char*>(&magic), 8);
    f.write(reinterpret_cast<const char*>(&version), 8);
    f.write(reinterpret_cast<const char*>(&valid), 8);
    f.write(reinterpret_cast<const char*>(t.gpr), sizeof(t.gpr));
    f.write(reinterpret_cast<const char*>(&t.rip), 8);
    f.write(reinterpret_cast<const char*>(&t.rflags), 8);
    f.write(reinterpret_cast<const char*>(&t.rbp_e80), 8);
    f.write(reinterpret_cast<const char*>(&t.rva), 8);
    f.write(reinterpret_cast<const char*>(t.xmm), sizeof(t.xmm));
    f.write(reinterpret_cast<const char*>(&flen), 8);
    if (flen) f.write(reinterpret_cast<const char*>(t.frame.data()),
                      static_cast<std::streamsize>(flen));
    return static_cast<bool>(f);
}
static bool a3_read_tpl(const fs::path& p, P5Template& t) {
    std::ifstream f(p, std::ios::binary);
    if (!f) return false;
    std::uint64_t magic = 0, version = 0, valid = 0, flen = 0;
    f.read(reinterpret_cast<char*>(&magic), 8);
    f.read(reinterpret_cast<char*>(&version), 8);
    f.read(reinterpret_cast<char*>(&valid), 8);
    if (!f || magic != 0x413354504C374249ULL || version != 1 || flen > 0x10000) return false;
    f.read(reinterpret_cast<char*>(t.gpr), sizeof(t.gpr));
    f.read(reinterpret_cast<char*>(&t.rip), 8);
    f.read(reinterpret_cast<char*>(&t.rflags), 8);
    f.read(reinterpret_cast<char*>(&t.rbp_e80), 8);
    f.read(reinterpret_cast<char*>(&t.rva), 8);
    f.read(reinterpret_cast<char*>(t.xmm), sizeof(t.xmm));
    f.read(reinterpret_cast<char*>(&flen), 8);
    t.frame.assign(static_cast<std::size_t>(flen), 0);
    if (flen) f.read(reinterpret_cast<char*>(t.frame.data()),
                     static_cast<std::streamsize>(flen));
    if (!f) return false;
    t.valid = (valid != 0);
    return true;
}
static bool a3_raw_page_from_exe(const std::vector<std::uint8_t>& raw, std::uint32_t rva,
                                 std::uint8_t* dst) {
    if (raw.size() < sizeof(IMAGE_DOS_HEADER)) return false;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(raw.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(raw.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
    const auto* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        const std::uint32_t va = sec[i].VirtualAddress;
        const std::uint32_t vsz = sec[i].Misc.VirtualSize;
        if (rva < va || rva + 0x1000U > va + ((vsz + 0xFFFU) & ~0xFFFU)) continue;
        std::memset(dst, 0, 0x1000U);
        const std::uint32_t off_in_sec = rva - va;
        const std::uint32_t raw_avail =
            (sec[i].SizeOfRawData > off_in_sec) ? (sec[i].SizeOfRawData - off_in_sec) : 0U;
        const std::uint32_t off = sec[i].PointerToRawData + off_in_sec;
        if (off < raw.size() && raw_avail != 0) {
            const std::size_t n = std::min<std::size_t>(
                {0x1000U, raw_avail, raw.size() - off});
            std::memcpy(dst, raw.data() + off, n);
        }
        return true;
    }
    return false;
}
static std::uint64_t a3_fnv(const std::vector<std::uint8_t>& v) {
    std::uint64_t h = 1469598103934665603ULL;
    for (std::uint8_t x : v) { h ^= x; h *= 1099511628211ULL; }
    return h;
}
static std::size_t a3_ndiff(const std::uint8_t* a, const std::uint8_t* b, std::size_t n) {
    std::size_t c = 0;
    for (std::size_t i = 0; i < n; ++i) if (a[i] != b[i]) ++c;
    return c;
}
static int run_a3_job(const std::string& tag, const std::string& var,
                      const std::string& dir_s, const std::string& tpl_s,
                      const fs::path& raw_dir) {
    const fs::path dir(dir_s);
    std::error_code ec;
    fs::create_directories(dir, ec);
    std::uint32_t rva = 0, seed = 0, off = 0, len = 0;
    if (tag == "3b") { rva = seed = 0x693b000U; off = 0; len = 0x1000U; }
    else if (tag == "3c") { rva = seed = 0x693c000U; off = 0; len = 0xbc0U; }
    else return 2;
    P5ForceOpts opts;
    if (var == "alt") opts.a0_override = 0x1000;
    else if (var == "def") opts.force_default_loop = true;
    else if (var != "ctrl") return 2;
    P5Template tpl;
    if (!a3_read_tpl(fs::path(tpl_s), tpl) || !tpl.valid) return 3;
    const auto raw_exe = read_file(raw_dir / "RobloxPlayerBeta.exe");
    const auto raw_dll = read_file(raw_dir / "RobloxPlayerBeta.dll");
    RawPe dll_pe;
    if (raw_exe.empty() || raw_dll.empty() || !load_raw_pe(raw_dll, kDllBase, dll_pe)) return 4;
    std::uint8_t rawp[0x1000];
    if (!a3_raw_page_from_exe(raw_exe, rva, rawp)) return 5;
    {
        // own scratch input copy in own dir
        std::ofstream rf(dir / "raw_page.bin", std::ios::binary);
        rf.write(reinterpret_cast<const char*>(rawp + off), static_cast<std::streamsize>(len));
        std::ofstream ff(dir / "raw_page_full.bin", std::ios::binary);
        ff.write(reinterpret_cast<const char*>(rawp), 0x1000);
    }
    const auto t0 = std::chrono::steady_clock::now();
    P5ForceResult r;
    const bool ok = p5_force_page(dll_pe.image, tpl, rva, seed, rawp + off, len, r, opts);
    P5ForceResult rf;
    bool okf = false;
    if (tag == "3c") okf = p5_force_page(dll_pe.image, tpl, rva, seed, rawp, 0x1000U, rf, opts);
    const double sec = std::chrono::duration<double>(
        std::chrono::steady_clock::now() - t0).count();
    if (ok && r.out.size() == 0x1000U) {
        std::ofstream of(dir / "out.bin", std::ios::binary);
        of.write(reinterpret_cast<const char*>(r.out.data()), 0x1000);
    }
    if (tag == "3c" && okf && rf.out.size() == 0x1000U) {
        std::ofstream of(dir / "out_full.bin", std::ios::binary);
        of.write(reinterpret_cast<const char*>(rf.out.data()), 0x1000);
    }
    std::ofstream mf(dir / "metrics.txt");
    mf << "tag " << tag << "\nvar " << var << "\n";
    mf << "ok " << (ok ? 1 : 0) << "\nemu_ok " << (r.emu_ok ? 1 : 0) << "\n";
    mf << "hit_7c442c " << (r.hit_7c442c ? 1 : 0) << "\n";
    mf << "def_iters " << r.def_iters << "\nhit_def " << (r.hit_def_7c43fe ? 1 : 0) << "\n";
    mf << "alt_iters " << r.alt_iters << "\npath_a " << r.path_a << "\npath_b " << r.path_b << "\n";
    mf << "first_wr_valid " << (r.first_wr_valid ? 1 : 0) << "\n";
    mf << "first_wr_rip " << r.first_wr_rip << "\n";
    mf << "okf " << (okf ? 1 : 0) << "\n";
    mf << std::hex;
    mf << "hash_fwd 0x" << a3_fnv(r.out) << "\n";
    mf << std::dec;
    mf << "out_head " << p4_hex(r.out.data(), 32) << "\n";
    if (tag == "3c") {
        std::uint8_t full_clamped[0x1000] = {};
        if (okf && rf.out.size() == 0x1000U) {
            std::memcpy(full_clamped, rf.out.data(), 0x1000U);
            std::memcpy(full_clamped + 0xbc0U, rawp + 0xbc0U, 0x1000U - 0xbc0U);
        }
        const bool tail_eq = (std::memcmp(full_clamped + 0xbc0U, rawp + 0xbc0U,
                                          0x1000U - 0xbc0U) == 0);
        mf << "body_diff " << a3_ndiff(r.out.data(), rawp, 0xbc0U) << "\n";
        mf << "clamped_diff " << a3_ndiff(full_clamped, rawp, 0x1000U) << "\n";
        mf << "full_diff " << a3_ndiff(rf.out.data(), rawp, 0x1000U) << "\n";
        mf << "tail_eq " << (tail_eq ? 1 : 0) << "\n";
        mf << "clamp8_out " << p4_hex(rf.out.data() + 0xbc0U, 8)
           << "\nclamp8_bodyrun_out " << p4_hex(r.out.data() + 0xbc0U, 8)
           << "\nclamp8_raw " << p4_hex(rawp + 0xbc0U, 8) << "\n";
    } else {
        mf << "slice_diff " << a3_ndiff(r.out.data(), rawp + off, len) << "\n";
    }
    mf << "child_wall_s " << std::fixed << std::setprecision(4) << sec << "\n";
    return (ok && (tag != "3c" || okf)) ? 0 : 1;
}

// ---- P5 test mode: force a list of pages through p5_force_page and diff vs ref ----
static int run_p5test(const std::string& tpl_prefix, const fs::path& raw_dir,
                      const fs::path& ref_path) {
    const auto raw_exe = read_file(raw_dir / "RobloxPlayerBeta.exe");
    const auto raw_dll = read_file(raw_dir / "RobloxPlayerBeta.dll");
    RawPe dll_pe;
    if (raw_exe.empty() || raw_dll.empty() || !load_raw_pe(raw_dll, kDllBase, dll_pe)) {
        std::cout << "[P5TEST] failed to load raw exe/dll\n";
        return 4;
    }
    RefPageImage ref;
    const bool have_ref = ref.load(ref_path);
    std::cout << "[P5TEST] have_ref=" << (have_ref ? 1 : 0) << "\n";
    P5Template tpls[8];
    bool tpl_ok[8] = {};
    for (int i = 0; i < 8; ++i) {
        tpl_ok[i] = a3_read_tpl(fs::path(tpl_prefix + ".tpl" + std::to_string(i) + ".bin"),
                                tpls[i]) && tpls[i].valid;
        std::cout << "[P5TEST] tpl" << i << " ok=" << (tpl_ok[i] ? 1 : 0) << "\n";
    }
    std::vector<std::uint8_t> pre3000;
    {
        std::ifstream pf(tpl_prefix + ".pre3000.bin", std::ios::binary);
        if (pf) {
            pre3000.assign(std::istreambuf_iterator<char>(pf), std::istreambuf_iterator<char>());
        }
    }
    struct P5TestJob { std::uint32_t rva; int tpl; };
    const P5TestJob jobs[] = {
        {0x3000U, 0}, {0x4000U, 0}, {0x144000U, 1}, {0x145000U, 1},
        {0x146000U, 2}, {0x147000U, 2}, {0x73c000U, 3}, {0x73d000U, 3},
        {0x73e000U, 4}, {0x73f000U, 4}, {0x656e000U, 5}, {0x656f000U, 5},
        {0x6570000U, 6}, {0x6571000U, 6}, {0x6937000U, 7}, {0x6938000U, 7},
        {0x6939000U, 7}, {0x693b000U, 7}, {0x693c000U, 7},
    };
    // raw exe section table for vsz clamping
    const auto* rdos = reinterpret_cast<const IMAGE_DOS_HEADER*>(raw_exe.data());
    const auto* rnt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(raw_exe.data() + rdos->e_lfanew);
    const auto* rsec = IMAGE_FIRST_SECTION(rnt);
    for (const auto& j : jobs) {
        if (!tpl_ok[j.tpl]) {
            std::cout << "[P5TEST] 0x" << std::hex << j.rva << " tpl_missing\n";
            continue;
        }
        std::uint8_t rawp[0x1000];
        if (!a3_raw_page_from_exe(raw_exe, j.rva, rawp)) {
            std::cout << "[P5TEST] 0x" << std::hex << j.rva << " raw_missing\n";
            continue;
        }
        std::size_t in_len = 0x1000U;
        for (WORD si = 0; si < rnt->FileHeader.NumberOfSections; ++si) {
            const std::uint32_t sva = rsec[si].VirtualAddress;
            const std::uint32_t svsz = rsec[si].Misc.VirtualSize;
            if (j.rva >= sva && j.rva < sva + ((svsz + 0xFFFU) & ~0xFFFU)) {
                const std::uint32_t rem = sva + svsz - j.rva;
                if (rem < in_len) in_len = rem;
                break;
            }
        }
        P5ForceResult r;
        const bool ok = p5_force_page(dll_pe.image, tpls[j.tpl], j.rva, j.rva, rawp, in_len, r);
        std::size_t dref_full = 0, dref_in = 0, first = 0x1000;
        if (have_ref && ok && r.out.size() == 0x1000U) {
            std::uint8_t refp[0x1000];
            if (ref.page(j.rva, refp)) {
                for (std::size_t i = 0; i < 0x1000U; ++i) {
                    if (r.out[i] != refp[i]) {
                        ++dref_full;
                        if (first == 0x1000) first = i;
                    }
                    if (i < in_len && r.out[i] != refp[i]) ++dref_in;
                }
            }
        }
        std::cout << "[P5TEST] 0x" << std::hex << j.rva << " tpl=0x" << kP5TplRvas[j.tpl]
                  << " ok=" << (ok ? 1 : 0) << " emu=" << (r.emu_ok ? 1 : 0)
                  << " loop1=" << (r.hit_7c442c ? 1 : 0) << " def=" << r.def_iters
                  << " alt=" << r.alt_iters << " in_len=0x" << in_len
                  << " diff_ref_full=" << std::dec << dref_full << " diff_ref_in=" << dref_in
                  << " first=0x" << std::hex << first << " out_head=" << p4_hex(r.out.data(), 16)
                  << "\n";
        if (j.rva == 0x3000U && pre3000.size() == 0x1000U && ok) {
            std::size_t dp = 0, firstp = 0x1000;
            for (std::size_t i = 0; i < 0x1000U; ++i) {
                if (r.out[i] != pre3000[i]) {
                    ++dp;
                    if (firstp == 0x1000) firstp = i;
                }
            }
            std::cout << "[P5TEST] 0x3000 vs pre3000 diff=" << std::dec << dp
                      << " first=0x" << std::hex << firstp << "\n";
        }
    }
    return 0;
}

} // namespace

int main(int argc, char* argv[]) {
    using ProfClock = std::chrono::steady_clock;
    const auto prof_t0 = ProfClock::now();
    auto prof_ms = [](ProfClock::time_point a, ProfClock::time_point b) -> double {
        return std::chrono::duration<double, std::milli>(b - a).count();
    };
    ProfClock::time_point prof_load_end{}, prof_decrypt_end{}, prof_int3_end{};
    ProfClock::time_point prof_force_start{}, prof_force_end{}, prof_iat_end{};
    ProfClock::time_point prof_page_start{}, prof_page_end{}, prof_sha_start{}, prof_sha_end{};
    ProfClock::time_point prof_class_start{}, prof_class_end{};
    ProfClock::time_point prof_manifest_start{}, prof_manifest_end{};
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    std::cout << std::unitbuf;
    apply_process_limits();
    bool no_int3 = false;
    bool scan_full = false;
    bool serial_mode = false;
    bool job_mode = false;
    bool p5test_mode = false;
    std::string p5test_tpl_s;
    std::string job_tag, job_var, job_dir_s, job_tpl_s;
    fs::path ref_path;
    fs::path out_override;
    if (const char* e = std::getenv("KESTREL_REF")) ref_path = fs::path(e);
    if (const char* e = std::getenv("KESTREL_OUT")) out_override = fs::path(e);
    fs::path raw_dir = fs::path(argv[0]).parent_path() / "raw_cdn";
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--no-int3") no_int3 = true;
        else if (a == "--scan-full") scan_full = true;
        else if (a == "--serial") serial_mode = true;
        else if (a == "--ref" && i + 1 < argc) ref_path = fs::path(argv[++i]);
        else if (a == "--out" && i + 1 < argc) out_override = fs::path(argv[++i]);
        else if (a == "--job" && i + 4 < argc) {
            job_mode = true;
            job_tag = argv[++i];
            job_var = argv[++i];
            job_dir_s = argv[++i];
            job_tpl_s = argv[++i];
        }
        else if (a == "--p5test" && i + 1 < argc) {
            p5test_mode = true;
            p5test_tpl_s = argv[++i];
        }
        else raw_dir = fs::path(a);
    }
    if (job_mode) {
        return run_a3_job(job_tag, job_var, job_dir_s, job_tpl_s, raw_dir);
    }
    if (p5test_mode) {
        return run_p5test(p5test_tpl_s, raw_dir, ref_path);
    }
    if (const char* e = std::getenv("KESTREL_EV_TRACE")) {
        if (e[0] != '\0' && e[0] != '0') g_ev_trace = true;
    }
    if (const char* e = std::getenv("KESTREL_EV_STOP_FN")) g_ev_stop_fn = e;
    std::cout << "[A3] mode=" << (serial_mode ? "serial" : "parallel")
              << " scan_full=" << (scan_full ? 1 : 0) << "\n";
    auto raw_exe = read_file(raw_dir / "RobloxPlayerBeta.exe");
    auto raw_dll = read_file(raw_dir / "RobloxPlayerBeta.dll");
    if (raw_exe.empty() || raw_dll.empty()) {
        std::cerr << "[!] Missing raw RobloxPlayerBeta.exe / RobloxPlayerBeta.dll in " << raw_dir.string() << "\n";
        return 1;
    }

    RawPe exe_pe, dll_pe;
    if (!load_raw_pe(raw_exe, kExeBase, exe_pe) || !load_raw_pe(raw_dll, kDllBase, dll_pe)) {
        std::cerr << "[!] Failed to parse/relocate raw PEs.\n";
        return 1;
    }
    prof_load_end = ProfClock::now();

    EmuState st{};
    st.raw_dir = raw_dir.string();
    st.exe_file_size = raw_exe.size();
    st.dll_file_size = raw_dll.size();
    st.exe_image_size = exe_pe.size_of_image;
    st.dll_image_size = dll_pe.size_of_image;
    st.exe_bytes = &raw_exe;
    st.dll_bytes = &raw_dll;
    st.dll_mapped = &dll_pe.image;
    st.dll_int3_seh_dst = find_aob_rva(dll_pe.image, {0xC7, 0x45, 0x04, -1, -1, -1, -1, 0x44, 0x8B, 0x5D, 0x04, 0xC6, 0x45, 0x03, 0x00, 0xEB});
    st.dll_ss_int3_dst = find_aob_rva(dll_pe.image, {0xC7, 0x45, 0x04, -1, -1, -1, -1, 0x44, 0x8B, 0x55, 0x04, 0x45, 0x85, 0xD2, 0x78, 0x03});
    {
        const std::uint32_t hit = find_aob_rva(dll_pe.image, {0x8B, 0x54, 0x24, 0x04, 0xF6, 0xC2, 0x01, 0x0F, 0x85, -1, -1, -1, -1, 0xF1});
        if (hit != 0) st.dll_int1_src = hit + 13;
    }
    st.dll_int1_dst = find_aob_rva(dll_pe.image, {0xC7, 0x45, 0xF8, -1, -1, -1, -1, 0x44, 0x8B, 0x55, 0xF8, 0xE9});
    st.dll_b85_r10_rva = find_aob_rva(dll_pe.image, {0x45, 0x84, 0xD2, 0x74, -1, 0x9C, 0x48, 0x81, 0x24, 0x24, 0xFF, 0xFE, 0xFF, 0xFF, 0x9D});
    st.dll_b85_r11_rva = find_aob_rva(dll_pe.image, {0x45, 0x84, 0xDB, 0x66, 0x0F, 0x6F, 0x85});
    if (st.dll_b85_r11_rva == 0) {
        st.dll_b85_r11_rva = find_aob_rva(dll_pe.image, {
            0x45, 0x84, 0xDB, 0x74, -1, 0xC7, 0x85, -1, -1, -1, -1, -1, -1, -1, -1,
            0x8B, 0x8D, -1, -1, -1, -1, 0x66, 0x41, 0xB8});
    }
    std::cout << "[*] Hyperion AOBs: int3_dst=0x" << std::hex << st.dll_int3_seh_dst
              << " ss_dst=0x" << st.dll_ss_int3_dst
              << " int1=0x" << st.dll_int1_src << "->0x" << st.dll_int1_dst
              << " b85=(0x" << st.dll_b85_r10_rva << ",0x" << st.dll_b85_r11_rva << ")" << std::dec << "\n";
    if (uc_open(UC_ARCH_X86, UC_MODE_64, &st.uc) != UC_ERR_OK) return 1;
    uc_engine* uc = st.uc;

    uc_mem_map(uc, kExeBase, exe_pe.size_of_image, UC_PROT_ALL);
    uc_mem_write(uc, kExeBase, exe_pe.image.data(), exe_pe.size_of_image);
    uc_mem_map(uc, kDllBase, dll_pe.size_of_image, UC_PROT_ALL);
    uc_mem_write(uc, kDllBase, dll_pe.image.data(), dll_pe.size_of_image);
    uc_mem_map(uc, kStubBase, 0x200000, UC_PROT_ALL);
    uc_mem_map(uc, kStackBase, 0x100000, UC_PROT_ALL);
    uc_mem_map(uc, kHeapBase, 0x10000000, UC_PROT_ALL);
    uc_mem_map(uc, kTebBase, 0x30000, UC_PROT_ALL);
    uc_mem_map(uc, kKuserShared, 0x1000, UC_PROT_ALL);
    if (std::getenv("KESTREL_EP_SEQ") != nullptr) {
        uc_hook h_kread = 0;
        uc_hook_add(uc, &h_kread, UC_HOOK_MEM_READ,
                    reinterpret_cast<void*>(+[](uc_engine* u, uc_mem_type, std::uint64_t addr, int size, std::int64_t value, void*) {
                        (void)value;
                        std::uint64_t rip = 0;
                        uc_reg_read(u, UC_X86_REG_RIP, &rip);
                        std::uint64_t v = 0;
                        uc_mem_read(u, addr, &v, static_cast<std::size_t>(size <= 8 ? size : 8));
                        std::cout << "[KREAD] off=0x" << std::hex << (addr - kKuserShared) << " size=" << std::dec << size
                                  << " val=0x" << std::hex << v << " rip=0x" << rip;
                        if (rip >= kDllBase && rip < kDllBase + 0x2000000ULL) std::cout << " (dll+0x" << (rip - kDllBase) << ")";
                        else if (rip >= kExeBase && rip < kExeBase + 0x2000000ULL) std::cout << " (exe+0x" << (rip - kExeBase) << ")";
                        else if (rip >= kNtdllBase && rip < kNtdllBase + 0x2000000ULL) std::cout << " (ntdll+0x" << (rip - kNtdllBase) << ")";
                        std::cout << std::dec << "\n";
                    }),
                    nullptr, kKuserShared, kKuserShared + 0xFFFULL);
    }
    if (const char* poke = std::getenv("KESTREL_KUSER_POKE")) {
        // Experimental: KESTREL_KUSER_POKE="off:size:val,..." applied to zero page.
        std::string spec(poke);
        std::size_t p = 0;
        while (p < spec.size()) {
            std::size_t q = spec.find(',', p);
            if (q == std::string::npos) q = spec.size();
            std::string item = spec.substr(p, q - p);
            std::size_t a = item.find(':'), b = item.find(':', a == std::string::npos ? 0 : a + 1);
            if (a != std::string::npos && b != std::string::npos) {
                const std::uint64_t off = std::strtoull(item.substr(0, a).c_str(), nullptr, 0);
                const std::uint64_t sz = std::strtoull(item.substr(a + 1, b - a - 1).c_str(), nullptr, 0);
                const std::uint64_t val = std::strtoull(item.substr(b + 1).c_str(), nullptr, 0);
                if (off < 0x1000 && sz <= 8 && off + sz <= 0x1000)
                    uc_mem_write(uc, kKuserShared + off, &val, static_cast<std::size_t>(sz));
            }
            p = q + 1;
        }
    } else if (std::getenv("KESTREL_KUSER_HOST") != nullptr) {
        // Experimental: mirror the host process's KUSER_SHARED_DATA page.
        std::uint8_t kbuf[0x1000];
        std::memcpy(kbuf, reinterpret_cast<const void*>(0x7FFE0000ULL), sizeof(kbuf));
        uc_mem_write(uc, kKuserShared, kbuf, sizeof(kbuf));
    }
    // Default: leave the mapped KUSER_SHARED_DATA page zeroed. The previous fixed-value
    // fill crashed DllMain on the c1f9d027352b4852 build (fields 0x04 and 0x320 both nonzero);
    // the zero page works. KESTREL_KUSER_POKE / KESTREL_KUSER_HOST remain diagnostic only.
    if (std::getenv("KESTREL_KUED_GPATCH") != nullptr) {
        // Scratch lock-record table (0x138 stride). Handler's decoded r8 pointer is
        // patched to this base; decryption output does not depend on r8.
        uc_mem_map(uc, 0x3000000000ULL, 0x10000, UC_PROT_ALL);
    }

    std::uint64_t val = kStackBase + 0x100000;
    uc_mem_write(uc, kTebBase + 0x08, &val, 8);
    val = kStackBase;
    uc_mem_write(uc, kTebBase + 0x10, &val, 8);
    val = kTebBase;
    uc_mem_write(uc, kTebBase + 0x30, &val, 8);
    val = 0x1234;
    uc_mem_write(uc, kTebBase + 0x40, &val, 8);
    val = 0x5678;
    uc_mem_write(uc, kTebBase + 0x48, &val, 8);
    // TEB+0x58 ThreadLocalStoragePointer -> array of per-module TLS blocks
    std::uint64_t tls_arr = kTebBase + 0x1000;
    std::uint64_t tls_blk = kTebBase + 0x2000;
    uc_mem_write(uc, kTebBase + 0x58, &tls_arr, 8);
    uc_mem_write(uc, tls_arr, &tls_blk, 8);
    uc_mem_write(uc, tls_arr + 8, &tls_blk, 8);
    val = kPebBase;
    uc_mem_write(uc, kTebBase + 0x60, &val, 8);
    val = kExeBase;
    uc_mem_write(uc, kPebBase + 0x10, &val, 8);
    val = kLdrBase;
    uc_mem_write(uc, kPebBase + 0x18, &val, 8);
    val = kHeapBase;
    uc_mem_write(uc, kPebBase + 0x30, &val, 8);
    {
        std::uint32_t heap_flags = 2; // HEAP_GROWABLE
        uc_mem_write(uc, kHeapBase + 0x70, &heap_flags, 4);
    }
    {
        const std::uint64_t pp = emu_alloc(st, 0x1000, true);
        std::uint32_t max_len = 0x1000, cur_len = 0x400, flags = 1;
        uc_mem_write(uc, pp + 0x00, &max_len, 4);
        uc_mem_write(uc, pp + 0x04, &cur_len, 4);
        uc_mem_write(uc, pp + 0x08, &flags, 4);
        const wchar_t img[] = L"C:\\Roblox\\RobloxPlayerBeta.exe";
        const std::uint64_t img_buf = pp + 0x500;
        uc_mem_write(uc, img_buf, img, sizeof(img));
        std::uint16_t ilen = sizeof(img) - 2, imax = sizeof(img);
        uc_mem_write(uc, pp + 0x60, &ilen, 2); uc_mem_write(uc, pp + 0x62, &imax, 2); uc_mem_write(uc, pp + 0x68, &img_buf, 8);
        uc_mem_write(uc, pp + 0x70, &ilen, 2); uc_mem_write(uc, pp + 0x72, &imax, 2); uc_mem_write(uc, pp + 0x78, &img_buf, 8);
        const std::uint64_t env_buf = pp + 0x700;
        uc_mem_write(uc, pp + 0x80, &env_buf, 8);
        uc_mem_write(uc, kPebBase + 0x20, &pp, 8);
    }
    uc_mem_map(uc, kRetStop - 0x10000ULL, 0x20000, UC_PROT_ALL);
    {
        const std::uint8_t ret_op = 0xC3;
        uc_mem_write(uc, kRetStop, &ret_op, 1);
    }
    build_fake_sys_dll(uc, st, kNtdllBase, "ntdll.dll");
    // Populate PEB_LDR_DATA + initial 6 LDR_DATA_TABLE_ENTRYs
    {
        struct ModDesc { std::uint64_t base; std::uint32_t sz; const wchar_t* full; const wchar_t* name; };
        const ModDesc mods[] = {
            {kExeBase, exe_pe.size_of_image, L"C:\\Roblox\\RobloxPlayerBeta.exe", L"RobloxPlayerBeta.exe"},
            {kNtdllBase, static_cast<std::uint32_t>(st.ntdll_image_size), L"C:\\Windows\\System32\\ntdll.dll", L"ntdll.dll"},
            {kK32Base, 0x40000, L"C:\\Windows\\System32\\kernel32.dll", L"kernel32.dll"},
            {kKbaseBase, 0x40000, L"C:\\Windows\\System32\\kernelbase.dll", L"kernelbase.dll"},
            {kUser32Base, 0x40000, L"C:\\Windows\\System32\\user32.dll", L"user32.dll"},
            {kDllBase, dll_pe.size_of_image, L"C:\\Roblox\\RobloxPlayerBeta.dll", L"RobloxPlayerBeta.dll"},
        };
        for (const auto& m : mods) {
            link_ldr_module(uc, st, m.base, m.sz, m.full, m.name);
        }
    }
    // Setup Windows x64 GDT so Heaven's Gate (jmp far 0x23:addr <-> 0x33:addr) works natively
    {
        const std::uint64_t gdt_base = kTebBase + 0x4000ULL;
        std::uint64_t gdt[8]{};
        gdt[4] = 0x00CFFA000000FFFFULL; // 0x23: 32-bit ring3 code
        gdt[5] = 0x00CFF2000000FFFFULL; // 0x2B: ring3 data
        gdt[6] = 0x00AFFA000000FFFFULL; // 0x33: 64-bit ring3 code
        uc_mem_write(uc, gdt_base, gdt, sizeof(gdt));
        uc_x86_mmr gdtr{};
        gdtr.base = gdt_base;
        gdtr.limit = sizeof(gdt) - 1;
        uc_reg_write(uc, UC_X86_REG_GDTR, &gdtr);
        std::uint16_t cs = 0x33, ds = 0x2B;
        uc_reg_write(uc, UC_X86_REG_CS, &cs);
        uc_reg_write(uc, UC_X86_REG_SS, &ds);
        uc_reg_write(uc, UC_X86_REG_DS, &ds);
        uc_reg_write(uc, UC_X86_REG_ES, &ds);
    }
    val = kTebBase;
    uc_reg_write(uc, UC_X86_REG_GS_BASE, &val);

    build_fake_ntdll(uc, st);

    // Find RobloxPlayerBeta.dll!run export
    auto* d_dos = reinterpret_cast<IMAGE_DOS_HEADER*>(dll_pe.image.data());
    auto* d_nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(dll_pe.image.data() + d_dos->e_lfanew);
    const auto& exp_dd = d_nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (exp_dd.VirtualAddress != 0) {
        const auto* exp = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(dll_pe.image.data() + exp_dd.VirtualAddress);
        const auto* funcs = reinterpret_cast<const std::uint32_t*>(dll_pe.image.data() + exp->AddressOfFunctions);
        const auto* names = reinterpret_cast<const std::uint32_t*>(dll_pe.image.data() + exp->AddressOfNames);
        const auto* ords = reinterpret_cast<const std::uint16_t*>(dll_pe.image.data() + exp->AddressOfNameOrdinals);
        for (DWORD i = 0; i < exp->NumberOfNames; ++i) {
            const char* nm = reinterpret_cast<const char*>(dll_pe.image.data() + names[i]);
            if (std::strcmp(nm, "run") == 0) {
                st.dll_run_va = kDllBase + funcs[ords[i]];
                break;
            }
        }
    }

    resolve_pe_imports(uc, st, kDllBase, dll_pe.image);
    resolve_pe_imports(uc, st, kExeBase, exe_pe.image);
    {
        // Dynamically neutralize all `sub rsp, imm8/imm32; jmp short` anti-tamper traps before `pushfq; and [rsp], ~0x100; popfq`
        static constexpr std::uint8_t kTfAnchor[10] = {0x9C, 0x48, 0x81, 0x24, 0x24, 0xFF, 0xFE, 0xFF, 0xFF, 0x9D};
        static constexpr std::uint8_t kNops[7] = {0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90};
        std::uint32_t patched_traps = 0;
        const auto& img = dll_pe.image;
        for (std::size_t p = 9; p + sizeof(kTfAnchor) <= img.size(); ++p) {
            if (std::memcmp(img.data() + p, kTfAnchor, sizeof(kTfAnchor)) != 0) continue;
            if (img[p - 6] == 0x48 && img[p - 5] == 0x83 && img[p - 4] == 0xEC && img[p - 2] == 0xEB) {
                uc_mem_write(uc, kDllBase + p - 6, kNops, 4);
                ++patched_traps;
            } else if (img[p - 9] == 0x48 && img[p - 8] == 0x81 && img[p - 7] == 0xEC && img[p - 2] == 0xEB) {
                uc_mem_write(uc, kDllBase + p - 9, kNops, 7);
                ++patched_traps;
            }
        }
        if (patched_traps > 0) {
            std::cout << "[+] Patched " << patched_traps << " dynamic RSP anti-tamper trap(s).\n";
        }
    }

    uc_hook h1 = 0, h2 = 0, h3 = 0, h4 = 0, h5 = 0, h6 = 0, h7 = 0, h8 = 0, h9 = 0, h10 = 0, h11 = 0, h12 = 0;
    auto b85_chk = +[](uc_engine* u, std::uint64_t addr, std::uint32_t, void* ud) {
        const auto* stp = reinterpret_cast<const EmuState*>(ud);
        if (stp->dll_b85_r11_rva != 0 && addr == kDllBase + stp->dll_b85_r11_rva) {
            std::uint64_t r11 = 0;
            uc_reg_read(u, UC_X86_REG_R11, &r11);
            if ((r11 & 0xFFULL) != 0) {
                std::uint64_t zero = 0;
                uc_reg_write(u, UC_X86_REG_R11, &zero);
            }
        } else if (stp->dll_b85_r10_rva != 0 && addr == kDllBase + stp->dll_b85_r10_rva) {
            std::uint64_t r10 = 0;
            uc_reg_read(u, UC_X86_REG_R10, &r10);
            if ((r10 & 0xFFULL) != 0) {
                std::uint64_t zero = 0;
                uc_reg_write(u, UC_X86_REG_R10, &zero);
            }
        }
    };
    if (st.dll_b85_r10_rva != 0) {
        uc_hook_add(uc, &h11, UC_HOOK_CODE, reinterpret_cast<void*>(b85_chk), &st,
                    kDllBase + st.dll_b85_r10_rva, kDllBase + st.dll_b85_r10_rva);
    }
    if (st.dll_b85_r11_rva != 0) {
        uc_hook_add(uc, &h12, UC_HOOK_CODE, reinterpret_cast<void*>(b85_chk), &st,
                    kDllBase + st.dll_b85_r11_rva, kDllBase + st.dll_b85_r11_rva);
    }
    uc_hook_add(uc, &h1, UC_HOOK_CODE, reinterpret_cast<void*>(hook_stub_cb), &st, kStubBase, kStubBase + 0x1FFFFF);
    uc_hook_add(uc, &h10, UC_HOOK_CODE, reinterpret_cast<void*>(hook_stub_cb), &st, kNtdllBase, 0x7FF910000000ULL);
    uc_hook_add(uc, &h5, UC_HOOK_BLOCK, reinterpret_cast<void*>(hook_trace_cb), &st, kDllBase, kDllBase + dll_pe.size_of_image);
    uc_hook h_exeblk = 0, h_tempw = 0;
    if (std::getenv("KESTREL_EP_DBG") != nullptr) {
        uc_hook_add(uc, &h_exeblk, UC_HOOK_BLOCK, reinterpret_cast<void*>(hook_exe_block_cb), &st,
                    kExeBase, kExeBase + exe_pe.size_of_image - 1);
        static int g_tempw_n = 0;
        uc_hook_add(uc, &h_tempw, UC_HOOK_MEM_WRITE,
                    reinterpret_cast<void*>(+[](uc_engine* u, uc_mem_type, std::uint64_t addr, int size, std::int64_t value, void*) {
                        if (++g_tempw_n > 200) return;
                        std::uint64_t rip = 0;
                        uc_reg_read(u, UC_X86_REG_RIP, &rip);
                        std::cout << "[TEMPW] addr=0x" << std::hex << addr << " size=" << std::dec << size
                                  << " val=0x" << std::hex << static_cast<std::uint64_t>(value)
                                  << " rip=0x" << rip << std::dec << "\n";
                    }),
                    nullptr, kExeBase + exe_pe.ep_rva - 4, kExeBase + exe_pe.ep_rva + 0x14);
    }
    uc_hook_add(uc, &h6, UC_HOOK_INTR, reinterpret_cast<void*>(hook_intr_cb), &st, 1, 0);
    uc_hook_add(uc, &h7, UC_HOOK_INSN, reinterpret_cast<void*>(hook_rdtsc_cb), &st, 1, 0, UC_X86_INS_RDTSC);
    uc_hook_add(uc, &h8, UC_HOOK_INSN, reinterpret_cast<void*>(hook_cpuid_cb), &st, 1, 0, UC_X86_INS_CPUID);
    uc_hook_add(uc, &h9, UC_HOOK_INSN, reinterpret_cast<void*>(hook_rdtscp_cb), &st, 1, 0, UC_X86_INS_RDTSCP);
    // KuedHandler anti-emulation RDTSC gate: at dll+0x5d21b6 (`ja 0x5d269b`) the handler may
    // bail to its failure exit depending on the pseudo-random TSC. KESTREL_KUED_NOGATE forces
    // the fallthrough; KESTREL_KUED_GATE_LOG logs the branch operands.
    uc_hook h_gate = 0;
    {
        auto gate_cb = +[](uc_engine* u, std::uint64_t addr, std::uint32_t, void*) {
            (void)addr;
            std::uint64_t r10 = 0, r12 = 0, ef = 0;
            uc_reg_read(u, UC_X86_REG_R10, &r10);
            uc_reg_read(u, UC_X86_REG_R12, &r12);
            uc_reg_read(u, UC_X86_REG_EFLAGS, &ef);
            if (std::getenv("KESTREL_KUED_GATE_LOG") != nullptr) {
                std::uint64_t rip = 0;
                uc_reg_read(u, UC_X86_REG_RIP, &rip);
                std::cout << "[GATE] dll+0x" << std::hex << (rip - kDllBase)
                          << " r10d=0x" << (r10 & 0xffffffffULL) << " r12=0x" << r12
                          << " ef=0x" << ef << std::dec << "\n";
            }
            if (std::getenv("KESTREL_KUED_NOGATE") != nullptr) {
                ef = (ef | 0x40ULL) & ~1ULL;
                uc_reg_write(u, UC_X86_REG_EFLAGS, &ef);
            }
        };
        uc_hook_add(uc, &h_gate, UC_HOOK_CODE, reinterpret_cast<void*>(gate_cb), nullptr,
                    kDllBase + 0x5d21b6ULL, kDllBase + 0x5d21b6ULL);
    }
    // Range-check diagnostics: at dll+0x5de002 the handler compares r9 = table-derived value
    // against rdi = ExceptionRecord->ExceptionAddress (+0x28). KESTREL_KUED_RANGECHK_LOG logs
    // the operands (capped) for diagnosing the data-page failure (je 0x5de262).
    uc_hook h_rangechk = 0;
    {
        static int g_rc_logged = 0;
        auto rc_cb = +[](uc_engine* u, std::uint64_t addr, std::uint32_t, void*) {
            (void)addr;
            if (std::getenv("KESTREL_KUED_RANGECHK_LOG") == nullptr) return;
            if (g_rc_logged >= 400) return;
            ++g_rc_logged;
            std::uint64_t r9 = 0, rdi = 0, r13 = 0, rsi = 0, r15 = 0, rbp = 0, rdx = 0, rcx = 0, rax = 0;
            uc_reg_read(u, UC_X86_REG_R9, &r9);
            uc_reg_read(u, UC_X86_REG_RDI, &rdi);
            uc_reg_read(u, UC_X86_REG_R13, &r13);
            uc_reg_read(u, UC_X86_REG_RSI, &rsi);
            uc_reg_read(u, UC_X86_REG_R15, &r15);
            uc_reg_read(u, UC_X86_REG_RBP, &rbp);
            uc_reg_read(u, UC_X86_REG_RDX, &rdx);
            uc_reg_read(u, UC_X86_REG_RCX, &rcx);
            uc_reg_read(u, UC_X86_REG_RAX, &rax);
            std::uint64_t f280 = 0, f620 = 0, f620_28 = 0, f1a8 = 0, fx280 = 0;
            uc_mem_read(u, rbp + 0x280, &f280, 8);
            uc_mem_read(u, rbp + 0x620, &f620, 8);
            if (f620 != 0) uc_mem_read(u, f620 + 0x28, &f620_28, 8);
            uc_mem_read(u, rbp + 0x1a8, &f1a8, 8);
            (void)fx280;
            std::cout << "[RANGECHK] #" << g_rc_logged << " r9=0x" << std::hex << r9
                      << " rdi=0x" << rdi << " rdi-r9=0x" << (rdi - r9)
                      << " ok=" << ((r9 <= rdi && rdi < r9 + 0x9975000ULL) ? 1 : 0)
                      << " r13=0x" << r13 << " rsi=0x" << rsi << " r15=0x" << r15
                      << " rdx=0x" << rdx << " rcx=0x" << rcx << " rax=0x" << rax
                      << " f280=0x" << f280 << " f1a8=0x" << f1a8
                      << " exrec=0x" << f620 << " exrec28=0x" << f620_28
                      << " bp6b0=0x" << [&]() {
                             std::uint64_t v = 0;
                             uc_mem_read(u, rbp + 0x6b0, &v, 8);
                             return v;
                         }()
                      << std::dec << "\n";
        };
        uc_hook_add(uc, &h_rangechk, UC_HOOK_CODE, reinterpret_cast<void*>(rc_cb), nullptr,
                    kDllBase + 0x5de002ULL, kDllBase + 0x5de002ULL);
    }
    uc_hook_add(uc, &h2, UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED | UC_HOOK_MEM_FETCH_UNMAPPED,
                reinterpret_cast<void*>(hook_unmapped_cb), &st, 1, 0);
    uc_hook_add(uc, &h3, UC_HOOK_MEM_WRITE, reinterpret_cast<void*>(hook_kued_write_cb), &st, st.ntdll_kued_va, st.ntdll_kued_va + 15);
    std::cout << "[*] ntdll_kued_va=0x" << std::hex << st.ntdll_kued_va << " ntdll_sz=0x" << st.ntdll_image_size << std::dec << "\n";
    uc_hook_add(uc, &h4, UC_HOOK_INSN, reinterpret_cast<void*>(hook_syscall_cb), &st, 1, 0, UC_X86_INS_SYSCALL);
    uc_hook h_watch_dll = 0;
    static int g_watch_writes = 0;
    if (std::getenv("KESTREL_WATCH_DLL") != nullptr) {
        uc_hook_add(uc, &h_watch_dll, UC_HOOK_MEM_WRITE,
                    reinterpret_cast<void*>(+[](uc_engine* u, uc_mem_type, std::uint64_t addr, int size, std::int64_t value, void* ud) {
                        auto* cnt = reinterpret_cast<int*>(ud);
                        if (++(*cnt) <= 1000) {
                            std::uint64_t rip = 0;
                            uc_reg_read(u, UC_X86_REG_RIP, &rip);
                            std::cout << "[WATCH-W] dll+0x" << std::hex << (addr - kDllBase) << " size=0x" << size
                                      << " val=0x" << std::hex << (std::uint64_t)value << " rip=0x" << rip
                                      << " off=0x" << (rip >= kDllBase && rip < kDllBase + 0x2000000ULL ? rip - kDllBase : rip) << std::dec << "\n";
                        }
                    }),
                    &g_watch_writes, kDllBase + 0x3b6c0ULL, kDllBase + 0x3b700ULL);
    }

    // Debug: env-gated frame dump (KESTREL_FRAME_DUMP=1) around the DllMain scatter-source call
    // at dll+0xdc3ccb (`call qword ptr [rbp+0x880]`) into the obfuscated function at dll+0xfd94b0.
    uc_hook h_fd[34] = {};
    if (std::getenv("KESTREL_FRAME_DUMP") != nullptr) {
        struct FdState {
            bool in_call = false;
            int blk_total = 0;
            int blk_first_n = 0;
            std::uint64_t blk_first[48]{};
            std::uint64_t blk_ring[64]{};
            int blk_ring_pos = 0;
        };
        static FdState g_fd_state;
        auto fd_dump = +[](uc_engine* u, std::uint64_t addr, std::uint32_t, void*) {
            static const int ridx[16] = {UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RBX,
                                         UC_X86_REG_RSP, UC_X86_REG_RBP, UC_X86_REG_RSI, UC_X86_REG_RDI,
                                         UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R10, UC_X86_REG_R11,
                                         UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15};
            static const char* rnm[16] = {"rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
                                          "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"};
            std::uint64_t rv[16]{};
            for (int i = 0; i < 16; ++i) uc_reg_read(u, ridx[i], &rv[i]);
            const std::uint64_t rva = addr - kDllBase;
            const std::uint64_t rbp = rv[5], r12 = rv[12];
            std::uint64_t gsbase = 0;
            uc_reg_read(u, UC_X86_REG_GS_BASE, &gsbase);
            std::cout << "[FD] at dll+0x" << std::hex << rva << " regs:";
            for (int i = 0; i < 16; ++i) std::cout << " " << rnm[i] << "=0x" << rv[i];
            std::cout << " gs=0x" << gsbase;
            std::cout << std::dec << "\n";
            if (std::getenv("KESTREL_XMM_DUMP") != nullptr &&
                (rva == 0xdc38dfULL || rva == 0xdc3cd1ULL || rva == 0xdc3f7eULL ||
                 rva == 0x39daa6ULL || rva == 0x39dd99ULL)) {
                std::uint64_t xv[2]{};
                std::cout << "[FD]   xmm:";
                for (int i = 0; i < 16; ++i) {
                    uc_reg_read(u, UC_X86_REG_XMM0 + i, xv);
                    std::cout << " x" << std::dec << i << "=0x" << std::hex << xv[1] << ":"
                              << xv[0];
                }
                std::cout << std::dec << "\n";
            }
            std::uint64_t q880 = 0;
            if (uc_mem_read(u, rbp + 0x880, &q880, 8) == UC_ERR_OK) {
                std::cout << "[FD]   [rbp+0x880]=0x" << std::hex << q880
                          << " (rva=0x" << (q880 - kDllBase) << ")" << std::dec << "\n";
            }
            static const std::uint32_t slots[] = {
                0x68, 0x90, 0x190, 0x220, 0x230, 0x298, 0x2b0, 0x2e0, 0x320, 0x3c8, 0x6b8, 0x7b8, 0x7d0,
                0x800, 0x830, 0x848, 0x850, 0x880, 0x8b0, 0x8c0, 0x908, 0xa80, 0xb90, 0xc00, 0xc10,
                0xc20, 0xca0, 0xd10, 0xd30, 0xd50, 0x1000, 0x1060, 0x1090, 0x10c0, 0x10e8, 0x1100,
                0x12b0, 0x1450, 0x1468, 0x14d8, 0x15f0, 0x16f0, 0x1730, 0x1fd0, 0x2050, 0x2068,
                0x2198, 0x22c0, 0x570, 0x580, 0x590, 0x5c8, 0x608, 0x618, 0x638, 0x688, 0x6a0,
                0x6b8, 0x760, 0x770, 0x788};
            std::cout << "[FD]   frame:";
            for (std::uint32_t off : slots) {
                std::uint64_t v = 0;
                if (uc_mem_read(u, rbp + off, &v, 8) == UC_ERR_OK) {
                    std::cout << " [" << std::hex << off << "]=0x" << v;
                }
            }
            std::cout << std::dec << "\n";
            if (std::getenv("KESTREL_FRAME_FULL") != nullptr &&
                (rva == 0xdc38dfULL || rva == 0xdc3cd1ULL || rva == 0xdc3f7eULL ||
                 rva == 0x39daa6ULL || rva == 0x39dd03ULL || rva == 0x39dd7cULL ||
                 rva == 0x39ddd4ULL)) {
                std::cout << "[FD]   fullframe rva=0x" << std::hex << rva << " (nonzero qwords):";
                for (std::uint64_t off = 0; off < 0x2400ULL; off += 8) {
                    std::uint64_t v = 0;
                    if (uc_mem_read(u, rbp + off, &v, 8) != UC_ERR_OK) break;
                    if (v != 0) std::cout << " [" << off << "]=0x" << v;
                }
                std::cout << std::dec << "\n";
            }
            std::uint8_t buf[64]{};
            if (uc_mem_read(u, r12, buf, sizeof(buf)) == UC_ERR_OK) {
                std::cout << "[FD]   [r12]:";
                for (int i = 0; i < 64; i += 8) {
                    std::uint64_t q = 0;
                    std::memcpy(&q, buf + i, 8);
                    std::cout << " +" << std::hex << i << "=0x" << q;
                }
                std::cout << std::dec << "\n";
            }
            if (rva == 0xdc3ccbULL) {
                g_fd_state.in_call = true;
                g_fd_state.blk_total = 0;
                g_fd_state.blk_first_n = 0;
                g_fd_state.blk_ring_pos = 0;
            }
            if (rva == 0xdc3cd1ULL && g_fd_state.in_call) {
                g_fd_state.in_call = false;
                std::cout << "[FD]   callee blocks total=" << g_fd_state.blk_total << " first:";
                for (int i = 0; i < g_fd_state.blk_first_n && i < 48; ++i) {
                    std::cout << " 0x" << std::hex << (g_fd_state.blk_first[i] - kDllBase);
                }
                std::cout << " last:";
                const int n = std::min(g_fd_state.blk_total, 64);
                for (int i = 0; i < n; ++i) {
                    const int idx = (g_fd_state.blk_ring_pos - n + i) & 63;
                    std::cout << " 0x" << std::hex << (g_fd_state.blk_ring[idx] - kDllBase);
                }
                std::cout << std::dec << "\n";
            }
        };
        auto fd_block = +[](uc_engine*, std::uint64_t addr, std::uint32_t, void*) {
            if (!g_fd_state.in_call) return;
            ++g_fd_state.blk_total;
            if (g_fd_state.blk_first_n < 48) g_fd_state.blk_first[g_fd_state.blk_first_n++] = addr;
            g_fd_state.blk_ring[g_fd_state.blk_ring_pos++ & 63] = addr;
        };
        const std::uint64_t fd_pts[] = {0xdc38d9ULL, 0xdc38dfULL, 0xdc3c36ULL, 0xdc3cc6ULL,
                                        0xdc3ccbULL, 0xdc3cd1ULL, 0xdc3cd4ULL, 0xdc3f7eULL,
                                        0xdc43eaULL, 0xdc4473ULL, 0xdc4508ULL, 0xfd94b0ULL,
                                        0x39daa6ULL, 0x39dd03ULL, 0x39dd7cULL, 0x39ddb7ULL,
                                        0x39ddbfULL, 0x39ddd0ULL, 0x39ddd4ULL, 0x39dde7ULL,
                                        0x39ddeaULL,
                                        0x395beeULL, 0x3963a0ULL, 0x633a7bULL, 0x633b47ULL,
                                        0xfa6fd3ULL, 0x11586eaULL, 0x1158cb6ULL, 0x1157cd5ULL,
                                        0xfa72daULL, 0x6aaa16ULL, 0x6ab006ULL};
        for (int i = 0; i < 32; ++i) {
            uc_hook_add(uc, &h_fd[i], UC_HOOK_CODE, reinterpret_cast<void*>(fd_dump), &st,
                        kDllBase + fd_pts[i], kDllBase + fd_pts[i]);
        }
        uc_hook_add(uc, &h_fd[32], UC_HOOK_BLOCK, reinterpret_cast<void*>(fd_block), &st,
                    kDllBase + 0xfd0000ULL, kDllBase + 0x1000000ULL);
    }

    if (const char* ts = std::getenv("KESTREL_TSC_START")) {
        st.tsc = std::strtoull(ts, nullptr, 0);
        std::cout << "[*] TSC start override=0x" << std::hex << st.tsc << std::dec << "\n";
    }
    uc_hook h_swatch = 0;
    if (std::getenv("KESTREL_EP_SEQ") != nullptr) {
        uc_hook_add(uc, &h_swatch, UC_HOOK_MEM_WRITE,
                    reinterpret_cast<void*>(+[](uc_engine* u, uc_mem_type, std::uint64_t addr, int size, std::int64_t value, void*) {
                        static int cnt = 0;
                        if (cnt++ > 4000) return;
                        std::uint64_t rip = 0, rsp = 0, rbp = 0;
                        uc_reg_read(u, UC_X86_REG_RIP, &rip);
                        uc_reg_read(u, UC_X86_REG_RSP, &rsp);
                        uc_reg_read(u, UC_X86_REG_RBP, &rbp);
                        std::cout << "[SWATCH] addr=0x" << std::hex << addr << " size=" << std::dec << size
                                  << " val=0x" << std::hex << static_cast<std::uint64_t>(value)
                                  << " rip=0x" << rip << " rsp=0x" << rsp << " rbp=0x" << rbp << std::dec << "\n";
                    }),
                    nullptr, 0x100007ead8ULL, 0x100007eadfULL);
    }
    std::cout << "[*] Running Hyperion TLS callbacks (" << dll_pe.tls_callbacks_rva.size() << ")...\n";
    for (std::uint32_t rva : dll_pe.tls_callbacks_rva) {
        call_emu(uc, st, kDllBase + rva, kDllBase, DLL_PROCESS_ATTACH, 0);
    }

    std::cout << "[*] Running Hyperion DllMain (EP=0x" << std::hex << dll_pe.ep_rva << std::dec << ")...\n";
    uc_hook h_wslot = 0;
    if (std::getenv("KESTREL_WATCH_SLOTS") != nullptr) {
        uc_hook_add(uc, &h_wslot, UC_HOOK_MEM_WRITE,
                    reinterpret_cast<void*>(+[](uc_engine* u, uc_mem_type, std::uint64_t addr, int size, std::int64_t value, void*) {
                        static int cnt = 0;
                        if (cnt > 2000) return;
                        std::uint64_t rbp = 0, rip = 0;
                        uc_reg_read(u, UC_X86_REG_RBP, &rbp);
                        uc_reg_read(u, UC_X86_REG_RIP, &rip);
                        const std::uint64_t off = addr - rbp;
                        if (off == 0x220ULL || off == 0x298ULL || off == 0x908ULL || off == 0xd50ULL || off == 0x15f0ULL ||
                            off == 0xb20ULL || off == 0x22c0ULL || off == 0x7b8ULL || off == 0x8c0ULL ||
                            off == 0xd30ULL || off == 0xca0ULL || off == 0x830ULL) {
                            ++cnt;
                            std::cout << "[WSLOT] off=0x" << std::hex << off << " size=0x" << size << " val=0x"
                                      << (std::uint64_t)value << " rip=0x" << rip
                                      << " rva=0x" << (rip >= kDllBase && rip < kDllBase + 0x2000000ULL ? rip - kDllBase : rip)
                                      << " rbp=0x" << rbp << std::dec << "\n";
                        }
                    }),
                    nullptr, kStackBase, kStackBase + 0x100000ULL);
    }
    uc_hook h_dblk = 0;
    static int g_dblk_n = 0;
    if (std::getenv("KESTREL_DMAIN_TRACE") != nullptr) {
        uc_hook_add(uc, &h_dblk, UC_HOOK_BLOCK,
                    reinterpret_cast<void*>(+[](uc_engine*, std::uint64_t addr, std::uint32_t size, void*) {
                        if (g_dblk_n++ > 40000) return;
                        std::cout << "[DBLK] 0x" << std::hex << (addr - kDllBase) << " " << std::dec << size << "\n";
                    }),
                    nullptr, kDllBase + 0xdc2000ULL, kDllBase + 0xdc3d00ULL);
    }
    uc_hook h_encblk = 0;
    if (std::getenv("KESTREL_ENC_TRACE") != nullptr) {
        uc_hook_add(uc, &h_encblk, UC_HOOK_BLOCK,
                    reinterpret_cast<void*>(+[](uc_engine* u, std::uint64_t addr, std::uint32_t, void*) {
                        if (addr < kDllBase + 0xdc2000ULL || addr >= kDllBase + 0xdc5000ULL) return;
                        static int cnt = 0;
                        if (cnt >= 40000) return;
                        ++cnt;
                        const int regs[] = {UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX,
                                            UC_X86_REG_RDX, UC_X86_REG_RSI, UC_X86_REG_RDI,
                                            UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R10,
                                            UC_X86_REG_R11, UC_X86_REG_R12, UC_X86_REG_R13,
                                            UC_X86_REG_R14, UC_X86_REG_R15, UC_X86_REG_RBP,
                                            UC_X86_REG_RSP};
                        const char* names[] = {"rax", "rbx", "rcx", "rdx", "rsi", "rdi",
                                               "r8", "r9", "r10", "r11", "r12", "r13",
                                               "r14", "r15", "rbp", "rsp"};
                        std::uint64_t rv[16]{};
                        for (int i = 0; i < 16; ++i) uc_reg_read(u, regs[i], &rv[i]);
                        std::cout << "[ENCBLK] rva=0x" << std::hex << (addr - kDllBase);
                        for (int i = 0; i < 16; ++i) std::cout << " " << names[i] << "=0x" << rv[i];
                        std::cout << std::dec << "\n";
                    }),
                    nullptr, 1, 0);
    }
    call_emu(uc, st, kDllBase + dll_pe.ep_rva, kDllBase, DLL_PROCESS_ATTACH, 0, 0);
    if (h_wslot != 0) uc_hook_del(uc, h_wslot);
    if (h_dblk != 0) uc_hook_del(uc, h_dblk);
    if (h_encblk != 0) uc_hook_del(uc, h_encblk);

    std::cout << "[*] Running Hyperion dll!run (0x" << std::hex << st.dll_run_va << std::dec << ")...\n";
    if (st.dll_run_va != 0) {
        call_emu(uc, st, st.dll_run_va, 0, 0, 0, 0);
    }

    auto dump_ep_stub = [&](const char* tag) {
        if (std::getenv("KESTREL_EP_DBG") == nullptr) return;
        std::uint8_t b[32]{};
        const std::uint64_t a = kExeBase + exe_pe.ep_rva - 4;
        if (uc_mem_read(uc, a, b, 32) == UC_ERR_OK) {
            std::cout << "[EPSTUB " << tag << "] @0x" << std::hex << a << ":";
            for (int i = 0; i < 32; ++i) std::cout << " " << std::hex << static_cast<int>(b[i]);
            std::cout << std::dec << "\n";
        }
    };
    dump_ep_stub("after-dllrun");
    if (const char* per = std::getenv("KESTREL_PRE_EP_REF")) {
        // Diagnostic: overlay reference .text pages into the mapped exe before Client EP
        // to test whether the EP then runs far enough to populate the heap .pdata blob.
        RefPageImage pre_ref;
        const fs::path pp = (per[0] != '\0') ? fs::path(per) : ref_path;
        if (pre_ref.load(pp)) {
            std::size_t npages = 0;
            for (const auto& s : pre_ref.secs) {
                if (std::strcmp(s.name, ".text") != 0) continue;
                const std::uint64_t span = (static_cast<std::uint64_t>(s.vsz) + 0xFFFU) & ~0xFFFULL;
                for (std::uint64_t rva = s.va; rva < static_cast<std::uint64_t>(s.va) + span; rva += 0x1000ULL) {
                    std::uint8_t pg[0x1000];
                    if (!pre_ref.page(static_cast<std::uint32_t>(rva), pg)) continue;
                    if (rva + 0x1000ULL <= exe_pe.size_of_image &&
                        uc_mem_write(uc, kExeBase + rva, pg, 0x1000) == UC_ERR_OK) {
                        ++npages;
                    }
                }
            }
            std::cout << "[PRE-EP-REF] copied " << npages << " ref .text pages into mapped exe before Client EP\n";
            uc_hook h_pre_entry = 0;
            uc_hook_add(uc, &h_pre_entry, UC_HOOK_CODE,
                        reinterpret_cast<void*>(+[](uc_engine* u, std::uint64_t addr, std::uint32_t, void*) {
                            static int done = 0;
                            if (done) return;
                            done = 1;
                            const int regs[] = {UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX,
                                                UC_X86_REG_RDX, UC_X86_REG_RSI, UC_X86_REG_RDI,
                                                UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R10,
                                                UC_X86_REG_R11, UC_X86_REG_R12, UC_X86_REG_R13,
                                                UC_X86_REG_R14, UC_X86_REG_R15, UC_X86_REG_RBP,
                                                UC_X86_REG_RSP};
                            const char* names[] = {"rax", "rbx", "rcx", "rdx", "rsi", "rdi",
                                                   "r8", "r9", "r10", "r11", "r12", "r13",
                                                   "r14", "r15", "rbp", "rsp"};
                            std::uint64_t rv[16]{};
                            for (int i = 0; i < 16; ++i) uc_reg_read(u, regs[i], &rv[i]);
                            std::cout << "[PREEP-ENTRY] rip=0x" << std::hex << addr;
                            for (int i = 0; i < 16; ++i) std::cout << " " << names[i] << "=0x" << rv[i];
                            std::cout << std::dec << "\n";
                            std::cout << "[PREEP-ENTRY] stack:";
                            for (int i = -4; i < 12; ++i) {
                                std::uint64_t sv = 0;
                                uc_mem_read(u, rv[15] + static_cast<std::int64_t>(i) * 8, &sv, 8);
                                std::cout << " [" << (i >= 0 ? "+" : "") << (i * 8) << "]=0x" << std::hex << sv;
                            }
                            std::cout << std::dec << "\n";
                        }),
                        nullptr, kExeBase + 0x1000ULL, kExeBase + 0x1000ULL);
        } else {
            std::cout << "[PRE-EP-REF] failed to load ref " << pp.string() << "\n";
        }
    }
    if (std::getenv("KESTREL_EP_SEQ") != nullptr) {
        {
            std::uint64_t slot = 0, tgt = 0;
            uc_mem_read(uc, kDllBase + 0x241b70ULL, &slot, 8);
            tgt = slot;
            std::cout << "[EPSEQ] slot_241b70=0x" << std::hex << slot << " (k32base=0x" << kK32Base
                      << " stubbase=0x" << kStubBase << ")" << std::dec << "\n";
            std::uint64_t sw = 0;
            uc_mem_read(uc, 0x100007ead8ULL, &sw, 8);
            std::cout << "[EPSEQ] pre-EP [0x100007ead8]=0x" << std::hex << sw << std::dec << "\n";
        }
        uc_hook h_seq = 0, h_sw = 0, h_bigin = 0, h_bigret = 0, h_c1 = 0, h_c2 = 0, h_d450 = 0;
        uc_hook_add(uc, &h_bigin, UC_HOOK_CODE,
                    reinterpret_cast<void*>(+[](uc_engine* u, std::uint64_t, std::uint32_t, void*) {
                        std::uint64_t rsp = 0, rbp = 0, rcx = 0, rdx = 0, r8 = 0, r9 = 0;
                        uc_reg_read(u, UC_X86_REG_RSP, &rsp);
                        uc_reg_read(u, UC_X86_REG_RBP, &rbp);
                        uc_reg_read(u, UC_X86_REG_RCX, &rcx);
                        uc_reg_read(u, UC_X86_REG_RDX, &rdx);
                        uc_reg_read(u, UC_X86_REG_R8, &r8);
                        uc_reg_read(u, UC_X86_REG_R9, &r9);
                        std::cout << "[BIGIN] rsp=0x" << std::hex << rsp << " rbp=0x" << rbp
                                  << " rcx=0x" << rcx << " rdx=0x" << rdx << " r8=0x" << r8 << " r9=0x" << r9;
                        for (int i = -2; i < 6; ++i) {
                            std::uint64_t sv = 0;
                            uc_mem_read(u, rsp + static_cast<std::int64_t>(i) * 8, &sv, 8);
                            std::cout << " [" << (i >= 0 ? "+" : "") << (i * 8) << "]=0x" << sv;
                        }
                        std::cout << std::dec << "\n";
                    }),
                    nullptr, kDllBase + 0xfef3b0ULL, kDllBase + 0xfef3b0ULL);
        uc_hook_add(uc, &h_bigret, UC_HOOK_CODE,
                    reinterpret_cast<void*>(+[](uc_engine* u, std::uint64_t, std::uint32_t, void*) {
                        std::uint64_t rsp = 0, rbp = 0, r12 = 0, r15 = 0;
                        uc_reg_read(u, UC_X86_REG_RSP, &rsp);
                        uc_reg_read(u, UC_X86_REG_RBP, &rbp);
                        uc_reg_read(u, UC_X86_REG_R12, &r12);
                        uc_reg_read(u, UC_X86_REG_R15, &r15);
                        std::uint64_t tgt = 0, rax = 0, r11 = 0;
                        uc_reg_read(u, UC_X86_REG_RAX, &rax);
                        uc_reg_read(u, UC_X86_REG_R11, &r11);
                        std::uint64_t sv = 0;
                        uc_mem_read(u, rsp, &sv, 8);
                        std::cout << "[BIGRET] rsp=0x" << std::hex << rsp << " [rsp]=0x" << sv
                                  << " rbp=0x" << rbp << " r12=0x" << r12 << " r15=0x" << r15
                                  << " rax=0x" << rax << " r11=0x" << r11;
                        std::uint64_t f520 = 0, f3c8 = 0, f408 = 0, f0b8 = 0;
                        uc_mem_read(u, rbp + 0x520, &f520, 8);
                        uc_mem_read(u, rbp + 0x3c8, &f3c8, 8);
                        uc_mem_read(u, rbp + 0x408, &f408, 8);
                        uc_mem_read(u, rbp + 0xb8, &f0b8, 8);
                        std::cout << " f520=0x" << f520 << " f3c8=0x" << f3c8
                                  << " f408=0x" << f408 << " f0b8=0x" << f0b8 << std::dec << "\n";
                        (void)tgt;
                    }),
                    nullptr, kDllBase + 0x1003db6ULL, kDllBase + 0x1003db6ULL);
        uc_hook_add(uc, &h_c1, UC_HOOK_CODE,
                    reinterpret_cast<void*>(+[](uc_engine* u, std::uint64_t, std::uint32_t, void*) {
                        std::uint64_t rsp = 0, sv = 0;
                        uc_reg_read(u, UC_X86_REG_RSP, &rsp);
                        uc_mem_read(u, rsp, &sv, 8);
                        std::cout << "[AT1164881] rsp=0x" << std::hex << rsp << " [rsp]=0x" << sv << std::dec << "\n";
                    }),
                    nullptr, kDllBase + 0x1164881ULL, kDllBase + 0x1164881ULL);
        uc_hook_add(uc, &h_d450, UC_HOOK_CODE,
                    reinterpret_cast<void*>(+[](uc_engine* u, std::uint64_t, std::uint32_t, void*) {
                        std::uint64_t rsp = 0, sv = 0;
                        uc_reg_read(u, UC_X86_REG_RSP, &rsp);
                        uc_mem_read(u, rsp, &sv, 8);
                        std::cout << "[D450IN] rsp=0x" << std::hex << rsp << " [rsp]=0x" << sv << std::dec << "\n";
                    }),
                    nullptr, kDllBase + 0x109d450ULL, kDllBase + 0x109d450ULL);
        uc_hook_add(uc, &h_c2, UC_HOOK_CODE,
                    reinterpret_cast<void*>(+[](uc_engine* u, std::uint64_t, std::uint32_t, void*) {
                        std::uint64_t rsp = 0, r11 = 0, sv = 0;
                        uc_reg_read(u, UC_X86_REG_RSP, &rsp);
                        uc_reg_read(u, UC_X86_REG_R11, &r11);
                        uc_mem_read(u, rsp, &sv, 8);
                        std::cout << "[AT116491F] rsp=0x" << std::hex << rsp << " [rsp]=0x" << sv
                                  << " r11=0x" << r11 << " (dll+0x" << (r11 - kDllBase) << ")" << std::dec << "\n";
                    }),
                    nullptr, kDllBase + 0x116491fULL, kDllBase + 0x116491fULL);
        uc_hook h_s1 = 0, h_s2 = 0, h_s3 = 0, h_r13t = 0;
        auto add_slotwatch = [&](uc_hook* hh, std::uint64_t a, const char* tag) {
            struct W { std::uint64_t a; const char* tag; };
            static W ws[3];
            static int nw = 0;
            ws[nw] = {a, tag};
            ++nw;
            uc_hook_add(uc, hh, UC_HOOK_MEM_WRITE,
                        reinterpret_cast<void*>(+[](uc_engine* u, uc_mem_type, std::uint64_t addr, int size, std::int64_t value, void* ud) {
                            const char* tg = static_cast<const char*>(ud);
                            std::uint64_t rip = 0;
                            uc_reg_read(u, UC_X86_REG_RIP, &rip);
                            if (rip >= kDllBase && rip < kDllBase + 0x2000000ULL)
                                std::cout << "[CALWR " << tg << "] addr=0x" << std::hex << addr << " val=0x" << static_cast<std::uint64_t>(value)
                                          << " rip=dll+0x" << (rip - kDllBase) << std::dec << "\n";
                        }),
                        const_cast<char*>(tag), a, a + 7);
        };
        add_slotwatch(&h_s1, 0x100007d0c0ULL, "f330");
        add_slotwatch(&h_s2, 0x100007d0e0ULL, "f350");
        add_slotwatch(&h_s3, 0x100007e218ULL, "f1488");
        uc_hook_add(uc, &h_r13t, UC_HOOK_CODE,
                    reinterpret_cast<void*>(+[](uc_engine* u, std::uint64_t addr, std::uint32_t, void*) {
                        static std::uint64_t last = 0;
                        std::uint64_t r13 = 0, r9 = 0;
                        uc_reg_read(u, UC_X86_REG_R13, &r13);
                        uc_reg_read(u, UC_X86_REG_R9, &r9);
                        if (r13 != last) {
                            last = r13;
                            std::cout << "[R13] rip=dll+0x" << std::hex << (addr - kDllBase) << " r13=0x" << r13 << " r9=0x" << r9 << std::dec << "\n";
                        }
                    }),
                    nullptr, kDllBase + 0x702080ULL, kDllBase + 0x8233f5ULL);
        uc_hook h_f350t = 0, h_70bt = 0, h_pfb = 0;
        uc_hook_add(uc, &h_f350t, UC_HOOK_CODE,
                    reinterpret_cast<void*>(+[](uc_engine* u, std::uint64_t addr, std::uint32_t, void*) {
                        const std::uint64_t rva = addr - kDllBase;
                        if (rva != 0x7025f4 && rva != 0x7025f7 && rva != 0x702620 && rva != 0x70263d &&
                            rva != 0x702646 && rva != 0x70264d && rva != 0x702650) return;
                        std::uint64_t r8 = 0, rax = 0, r11 = 0, rdi = 0, r15 = 0, rbp = 0;
                        uc_reg_read(u, UC_X86_REG_R8, &r8);
                        uc_reg_read(u, UC_X86_REG_RAX, &rax);
                        uc_reg_read(u, UC_X86_REG_R11, &r11);
                        uc_reg_read(u, UC_X86_REG_RDI, &rdi);
                        uc_reg_read(u, UC_X86_REG_R15, &r15);
                        uc_reg_read(u, UC_X86_REG_RBP, &rbp);
                        std::uint64_t f350 = 0;
                        uc_mem_read(u, rbp + 0x350, &f350, 8);
                        std::cout << "[F350T] rva=dll+0x" << std::hex << rva << " r8=0x" << r8 << " rax=0x" << rax
                                  << " r11=0x" << r11 << " rdi=0x" << rdi << " r15=0x" << r15 << " f350=0x" << f350;
                        if (rva == 0x7025f7 || rva == 0x70263d || rva == 0x702646 || rva == 0x702649) {
                            std::uint64_t v = 0, a = (rva == 0x7025f7 ? r8 : (rva == 0x70263d ? r11 + rax : (rva == 0x702649 ? rax : rax)));
                            const auto st = uc_mem_read(u, a, &v, 8);
                            std::cout << " mem[0x" << a << "]=0x" << v << (st ? " ERR" : "");
                        }
                        std::cout << std::dec << " rbp=0x" << rbp << "\n";
                    }),
                    nullptr, kDllBase + 0x7025d0ULL, kDllBase + 0x702660ULL);
        uc_hook_add(uc, &h_70bt, UC_HOOK_CODE,
                    reinterpret_cast<void*>(+[](uc_engine* u, std::uint64_t addr, std::uint32_t, void*) {
                        const std::uint64_t rva = addr - kDllBase;
                        if (rva != 0x70b0d9 && rva != 0x70b102) return;
                        std::uint64_t r8 = 0, r15 = 0, rbp = 0;
                        uc_reg_read(u, UC_X86_REG_R8, &r8);
                        uc_reg_read(u, UC_X86_REG_R15, &r15);
                        uc_reg_read(u, UC_X86_REG_RBP, &rbp);
                        std::uint32_t f374 = 0;
                        uc_mem_read(u, rbp + 0x374, &f374, 4);
                        std::cout << "[70BT] rva=dll+0x" << std::hex << rva << " r8=0x" << r8 << " r15=0x" << r15
                                  << " f374=0x" << f374 << std::dec << "\n";
                    }),
                    nullptr, kDllBase + 0x70b0d0ULL, kDllBase + 0x70b110ULL);
        uc_hook_add(uc, &h_pfb, UC_HOOK_CODE,
                    reinterpret_cast<void*>(+[](uc_engine* u, std::uint64_t addr, std::uint32_t, void*) {
                        const std::uint64_t rva = addr - kDllBase;
                        if (rva != 0x8222b8 && rva != 0x822fb3) return;
                        std::uint64_t rbp = 0, rdi = 0, r13 = 0, f350 = 0, f1488 = 0, f400 = 0;
                        uc_reg_read(u, UC_X86_REG_RBP, &rbp);
                        uc_reg_read(u, UC_X86_REG_RDI, &rdi);
                        uc_reg_read(u, UC_X86_REG_R13, &r13);
                        uc_mem_read(u, rbp + 0x350, &f350, 8);
                        uc_mem_read(u, rbp + 0x1488, &f1488, 8);
                        uc_mem_read(u, rbp + 0x400, &f400, 8);
                        std::cout << "[PFB] rva=dll+0x" << std::hex << rva << " rdi=0x" << rdi << " r13=0x" << r13
                                  << " f350=0x" << f350 << " f1488=0x" << f1488 << " f400=0x" << f400 << std::dec << "\n";
                    }),
                    nullptr, kDllBase + 0x8222b0ULL, kDllBase + 0x822fc0ULL);
        uc_hook_add(uc, &h_seq, UC_HOOK_BLOCK,
                    reinterpret_cast<void*>(+[](uc_engine* u, std::uint64_t addr, std::uint32_t, void*) {
                        const long long idx = ++g_epseq_total;
                        g_epseq_ring[g_epseq_pos++ & 4095] = addr;
                        if (std::getenv("KESTREL_EP_RSPDUMP") != nullptr && g_ep_blk_rsp.size() < 3000000) {
                            std::uint64_t rsp = 0;
                            uc_reg_read(u, UC_X86_REG_RSP, &rsp);
                            g_ep_blk_rsp.emplace_back(addr, rsp);
                        }
                        const bool in_exe = addr >= kExeBase && addr < kExeBase + 0x2000000ULL;
                        if (idx <= 1500 || in_exe) {
                            if (addr >= kDllBase && addr < kDllBase + 0x2000000ULL) {
                                std::cout << "[EPSEQ " << std::dec << idx << "] dll+0x" << std::hex << (addr - kDllBase) << "\n";
                            } else if (in_exe) {
                                std::cout << "[EPSEQ " << std::dec << idx << "] exe+0x" << std::hex << (addr - kExeBase) << "\n";
                            } else if (addr >= kNtdllBase && addr < kNtdllBase + 0x2000000ULL) {
                                std::cout << "[EPSEQ " << std::dec << idx << "] ntdll+0x" << std::hex << (addr - kNtdllBase) << "\n";
                            } else {
                                std::cout << "[EPSEQ " << std::dec << idx << "] 0x" << std::hex << addr << "\n";
                            }
                        }
                    }),
                    nullptr, 1, 0);
        uc_hook_add(uc, &h_sw, UC_HOOK_MEM_WRITE,
                    reinterpret_cast<void*>(+[](uc_engine* u, uc_mem_type, std::uint64_t addr, int size, std::int64_t value, void*) {
                        if (size == 8 && static_cast<std::uint64_t>(value) == 0x140001000ULL) {
                            std::uint64_t rip = 0, rbp = 0, rsp = 0;
                            uc_reg_read(u, UC_X86_REG_RIP, &rip);
                            uc_reg_read(u, UC_X86_REG_RBP, &rbp);
                            uc_reg_read(u, UC_X86_REG_RSP, &rsp);
                            std::cout << "[STKWR 140001000] addr=0x" << std::hex << addr << " rip=0x" << rip
                                      << " rbp=0x" << rbp << " rsp=0x" << rsp << std::dec << "\n";
                        }
                    }),
                    nullptr, kStackBase, kStackBase + 0x100000ULL);
    }
    // Emulation deviation (documented in KNOWN_LIMITATIONS.md, not a page/address-definition waiver):
    // Hyperion helper dll+0x702080 is invoked twice from BIG (dll+0xfef3b0) during the
    // Client EP. Its natural epilogue returns r9b=1 (r9d=1) on both; BIG's second call
    // branch (dll+0xffe6f7..0xffe702, add rsp,0x10) is only balanced when the second
    // call returns r9=0. No reachable natural path produces r9=0 on call 2, so at the
    // helper's epilogue we force r9=0 for the exact call-2 frame signature
    // ([rbp+0x1488]!=0 && [rbp+0x350]==0), leaving calls 1,3,4,5 naturally r9=1.
    // KESTREL_DISABLE_R9SHIM=1 skips this hook entirely (diagnostic only; used to test
    // whether the post-.pdata EP fault address moves when the shim is off).
    uc_hook h_r9_shim = 0;
    if (std::getenv("KESTREL_DISABLE_R9SHIM") == nullptr)
    uc_hook_add(uc, &h_r9_shim, UC_HOOK_CODE,
                reinterpret_cast<void*>(+[](uc_engine* u, std::uint64_t addr, std::uint32_t, void*) {
                    if (addr - kDllBase != 0x823393ULL) return;
                    std::uint64_t rbp = 0, f1488 = 0, f350 = 0;
                    uc_reg_read(u, UC_X86_REG_RBP, &rbp);
                    if (!rbp) return;
                    if (uc_mem_read(u, rbp + 0x1488, &f1488, 8) != UC_ERR_OK) return;
                    if (uc_mem_read(u, rbp + 0x350, &f350, 8) != UC_ERR_OK) return;
                    if (f1488 != 0 && f350 == 0) {
                        std::uint64_t zero = 0;
                        uc_reg_write(u, UC_X86_REG_R9, &zero);
                        static unsigned shim_hits = 0;
                        ++shim_hits;
                        std::cout << "[R9SHIM] dll+0x823393 f1488=0x" << std::hex << f1488
                                  << " f350=0x" << f350 << " -> r9=0 (emulation deviation, hit "
                                  << std::dec << shim_hits << ")\n";
                    }
                }),
                nullptr, kDllBase + 0x823393ULL, kDllBase + 0x823393ULL);
    // Snapshot PE Load Config guard/XFG pointer slots before the Client EP.
    // The Hyperion Client EP rewrites these slots with DLL-internal dispatch
    // pointers; the reference image carries the pre-EP loader-style values.
    struct PreEpLoadCfgSlot { std::uint32_t rva; std::uint64_t value; };
    std::vector<PreEpLoadCfgSlot> pre_ep_loadcfg_slots;
    if (st.secret_base != 0) {
        IMAGE_DOS_HEADER p_dos{};
        IMAGE_NT_HEADERS64 p_nt{};
        if (uc_mem_read(uc, kExeBase, &p_dos, sizeof(p_dos)) == UC_ERR_OK &&
            p_dos.e_magic == IMAGE_DOS_SIGNATURE &&
            uc_mem_read(uc, kExeBase + p_dos.e_lfanew, &p_nt, sizeof(p_nt)) == UC_ERR_OK &&
            p_nt.Signature == IMAGE_NT_SIGNATURE) {
            const std::uint32_t lc_rva =
                p_nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG].VirtualAddress;
            const std::uint32_t lc_sz =
                p_nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG].Size;
            if (lc_rva != 0 && lc_sz >= 0x138) {
                for (std::uint32_t off : {0x70u, 0x78u, 0x118u, 0x120u, 0x128u}) {
                    if (off + 8 > lc_sz) continue;
                    std::uint64_t slot_va = 0;
                    if (uc_mem_read(uc, kExeBase + lc_rva + off, &slot_va, 8) != UC_ERR_OK) continue;
                    if (slot_va < kExeBase || slot_va >= kExeBase + exe_pe.size_of_image) continue;
                    const std::uint64_t slot_rva64 = slot_va - kExeBase;
                    if (slot_rva64 + 8 > exe_pe.size_of_image) continue;
                    std::uint64_t val = 0;
                    if (uc_mem_read(uc, slot_va, &val, 8) != UC_ERR_OK) continue;
                    const std::uint32_t srva = static_cast<std::uint32_t>(slot_rva64);
                    bool dup = false;
                    for (const auto& s : pre_ep_loadcfg_slots) {
                        if (s.rva == srva) { dup = true; break; }
                    }
                    if (!dup) pre_ep_loadcfg_slots.push_back({srva, val});
                }
                std::cout << "[LOADCFG] pre-EP snapshot: " << pre_ep_loadcfg_slots.size() << " guard pointer slots";
                for (const auto& s : pre_ep_loadcfg_slots) {
                    std::cout << " 0x" << std::hex << s.rva << "=0x" << s.value;
                }
                std::cout << std::dec << "\n";
            }
        }
    }
    std::cout << "[*] Running Client EP (0x" << std::hex << (kExeBase + exe_pe.ep_rva) << std::dec << ")...\n";
    call_emu(uc, st, kExeBase + exe_pe.ep_rva, kExeBase, 0, 0, 0);
    if (h_r9_shim) {
        uc_hook_del(uc, h_r9_shim);
        h_r9_shim = 0;
    }
    if (std::getenv("KESTREL_EP_SEQ") != nullptr) {
        if (const char* rp = std::getenv("KESTREL_EP_RSPDUMP")) {
            if (FILE* f = std::fopen(rp, "wb")) {
                for (const auto& pr : g_ep_blk_rsp) {
                    std::uint64_t rec[2] = {pr.first, pr.second};
                    std::fwrite(rec, 16, 1, f);
                }
                std::fclose(f);
                std::cout << "[EPSEQ] wrote " << std::dec << g_ep_blk_rsp.size() << " block/rsp pairs to " << rp << "\n";
            }
        }
        std::uint64_t rsp_now = 0;
        uc_reg_read(uc, UC_X86_REG_RSP, &rsp_now);
        std::cout << "[EPSEQ] post-EP stack scan from 0x" << std::hex << (kStackBase + 0x7d000ULL)
                  << " to 0x" << (kStackBase + 0x80008ULL) << ":\n";
        for (std::uint64_t a = kStackBase + 0x7d000ULL; a < kStackBase + 0x80008ULL; a += 8) {
            std::uint64_t v = 0;
            if (uc_mem_read(uc, a, &v, 8) != UC_ERR_OK) continue;
            const bool in_dll = v >= kDllBase && v < kDllBase + 0x2000000ULL;
            const bool in_exe = v >= kExeBase && v < kExeBase + 0x2000000ULL;
            if (in_dll || in_exe) {
                std::cout << "  [0x" << std::hex << a << "] = 0x" << v << " ("
                          << (in_dll ? "dll+0x" : "exe+0x") << (in_dll ? v - kDllBase : v - kExeBase)
                          << ")\n";
            }
        }
        std::cout << std::dec;
    }
    dump_ep_stub("after-ep");

    auto calc_entropy = [](const std::uint8_t* p, std::size_t n) -> double {
        std::size_t counts[256]{};
        for (std::size_t i = 0; i < n; ++i) ++counts[p[i]];
        double ent = 0.0;
        const double inv = 1.0 / static_cast<double>(n);
        for (std::size_t c : counts) {
            if (c == 0) continue;
            const double prob = static_cast<double>(c) * inv;
            ent -= prob * std::log2(prob);
        }
        return ent;
    };

    if (st.secret_base != 0) {
        st.quiet = true;
        ShadowStore shadows;
        DecryptHookLog decrypt_log;
        st.shadow = &shadows;
        st.decrypt_log = &decrypt_log;
        st.decrypt_worker = 0xFFFFFFFFU; // main thread
        auto capture_shadow_page = [&](std::uint32_t rva, const std::uint8_t* p) {
            shadow_capture(shadows, rva, p, 0x1000U);
        };
        // Silence noisy trace hook during batch decryption. Keep RDTSC/CPUID/RDTSCP
        // installed so batch probing/decryption stays deterministic (logs are gated by quiet).
        uc_hook_del(uc, h5);

        uc_hook h_stop_exe = 0;
        uc_hook_add(uc, &h_stop_exe, UC_HOOK_CODE,
                    reinterpret_cast<void*>(+[](uc_engine* u, std::uint64_t, std::uint32_t, void*) {
                        uc_emu_stop(u);
                    }),
                    nullptr, kExeBase, kExeBase + exe_pe.size_of_image - 1);

        const std::uint64_t ravasp = kStackBase + 0x80000ULL;
        std::vector<std::uint8_t> a2(0x4D0, 0);
        *reinterpret_cast<std::uint32_t*>(a2.data() + 0x30) = 0x10001F;
        *reinterpret_cast<std::uint16_t*>(a2.data() + 0x38) = 0x33;
        *reinterpret_cast<std::uint16_t*>(a2.data() + 0x42) = 0x2B;
        *reinterpret_cast<std::uint32_t*>(a2.data() + 0x44) = 0x10202;
        *reinterpret_cast<std::uint64_t*>(a2.data() + 0x98) = kStackBase + 0x90000ULL;
        const std::uint32_t stk_hdr[4] = {0xFFFFFB30U, 0x4D0U, 0xFFFFFB30U, 0x4D0U};
        std::vector<std::uint8_t> a1(0x98, 0);
        *reinterpret_cast<std::uint32_t*>(a1.data() + 0x00) = 0xC0000005U;
        *reinterpret_cast<std::uint32_t*>(a1.data() + 0x18) = 2;
        *reinterpret_cast<std::uint64_t*>(a1.data() + 0x20) = 8;

        uc_context* snap_ctx = nullptr;
        uc_context_alloc(uc, &snap_ctx);
        uc_context_save(uc, snap_ctx);
        const std::uint64_t snap_heap = st.heap_ptr;
        const std::uint64_t snap_virt = st.virt_ptr;
        if (const char* hp = std::getenv("KESTREL_KUED_HEAPDUMP")) {
            const std::size_t kHn = 0x400000;
            std::vector<std::uint8_t> hbuf(kHn, 0);
            if (uc_mem_read(uc, kHeapBase, hbuf.data(), kHn) == UC_ERR_OK) {
                std::ofstream hf(hp, std::ios::binary);
                hf.write(reinterpret_cast<const char*>(hbuf.data()), static_cast<std::streamsize>(kHn));
                std::cout << "[HEAPDUMP] wrote " << kHn << " bytes to " << hp << "\n";
            } else {
                std::cout << "[HEAPDUMP] read failed\n";
            }
        }
        auto seed_rec_bytes = [&](std::uint64_t base_addr) {
            const char* rb = std::getenv("KESTREL_KUED_REC_BYTES");
            if (rb == nullptr) return;
            int applied = 0;
            const char* p = rb;
            while (*p) {
                const char* comma = std::strchr(p, ',');
                const std::string item(p, comma ? static_cast<std::size_t>(comma - p) : std::strlen(p));
                const std::size_t c1 = item.find(':');
                const std::size_t c2 = (c1 == std::string::npos) ? std::string::npos : item.find(':', c1 + 1);
                if (c1 != std::string::npos && c2 != std::string::npos) {
                    const std::uint64_t off = std::strtoull(item.substr(0, c1).c_str(), nullptr, 0);
                    const int width = std::atoi(item.substr(c1 + 1, c2 - c1 - 1).c_str());
                    const std::uint64_t val = std::strtoull(item.substr(c2 + 1).c_str(), nullptr, 0);
                    if (width == 1 || width == 2 || width == 4 || width == 8) {
                        for (int ri = 0; ri < 64; ++ri) {
                            const std::uint64_t a = base_addr + static_cast<std::uint64_t>(ri) * 0x138ULL + off;
                            uc_mem_write(uc, a, &val, static_cast<std::size_t>(width));
                            ++applied;
                        }
                    }
                }
                if (comma == nullptr) break;
                p = comma + 1;
            }
            std::cout << "[RECBYTES] applied " << applied << " writes\n";
        };
        {
            // Real DllMain g decodes to record-table base 0. Map page zero and seed the
            // records there so the handler runs with the unpatched g/key state.
            // (The handler's record check and tweak derivation are deterministic once
            // the records are seeded; see seed_zero_records().)
            if (uc_mem_map(uc, 0, static_cast<std::size_t>(kSeedRegionSize), UC_PROT_ALL) == UC_ERR_OK) {
                std::cout << "[ZSEED] mapped zero page 0x" << std::hex << kSeedRegionSize << std::dec << "\n";
            }
            seed_records_full(uc);
            std::cout << "[ZSEED] seeded " << kSeedRecCount << " records\n";
            seed_rec_bytes(0ULL);
        }
        if (std::getenv("KESTREL_KUED_GPATCH") != nullptr) {
            // The encoder's g slots encode the 0x138-stride lock-record table base. The
            // emulator never materializes the real runtime table, so encoder g decodes
            // r8=0. Point r8 at the mapped scratch table instead (g2 bits 10,11 -> r8 bits
            // 36,37 = 0x3000000000). g only feeds r8; decryption keys are independent.
            const std::uint64_t gp[3] = {0x0ULL, 0x0ULL, 0xC00ULL};
            uc_mem_write(uc, kDllBase + 0x3b6e0ULL, &gp[0], 8);
            uc_mem_write(uc, kDllBase + 0x3b6e8ULL, &gp[1], 8);
            uc_mem_write(uc, kDllBase + 0x3b6f0ULL, &gp[2], 8);
            std::cout << "[GPATCH] kued g slots patched -> r8=0x3000000000\n";
            if (const char* rf = std::getenv("KESTREL_KUED_REC_FILL")) {
                // Seed the per-page records so the handler's record check at 0x6144de
                // passes: bit5 of (rec[0x35] ^ rec[0x2e + rec[0x20]]) must be set.
                const int nrec = std::atoi(rf) > 0 ? std::atoi(rf) : 64;
                for (int ri = 0; ri < nrec; ++ri) {
                    std::uint8_t zero = 0, salt = 0x20;
                    const std::uint64_t rb = 0x3000000000ULL + static_cast<std::uint64_t>(ri) * 0x138ULL;
                    uc_mem_write(uc, rb + 0x20, &zero, 1);
                    uc_mem_write(uc, rb + 0x35, &salt, 1);
                }
                std::cout << "[GPATCH] scratch records seeded: " << nrec << "\n";
            }
            seed_rec_bytes(0x3000000000ULL);
        }

        struct DirtyTracker {
            std::uint64_t exe_lo, exe_hi;
            std::unordered_map<std::uint64_t, std::vector<std::uint8_t>> orig_pages;
        } dt{kExeBase, kExeBase + exe_pe.size_of_image, {}};

        uc_hook h_dirty = 0;
        uc_hook_add(uc, &h_dirty, UC_HOOK_MEM_WRITE,
                    reinterpret_cast<void*>(+[](uc_engine* u, uc_mem_type, std::uint64_t addr, int size, std::int64_t, void* ud) {
                        auto* d = reinterpret_cast<DirtyTracker*>(ud);
                        const std::uint64_t pg0 = addr & ~0xFFFULL;
                        const std::uint64_t pg1 = (addr + static_cast<std::uint64_t>(std::max(1, size)) - 1ULL) & ~0xFFFULL;
                        for (std::uint64_t pg = pg0; pg <= pg1; pg += 0x1000ULL) {
                            if (pg >= d->exe_lo && pg < d->exe_hi) continue;
                            if (d->orig_pages.find(pg) == d->orig_pages.end()) {
                                std::vector<std::uint8_t> buf(0x1000);
                                if (uc_mem_read(u, pg, buf.data(), 0x1000) == UC_ERR_OK) {
                                    d->orig_pages.emplace(pg, std::move(buf));
                                }
                            }
                        }
                    }),
                    &dt, 1, 0);

        const bool kued_dbg = (std::getenv("KESTREL_KUED_DBG") != nullptr);
        static const char* g_kkey_label = "base";
        static volatile int g_kkey_on = 0;
        uc_hook h_kkey = 0;
        if (std::getenv("KESTREL_KUED_KEYTEST") != nullptr) {
            uc_hook_add(uc, &h_kkey, UC_HOOK_CODE,
                        reinterpret_cast<void*>(+[](uc_engine* u, std::uint64_t, std::uint32_t, void*) {
                            if (!g_kkey_on) return;
                            std::uint64_t rbx = 0, r12 = 0, r13 = 0, r14 = 0;
                            uc_reg_read(u, UC_X86_REG_RBX, &rbx);
                            uc_reg_read(u, UC_X86_REG_R12, &r12);
                            uc_reg_read(u, UC_X86_REG_R13, &r13);
                            uc_reg_read(u, UC_X86_REG_R14, &r14);
                            std::cout << "[KKEY] " << g_kkey_label << " rbx=0x" << std::hex << rbx
                                      << " r12=0x" << r12 << " r13=0x" << r13 << " r14=0x" << r14
                                      << std::dec << "\n";
                        }),
                        nullptr, kDllBase + 0x395beeULL, kDllBase + 0x395beeULL);
        }
        static volatile int g_kmem_on = 0;
        uc_hook h_kmem1 = 0, h_kmem2 = 0;
        if (std::getenv("KESTREL_KUED_MEMTRACE") != nullptr) {
            auto kmem_cb = +[](uc_engine* u, uc_mem_type, std::uint64_t addr, int size, std::int64_t, void*) {
                if (!g_kmem_on) return;
                std::uint64_t rip = 0;
                uc_reg_read(u, UC_X86_REG_RIP, &rip);
                std::uint64_t val = 0;
                uc_mem_read(u, addr, &val, size > 8 ? 8 : size);
                const std::uint64_t rva = rip - kDllBase;
                if (addr >= kTebBase && addr < kTebBase + 0x2000ULL) {
                    std::cout << "[KMEM] TEB+0x" << std::hex << (addr - kTebBase) << " sz=" << std::dec << size
                              << " val=0x" << std::hex << val << " rip=dll+0x" << rva << std::dec << "\n";
                } else {
                    std::cout << "[KMEM] STK+0x" << std::hex << (addr - (kStackBase + 0x80000ULL)) << " sz=" << std::dec << size
                              << " val=0x" << std::hex << val << " rip=dll+0x" << rva << std::dec << "\n";
                }
            };
            uc_hook_add(uc, &h_kmem1, UC_HOOK_MEM_READ, reinterpret_cast<void*>(kmem_cb), nullptr,
                        kStackBase + 0x80000ULL, kStackBase + 0x80600ULL);
            uc_hook_add(uc, &h_kmem2, UC_HOOK_MEM_READ, reinterpret_cast<void*>(kmem_cb), nullptr,
                        kTebBase, kTebBase + 0x1FFFULL);
        }
        static std::set<std::tuple<std::uint64_t, std::uint64_t, std::uint64_t, int>> g_rectr_seen;
        uc_hook h_rectr = 0;
        if (std::getenv("KESTREL_KUED_RECTRACE") != nullptr) {
            auto rec_cb = +[](uc_engine* u, uc_mem_type type, std::uint64_t addr, int size, std::int64_t value, void*) {
                if (!g_kmem_on) return;
                std::uint64_t rip = 0;
                uc_reg_read(u, UC_X86_REG_RIP, &rip);
                const std::uint64_t rec = addr / 0x138ULL;
                const std::uint64_t off = addr % 0x138ULL;
                if (g_rectr_seen.size() < 4000 && g_rectr_seen.insert({rip, rec, off, size}).second) {
                    std::uint64_t val = 0;
                    if (type == UC_MEM_WRITE) val = static_cast<std::uint64_t>(value);
                    else uc_mem_read(u, addr, &val, size > 8 ? 8 : size);
                    std::cout << "[REC" << (type == UC_MEM_WRITE ? "W" : "R") << "] rec=0x"
                              << std::hex << rec << " off=0x" << off << " sz=" << std::dec << size
                              << " val=0x" << std::hex << val << " rip=dll+0x" << (rip - kDllBase)
                              << std::dec << "\n";
                }
            };
            uc_hook_add(uc, &h_rectr, UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE,
                        reinterpret_cast<void*>(rec_cb), nullptr, 0, kSeedRegionSize - 1);
        }
        uc_hook h_kmem3 = 0, h_kmem4 = 0;
        if (std::getenv("KESTREL_KUED_HEAPTRACE") != nullptr) {
            auto ht_cb = +[](uc_engine* u, uc_mem_type, std::uint64_t addr, int size, std::int64_t, void*) {
                if (!g_kmem_on) return;
                static std::set<std::pair<std::uint64_t, std::uint64_t>> seen;
                std::uint64_t rip = 0;
                uc_reg_read(u, UC_X86_REG_RIP, &rip);
                if (seen.size() < 600 && seen.insert({rip, addr}).second) {
                    std::uint64_t val = 0;
                    uc_mem_read(u, addr, &val, size > 8 ? 8 : size);
                    const bool is_peb = (addr >= kPebBase && addr < kPebBase + 0x20000ULL);
                    std::cout << "[HMEM] " << (is_peb ? "PEB+" : "HEAP+") << std::hex
                              << (is_peb ? (addr - kPebBase) : (addr - kHeapBase))
                              << " sz=" << std::dec << size << " val=0x" << std::hex << val
                              << " rip=dll+0x" << (rip - kDllBase) << std::dec << "\n";
                }
            };
            uc_hook_add(uc, &h_kmem3, UC_HOOK_MEM_READ, reinterpret_cast<void*>(ht_cb), nullptr,
                        kHeapBase, kHeapBase + 0x2000000ULL - 1);
            uc_hook_add(uc, &h_kmem4, UC_HOOK_MEM_READ, reinterpret_cast<void*>(ht_cb), nullptr,
                        kPebBase, kPebBase + 0x20000ULL - 1);
        }
        std::vector<std::uint64_t> kued_trace;
        static volatile int g_kprobe_on = 0;
        static std::uint64_t g_kprobe_secret = 0;
        static std::uint64_t g_kring[16384];
        static std::uint64_t g_kblocks = 0;
        static const std::uint64_t g_kint[14] = {0x39daa6ULL, 0x39dd99ULL, 0x39ddd4ULL, 0x39dde1ULL,
                                                 0x39dde7ULL, 0x39ddeaULL, 0x39ddedULL, 0x395beeULL,
                                                 0x3963a0ULL, 0x39efc5ULL, 0x3ae590ULL, 0x3ae598ULL,
                                                 0x3ae588ULL, 0x5d1d40ULL};
        static int g_kint_cnt[14] = {};
        struct KWriteEv { std::uint64_t addr, rip; int size; std::uint64_t val; };
        static KWriteEv g_kw[128];
        static int g_kw_n = 0;
        uc_hook h_kued_tr = 0;
        if (kued_dbg) {
            uc_hook_add(uc, &h_kued_tr, UC_HOOK_BLOCK,
                        reinterpret_cast<void*>(+[](uc_engine*, std::uint64_t addr, std::uint32_t, void* ud) {
                            auto* v = reinterpret_cast<std::vector<std::uint64_t>*>(ud);
                            if (v->size() >= 256) v->erase(v->begin(), v->begin() + 128);
                            v->push_back(addr);
                            if (g_kprobe_on) {
                                g_kring[g_kblocks & 16383ULL] = addr;
                                ++g_kblocks;
                                if (addr >= kDllBase && addr < kDllBase + 0x1200000ULL) {
                                    const std::uint64_t rva = addr - kDllBase;
                                    for (int ki = 0; ki < 14; ++ki) {
                                        if (rva == g_kint[ki]) ++g_kint_cnt[ki];
                                    }
                                }
                            }
                        }),
                        &kued_trace, 1, 0);
        }
        struct KReadEv { std::uint64_t addr, rip; int size; std::uint64_t val; };
        static KReadEv g_kr[1024];
        static int g_kr_n = 0;
        uc_hook h_krd = 0;
        if (kued_dbg && std::getenv("KESTREL_KUED_RTRACE") != nullptr) {
            uc_hook_add(uc, &h_krd, UC_HOOK_MEM_READ,
                        reinterpret_cast<void*>(+[](uc_engine* u, uc_mem_type, std::uint64_t addr, int size,
                                                    std::int64_t, void*) {
                            if (!g_kprobe_on) return;
                            if (!(addr >= 0x3000000000ULL && addr < 0x3000010000ULL)) return;
                            if (g_kr_n >= 1024) return;
                            std::uint64_t rip = 0, val = 0;
                            uc_reg_read(u, UC_X86_REG_RIP, &rip);
                            uc_mem_read(u, addr, &val, size > 8 ? 8 : size);
                            g_kr[g_kr_n++] = {addr, rip, size, val};
                        }),
                        nullptr, 1, 0);
        }
        uc_hook h_kwr = 0;
        if (kued_dbg) {
            uc_hook_add(uc, &h_kwr, UC_HOOK_MEM_WRITE,
                        reinterpret_cast<void*>(+[](uc_engine* u, uc_mem_type, std::uint64_t addr, int size,
                                                    std::int64_t value, void*) {
                            if (!g_kprobe_on) return;
                            const bool in_exe = (addr >= kExeBase && addr < kExeBase + 0x20000000ULL);
                            const bool in_sec = (g_kprobe_secret != 0 && addr >= g_kprobe_secret &&
                                                 addr < g_kprobe_secret + 0x4000000ULL);
                            const bool in_scr = (addr >= 0x3000000000ULL && addr < 0x3000010000ULL);
                            if (!(in_exe || in_sec || in_scr)) return;
                            std::uint64_t rip = 0;
                            uc_reg_read(u, UC_X86_REG_RIP, &rip);
                            if (g_kprobe_secret != 0 && addr >= g_kprobe_secret + 0x1ac0ULL &&
                                addr < g_kprobe_secret + 0x1ad0ULL) {
                                std::cout << "[KWATCH] addr=0x" << std::hex << addr << " size=" << std::dec << size
                                          << " val=0x" << std::hex << static_cast<std::uint64_t>(value)
                                          << " rip=dll+0x" << (rip - kDllBase) << std::dec << "\n";
                            }
                            if (g_kw_n >= 128) return;
                            g_kw[g_kw_n++] = {addr, rip, size, static_cast<std::uint64_t>(value)};
                        }),
                        nullptr, 1, 0);
        }
        uc_hook h_kreg = 0;
        if (kued_dbg && std::getenv("KESTREL_KUED_KREG") != nullptr) {
            auto kreg_cb = +[](uc_engine* u, std::uint64_t addr, std::uint32_t, void*) {
                if (!g_kprobe_on) return;
                static int cnt = 0;
                if (cnt >= 4000) return;
                ++cnt;
                const std::uint64_t rva = addr - kDllBase;
                const int regs[] = {UC_X86_REG_RBP, UC_X86_REG_RSP, UC_X86_REG_RAX, UC_X86_REG_RBX,
                                    UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RSI, UC_X86_REG_RDI,
                                    UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R10, UC_X86_REG_R11,
                                    UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15};
                const char* names[] = {"rbp", "rsp", "rax", "rbx", "rcx", "rdx", "rsi", "rdi",
                                       "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"};
                std::uint64_t rv[16]{};
                for (int i = 0; i < 16; ++i) uc_reg_read(u, regs[i], &rv[i]);
                auto rd = [&](std::uint64_t a, int sz) -> std::uint64_t {
                    std::uint64_t v = 0;
                    if (uc_mem_read(u, a, &v, sz) != UC_ERR_OK) return 0xDEAD0000DEAD0000ULL;
                    return v;
                };
                const std::uint64_t rbp = rv[0], r9 = rv[9], r15 = rv[15];
                std::cout << "[KREG] rva=0x" << std::hex << rva;
                for (int i = 0; i < 16; ++i) std::cout << " " << names[i] << "=0x" << rv[i];
                std::cout << " bp8=0x" << rd(rbp + 8, 8) << " bp1d0=0x" << rd(rbp + 0x1d0, 8)
                          << " bp190=0x" << rd(rbp + 0x190, 8) << " bp1230=0x" << rd(rbp + 0x1230, 8)
                          << " bp2a8=0x" << rd(rbp + 0x2a8, 8)
                          << " r9m=0x" << rd(r9, 8)
                          << " r15m20=0x" << rd(r15 + 0x20, 1) << " r15m2e=0x" << rd(r15 + 0x2e, 1)
                          << " r15m35=0x" << rd(r15 + 0x35, 1) << " r15m48=0x" << rd(r15 + 0x48, 1)
                          << " g0m=0x" << rd(rv[4] + 0x7bb3, 8) << " g1m=0x" << rd(rv[4] + 0x7bbb, 8)
                          << " g2m=0x" << rd(rv[4] + 0x7bc3, 8)
                          << " r11m=0x" << rd(rv[11], 8)
                          << std::dec << "\n";
            };
            const std::uint64_t pts[] = {0x5d1d40ULL, 0x5d2879ULL, 0x5d28bdULL, 0x5d2bceULL,
                                         0x5d2c4fULL, 0x5d2ce1ULL, 0x5d2d2cULL,
                                         0x39daa6ULL, 0x39dd95ULL, 0x39dd99ULL, 0x39ddb7ULL, 0x39ddd4ULL,
                                         0x6138d3ULL, 0x614417ULL, 0x614425ULL, 0x614456ULL,
                                         0x6144b6ULL, 0x614522ULL, 0x614e4eULL, 0x6156d1ULL,
                                         0x615e02ULL, 0x615e05ULL, 0x617b76ULL, 0x617aa8ULL};
            for (std::uint64_t p : pts) {
                uc_hook_add(uc, &h_kreg, UC_HOOK_CODE, reinterpret_cast<void*>(kreg_cb), nullptr,
                            kDllBase + p, kDllBase + p);
            }
        }
        auto run_kued_va = [&](std::uint32_t kued_rva, std::uint64_t fault_va, std::uint64_t ret_site,
                               std::uint64_t ex_info0 = 8ULL, std::uint64_t ex_info1 = 0ULL,
                               int perturb = 0) {
            if (kued_dbg) {
                std::cout << "[KUEDDBG] enter cand=dll+0x" << std::hex << kued_rva
                          << " fault_va=0x" << fault_va << " secret_base=0x" << st.secret_base
                          << " exe_base=0x" << kExeBase << std::dec << "\n";
            }
            if (!dt.orig_pages.empty()) {
                for (const auto& kv : dt.orig_pages) {
                    uc_mem_write(uc, kv.first, kv.second.data(), 0x1000);
                }
                dt.orig_pages.clear();
            }
            uc_context_restore(uc, snap_ctx);
            {
                const std::uint64_t teb_base = kTebBase;
                uc_reg_write(uc, UC_X86_REG_GS_BASE, &teb_base);
            }
            st.heap_ptr = snap_heap;
            st.virt_ptr = snap_virt;
            seed_records_for_call(uc, static_cast<std::uint32_t>((fault_va - kExeBase) >> 12));
            *reinterpret_cast<std::uint64_t*>(a2.data() + 0xF8) = fault_va;
            uc_mem_write(uc, ravasp, a2.data(), a2.size());
            uc_mem_write(uc, ravasp + 0x4D0, stk_hdr, sizeof(stk_hdr));
            if (const char* ec = std::getenv("KESTREL_KUED_EXCODE")) {
                *reinterpret_cast<std::uint32_t*>(a1.data() + 0x00) =
                    static_cast<std::uint32_t>(std::strtoull(ec, nullptr, 0));
            } else {
                *reinterpret_cast<std::uint32_t*>(a1.data() + 0x00) = 0xC0000005U;
            }
            *reinterpret_cast<std::uint64_t*>(a1.data() + 0x10) = fault_va;
            *reinterpret_cast<std::uint64_t*>(a1.data() + 0x20) = ex_info0;
            *reinterpret_cast<std::uint64_t*>(a1.data() + 0x28) = (ex_info1 == ~0ULL - 1ULL) ? fault_va : ex_info1;
            uc_mem_write(uc, ravasp + 0x4F0, a1.data(), a1.size());
            const std::uint64_t frame[5] = {fault_va, 0x33, 0x10202, kStackBase + 0x90000ULL, 0x2B};
            uc_mem_write(uc, ravasp + 0x4F0 + 0xA0, frame, sizeof(frame));
            if (perturb & 1) {
                const std::uint32_t mx = 0x1F80U;
                const std::uint16_t sd = 0x2B, se = 0x2B, sf = 0x53, sg = 0x2B;
                uc_mem_write(uc, ravasp + 0x34, &mx, 4);
                uc_mem_write(uc, ravasp + 0x3A, &sd, 2);
                uc_mem_write(uc, ravasp + 0x3C, &se, 2);
                uc_mem_write(uc, ravasp + 0x3E, &sf, 2);
                uc_mem_write(uc, ravasp + 0x40, &sg, 2);
            }
            if (perturb & 2) {
                const std::uint64_t d6 = 0xFFFF0FF0ULL, d7 = 0x400ULL;
                uc_mem_write(uc, ravasp + 0x68, &d6, 8);
                uc_mem_write(uc, ravasp + 0x70, &d7, 8);
            }
            if (perturb & 4) {
                const std::uint32_t code = 0x80000003U;
                uc_mem_write(uc, ravasp + 0x4F0, &code, 4);
            }
            if (perturb & 8) {
                for (int gi = 0; gi < 16; ++gi) {
                    if (gi == 4) continue; // keep context Rsp
                    const std::uint64_t v = 0x1111111100000000ULL + 0x1010101ULL * static_cast<std::uint64_t>(gi + 1);
                    uc_mem_write(uc, ravasp + 0x78 + static_cast<std::uint64_t>(gi) * 8, &v, 8);
                }
            }
            {
                const std::uint64_t teb48 = (perturb & 16) ? 0x1234ULL : 0x5678ULL;
                uc_mem_write(uc, kTebBase + 0x48, &teb48, 8);
            }
            if (ret_site != 0) uc_mem_write(uc, kStackBase + 0x90000ULL, &ret_site, 8);
            if (kued_dbg) {
                std::uint64_t g0 = 0, g1 = 0;
                uc_mem_read(uc, kDllBase + 0x3b6e0ULL, &g0, 8);
                uc_mem_read(uc, kDllBase + 0x3b6e8ULL, &g1, 8);
                std::cout << "[KUEDDBG] mem pre-start dll+3b6e0=0x" << std::hex << g0
                          << " dll+3b6e8=0x" << g1 << std::dec << "\n";
            }
            if (kued_dbg) kued_trace.clear();
            if (kued_dbg && st.secret_base != 0) {
                std::uint8_t pre[16]{};
                const std::uint64_t pra = st.secret_base + (fault_va - kExeBase);
                if (uc_mem_read(uc, pra + 0xac0ULL, pre, sizeof(pre)) == UC_ERR_OK) {
                    std::cout << "[KUEDPRE] secret+0xac0=";
                    for (int pi = 0; pi < 16; ++pi) std::cout << std::hex << static_cast<int>(pre[pi]) << (pi + 1 < 16 ? " " : "");
                    std::cout << std::dec << "\n";
                }
            }
            uc_mem_write(uc, ravasp - 8, &kRetStop, 8);
            const std::uint64_t eflags = 0x202;
            uc_reg_write(uc, UC_X86_REG_EFLAGS, &eflags);
            const std::uint64_t rsp_k = ravasp - 8;
            const std::uint64_t rcx_k = ravasp + 0x4F0;
            const std::uint64_t rdx_k = ravasp;
            uc_reg_write(uc, UC_X86_REG_RSP, &rsp_k);
            uc_reg_write(uc, UC_X86_REG_RCX, &rcx_k);
            uc_reg_write(uc, UC_X86_REG_RDX, &rdx_k);
            std::uint64_t cur = kDllBase + kued_rva;
            const bool probe_tr = kued_dbg && kued_rva == 0x5d1d40ULL &&
                (fault_va == kExeBase + 0x1000ULL || std::getenv("KESTREL_KUED_TRACE_ALL") != nullptr);
            if (probe_tr) {
                g_kblocks = 0;
                g_kw_n = 0;
                g_kr_n = 0;
                g_kprobe_secret = st.secret_base;
                for (int ki = 0; ki < 14; ++ki) g_kint_cnt[ki] = 0;
                g_kprobe_on = 1;
            }
            const char* rtp = std::getenv("KESTREL_KUED_RECTRACE_PAGE");
            const bool rt_page_ok = (rtp == nullptr) ||
                (fault_va == kExeBase + std::strtoull(rtp, nullptr, 0));
            g_rectr_seen.clear();
            g_kmem_on = (((std::getenv("KESTREL_KUED_MEMTRACE") != nullptr ||
                          std::getenv("KESTREL_KUED_HEAPTRACE") != nullptr) &&
                         fault_va == kExeBase + 0x1000ULL) ||
                         (std::getenv("KESTREL_KUED_RECTRACE") != nullptr &&
                          kued_rva == 0x5d1d40ULL && rt_page_ok)) ? 1 : 0;
            g_kkey_on = (std::getenv("KESTREL_KUED_KEYTEST") != nullptr &&
                         kued_rva == 0x5d1d40ULL) ? 1 : 0;
            for (int step = 0; step < 64; ++step) {
                st.resume_rip = 0;
                uc_err err = uc_emu_start(uc, cur, kRetStop, 300000000ULL, 2000000);
                if (kued_dbg) {
                    std::uint64_t dr_rip = 0, dr_rsp = 0, dr_rax = 0, dr_rcx = 0, dr_rdx = 0;
                    uc_reg_read(uc, UC_X86_REG_RIP, &dr_rip);
                    uc_reg_read(uc, UC_X86_REG_RSP, &dr_rsp);
                    uc_reg_read(uc, UC_X86_REG_RAX, &dr_rax);
                    uc_reg_read(uc, UC_X86_REG_RCX, &dr_rcx);
                    uc_reg_read(uc, UC_X86_REG_RDX, &dr_rdx);
                    std::uint8_t fb[16]{};
                    uc_mem_read(uc, fault_va, fb, sizeof(fb));
                    std::uint8_t sb[16]{};
                    const std::uint64_t srva = fault_va - kExeBase;
                    if (st.secret_base != 0) uc_mem_read(uc, st.secret_base + srva, sb, sizeof(sb));
                    std::cout << "[KUEDDBG] step=" << step << " start=0x" << std::hex << cur
                              << " err=" << std::dec << static_cast<int>(err)
                              << " end_rip=0x" << std::hex << dr_rip
                              << " resume=0x" << st.resume_rip
                              << " rax=0x" << dr_rax << " rcx=0x" << dr_rcx << " rdx=0x" << dr_rdx
                              << " rsp=0x" << dr_rsp
                              << " fault16=" << fb[0] << "," << fb[1] << "," << fb[2] << "," << fb[3]
                              << " secret16=" << sb[0] << "," << sb[1] << "," << sb[2] << "," << sb[3]
                              << std::dec << "\n";
                    if (err != UC_ERR_OK) {
                        const int ridx[13] = {UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R10, UC_X86_REG_R11,
                                              UC_X86_REG_RSI, UC_X86_REG_RDI, UC_X86_REG_RBP, UC_X86_REG_RBX,
                                              UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15,
                                              UC_X86_REG_RSP};
                        const char* rnm[13] = {"r8","r9","r10","r11","rsi","rdi","rbp","rbx","r12","r13","r14","r15","rsp"};
                        std::cout << "[KUEDDBG] regs:";
                        for (int ri = 0; ri < 13; ++ri) {
                            std::uint64_t rv = 0;
                            uc_reg_read(uc, ridx[ri], &rv);
                            std::cout << " " << rnm[ri] << "=0x" << std::hex << rv;
                        }
                        std::cout << std::dec << "\n[KUEDDBG] trace(" << kued_trace.size() << "):";
                        for (std::uint64_t a : kued_trace) std::cout << " 0x" << std::hex << a;
                        std::cout << std::dec << "\n";
                    }
                }
                if (st.resume_rip != 0) {
                    cur = st.resume_rip;
                    continue;
                }
                (void)err;
                break;
            }
            g_kmem_on = 0;
            g_kkey_on = 0;
            if (probe_tr && std::getenv("KESTREL_KUED_PAGEDUMP") != nullptr) {
                const std::size_t kPgdump = 0x8000;
                std::vector<std::uint8_t> pg(kPgdump, 0);
                if (st.secret_base != 0 &&
                    uc_mem_read(uc, st.secret_base + (fault_va - kExeBase), pg.data(), kPgdump) == UC_ERR_OK) {
                    if (FILE* pf = std::fopen(std::getenv("KESTREL_KUED_PAGEDUMP"), "wb")) {
                        std::fwrite(pg.data(), 1, kPgdump, pf);
                        std::fclose(pf);
                        std::cout << "[KUEDPD] dumped secret pages to " << std::getenv("KESTREL_KUED_PAGEDUMP")
                                  << " pg0=" << static_cast<int>(pg[0]) << "," << static_cast<int>(pg[1])
                                  << "," << static_cast<int>(pg[2]) << "," << static_cast<int>(pg[3])
                                  << "\n";
                    }
                }
            }
            if (probe_tr) {
                g_kprobe_on = 0;
                for (int ri = 0; ri < g_kr_n; ++ri) {
                    std::uint64_t a = g_kr[ri].addr;
                    std::cout << "[KUEDRD] rec=0x" << std::hex << ((a - 0x3000000000ULL) / 0x138ULL)
                              << " off=0x" << ((a - 0x3000000000ULL) % 0x138ULL) << " sz=" << std::dec << g_kr[ri].size
                              << " val=0x" << std::hex << g_kr[ri].val << " rip=0x" << g_kr[ri].rip << "\n";
                }
                std::cout << "[KUEDTR] blocks=" << std::dec << g_kblocks << " writes=" << g_kw_n << " ints:";
                for (int ki = 0; ki < 14; ++ki) {
                    std::cout << " 0x" << std::hex << g_kint[ki] << "=" << std::dec << g_kint_cnt[ki];
                }
                std::cout << "\n";
                for (int wi = 0; wi < g_kw_n; ++wi) {
                    std::cout << "[KUEDWR] addr=0x" << std::hex << g_kw[wi].addr << " rip=0x" << g_kw[wi].rip
                              << " sz=" << std::dec << g_kw[wi].size << " val=0x" << std::hex << g_kw[wi].val
                              << "\n";
                }
                if (const char* bd = std::getenv("KESTREL_KUED_BLOCKDUMP")) {
                    if (FILE* bf = std::fopen(bd, "wb")) {
                        for (std::uint64_t bi = 0; bi < g_kblocks; ++bi) {
                            const std::uint64_t a = g_kring[bi & 16383ULL];
                            std::fwrite(&a, 1, 8, bf);
                        }
                        std::fclose(bf);
                    }
                }
                std::cout << "[KUEDTR] last:";
                const std::uint64_t nshow = g_kblocks < 1024 ? g_kblocks : 1024;
                for (std::uint64_t bi = g_kblocks - nshow; bi < g_kblocks; ++bi) {
                    const std::uint64_t a = g_kring[bi & 16383ULL];
                    if (a >= kDllBase && a < kDllBase + 0x1200000ULL) {
                        std::cout << " d+0x" << std::hex << (a - kDllBase);
                    } else if (a >= kExeBase && a < kExeBase + 0x10000000ULL) {
                        std::cout << " e+0x" << std::hex << (a - kExeBase);
                    } else {
                        std::cout << " 0x" << std::hex << a;
                    }
                }
                std::cout << std::dec << "\n";
            }
        };
        auto run_kued = [&](std::uint32_t kued_rva, std::uint32_t rva) {
            std::uint64_t ex0 = 8ULL;
            if (const char* ei = std::getenv("KESTREL_KUED_EXINFO0")) {
                ex0 = std::strtoull(ei, nullptr, 0);
            }
            run_kued_va(kued_rva, kExeBase + rva, 0, ex0, ~0ULL - 1ULL);
        };

        // Locate .text section in RobloxPlayerBeta.exe
        auto* e_dos = reinterpret_cast<IMAGE_DOS_HEADER*>(raw_exe.data());
        auto* e_nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(raw_exe.data() + e_dos->e_lfanew);
        auto* e_sec = IMAGE_FIRST_SECTION(e_nt);
        std::uint32_t text_rva = 0, text_end = 0, text_vsz_end = 0, text_raw = 0, text_raw_sz = 0;
        WORD text_idx = 0;
        for (WORD i = 0; i < e_nt->FileHeader.NumberOfSections; ++i) {
            if (std::strncmp(reinterpret_cast<const char*>(e_sec[i].Name), ".text", 5) == 0) {
                text_rva = e_sec[i].VirtualAddress;
                text_end = text_rva + ((e_sec[i].Misc.VirtualSize + 0xFFFU) & ~0xFFFU);
                // A-RESUME 1b: true .text end from section VirtualSize (not the page-rounded end).
                text_vsz_end = text_rva + e_sec[i].Misc.VirtualSize;
                text_raw = e_sec[i].PointerToRawData;
                text_raw_sz = e_sec[i].SizeOfRawData;
                text_idx = i;
                break;
            }
        }

        // Raw on-disk page bytes (from the original CDN image) for any RVA in a section.
        auto raw_page_bytes = [&](std::uint32_t rva, std::uint8_t* dst) -> bool {
            for (WORD i = 0; i < e_nt->FileHeader.NumberOfSections; ++i) {
                const std::uint32_t va = e_sec[i].VirtualAddress;
                const std::uint32_t vsz = e_sec[i].Misc.VirtualSize;
                if (rva < va || rva + 0x1000U > va + ((vsz + 0xFFFU) & ~0xFFFU)) continue;
                std::memset(dst, 0, 0x1000U);
                const std::uint32_t off_in_sec = rva - va;
                const std::uint32_t raw_avail =
                    (e_sec[i].SizeOfRawData > off_in_sec) ? (e_sec[i].SizeOfRawData - off_in_sec) : 0U;
                const std::uint32_t off = e_sec[i].PointerToRawData + off_in_sec;
                if (off < raw_exe.size() && raw_avail != 0) {
                    const std::size_t n = std::min<std::size_t>(
                        {0x1000U, raw_avail, raw_exe.size() - off});
                    std::memcpy(dst, raw_exe.data() + off, n);
                }
                return true;
            }
            return false;
        };

        // Auto-resolve KuedHandler RVA from .byfron __chkstk prologues
        std::vector<std::uint32_t> kued_cands;
        // Version-robust: find the handler's call stub (lea rcx,[rsp+0x4f0]; mov rdx,rsp;
        // call Kued) and use the direct call target as the first candidate.
        {
            const std::uint32_t stub = find_aob_rva(dll_pe.image, {
                0xFC, 0x48, 0x8D, 0x8C, 0x24, 0xF0, 0x04, 0x00, 0x00,
                0x48, 0x89, 0xE2, 0xE8, -1, -1, -1, -1});
            if (stub != 0 && stub + 17 <= dll_pe.image.size()) {
                std::int32_t rel = 0;
                std::memcpy(&rel, dll_pe.image.data() + stub + 13, 4);
                const std::uint32_t tgt = static_cast<std::uint32_t>(
                    static_cast<std::int64_t>(stub) + 17 + rel);
                if (tgt > stub && tgt < dll_pe.size_of_image) {
                    kued_cands.push_back(tgt);
                    std::cout << "[+] Kued stub at dll+0x" << std::hex << stub
                              << " -> target dll+0x" << tgt << std::dec << "\n";
                }
            }
        }
        if (st.kued_target >= kDllBase && st.kued_target < kDllBase + dll_pe.size_of_image) {
            const std::uint32_t tgt = static_cast<std::uint32_t>(st.kued_target - kDllBase);
            if (std::find(kued_cands.begin(), kued_cands.end(), tgt) == kued_cands.end())
                kued_cands.push_back(tgt);
        }
        std::uint32_t byf_va = 0, byf_end = 0;
        for (WORD i = 0; i < d_nt->FileHeader.NumberOfSections; ++i) {
            auto* ds = IMAGE_FIRST_SECTION(d_nt);
            if (std::strncmp(reinterpret_cast<const char*>(ds[i].Name), ".byfron", 7) == 0) {
                byf_va = ds[i].VirtualAddress;
                byf_end = byf_va + ds[i].Misc.VirtualSize;
                break;
            }
        }
        if (byf_va != 0) {
            for (std::uint32_t pos = byf_va + 10; pos + 3 <= byf_end; ++pos) {
                if (dll_pe.image[pos] == 0x48 && dll_pe.image[pos + 1] == 0x29 && dll_pe.image[pos + 2] == 0xC4 &&
                    dll_pe.image[pos - 10] == 0xB8 && dll_pe.image[pos - 5] == 0xE8) {
                    std::uint32_t fn = pos - 10;
                    while (fn > byf_va) {
                        if (fn >= byf_va + 2 && dll_pe.image[fn - 2] == 0x41 &&
                            dll_pe.image[fn - 1] >= 0x50 && dll_pe.image[fn - 1] <= 0x57) {
                            fn -= 2;
                        } else if (dll_pe.image[fn - 1] >= 0x50 && dll_pe.image[fn - 1] <= 0x57) {
                            fn -= 1;
                        } else {
                            break;
                        }
                    }
                    kued_cands.push_back(fn);
                }
            }
        }

        std::vector<std::uint8_t> decrypted_text(text_end - text_rva, 0);
        uc_mem_read(uc, kExeBase + text_rva, decrypted_text.data(), decrypted_text.size());
        st.out_text = &decrypted_text;
        st.out_text_rva = text_rva;
        st.out_text_end = text_end;

        std::vector<std::uint32_t> probe_rvas;
        std::size_t before_enc = 0, total_pages = 0;
        for (std::uint32_t rva = text_rva; rva + 0x1000U <= text_end; rva += 0x1000U) {
            ++total_pages;
            if (calc_entropy(decrypted_text.data() + (rva - text_rva), 0x1000) > 7.2) {
                ++before_enc;
                if (probe_rvas.size() < 4) probe_rvas.push_back(rva);
            }
        }

        std::uint32_t kued_rva = 0;
        for (std::uint32_t probe_rva : probe_rvas) {
            std::uint8_t orig_probe[0x1000]{};
            std::memcpy(orig_probe, decrypted_text.data() + (probe_rva - text_rva), sizeof(orig_probe));
            for (std::uint32_t cand : kued_cands) {
                run_kued(cand, probe_rva);
                if (kued_dbg) {
                    std::uint8_t curpg[0x1000]{};
                    uc_mem_read(uc, kExeBase + probe_rva, curpg, sizeof(curpg));
                    std::uint8_t secpg[0x1000]{};
                    if (st.secret_base != 0) uc_mem_read(uc, st.secret_base + probe_rva, secpg, sizeof(secpg));
                    int de = 0, ds = 0, dout = 0;
                    for (std::size_t bi = 0; bi < sizeof(curpg); ++bi) {
                        if (curpg[bi] != orig_probe[bi]) ++de;
                        if (secpg[bi] != orig_probe[bi]) ++ds;
                    }
                    for (std::size_t bi = 0; bi < sizeof(orig_probe); ++bi) {
                        if (orig_probe[bi] != decrypted_text[(probe_rva - text_rva) + bi]) ++dout;
                    }
                    std::cout << "[KUEDDBG] after cand=dll+0x" << std::hex << cand
                              << " probe=0x" << probe_rva << " diff_exe=" << std::dec << de
                              << " diff_secret=" << ds << " diff_out=" << dout
                              << " exe0=" << static_cast<int>(curpg[0]) << "," << static_cast<int>(curpg[1])
                              << " secret0=" << static_cast<int>(secpg[0]) << "," << static_cast<int>(secpg[1])
                              << " out0=" << static_cast<int>(decrypted_text[(probe_rva - text_rva)])
                              << " orig0=" << static_cast<int>(orig_probe[0]) << "\n";
                }
                if (std::memcmp(orig_probe, decrypted_text.data() + (probe_rva - text_rva), sizeof(orig_probe)) != 0) {
                    kued_rva = cand;
                    break;
                }
            }
            if (kued_rva != 0) break;
        }

        if (std::getenv("KESTREL_KUED_KEYTEST") != nullptr) {
            struct KTest { const char* nm; int bits; std::uint32_t frva; std::uint64_t info0, info1, ret; };
            const KTest ktests[] = {
                {"base", 0, 0x1000, 8ULL, ~0ULL - 1ULL, 0},
                {"rva2000", 0, 0x2000, 8ULL, ~0ULL - 1ULL, 0},
                {"rva8000", 0, 0x8000, 8ULL, ~0ULL - 1ULL, 0},
                {"info0_0", 0, 0x1000, 0ULL, ~0ULL - 1ULL, 0},
                {"info1_0", 0, 0x1000, 8ULL, 0ULL, 0},
                {"ret1000", 0, 0x1000, 8ULL, ~0ULL - 1ULL, kExeBase + 0x1000ULL},
                {"teb48", 16, 0x1000, 8ULL, ~0ULL - 1ULL, 0},
            };
            for (const auto& kt : ktests) {
                g_kkey_label = kt.nm;
                run_kued_va(0x5d1d40ULL, kExeBase + kt.frva, kt.ret, kt.info0, kt.info1, kt.bits);
            }
        }
        if (kued_rva == 0) {
            std::cerr << "[!] Failed to auto-resolve KuedHandler offline.\n";
        } else {
            st.kued_rva = kued_rva;
            std::cout << "[+] Auto-resolved KuedHandler=0x" << std::hex << kued_rva
                      << " SecretBase=0x" << st.secret_base << std::dec
                      << " | Encrypted pages (>7.2): " << before_enc << "/" << total_pages << "\n";
            if (const char* it3 = std::getenv("KESTREL_KUED_INT3TEST")) {
                // Breakpoint-exception probe of the Kued handler (same framing as Pass 4).
                const std::uint32_t trva = static_cast<std::uint32_t>(std::strtoul(it3, nullptr, 0));
                uc_mem_write(uc, kExeBase + text_rva, decrypted_text.data(), decrypted_text.size());
                dt.orig_pages.clear();
                auto seed_records_test = [&]() {
                    seed_records_for_call(uc, trva >> 12);
                };
                const std::uint32_t ivecs[6] = {0x202U, 0x242U, 0x203U, 0x282U, 0xA02U, 0x206U};
                for (int vi = 0; vi < 6; ++vi) {
                    if (!dt.orig_pages.empty()) {
                        for (const auto& kv : dt.orig_pages) uc_mem_write(uc, kv.first, kv.second.data(), 0x1000);
                        dt.orig_pages.clear();
                    }
                    seed_records_test();
                    uc_context_restore(uc, snap_ctx);
                    { const std::uint64_t teb_b = kTebBase; uc_reg_write(uc, UC_X86_REG_GS_BASE, &teb_b); }
                    st.heap_ptr = snap_heap;
                    st.virt_ptr = snap_virt;
                    st.resume_rip = 0;
                    const std::uint64_t fva = kExeBase + trva;
                    std::vector<std::uint8_t> pa2(0x4D0, 0);
                    *reinterpret_cast<std::uint32_t*>(pa2.data() + 0x30) = 0x10001F;
                    *reinterpret_cast<std::uint16_t*>(pa2.data() + 0x38) = 0x33;
                    *reinterpret_cast<std::uint16_t*>(pa2.data() + 0x42) = 0x2B;
                    *reinterpret_cast<std::uint32_t*>(pa2.data() + 0x44) = ivecs[vi];
                    *reinterpret_cast<std::uint64_t*>(pa2.data() + 0x98) = kStackBase + 0x90000ULL;
                    *reinterpret_cast<std::uint64_t*>(pa2.data() + 0xF8) = fva;
                    std::vector<std::uint8_t> pa1(0x98, 0);
                    *reinterpret_cast<std::uint32_t*>(pa1.data() + 0x00) = 0x80000003U;
                    *reinterpret_cast<std::uint32_t*>(pa1.data() + 0x18) = 1;
                    *reinterpret_cast<std::uint64_t*>(pa1.data() + 0x10) = fva;
                    *reinterpret_cast<std::uint64_t*>(pa1.data() + 0x28) = fva;
                    uc_mem_write(uc, ravasp, pa2.data(), pa2.size());
                    uc_mem_write(uc, ravasp + 0x4D0, stk_hdr, sizeof(stk_hdr));
                    uc_mem_write(uc, ravasp + 0x4F0, pa1.data(), pa1.size());
                    const std::uint64_t pframe[5] = {fva, 0x33, ivecs[vi], kStackBase + 0x90000ULL, 0x2B};
                    uc_mem_write(uc, ravasp + 0x4F0 + 0xA0, pframe, sizeof(pframe));
                    uc_mem_write(uc, ravasp - 8, &kRetStop, 8);
                    const std::uint64_t prsp = ravasp - 8, prcx = ravasp + 0x4F0, prdx = ravasp;
                    uc_reg_write(uc, UC_X86_REG_RSP, &prsp);
                    uc_reg_write(uc, UC_X86_REG_RCX, &prcx);
                    uc_reg_write(uc, UC_X86_REG_RDX, &prdx);
                    const std::uint64_t pef = 0x202;
                    uc_reg_write(uc, UC_X86_REG_EFLAGS, &pef);
                    st.lazy_iat_mode = true;
                    st.probe_mode = true;
                    st.last_ntcontinue_rip = 0;
                    std::uint64_t cur = kDllBase + kued_rva;
                    bool exhausted = false;
                    int steps = 0;
                    uc_err perr = UC_ERR_OK;
                    for (int step = 0; step < kProbeStepBudget; ++step) {
                        steps = step + 1;
                        st.resume_rip = 0;
                        perr = uc_emu_start(uc, cur, kRetStop, 300000000ULL, 100000);
                        if (st.resume_rip != 0) {
                            cur = st.resume_rip;
                            if (step + 1 == kProbeStepBudget) exhausted = true;
                            continue;
                        }
                        break;
                    }
                    st.lazy_iat_mode = false;
                    st.probe_mode = false;
                    std::uint64_t nrip = 0, nrsp = 0, rrip = 0;
                    uc_mem_read(uc, ravasp + 0xF8, &nrip, 8);
                    uc_mem_read(uc, ravasp + 0x98, &nrsp, 8);
                    uc_reg_read(uc, UC_X86_REG_RIP, &rrip);
                    std::cout << "[INT3TEST] rva=0x" << std::hex << trva << " vec=0x" << ivecs[vi]
                              << " err=" << std::dec << static_cast<int>(perr)
                              << " exhausted=" << exhausted << " steps=" << steps
                              << " ctx_rip=0x" << std::hex << nrip << " ctx_rsp=0x" << nrsp
                              << " reg_rip=0x" << rrip << " ret=0x" << kRetStop << std::dec << "\n";
                }
                return 0;
            }
            if (std::getenv("KESTREL_STOP_AFTER_KUED") != nullptr) return 0;

            // Extract original .pdata decrypted by Hyperion DllMain in heap/virt
            std::uint32_t pd_rva = 0, pd_sz = 0;
            for (WORD i = 0; i < e_nt->FileHeader.NumberOfSections; ++i) {
                if (e_sec[i].Name[0] == '\0' && e_sec[i].Misc.VirtualSize > 0x10000) {
                    pd_rva = e_sec[i].VirtualAddress;
                    pd_sz = e_sec[i].Misc.VirtualSize;
                    break;
                }
            }
            std::vector<std::uint8_t> recovered_pdata;
            if (pd_rva != 0 && pd_sz >= 24) {
                auto scan_pdata = [&](std::uint64_t base, std::uint64_t sz) {
                    if (!recovered_pdata.empty()) return;
                    const std::uint64_t chunk = 16ULL * 1024 * 1024;
                    for (std::uint64_t off = 0; off < sz; off += chunk) {
                        const std::uint64_t cur_sz = std::min<std::uint64_t>(chunk, sz - off);
                        std::vector<std::uint8_t> mem(cur_sz);
                        if (uc_mem_read(uc, base + off, mem.data(), cur_sz) != UC_ERR_OK) continue;
                        for (std::size_t i = 0; i + 24 <= cur_sz; i += 4) {
                            std::uint32_t b0, e0, u0, b1;
                            std::memcpy(&b0, mem.data() + i, 4);
                            std::memcpy(&e0, mem.data() + i + 4, 4);
                            std::memcpy(&u0, mem.data() + i + 8, 4);
                            std::memcpy(&b1, mem.data() + i + 12, 4);
                            if (b0 == text_rva && e0 > text_rva && e0 < text_rva + 0x2000U &&
                                u0 >= text_end && u0 < pd_rva && b1 >= e0 && b1 < text_rva + 0x3000U) {
                                std::vector<std::uint8_t> cand(pd_sz);
                                if (uc_mem_read(uc, base + off + i, cand.data(), pd_sz) == UC_ERR_OK) {
                                    const std::size_t last_off = (static_cast<std::size_t>(pd_sz) / 12U - 1U) * 12U;
                                    std::uint32_t lb = 0, le = 0;
                                    std::memcpy(&lb, cand.data() + last_off, 4);
                                    std::memcpy(&le, cand.data() + last_off + 4, 4);
                                    if (lb >= text_rva && lb < le && le <= text_end) {
                                        recovered_pdata = std::move(cand);
                                        std::cout << "[+] Extracted original .pdata from Hyperion memory: 0x"
                                                  << std::hex << (base + off + i) << std::dec
                                                  << " (" << (pd_sz / 12U) << " entries)\n";
                                        return;
                                    }
                                }
                            }
                        }
                    }
                };
                scan_pdata(kHeapBase, st.heap_ptr - kHeapBase);
                scan_pdata(0x40000000ULL, st.virt_ptr - 0x40000000ULL);
            }
            if (const char* pdd = std::getenv("KESTREL_PDATA_DUMP")) {
                if (!recovered_pdata.empty()) {
                    std::ofstream f(pdd, std::ios::binary);
                    f.write(reinterpret_cast<const char*>(recovered_pdata.data()),
                            static_cast<std::streamsize>(recovered_pdata.size()));
                    std::cout << "[PDUMP] wrote " << recovered_pdata.size() << " bytes to " << pdd << "\n";
                } else {
                    std::cout << "[PDUMP] no pdata recovered\n";
                }
            }
            if (std::getenv("KESTREL_STOP_AFTER_PDATA") != nullptr) return 0;
            const auto t0 = std::chrono::steady_clock::now();

            // Pass 1: 32KB (8-page) cluster decryption
            std::vector<std::uint32_t> clusters;
            for (std::uint32_t c = text_rva; c < text_end; c += 0x8000U) {
                bool need = false;
                for (std::uint32_t p = c; p < c + 0x8000U && p + 0x1000U <= text_end; p += 0x1000U) {
                    if (calc_entropy(decrypted_text.data() + (p - text_rva), 0x1000) > 7.2) {
                        need = true;
                        break;
                    }
                }
                if (need) clusters.push_back(c);
            }

            const unsigned int n_p1_cfg = worker_limit();
            std::cout << "[*] Pass 1: decrypting " << clusters.size() << " clusters (" << n_p1_cfg << " workers)...\n";
            if (!dt.orig_pages.empty()) {
                for (const auto& kv : dt.orig_pages) uc_mem_write(uc, kv.first, kv.second.data(), 0x1000);
                dt.orig_pages.clear();
            }
            uc_context_restore(uc, snap_ctx);
            { const std::uint64_t teb_b = kTebBase; uc_reg_write(uc, UC_X86_REG_GS_BASE, &teb_b); }
            st.heap_ptr = snap_heap;
            st.virt_ptr = snap_virt;
            MainSnapshot p1_snap;
            log_mem("pre_pass1");
            if (!clusters.empty() && capture_main_snapshot(uc, p1_snap, snap_heap)) {
                log_mem("pass1_snapshot");
                const unsigned int n_p1 = n_p1_cfg;
                std::atomic<std::size_t> next_c{0};
                std::vector<std::thread> p1_threads;
                // Per-worker page sink + deterministic merge: workers never write shared output.
                std::vector<std::unordered_map<std::uint32_t, std::vector<std::uint8_t>>> p1_sinks(n_p1);
                std::vector<DecryptHookLog> p1_logs(n_p1);
                for (unsigned int wi = 0; wi < n_p1; ++wi) {
                    p1_threads.emplace_back([&, wi]() {
                        OfflineWorker w;
                        if (!clone_offline_worker(st, p1_snap, snap_heap, snap_virt, exe_pe.size_of_image, w)) {
                            destroy_offline_worker(w);
                            return;
                        }
                        auto& local_pages = p1_sinks[wi];
                        w.st.out_text = nullptr;
                        w.st.out_text_rva = 0;
                        w.st.out_text_end = 0;
                        w.st.page_sink = &local_pages;
                        w.st.shadow = nullptr; // page shadow is captured at the deterministic merge
                        w.st.decrypt_log = &p1_logs[wi];
                        w.st.decrypt_worker = wi;
                        w.st.quiet = true;
                        // FIX 1a: each cluster must be a pure function of its own pages.
                        // Snapshot the pristine worker EmuState and track every write in every
                        // region so cluster entry can restore both memory and EmuState fully
                        // (sections, fls_slots, heap/virt cursors, tsc, counters, ...).
                        const EmuState st_pristine = w.st;
                        w.dt.exe_lo = 0;
                        w.dt.exe_hi = 0;
                        uc_hook h_dirty_all = 0;
                        uc_hook_add(w.uc, &h_dirty_all, UC_HOOK_MEM_WRITE,
                                    reinterpret_cast<void*>(+[](uc_engine* u, uc_mem_type, std::uint64_t addr,
                                                               int size, std::int64_t, void* ud) {
                                        auto* d = reinterpret_cast<DirtyTracker*>(ud);
                                        const std::uint64_t pg0 = addr & ~0xFFFULL;
                                        const std::uint64_t pg1 = (addr + static_cast<std::uint64_t>(std::max(1, size)) - 1ULL) & ~0xFFFULL;
                                        for (std::uint64_t pg = pg0; pg <= pg1; pg += 0x1000ULL) {
                                            if (d->orig_pages.find(pg) == d->orig_pages.end()) {
                                                std::vector<std::uint8_t> buf(0x1000);
                                                if (uc_mem_read(u, pg, buf.data(), 0x1000) == UC_ERR_OK) {
                                                    d->orig_pages.emplace(pg, std::move(buf));
                                                }
                                            }
                                        }
                                    }),
                                    &w.dt, 1, 0);
                        std::vector<std::uint8_t> la2(0x4D0, 0);
                        *reinterpret_cast<std::uint32_t*>(la2.data() + 0x30) = 0x10001F;
                        *reinterpret_cast<std::uint16_t*>(la2.data() + 0x38) = 0x33;
                        *reinterpret_cast<std::uint16_t*>(la2.data() + 0x42) = 0x2B;
                        *reinterpret_cast<std::uint32_t*>(la2.data() + 0x44) = 0x10202;
                        *reinterpret_cast<std::uint64_t*>(la2.data() + 0x98) = kStackBase + 0x90000ULL;
                        std::vector<std::uint8_t> la1(0x98, 0);
                        *reinterpret_cast<std::uint32_t*>(la1.data() + 0x00) = 0xC0000005U;
                        *reinterpret_cast<std::uint32_t*>(la1.data() + 0x18) = 2;
                        *reinterpret_cast<std::uint64_t*>(la1.data() + 0x20) = 8;
                        const std::uint64_t ravasp_w = kStackBase + 0x80000ULL;
                        const std::uint32_t lstk_hdr[4] = {0xFFFFFB30U, 0x4D0U, 0xFFFFFB30U, 0x4D0U};
                        // Static round-robin partition: worker wi always processes clusters
                        // wi, wi+n_p1, wi+2*n_p1, ... in the same order every run. Workers retain
                        // some emulation state across clusters, so dynamic work stealing would
                        // make each page's decrypted contents depend on scheduling.
                        for (std::size_t idx = wi; idx < clusters.size(); idx += n_p1) {
                            const std::uint64_t fva = kExeBase + clusters[idx];
                            if (!w.dt.orig_pages.empty()) {
                                for (const auto& kv : w.dt.orig_pages) uc_mem_write(w.uc, kv.first, kv.second.data(), 0x1000);
                                w.dt.orig_pages.clear();
                            }
                            if (!w.snap_stack.empty()) {
                                uc_mem_write(w.uc, kStackBase + 0x7C000ULL, w.snap_stack.data(), w.snap_stack.size());
                            }
                            uc_context_restore(w.uc, w.snap_ctx);
                            const std::uint64_t teb_b = kTebBase;
                            uc_reg_write(w.uc, UC_X86_REG_GS_BASE, &teb_b);
                            w.st = st_pristine;  // full reset (keeps uc + page_sink pointers)
                            seed_records_for_call(w.uc, clusters[idx] >> 12);
                            *reinterpret_cast<std::uint64_t*>(la2.data() + 0xF8) = fva;
                            uc_mem_write(w.uc, ravasp_w, la2.data(), la2.size());
                            uc_mem_write(w.uc, ravasp_w + 0x4D0, lstk_hdr, sizeof(lstk_hdr));
                            *reinterpret_cast<std::uint64_t*>(la1.data() + 0x10) = fva;
                            *reinterpret_cast<std::uint64_t*>(la1.data() + 0x28) = fva;
                            uc_mem_write(w.uc, ravasp_w + 0x4F0, la1.data(), la1.size());
                            const std::uint64_t frame[5] = {fva, 0x33, 0x10202, kStackBase + 0x90000ULL, 0x2B};
                            uc_mem_write(w.uc, ravasp_w + 0x4F0 + 0xA0, frame, sizeof(frame));
                            uc_mem_write(w.uc, ravasp_w - 8, &kRetStop, 8);
                            const std::uint64_t eflags = 0x202;
                            uc_reg_write(w.uc, UC_X86_REG_EFLAGS, &eflags);
                            const std::uint64_t rsp_k = ravasp_w - 8, rcx_k = ravasp_w + 0x4F0, rdx_k = ravasp_w;
                            uc_reg_write(w.uc, UC_X86_REG_RSP, &rsp_k);
                            uc_reg_write(w.uc, UC_X86_REG_RCX, &rcx_k);
                            uc_reg_write(w.uc, UC_X86_REG_RDX, &rdx_k);
                            std::uint64_t cur = kDllBase + kued_rva;
                            for (int step = 0; step < 64; ++step) {
                                w.st.resume_rip = 0;
                                uc_emu_start(w.uc, cur, kRetStop, 300000000ULL, 2000000);
                                if (w.st.resume_rip != 0) { cur = w.st.resume_rip; continue; }
                                break;
                            }
                        }
                        if (h_dirty_all) uc_hook_del(w.uc, h_dirty_all);
                        destroy_offline_worker(w);
                    });
                }
                for (auto& t : p1_threads) t.join();
                // Workers copied what they need into their own Unicorn instances; drop the
                // ~0.8 GB host snapshot before merging so it does not overlap the next phase.
                p1_snap.regions.clear();
                p1_snap.regions.shrink_to_fit();
                log_mem("pass1_workers_done");
                for (unsigned int wi = 0; wi < n_p1; ++wi) {
                    for (auto& f : p1_logs[wi].fires) decrypt_log.fires.push_back(f);
                    for (auto& sf : p1_logs[wi].site_fires) decrypt_log.site_fires.push_back(sf);
                    for (const auto& kv : p1_logs[wi].hist) decrypt_log.hist[kv.first] += kv.second;
                }
                // Deterministic merge of the per-worker sinks: pages are applied in ascending RVA order.
                // Raw-equal copies are ignored when a non-raw copy exists; if two workers produced
                // distinct non-raw copies for the same page, the lexicographically smallest one wins
                // and the conflict is counted.
                std::map<std::uint32_t, std::vector<std::vector<std::uint8_t>>> all_pages;
                for (auto& sink : p1_sinks) {
                    for (auto& kv : sink) all_pages[kv.first].push_back(std::move(kv.second));
                    sink.clear();
                }
                std::size_t p1_written = 0, p1_conflicts = 0;
                for (auto& kv : all_pages) {
                    const std::uint32_t rva = kv.first;
                    if (rva < text_rva || rva + 0x1000U > text_end) continue;
                    std::uint8_t rawp[0x1000];
                    const bool have_raw = raw_page_bytes(rva, rawp);
                    std::vector<const std::vector<std::uint8_t>*> good;
                    for (auto& pg : kv.second) {
                        if (pg.size() != 0x1000U) continue;
                        if (have_raw && std::memcmp(pg.data(), rawp, 0x1000U) == 0) continue;
                        bool dup = false;
                        for (const auto* g : good) if (std::memcmp(g->data(), pg.data(), 0x1000U) == 0) { dup = true; break; }
                        if (!dup) good.push_back(&pg);
                    }
                    if (good.empty()) continue;
                    const std::vector<std::uint8_t>* pick = good[0];
                    if (good.size() > 1) {
                        ++p1_conflicts;
                        for (const auto* g : good) {
                            if (std::lexicographical_compare(g->begin(), g->end(), pick->begin(), pick->end())) pick = g;
                        }
                    }
                    capture_shadow_page(rva, pick->data());
                    std::memcpy(decrypted_text.data() + (rva - text_rva), pick->data(), 0x1000U);
                    ++p1_written;
                }
                std::cout << "  [Pass 1 merge] pages=" << p1_written << " conflicts=" << p1_conflicts << "\n";
                const double sec = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
                std::cout << "  [" << clusters.size() << "/" << clusters.size() << "] "
                          << std::fixed << std::setprecision(1) << sec << "s\n";
            } else {
                for (std::size_t i = 0; i < clusters.size(); ++i) {
                    run_kued(kued_rva, clusters[i]);
                }
            }

            // Pass 2: non-faulting full-page read out of the SecretBase view for any page still equal to raw.
            // No page-start fault is raised: the secret_base alias is read with uc_mem_read into a scratch
            // buffer, mirroring NtReadVirtualMemory(page, 0x1000) without faulting.
            auto secret_page_differs_from_raw = [&](std::uint32_t rva, const std::uint8_t* rawp,
                                                    std::uint8_t* scratch) -> bool {
                if (uc_mem_read(uc, st.secret_base + rva, scratch, 0x1000) != UC_ERR_OK) return false;
                return std::memcmp(scratch, rawp, 0x1000) != 0;
            };
            {
                std::size_t p2_fixed = 0, p2_surv = 0;
                std::vector<std::uint32_t> surviving;
                for (std::uint32_t rva = text_rva; rva + 0x1000U <= text_end; rva += 0x1000U) {
                    std::uint8_t rawp[0x1000], scratch[0x1000];
                    if (!raw_page_bytes(rva, rawp)) continue;
                    if (std::memcmp(decrypted_text.data() + (rva - text_rva), rawp, 0x1000) != 0) continue;
                    if (secret_page_differs_from_raw(rva, rawp, scratch)) {
                        capture_shadow_page(rva, scratch);
                        std::memcpy(decrypted_text.data() + (rva - text_rva), scratch, 0x1000);
                        ++p2_fixed;
                    } else {
                        surviving.push_back(rva);
                        ++p2_surv;
                    }
                }
                std::cout << "[*] Pass 2: non-faulting SecretBase full-page read: fixed=" << p2_fixed
                          << " surviving=" << p2_surv << "\n";
                // Pass 3: anchored fault retries on the FAILING page's own +0x100 / +0x800 only
                // (never a page-start fault that could land in the next 4KB). After each retry the full
                // page is read out of SecretBase non-faultingly into a scratch buffer.
                std::size_t p3_fixed = 0;
                for (std::uint32_t rva : surviving) {
                    std::uint8_t rawp[0x1000], scratch[0x1000];
                    if (!raw_page_bytes(rva, rawp)) continue;
                    run_kued(kued_rva, rva + 0x100U);
                    if (secret_page_differs_from_raw(rva, rawp, scratch)) {
                        capture_shadow_page(rva, scratch);
                        std::memcpy(decrypted_text.data() + (rva - text_rva), scratch, 0x1000);
                        ++p3_fixed;
                        continue;
                    }
                    run_kued(kued_rva, rva + 0x800U);
                    if (secret_page_differs_from_raw(rva, rawp, scratch)) {
                        capture_shadow_page(rva, scratch);
                        std::memcpy(decrypted_text.data() + (rva - text_rva), scratch, 0x1000);
                        ++p3_fixed;
                    }
                }
                if (!surviving.empty()) {
                    std::cout << "[*] Pass 3: anchored +0x100/+0x800 retries on " << surviving.size()
                              << " failing pages: fixed=" << p3_fixed
                              << " still_raw=" << (surviving.size() - p3_fixed) << "\n";
                }
            }

            // Extra KuedHandler calls on arbitrary page RVAs (data-page handler probe).
            if (const char* ke = std::getenv("KESTREL_KUED_EXTRA")) {
                if (*ke != '\0') {
                    RefPageImage krf;
                    const bool khr = !ref_path.empty() && krf.load(ref_path);
                    std::string ks(ke);
                    std::size_t kp = 0;
                    while (kp < ks.size()) {
                        std::size_t kc = ks.find(',', kp);
                        if (kc == std::string::npos) kc = ks.size();
                        std::string item = ks.substr(kp, kc - kp);
                        kp = kc + 1;
                        if (item.empty()) continue;
                        const std::uint32_t rva =
                            static_cast<std::uint32_t>(std::strtoul(item.c_str(), nullptr, 0));
                        std::uint8_t rawp[0x1000];
                        if (!raw_page_bytes(rva, rawp)) continue;
                        run_kued(kued_rva, rva);
                        std::uint8_t secp[0x1000] = {};
                        const bool sr = st.secret_base != 0 &&
                            uc_mem_read(uc, st.secret_base + rva, secp, 0x1000) == UC_ERR_OK;
                        std::size_t draw = 0x1000, dref = 0x1000;
                        if (sr) {
                            draw = 0;
                            for (int i = 0; i < 0x1000; ++i) if (secp[i] != rawp[i]) ++draw;
                        }
                        if (sr && khr) {
                            std::uint8_t rp[0x1000];
                            if (krf.page(rva, rp)) {
                                dref = 0;
                                for (int i = 0; i < 0x1000; ++i) if (secp[i] != rp[i]) ++dref;
                            }
                        }
                        std::cout << "[KUED-EXTRA] rva=0x" << std::hex << rva
                                  << " secret_ok=" << (sr ? 1 : 0) << " diff_raw=" << std::dec << draw
                                  << " diff_ref=" << dref << " head=" << p4_hex(secp, 32) << "\n";
                    }
                }
            }

            // probe5 3a: capture the 0x3000 plaintext before Pass 4 INT3 trap patching so the
            // forced-output gate compares against the pure decrypt transform output.
            std::vector<std::uint8_t> pre_int3_3000;
            if (text_rva <= 0x3000U && 0x3000U + 0x1000U <= text_rva + decrypted_text.size()) {
                pre_int3_3000.assign(decrypted_text.begin() + (0x3000U - text_rva),
                                     decrypted_text.begin() + (0x3000U - text_rva) + 0x1000U);
            }
            if (std::getenv("KESTREL_P5_TPLDUMP") != nullptr) {
                const fs::path tbase = !out_override.empty()
                    ? out_override
                    : ((argc > 2) ? fs::path(argv[2])
                                  : (raw_dir.parent_path() / "RobloxPlayerBeta.exe.offline_decrypted.exe"));
                std::lock_guard<std::mutex> lk(g_p5_mu);
                {
                    std::ofstream pf(tbase.string() + ".tpl.txt");
                    pf << "setup_hits=" << g_p5_setup_hits.load() << "\n";
                    for (auto c : g_p5_setup_callers) {
                        pf << "caller=0x" << std::hex << c;
                        if (c >= kDllBase && c < kDllBase + 0x2000000ULL) {
                            pf << " (dll+0x" << std::hex << (c - kDllBase) << ")";
                        }
                        pf << "\n";
                    }
                    for (int i = 0; i < 8; ++i) {
                        pf << "tpl " << i << " 0x" << std::hex << kP5TplRvas[i]
                           << " valid=" << (g_p5_tpl[i].valid ? 1 : 0) << "\n";
                        if (!g_p5_tpl[i].valid) continue;
                        pf << "  regs";
                        for (int r = 0; r < 16; ++r) pf << " r" << std::dec << r << "=0x" << std::hex << g_p5_tpl[i].gpr[r];
                        pf << "\n";
                        for (std::uint32_t off : {0x8u, 0x1b8u, 0x1c8u, 0x1d0u, 0x2a8u, 0x3e0u,
                                                  0x588u, 0x680u, 0x6b0u, 0x1078u, 0x1178u,
                                                  0x11d0u, 0x1250u, 0x1278u, 0x1370u}) {
                            std::uint64_t v = 0;
                            std::memcpy(&v, g_p5_tpl[i].frame.data() + off, 8);
                            pf << "  f" << std::hex << off << "=0x" << v;
                        }
                        pf << std::dec << "\n";
                        a3_write_tpl(tbase.string() + ".tpl" + std::to_string(i) + ".bin",
                                     g_p5_tpl[i]);
                    }
                }
                if (pre_int3_3000.size() == 0x1000U) {
                    std::ofstream f(tbase.string() + ".pre3000.bin", std::ios::binary);
                    f.write(reinterpret_cast<const char*>(pre_int3_3000.data()), 0x1000);
                }
                if (g_p5_rt_code.size() == 0x2000) {
                    std::ofstream f(tbase.string() + ".rt614000.bin", std::ios::binary);
                    f.write(reinterpret_cast<const char*>(g_p5_rt_code.data()), 0x2000);
                }
                {
                    std::ofstream pf2(tbase.string() + ".tpl2.txt");
                    pf2 << "setup2_hits=" << g_p5_setup2_hits.load()
                        << " valid=" << (g_p5_tpl2.valid ? 1 : 0) << " rva=0x" << std::hex << g_p5_tpl2_rva
                        << " caller=0x" << g_p5_tpl2_caller << "\n";
                    for (const auto& e : g_p5_setup2_log) {
                        pf2 << " hit rva=0x" << e.first << " caller=0x" << e.second << "\n";
                    }
                    if (g_p5_tpl2.valid) {
                        pf2 << " regs";
                        for (int r = 0; r < 16; ++r) pf2 << " r" << std::dec << r << "=0x" << std::hex << g_p5_tpl2.gpr[r];
                        pf2 << "\n";
                        for (std::uint32_t off : {0x8u, 0x140u, 0x170u, 0x190u, 0x1a8u, 0x1b8u, 0x1c8u,
                                                  0x1d0u, 0x2a8u, 0x308u, 0x3e0u, 0x588u, 0x650u,
                                                  0x680u, 0x6b0u, 0x1078u, 0x1178u, 0x11a8u,
                                                  0x11d0u, 0x1250u, 0x1278u, 0x1290u, 0x1370u}) {
                            std::uint64_t v = 0;
                            std::memcpy(&v, g_p5_tpl2.frame.data() + off, 8);
                            pf2 << " f" << std::hex << off << "=0x" << v;
                        }
                        pf2 << std::dec << "\n";
                        a3_write_tpl(tbase.string() + ".tpl2.bin", g_p5_tpl2);
                    }
                }
                std::cout << "[P5-TPLDUMP] setup_hits=" << g_p5_setup_hits.load()
                          << " setup2_hits=" << g_p5_setup2_hits.load()
                          << " tpl2_valid=" << (g_p5_tpl2.valid ? 1 : 0) << "\n";
                return 0;
            }
            // 2d: full pre-Pass-4 .text snapshot and the Pass 4 output snapshot, kept so Pass 4's
            // output is emitted as its own artifact instead of being conflated with the image.
            const std::vector<std::uint8_t> pre_pass4_text = decrypted_text;
            std::vector<std::uint8_t> pass4_text;
            prof_decrypt_end = ProfClock::now();
            // Pass 4: multi-threaded INT3 branch trap recovery (clone main UC state)
            if (!dt.orig_pages.empty()) {
                for (const auto& kv : dt.orig_pages) uc_mem_write(uc, kv.first, kv.second.data(), 0x1000);
                dt.orig_pages.clear();
            }
            uc_context_restore(uc, snap_ctx);
            { const std::uint64_t teb_b = kTebBase; uc_reg_write(uc, UC_X86_REG_GS_BASE, &teb_b); }
            st.heap_ptr = snap_heap;
            st.virt_ptr = snap_virt;
            uc_mem_write(uc, kExeBase + text_rva, decrypted_text.data(), decrypted_text.size());
            MainSnapshot main_snap;
            if (!no_int3 && capture_main_snapshot(uc, main_snap, snap_heap)) {
                log_mem("pass4_snapshot");
                const std::uint32_t int3_patched = recover_int3_branches(
                    st, main_snap, snap_heap, snap_virt, exe_pe.size_of_image,
                    decrypted_text, text_rva, text_end, text_vsz_end, kued_rva, shadows,
                    scan_full);
                std::cout << "[+] Recovered INT3 branch traps: " << int3_patched << "\n";
                pass4_text = decrypted_text;
            }
            // INT3 workers are joined; release the host snapshot before building the
            // final image buffers (out_bytes is another ~160 MB).
            main_snap.regions.clear();
            main_snap.regions.shrink_to_fit();
            log_mem("pass4_done");
            prof_int3_end = ProfClock::now();

            std::size_t after_enc = 0;
            for (std::uint32_t rva = text_rva; rva + 0x1000U <= text_end; rva += 0x1000U) {
                if (calc_entropy(decrypted_text.data() + (rva - text_rva), 0x1000) > 7.2) ++after_enc;
            }

            // Sync non-.text pages (e.g. .rdata/.data/IAT) from SecretBase view into out_bytes & kExeBase
            if (h_dirty) { uc_hook_del(uc, h_dirty); h_dirty = 0; }
            if (h_stop_exe) { uc_hook_del(uc, h_stop_exe); h_stop_exe = 0; }
            if (!dt.orig_pages.empty()) {
                for (const auto& kv : dt.orig_pages) {
                    uc_mem_write(uc, kv.first, kv.second.data(), 0x1000);
                }
                dt.orig_pages.clear();
            }
            uc_context_restore(uc, snap_ctx);
            {
                const std::uint64_t teb_base = kTebBase;
                uc_reg_write(uc, UC_X86_REG_GS_BASE, &teb_base);
            }
            st.heap_ptr = snap_heap;
            st.virt_ptr = snap_virt;

            // Build flat-mapped PE image from Unicorn memory + decrypted .text + SecretBase non-.text
            std::vector<std::uint8_t> out_bytes(exe_pe.size_of_image, 0);
            uc_mem_read(uc, kExeBase, out_bytes.data(), out_bytes.size());
            if (text_rva + decrypted_text.size() <= out_bytes.size()) {
                std::memcpy(out_bytes.data() + text_rva, decrypted_text.data(), decrypted_text.size());
            }
            for (std::uint32_t rva = text_end; rva + 0x1000U <= out_bytes.size(); rva += 0x1000U) {
                std::uint8_t pg[0x1000];
                if (uc_mem_read(uc, st.secret_base + rva, pg, sizeof(pg)) == UC_ERR_OK) {
                    std::memcpy(out_bytes.data() + rva, pg, sizeof(pg));
                    uc_mem_write(uc, kExeBase + rva, pg, sizeof(pg));
                }
            }
            auto* out_dos = reinterpret_cast<IMAGE_DOS_HEADER*>(out_bytes.data());
            auto* out_nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(out_bytes.data() + out_dos->e_lfanew);
            auto* out_sec = IMAGE_FIRST_SECTION(out_nt);
            for (WORD i = 0; i < out_nt->FileHeader.NumberOfSections; ++i) {
                out_sec[i].PointerToRawData = out_sec[i].VirtualAddress;
                out_sec[i].SizeOfRawData = out_sec[i].Misc.VirtualSize;
                if (i == text_idx) {
                    out_sec[i].Characteristics = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;
                }
            }

            // B0a: general sweep - for EVERY .text and .rdata page whose output bytes still equal raw,
            // copy from st.secret_base when secret_base differs (non-faulting full-page scratch read).
            std::size_t b0_sweep_fixed = 0, b0_surviving_raw = 0, b0_hook_miss = 0;
            std::vector<std::uint32_t> b0e_restored;
            if (st.secret_base != 0) {
                for (WORD i = 0; i < out_nt->FileHeader.NumberOfSections; ++i) {
                    const char* nm = reinterpret_cast<const char*>(out_sec[i].Name);
                    const bool is_text = (std::strncmp(nm, ".text", 5) == 0);
                    const bool is_rdata = (std::strncmp(nm, ".rdata", 6) == 0);
                    if (!is_text && !is_rdata) continue;
                    const std::uint32_t va = out_sec[i].VirtualAddress;
                    const std::uint32_t end_va = std::min<std::uint32_t>(
                        static_cast<std::uint32_t>(out_bytes.size()), va + out_sec[i].Misc.VirtualSize);
                    for (std::uint32_t rva = va; rva + 0x1000U <= end_va; rva += 0x1000U) {
                        std::uint8_t rawp[0x1000], scratch[0x1000];
                        if (!raw_page_bytes(rva, rawp)) continue;
                        const bool out_is_raw = (std::memcmp(out_bytes.data() + rva, rawp, 0x1000) == 0);
                        bool have_secret = false, secret_is_raw = true;
                        if (uc_mem_read(uc, st.secret_base + rva, scratch, 0x1000) == UC_ERR_OK) {
                            have_secret = true;
                            secret_is_raw = (std::memcmp(scratch, rawp, 0x1000) == 0);
                        }
                        if (out_is_raw) {
                            if (have_secret && !secret_is_raw) {
                                std::memcpy(out_bytes.data() + rva, scratch, 0x1000);
                                uc_mem_write(uc, kExeBase + rva, scratch, 0x1000);
                                if (is_text && rva >= text_rva && rva + 0x1000U <= text_end) {
                                    capture_shadow_page(rva, scratch);
                                    std::memcpy(decrypted_text.data() + (rva - text_rva), scratch, 0x1000);
                                }
                                ++b0_sweep_fixed;
                            } else {
                                ++b0_surviving_raw;
                                // Detail line only for .text pages; .rdata has thousands of legitimately
                                // untouched pages equal to raw in both views.
                                if (is_text) {
                                    std::cout << "[B0 miss] page 0x" << std::hex << rva << std::dec
                                              << " output==raw and secret_base==raw\n";
                                }
                            }
                        } else if (is_rdata && have_secret && !secret_is_raw &&
                                   rva >= 0x869a000U && rva <= 0x869c000U) {
                            // B0e: on these 3 .rdata pages the secret_base view was overwritten by the
                            // runtime with a transient module table (fake module VAs + in-image pointers),
                            // while the on-disk input page is the original plaintext (== reference).
                            // Restore the original page bytes so the dumped image carries the plaintext.
                            std::memcpy(out_bytes.data() + rva, rawp, 0x1000);
                            uc_mem_write(uc, kExeBase + rva, rawp, 0x1000);
                            uc_mem_write(uc, st.secret_base + rva, rawp, 0x1000);
                            b0e_restored.push_back(rva);
                        }
                    }
                }
                // B0b: hook-miss log - every page where secret_base != raw but output still equals raw.
                for (WORD i = 0; i < out_nt->FileHeader.NumberOfSections; ++i) {
                    const char* nm = reinterpret_cast<const char*>(out_sec[i].Name);
                    if (std::strncmp(nm, ".text", 5) != 0 && std::strncmp(nm, ".rdata", 6) != 0) continue;
                    const std::uint32_t va = out_sec[i].VirtualAddress;
                    const std::uint32_t end_va = std::min<std::uint32_t>(
                        static_cast<std::uint32_t>(out_bytes.size()), va + out_sec[i].Misc.VirtualSize);
                    for (std::uint32_t rva = va; rva + 0x1000U <= end_va; rva += 0x1000U) {
                        std::uint8_t rawp[0x1000], scratch[0x1000];
                        if (!raw_page_bytes(rva, rawp)) continue;
                        if (std::memcmp(out_bytes.data() + rva, rawp, 0x1000) != 0) continue;
                        if (uc_mem_read(uc, st.secret_base + rva, scratch, 0x1000) != UC_ERR_OK) continue;
                        if (std::memcmp(scratch, rawp, 0x1000) != 0) {
                            ++b0_hook_miss;
                            std::cout << "[B0 hook-miss] page 0x" << std::hex << rva << std::dec
                                      << " secret_base!=raw but output==raw\n";
                        }
                    }
                }
            }
            std::cout << "[B0] general sweep fixed=" << b0_sweep_fixed
                      << " | surviving_raw=" << b0_surviving_raw
                      << " | hook_miss=" << b0_hook_miss << "\n";
            if (!b0e_restored.empty()) {
                std::cout << "[B0e] restored original on-disk .rdata page bytes (runtime secret_base held a transient module table):";
                for (std::uint32_t r : b0e_restored) std::cout << " 0x" << std::hex << r;
                std::cout << std::dec << "\n";
            }

            // Restore pre-Client-EP Load Config guard/XFG pointer slot values that
            // the Hyperion EP overwrote with DLL-internal dispatch pointers.
            if (!pre_ep_loadcfg_slots.empty()) {
                std::size_t lc_restored = 0;
                for (const auto& s : pre_ep_loadcfg_slots) {
                    if (static_cast<std::size_t>(s.rva) + 8 > out_bytes.size()) continue;
                    std::uint64_t cur = 0;
                    std::memcpy(&cur, out_bytes.data() + s.rva, 8);
                    if (cur == s.value) continue;
                    std::memcpy(out_bytes.data() + s.rva, &s.value, 8);
                    uc_mem_write(uc, kExeBase + s.rva, &s.value, 8);
                    if (st.secret_base != 0) uc_mem_write(uc, st.secret_base + s.rva, &s.value, 8);
                    std::cout << "[LOADCFG] restored slot 0x" << std::hex << s.rva
                              << " (0x" << cur << " -> 0x" << s.value << ")" << std::dec << "\n";
                    ++lc_restored;
                }
                std::cout << "[LOADCFG] restored " << lc_restored << "/" << pre_ep_loadcfg_slots.size()
                          << " pre-EP guard pointer slots\n";
            }

            // probe5: force the 7 still-raw .text pages through the setup entry 0x7c4310.
            // GUARD: no page is written until 0x3000 validated against the known plaintext.
            prof_force_start = ProfClock::now();
            {
                std::lock_guard<std::mutex> lk(g_p5_mu);
                const fs::path out_pe_p5 = !out_override.empty()
                    ? out_override
                    : ((argc > 2)
                        ? fs::path(argv[2])
                        : (raw_dir.parent_path() / "RobloxPlayerBeta.exe.offline_decrypted.exe"));
                std::ofstream pf(out_pe_p5.string() + ".force.txt");
                pf << "# probe5 setup-entry forcing (0x7c4310 -> loop exit 0x7c5022)\n";
                pf << "templates:";
                for (int i = 0; i < 8; ++i) {
                    pf << " 0x" << std::hex << kP5TplRvas[i] << ":" << (g_p5_tpl[i].valid ? 1 : 0);
                }
                pf << std::dec << " setup_hits=" << g_p5_setup_hits.load() << "\n";
                for (int i = 0; i < 8; ++i) {
                    if (!g_p5_tpl[i].valid) continue;
                    const auto& t = g_p5_tpl[i];
                    pf << "template 0x" << std::hex << kP5TplRvas[i]
                       << " rbp=0x" << t.gpr[5]
                       << " rsi=0x" << t.gpr[6]
                       << " r15=0x" << t.gpr[15]
                       << " r10=0x" << t.gpr[10]
                       << " r9=0x" << t.gpr[9]
                       << " rbx=0x" << t.gpr[3]
                       << " r14=0x" << t.gpr[14]
                       << " rbp_e80=0x" << t.rbp_e80
                       << " f0a0=0x" << *reinterpret_cast<const std::uint64_t*>(t.frame.data() + 0xa0)
                       << " f1278=0x" << *reinterpret_cast<const std::uint64_t*>(t.frame.data() + 0x1278)
                       << " f0e40=0x" << *reinterpret_cast<const std::uint64_t*>(t.frame.data() + 0xe40)
                       << " f0f78=0x" << *reinterpret_cast<const std::uint64_t*>(t.frame.data() + 0xf78)
                       << std::dec << "\n";
                }
                auto apply_forced = [&](std::uint32_t rva, const std::vector<std::uint8_t>& pg) {
                    if (text_rva + decrypted_text.size() >= rva + 0x1000U && rva >= text_rva) {
                        std::memcpy(decrypted_text.data() + (rva - text_rva), pg.data(), 0x1000U);
                    }
                    if (rva + 0x1000U <= out_bytes.size()) {
                        std::memcpy(out_bytes.data() + rva, pg.data(), 0x1000U);
                    }
                    capture_shadow_page(rva, pg.data());
                    uc_mem_write(uc, st.secret_base + rva, pg.data(), 0x1000U);
                };
                // Known plaintext for 0x3000 is the pre-INT3-recovery merged page; the INT3 pass
                // patches `cc` traps in decrypted_text afterwards (seen: 0x89f/0x8a0 `cc cc` -> `eb 36`).
                // Main's secret_base at settle is NOT written by Pass 1 workers and still holds raw.
                std::vector<std::uint8_t> known3000(0x1000, 0);
                bool have_known = false;
                if (pre_int3_3000.size() == 0x1000U) {
                    known3000 = pre_int3_3000;
                    have_known = true;
                } else if (text_rva <= 0x3000U && 0x3000U + 0x1000U <= text_rva + decrypted_text.size()) {
                    std::memcpy(known3000.data(),
                                decrypted_text.data() + (0x3000U - text_rva), 0x1000U);
                    have_known = true;
                }
                // 3a validation: force 0x3000 with r9=0x3000, RSI=2 using the 0x4000 template.
                bool v3a = false;
                if (g_p5_tpl[0].valid && have_known) {
                    std::uint8_t rawp[0x1000];
                    if (raw_page_bytes(0x3000U, rawp)) {
                        P5ForceResult r;
                        const bool ok = p5_force_page(dll_pe.image, g_p5_tpl[0], 0x3000U, 0x3000U,
                                                      rawp, 0x1000U, r);
                        v3a = ok && (std::memcmp(r.out.data(), known3000.data(), 0x1000U) == 0);
                        pf << "force 0x3000 ok=" << (ok ? 1 : 0)
                           << " emu=" << (r.emu_ok ? 1 : 0)
                           << " hit_7c442c=" << (r.hit_7c442c ? 1 : 0);
                        if (r.hit_7c442c) {
                            pf << " r10=0x" << std::hex << r.loop_r10
                               << " r9=0x" << r.loop_r9
                               << " rsi=0x" << r.loop_rsi
                               << " rbx=0x" << r.loop_rbx;
                        }
                        pf << " match_known=" << (v3a ? 1 : 0) << std::dec
                           << " out_head=" << p4_hex(r.out.data(), 32)
                           << " known_head=" << p4_hex(known3000.data(), 32) << "\n";
                        if (ok && r.out.size() == 0x1000U) {
                            std::size_t mism = 0, first = 0x1000U, last = 0;
                            for (std::size_t i = 0; i < 0x1000U; ++i) {
                                if (r.out[i] != known3000[i]) {
                                    ++mism;
                                    if (first == 0x1000U) first = i;
                                    last = i;
                                }
                            }
                            pf << "  mismatch_bytes=" << mism
                               << " first_off=0x" << std::hex << first
                               << " last_off=0x" << last << std::dec << "\n";
                            if (mism != 0) {
                                pf << "  out_first_mismatch_region="
                                   << p4_hex(r.out.data() + (first & ~0xFULL), 64)
                                   << " known_region="
                                   << p4_hex(known3000.data() + (first & ~0xFULL), 64)
                                   << "\n";
                            }
                            std::ofstream f3(out_pe_p5.string() + ".force_3000_out.bin",
                                             std::ios::binary);
                            f3.write(reinterpret_cast<const char*>(r.out.data()), 0x1000);
                        }
                        if (v3a) {
                            apply_forced(0x3000U, r.out);
                            // The forced 3a page equals the pre-Pass-4 plaintext (that is what
                            // v3a validated), so it reverts any Pass 4 INT3 recovery inside page
                            // 0x3000 (e.g. 0x389f cc cc -> eb 36). Re-apply the decode-derived
                            // Pass 4 bytes on top of the forced page.
                            if (pre_int3_3000.size() == 0x1000U &&
                                pass4_text.size() == decrypted_text.size() &&
                                text_rva <= 0x3000U &&
                                0x3000U + 0x1000U <= text_rva + decrypted_text.size()) {
                                std::uint32_t reapplied = 0;
                                for (std::uint32_t i = 0; i < 0x1000U; ++i) {
                                    const std::size_t off = (0x3000U - text_rva) + i;
                                    const std::uint8_t post = pass4_text[off];
                                    if (post == pre_int3_3000[i]) continue;
                                    const std::uint32_t rva = 0x3000U + i;
                                    decrypted_text[off] = post;
                                    if (rva < out_bytes.size()) out_bytes[rva] = post;
                                    shadow_arm_byte(shadows, rva, post);
                                    shadow_finalize_byte(shadows, rva, post);
                                    uc_mem_write(uc, st.secret_base + rva, &post, 1);
                                    ++reapplied;
                                }
                                if (reapplied != 0) {
                                    std::cout << "[P5] 0x3000: re-applied " << reapplied
                                              << " Pass 4 INT3-recovered byte(s) after forced page\n";
                                }
                            }
                        }
                    } else {
                        pf << "force 0x3000 raw_page_bytes_failed\n";
                    }
                } else {
                    pf << "force 0x3000 skipped tpl=" << (g_p5_tpl[0].valid ? 1 : 0)
                       << " known=" << (have_known ? 1 : 0) << "\n";
                }
                if (!v3a) {
                    pf << "ABORT: 3a validation failed; no raw page written\n";
                    std::cout << "[P5] 3a validation FAILED; forcing aborted (no raw page written)\n";
                } else {
                    std::cout << "[P5] 3a validation 0x3000 matched known plaintext\n";
                    struct P5Job { std::uint32_t rva; int tpl; };
                    const P5Job jobs[7] = {{0x145000U, 1}, {0x147000U, 2}, {0x73d000U, 3},
                                           {0x73f000U, 4}, {0x656f000U, 5}, {0x6571000U, 6},
                                           {0x6938000U, 7}};
                    for (const auto& j : jobs) {
                        std::uint8_t rawp[0x1000];
                        if (!raw_page_bytes(j.rva, rawp)) {
                            pf << "force 0x" << std::hex << j.rva << " raw_page_bytes_failed\n";
                            continue;
                        }
                        const bool tpl_ok = g_p5_tpl[j.tpl].valid;
                        if (!tpl_ok) {
                            pf << "force 0x" << std::hex << j.rva << " tpl_missing\n";
                            continue;
                        }
                        // Phase D: clamp the forced-decrypt input to the section VirtualSize
                        // remainder within this page. The last .text page (0x6939000) has vsz
                        // ending at 0xcdc (for c1f9d027352b4852); raw padding past vsz is not
                        // code and feeding it perturbs the decryptor's final plaintext bytes.
                        // Clamping makes the tail match ref.
                        std::size_t in_len = 0x1000U;
                        {
                            const auto* esec = IMAGE_FIRST_SECTION(e_nt);
                            for (WORD si = 0; si < e_nt->FileHeader.NumberOfSections; ++si) {
                                const std::uint32_t sva = esec[si].VirtualAddress;
                                const std::uint32_t svsz = esec[si].Misc.VirtualSize;
                                if (j.rva >= sva && j.rva < sva + ((svsz + 0xFFFU) & ~0xFFFU)) {
                                    const std::uint32_t rem = sva + svsz - j.rva;
                                    if (rem < in_len) in_len = rem;
                                    break;
                                }
                            }
                        }
                        P5ForceResult r;
                        const bool ok = p5_force_page(dll_pe.image, g_p5_tpl[j.tpl], j.rva, j.rva,
                                                      rawp, in_len, r);
                        pf << "force 0x" << std::hex << j.rva
                           << " tpl=0x" << kP5TplRvas[j.tpl]
                           << " ok=" << (ok ? 1 : 0) << " emu=" << (r.emu_ok ? 1 : 0)
                           << " hit_7c442c=" << (r.hit_7c442c ? 1 : 0)
                           << " in_len=0x" << in_len;
                        if (r.hit_7c442c) {
                            pf << " r10=0x" << r.loop_r10 << " r9=0x" << r.loop_r9
                               << " rsi=0x" << r.loop_rsi << " rbx=0x" << r.loop_rbx;
                        }
                        pf << " entry_rsi=0x" << r.entry_rsi << " entry_r15=0x" << r.entry_r15
                           << " out_head=" << p4_hex(r.out.data(), 32) << std::dec << "\n";
                        if (ok) {
                            apply_forced(j.rva, r.out);
                            std::cout << "[P5] forced 0x" << std::hex << j.rva << std::dec << "\n";
                        }
                    }

                    // Phase D: last .text page 0x6939000 - vsz ends inside the page (0xcdc on
                    // c1f9d027352b4852). Forced decrypt with input clamped to the vsz remainder
                    // reproduces ref exactly; feeding raw padding past vsz perturbs the final
                    // plaintext bytes. Gate on byte-exact ref match.
                    {
                        const std::uint32_t drva = 0x6939000U;
                        std::uint8_t rawp[0x1000];
                        if (raw_page_bytes(drva, rawp) && g_p5_tpl[7].valid) {
                            std::size_t in_len = 0x1000U;
                            {
                                const auto* esec = IMAGE_FIRST_SECTION(e_nt);
                                for (WORD si = 0; si < e_nt->FileHeader.NumberOfSections; ++si) {
                                    const std::uint32_t sva = esec[si].VirtualAddress;
                                    const std::uint32_t svsz = esec[si].Misc.VirtualSize;
                                    if (drva >= sva && drva < sva + ((svsz + 0xFFFU) & ~0xFFFU)) {
                                        const std::uint32_t rem = sva + svsz - drva;
                                        if (rem < in_len) in_len = rem;
                                        break;
                                    }
                                }
                            }
                            P5ForceResult r;
                            const bool ok = p5_force_page(dll_pe.image, g_p5_tpl[7], drva, drva,
                                                          rawp, in_len, r);
                            RefPageImage rf;
                            bool have_ref = !ref_path.empty() && rf.load(ref_path);
                            std::uint8_t refp[0x1000] = {};
                            if (have_ref) have_ref = rf.page(drva, refp);
                            bool match_ref = false;
                            std::size_t dref = 0;
                            if (have_ref && ok && r.out.size() == 0x1000U) {
                                for (std::size_t i = 0; i < in_len; ++i) {
                                    if (r.out[i] != refp[i]) ++dref;
                                }
                                match_ref = (dref == 0);
                            }
                            pf << "force 0x6939000 tpl=0x" << std::hex << kP5TplRvas[7]
                               << " ok=" << (ok ? 1 : 0) << " emu=" << (r.emu_ok ? 1 : 0)
                               << " in_len=0x" << in_len << " have_ref=" << (have_ref ? 1 : 0)
                               << " diff_ref=" << std::dec << dref
                               << " tail_ref=" << p4_hex(refp + 0xb80U, 0x10)
                               << " tail_out="
                               << (r.out.size() == 0x1000U
                                       ? p4_hex(r.out.data() + 0xb80U, 0x10)
                                       : std::string("n/a"))
                               << "\n";
                            if (ok && match_ref) {
                                apply_forced(drva, r.out);
                                pf << "force 0x6939000 applied=1\n";
                                std::cout << "[P5] forced 0x6939000 (tail clamped to 0x" << std::hex
                                          << in_len << std::dec << ", ref match)\n";
                            } else {
                                pf << "force 0x6939000 applied=0\n";
                            }
                        }
                    }

                }
            }

            // RAW-8 final-sync repair for any .text page whose output still equals raw on disk.
            // 3a: self-initiated NtProtectVirtualMemory on the 0x1000-aligned page: PAGE_READWRITE
            //     then PAGE_EXECUTE_READ, then read the page from SecretBase into the output views.
            // 3b: if still raw, force a read at a real instruction boundary taken from a .pdata
            //     function start inside the page (never a page-relative guess).
            // 3c: log per page: trigger attempted, secret_base changed Y/N, output==raw after Y/N.
            // 3d: report RAW count as "N pages undecrypted" until 3c reaches 8/8.
            std::size_t raw8_documented_pages = 0;
            if (st.secret_base != 0) {
                std::uint32_t np_ssn = ~0u;
                for (const auto& kv : st.ssn_to_name) {
                    if (kv.second == "NtProtectVirtualMemory" || kv.second == "ZwProtectVirtualMemory") {
                        np_ssn = kv.first;
                        break;
                    }
                }
                // Scratch argument area below the live stack frame (kStackBase..+0x100000 is mapped).
                const std::uint64_t arg_area = kStackBase + 0x7A000ULL;
                auto self_nt_protect = [&](std::uint32_t rva, std::uint32_t prot) -> bool {
                    if (np_ssn == ~0u) return false;
                    std::uint64_t s_rax = 0, s_r10 = 0, s_rdx = 0, s_r8 = 0, s_r9 = 0, s_rsp = 0, s_rip = 0;
                    uc_reg_read(uc, UC_X86_REG_RAX, &s_rax);
                    uc_reg_read(uc, UC_X86_REG_R10, &s_r10);
                    uc_reg_read(uc, UC_X86_REG_RDX, &s_rdx);
                    uc_reg_read(uc, UC_X86_REG_R8, &s_r8);
                    uc_reg_read(uc, UC_X86_REG_R9, &s_r9);
                    uc_reg_read(uc, UC_X86_REG_RSP, &s_rsp);
                    uc_reg_read(uc, UC_X86_REG_RIP, &s_rip);
                    const std::uint64_t base_arg = kExeBase + rva;
                    const std::uint64_t sz_arg = 0x1000ULL;
                    const std::uint64_t old_ptr = arg_area + 0x40ULL;
                    const std::uint32_t old_prot = 0;
                    const std::uint64_t fake_rsp = arg_area - 0x10ULL;
                    const std::uint64_t rax_ssn = static_cast<std::uint64_t>(np_ssn);
                    const std::uint64_t proc_handle = ~0ULL;
                    const std::uint64_t arg_base_ptr = arg_area;
                    const std::uint64_t arg_sz_ptr = arg_area + 8ULL;
                    const std::uint64_t arg_prot = static_cast<std::uint64_t>(prot);
                    uc_mem_write(uc, arg_area, &base_arg, 8);
                    uc_mem_write(uc, arg_area + 8, &sz_arg, 8);
                    uc_mem_write(uc, arg_area + 0x18, &old_ptr, 8); // [rsp+0x28] with fake_rsp
                    uc_mem_write(uc, old_ptr, &old_prot, 4);
                    uc_reg_write(uc, UC_X86_REG_RAX, &rax_ssn);
                    uc_reg_write(uc, UC_X86_REG_R10, &proc_handle);
                    uc_reg_write(uc, UC_X86_REG_RDX, &arg_base_ptr);
                    uc_reg_write(uc, UC_X86_REG_R8, &arg_sz_ptr);
                    uc_reg_write(uc, UC_X86_REG_R9, &arg_prot);
                    uc_reg_write(uc, UC_X86_REG_RSP, &fake_rsp);
                    hook_syscall_cb(uc, &st);
                    uc_reg_write(uc, UC_X86_REG_RAX, &s_rax);
                    uc_reg_write(uc, UC_X86_REG_R10, &s_r10);
                    uc_reg_write(uc, UC_X86_REG_RDX, &s_rdx);
                    uc_reg_write(uc, UC_X86_REG_R8, &s_r8);
                    uc_reg_write(uc, UC_X86_REG_R9, &s_r9);
                    uc_reg_write(uc, UC_X86_REG_RSP, &s_rsp);
                    uc_reg_write(uc, UC_X86_REG_RIP, &s_rip);
                    return true;
                };
                const std::uint32_t raw_lo = text_rva;
                const std::uint32_t raw_hi = std::min<std::uint32_t>(
                    text_end, static_cast<std::uint32_t>(out_bytes.size()));
                std::size_t raw8_before = 0, raw8_fixed = 0, raw8_after = 0;
                for (std::uint32_t rva = raw_lo; rva + 0x1000U <= raw_hi; rva += 0x1000U) {
                    std::uint8_t rawp[0x1000];
                    if (!raw_page_bytes(rva, rawp)) continue;
                    if (std::memcmp(out_bytes.data() + rva, rawp, 0x1000) != 0) continue;
                    ++raw8_before;
                    std::uint8_t sec_before[0x1000], sec_after[0x1000], scratch[0x1000];
                    const bool have_before =
                        (uc_mem_read(uc, st.secret_base + rva, sec_before, 0x1000) == UC_ERR_OK);
                    // 3a: self NtProtectVirtualMemory PAGE_READWRITE -> PAGE_EXECUTE_READ, then read page.
                    const bool p_rw = self_nt_protect(rva, 0x04U);
                    const bool p_rx = self_nt_protect(rva, 0x20U);
                    bool trigger = (p_rw || p_rx);
                    if (uc_mem_read(uc, st.secret_base + rva, scratch, 0x1000) == UC_ERR_OK &&
                        std::memcmp(scratch, rawp, 0x1000) != 0) {
                        std::memcpy(out_bytes.data() + rva, scratch, 0x1000);
                        uc_mem_write(uc, kExeBase + rva, scratch, 0x1000);
                        if (rva >= text_rva && rva + 0x1000U <= text_end) {
                            capture_shadow_page(rva, scratch);
                            std::memcpy(decrypted_text.data() + (rva - text_rva), scratch, 0x1000);
                        }
                    }
                    // 3b: still raw -> force a read at a real .pdata function-start boundary in this page.
                    bool pdata_trigger = false;
                    std::uint32_t pdata_rva = 0;
                    std::size_t pdata_starts = 0;
                    if (std::memcmp(out_bytes.data() + rva, rawp, 0x1000) == 0 && !recovered_pdata.empty()) {
                        const std::size_t pd_n = recovered_pdata.size() / 12U;
                        for (std::size_t pi = 0; pi < pd_n; ++pi) {
                            std::uint32_t fb = 0;
                            std::memcpy(&fb, recovered_pdata.data() + pi * 12U, 4);
                            if (fb < rva || fb >= rva + 0x1000U) continue;
                            ++pdata_starts;
                            if (pdata_trigger) continue;
                            pdata_rva = fb;
                            pdata_trigger = true;
                            trigger = true;
                            run_kued(kued_rva, pdata_rva);
                            if (uc_mem_read(uc, st.secret_base + rva, scratch, 0x1000) == UC_ERR_OK &&
                                std::memcmp(scratch, rawp, 0x1000) != 0) {
                                std::memcpy(out_bytes.data() + rva, scratch, 0x1000);
                                uc_mem_write(uc, kExeBase + rva, scratch, 0x1000);
                                if (rva >= text_rva && rva + 0x1000U <= text_end) {
                                    capture_shadow_page(rva, scratch);
                                    std::memcpy(decrypted_text.data() + (rva - text_rva), scratch, 0x1000);
                                }
                            }
                            // one trigger at the first real .pdata function start in the page
                        }
                    }
                    const bool have_after =
                        (uc_mem_read(uc, st.secret_base + rva, sec_after, 0x1000) == UC_ERR_OK);
                    const bool secret_changed =
                        !(have_before && have_after && std::memcmp(sec_before, sec_after, 0x1000) == 0);
                    const bool out_raw_after = (std::memcmp(out_bytes.data() + rva, rawp, 0x1000) == 0);
                    if (!out_raw_after) ++raw8_fixed;
                    std::cout << "[RAW8] page 0x" << std::hex << rva << std::dec
                              << " trigger=" << (trigger ? "Y" : "N")
                              << " protect_rw=" << (p_rw ? "Y" : "N")
                              << " protect_rx=" << (p_rx ? "Y" : "N")
                              << " pdata_starts=" << pdata_starts
                              << " pdata_trigger=" << (pdata_trigger ? "Y" : "N");
                    if (pdata_trigger) std::cout << " pdata_rva=0x" << std::hex << pdata_rva << std::dec;
                    std::cout << " secret_base_changed=" << (secret_changed ? "Y" : "N")
                              << " output==raw_after=" << (out_raw_after ? "Y" : "N");
                    if (out_raw_after) std::cout << " undecrypted";
                    std::cout << "\n";
                }
                for (std::uint32_t rva = raw_lo; rva + 0x1000U <= raw_hi; rva += 0x1000U) {
                    std::uint8_t rawp[0x1000];
                    if (!raw_page_bytes(rva, rawp)) continue;
                    if (std::memcmp(out_bytes.data() + rva, rawp, 0x1000) == 0) ++raw8_after;
                }
                raw8_documented_pages = raw8_after;
                std::cout << "[RAW8] page scan: raw_before=" << raw8_before << " fixed=" << raw8_fixed
                          << " raw_after=" << raw8_after << " RAW=" << raw8_after
                          << " (" << raw8_after << " pages undecrypted)\n";
            }

            prof_force_end = ProfClock::now();
            // Resolve lazy IAT tokens in .rdata via KuedHandler
            std::uint32_t rdata_rva = text_end;
            for (WORD i = 0; i < out_nt->FileHeader.NumberOfSections; ++i) {
                if (std::strncmp(reinterpret_cast<const char*>(out_sec[i].Name), ".rdata", 6) == 0) {
                    rdata_rva = out_sec[i].VirtualAddress;
                    break;
                }
            }
            std::uint32_t iat_start = 0, iat_end = 0;
            const std::uint32_t scan_hi = std::min<std::uint32_t>(static_cast<std::uint32_t>(out_bytes.size()), rdata_rva + 0x20000U);
            for (std::uint32_t rva = rdata_rva; rva + 8 <= scan_hi; rva += 8) {
                std::uint64_t v = 0;
                std::memcpy(&v, out_bytes.data() + rva, 8);
                if (st.va_to_export.find(v) != st.va_to_export.end()) {
                    if (iat_start == 0) iat_start = rva;
                    iat_end = rva + 8;
                } else if (iat_start != 0 && rva - iat_end > 0x2000U) {
                    break;
                }
            }
            {
                const std::uint32_t t_limit = std::min<std::uint32_t>(text_end, static_cast<std::uint32_t>(out_bytes.size()));
                for (std::uint32_t p = text_rva; p + 6 <= t_limit; ++p) {
                    if (out_bytes[p] == 0xFF && (out_bytes[p + 1] == 0x15 || out_bytes[p + 1] == 0x25)) {
                        std::int32_t disp = 0;
                        std::memcpy(&disp, out_bytes.data() + p + 2, 4);
                        const std::int64_t target = static_cast<std::int64_t>(p) + 6 + disp;
                        if (target >= static_cast<std::int64_t>(rdata_rva) &&
                            target < static_cast<std::int64_t>(rdata_rva + 0x8000U) &&
                            (target & 7) == 0) {
                            const std::uint32_t srva = static_cast<std::uint32_t>(target);
                            if (iat_start == 0 || srva < iat_start) iat_start = srva;
                            if (srva + 8 > iat_end) iat_end = srva + 8;
                        }
                    }
                }
            }
            if (iat_start != 0 && iat_end > iat_start) {
                std::vector<std::uint32_t> lazy_slots;
                for (std::uint32_t rva = iat_start; rva + 8 <= iat_end; rva += 8) {
                    std::uint64_t v = 0;
                    std::memcpy(&v, out_bytes.data() + rva, 8);
                    if (v != 0 &&
                        st.va_to_export.find(v) == st.va_to_export.end() &&
                        !(v >= kDllBase && v < kDllBase + dll_pe.size_of_image) &&
                        !(v >= kExeBase && v < kExeBase + exe_pe.size_of_image)) {
                        // In-image pointers (e.g. guard/CF function pointers adjacent to the IAT
                        // that FF15 call-site expansion pulls into the scan range) are not import
                        // slots; the lazy resolver cannot and should not touch them.
                        lazy_slots.push_back(rva);
                    }
                }
                if (!lazy_slots.empty()) {
                    std::unordered_map<std::uint32_t, std::uint32_t> call_sites;
                    const std::uint32_t t_limit = std::min<std::uint32_t>(text_end, static_cast<std::uint32_t>(out_bytes.size()));
                    for (std::uint32_t p = text_rva; p + 7 <= t_limit; ++p) {
                        if (out_bytes[p] == 0xFF && (out_bytes[p + 1] == 0x15 || out_bytes[p + 1] == 0x25)) {
                            std::int32_t disp = 0;
                            std::memcpy(&disp, out_bytes.data() + p + 2, 4);
                            const std::int64_t target = static_cast<std::int64_t>(p) + 6 + disp;
                            if (target >= iat_start && target < iat_end) {
                                const std::uint32_t srva = static_cast<std::uint32_t>(target);
                                if (call_sites.find(srva) == call_sites.end()) call_sites[srva] = p;
                            }
                        } else if ((out_bytes[p] == 0x48 || out_bytes[p] == 0x4C) && out_bytes[p + 1] == 0x8B &&
                                   (out_bytes[p + 2] & 0xC7) == 0x05) {
                            std::int32_t disp = 0;
                            std::memcpy(&disp, out_bytes.data() + p + 3, 4);
                            const std::int64_t target = static_cast<std::int64_t>(p) + 7 + disp;
                            if (target >= iat_start && target < iat_end) {
                                const std::uint32_t srva = static_cast<std::uint32_t>(target);
                                if (call_sites.find(srva) == call_sites.end()) call_sites[srva] = p + 1;
                            }
                        }
                    }

                    // Write decrypted .text to kExeBase so KuedHandler can inspect callsites, and stop if it jumps to kExeBase
                    uc_mem_write(uc, kExeBase + text_rva, decrypted_text.data(), decrypted_text.size());
                    uc_hook h_stop_lazy_exe = 0;
                    uc_hook_add(uc, &h_stop_lazy_exe, UC_HOOK_CODE,
                                reinterpret_cast<void*>(+[](uc_engine* u, std::uint64_t, std::uint32_t, void*) {
                                    uc_emu_stop(u);
                                }),
                                nullptr, kExeBase, kExeBase + exe_pe.size_of_image - 1);
                    st.lazy_iat_mode = true;

                    auto is_valid_api = [&](std::uint64_t v) {
                        return st.va_to_export.find(v) != st.va_to_export.end();
                    };

                    // Snapshot kStackBase, kTebBase, kPebBase, and writable sections of RobloxPlayerBeta.dll
                    std::vector<std::uint8_t> snap_stack(0x100000, 0);
                    std::vector<std::uint8_t> snap_teb(0x30000, 0);
                    std::vector<std::uint8_t> snap_peb(0x10000, 0);
                    uc_mem_read(uc, kStackBase, snap_stack.data(), snap_stack.size());
                    uc_mem_read(uc, kTebBase, snap_teb.data(), snap_teb.size());
                    uc_mem_read(uc, kPebBase, snap_peb.data(), snap_peb.size());
                    struct DllRwSec { std::uint64_t va; std::vector<std::uint8_t> data; };
                    std::vector<DllRwSec> snap_dll_rw;
                    auto* d_sec_ptr = IMAGE_FIRST_SECTION(d_nt);
                    for (WORD i = 0; i < d_nt->FileHeader.NumberOfSections; ++i) {
                        if ((d_sec_ptr[i].Characteristics & IMAGE_SCN_MEM_WRITE) != 0 && d_sec_ptr[i].Misc.VirtualSize > 0) {
                            DllRwSec rw;
                            rw.va = kDllBase + d_sec_ptr[i].VirtualAddress;
                            rw.data.resize(d_sec_ptr[i].Misc.VirtualSize, 0);
                            if (uc_mem_read(uc, rw.va, rw.data.data(), rw.data.size()) == UC_ERR_OK) {
                                snap_dll_rw.push_back(std::move(rw));
                            }
                        }
                    }

                    std::uint32_t lazy_ok = 0;
                    for (std::size_t li = 0; li < lazy_slots.size(); ++li) {
                        const std::uint32_t slot_rva = lazy_slots[li];
                        std::uint64_t token = 0;
                        std::memcpy(&token, out_bytes.data() + slot_rva, 8);
                        auto cs_it = call_sites.find(slot_rva);
                        const std::uint64_t ret_site = (cs_it != call_sites.end()) ? (kExeBase + cs_it->second + 6) : (kExeBase + text_rva);
                        std::uint64_t api_va = 0;
                        for (int attempt = 0; attempt < 3 && api_va == 0; ++attempt) {
                            st.last_ntcontinue_rip = 0;
                            if (attempt == 0) {
                                uc_mem_write(uc, kStackBase + 0x7C000ULL, snap_stack.data() + 0x7C000, 0x18000);
                            } else {
                                uc_mem_write(uc, kStackBase, snap_stack.data(), snap_stack.size());
                                uc_mem_write(uc, kTebBase, snap_teb.data(), snap_teb.size());
                                uc_mem_write(uc, kPebBase, snap_peb.data(), snap_peb.size());
                                for (const auto& rw : snap_dll_rw) {
                                    uc_mem_write(uc, rw.va, rw.data.data(), rw.data.size());
                                }
                            }
                            const bool is_gp_iat = (token >= 0x100000ULL && cs_it != call_sites.end());
                            const std::uint64_t fault_arg = is_gp_iat ? (kExeBase + cs_it->second) : token;
                            st.probe_mode = true; // junk tokens fall into ntdll dispatch; bail fast
                            run_kued_va(kued_rva, fault_arg, ret_site,
                                        is_gp_iat ? 0ULL : 8ULL,
                                        is_gp_iat ? 0xFFFFFFFFFFFFFFFFULL : token);
                            st.probe_mode = false;
                            std::uint64_t new_slot = 0, new_rip = 0, reg_rip = 0;
                            uc_mem_read(uc, kExeBase + slot_rva, &new_slot, 8);
                            uc_mem_read(uc, ravasp + 0xF8, &new_rip, 8);
                            uc_reg_read(uc, UC_X86_REG_RIP, &reg_rip);
                            api_va = is_valid_api(new_slot) ? new_slot
                                   : is_valid_api(new_rip)  ? new_rip
                                   : is_valid_api(st.last_ntcontinue_rip) ? st.last_ntcontinue_rip
                                   : is_valid_api(reg_rip)  ? reg_rip
                                                            : 0;
                        }
                        if (api_va != 0) {
                            std::memcpy(out_bytes.data() + slot_rva, &api_va, 8);
                            ++lazy_ok;
                        }
                    }
                    st.lazy_iat_mode = false;
                    uc_hook_del(uc, h_stop_lazy_exe);
                    std::cout << "[+] Lazy IAT slots resolved: " << lazy_ok << "/" << lazy_slots.size() << "\n";
                } else {
                    std::cout << "[+] Lazy IAT slots resolved: 0/0 (all IAT entries already resolved from export map/image)\n";
                }
            } else {
                std::cout << "[+] Lazy IAT slots resolved: 0/0 (no IAT scan range)\n";
            }

            if (std::getenv("KESTREL_DIAG_IMPORTS") != nullptr) {
                diag_scan_imports(uc);
            }
            if (std::getenv("KESTREL_DIAG_CASING") != nullptr) {
                std::cout << "[CASING] " << st.dll_casing.size() << " entries\n";
                for (const auto& kv : st.dll_casing) {
                    std::cout << "[CASING] " << kv.first << " => " << kv.second << "\n";
                }
            }
            std::uint32_t idata_blocks = 0;
            const std::uint32_t idata_imports = rebuild_idata_from_map(out_bytes, st.va_to_export, st.dll_casing, text_end, idata_blocks);
            if (idata_imports > 0) {
                std::cout << "[+] Rebuilt .idata (IMPORT): " << idata_imports << " imports across "
                          << idata_blocks << " DLL blocks.\n";
            }

            const std::uint32_t real_ep = resolve_msvc_entrypoint(out_bytes, text_rva, text_end);
            if (real_ep != 0) {
                out_dos = reinterpret_cast<IMAGE_DOS_HEADER*>(out_bytes.data());
                out_nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(out_bytes.data() + out_dos->e_lfanew);
                out_nt->OptionalHeader.AddressOfEntryPoint = real_ep;
                std::cout << "[+] Resolved MSVC EntryPoint: 0x" << std::hex << real_ep << std::dec << "\n";
            }

            if (!recovered_pdata.empty() && pd_rva != 0 && pd_rva + pd_sz <= out_bytes.size()) {
                std::memcpy(out_bytes.data() + pd_rva, recovered_pdata.data(), pd_sz);
                const std::uint32_t pdata_cnt = apply_real_pdata(out_bytes, pd_rva, pd_sz);
                std::cout << "[+] Restored original .pdata (EXCEPTION): " << pdata_cnt << " RUNTIME_FUNCTION entries.\n";
            } else {
                const std::uint32_t pdata_cnt = rebuild_pdata(out_bytes, text_rva, text_end);
                if (pdata_cnt > 0) {
                    std::cout << "[+] Rebuilt .pdata (EXCEPTION): " << pdata_cnt << " RUNTIME_FUNCTION entries.\n";
                }
            }

            {
                const DelayImportStats delay_st = verify_delayed_imports(out_bytes);
                std::cout << "[+] Delayed Imports: " << delay_st.descriptors << " descriptors ("
                          << delay_st.thunks_resolved << "/" << delay_st.thunks_total
                          << " thunks resolved/verified).\n";
            }

            prof_iat_end = ProfClock::now();
            // Pre-dump shadow reconciliation: force-restore any still-armed byte from
            // its page shadow (the oracle), then assert the armed set is empty.
            // Applied decode-derived patches are checked against the shadow ledger.
            std::size_t armed_restored = 0;
            for (const auto& kv : shadows.armed) {
                const std::uint32_t byte_rva = kv.first;
                const std::uint8_t orig = shadow_byte_of(shadows, byte_rva);
                if (byte_rva >= text_rva && byte_rva < text_rva + decrypted_text.size()) {
                    decrypted_text[byte_rva - text_rva] = orig;
                    uc_mem_write(uc, kExeBase + byte_rva, &orig, 1);
                }
                if (byte_rva < out_bytes.size()) out_bytes[byte_rva] = orig;
                ++armed_restored;
            }
            shadows.armed.clear();
            if (!shadows.armed.empty()) shadow_assert_fail("armed not empty before dump", shadows.armed.size());
            for (const auto& kv : shadows.applied) {
                const std::uint32_t byte_rva = kv.first;
                if (kv.second.epoch != shadow_page_of(shadows, byte_rva).epoch) {
                    shadow_assert_fail("applied record stale before dump", byte_rva);
                }
                if (kv.second.orig != shadow_byte_of(shadows, byte_rva)) {
                    shadow_assert_fail("applied orig != shadow before dump", byte_rva);
                }
                if (byte_rva < out_bytes.size() && out_bytes[byte_rva] != kv.second.val) {
                    shadow_assert_fail("output differs from applied patch before dump", byte_rva, out_bytes[byte_rva]);
                }
            }
            std::cout << "[*] shadow ledger: captures=" << shadows.capture_count
                      << " pages=" << shadows.pages.size()
                      << " armed_remaining=" << shadows.armed.size()
                      << " armed_restored=" << armed_restored
                      << " armed_total=" << shadows.armed_count
                      << " applied=" << shadows.applied.size()
                      << " invalidated=" << shadows.invalidated
                      << " lookup_misses=" << shadows.lookup_misses << "\n";

            // Decrypt page-hook caller histogram: every fire recorded the return
            // address (caller) + rip; the top caller names the cipher routine.
            {
                std::vector<std::pair<std::uint64_t, std::uint64_t>> hist_rows(
                    decrypt_log.hist.begin(), decrypt_log.hist.end());
                std::sort(hist_rows.begin(), hist_rows.end(), [](const auto& a, const auto& b) {
                    if (a.second != b.second) return a.second > b.second;
                    return a.first < b.first;
                });
                std::map<std::uint64_t, std::vector<std::uint32_t>> caller_samples;
                std::map<std::uint64_t, std::map<std::uint64_t, std::uint64_t>> caller_rips;
                for (const auto& f : decrypt_log.fires) {
                    auto& v = caller_samples[f.caller];
                    if (v.size() < 4 && std::find(v.begin(), v.end(), f.rva) == v.end()) v.push_back(f.rva);
                    ++caller_rips[f.caller][f.rip];
                }
                std::cout << "[*] decrypt hook: fires=" << decrypt_log.fires.size()
                          << " distinct_callers=" << hist_rows.size() << "\n";
                std::size_t shown = 0;
                for (const auto& hr : hist_rows) {
                    if (shown++ >= 16) break;
                    std::cout << "  [decrypt-hook] caller=0x" << std::hex << hr.first << std::dec
                              << " count=" << hr.second;
                    if (hr.first >= kExeBase && hr.first < kExeBase + exe_pe.size_of_image) {
                        std::cout << " (exe_rva=0x" << std::hex << (hr.first - kExeBase) << std::dec << ")";
                    } else if (hr.first >= kDllBase && hr.first < kDllBase + dll_pe.size_of_image) {
                        std::cout << " (dll_rva=0x" << std::hex << (hr.first - kDllBase) << std::dec << ")";
                    }
                    // 1d: keep the per-run hook-site marker; label it because the site varies per
                    // run and both DLL .byfron sites (0x7c613f, 0x7c64cc) can fire in one run.
                    std::cout << " hook site (varies per run):";
                    for (const auto& rk : caller_rips[hr.first]) {
                        std::cout << " rip=0x" << std::hex << rk.first << " x" << std::dec << rk.second;
                    }
                    std::cout << " sample_rvas=";
                    for (std::size_t si = 0; si < caller_samples[hr.first].size(); ++si) {
                        if (si) std::cout << ",";
                        std::cout << "0x" << std::hex << caller_samples[hr.first][si] << std::dec;
                    }
                    std::cout << "\n";
                }
                // 1c: per-run summary of every syscall fired at either hook site, by site and rax.
                if (!decrypt_log.site_fires.empty()) {
                    std::map<std::uint32_t, std::map<std::uint64_t, std::uint64_t>> site_hist;
                    for (const auto& sf : decrypt_log.site_fires) ++site_hist[sf.site_rva][sf.rax];
                    std::cout << "[*] decrypt hook sites: site_fires=" << decrypt_log.site_fires.size() << "\n";
                    for (const auto& sk : site_hist) {
                        for (const auto& rk : sk.second) {
                            std::cout << "  [site-fire] dll_rva=0x" << std::hex << sk.first
                                      << " rax=0x" << rk.first
                                      << " ssn=0x" << (rk.first & 0xFFFULL)
                                      << " count=" << std::dec << rk.second << "\n";
                        }
                    }
                }
                if (!hist_rows.empty()) {
                    std::cout << "  [decrypt-hook] cipher_routine_caller=0x" << std::hex << hist_rows[0].first << std::dec
                              << " fires=" << hist_rows[0].second << "\n";
                }
            }

            const fs::path out_pe = !out_override.empty()
                ? out_override
                : ((argc > 2) ? fs::path(argv[2]) : (raw_dir.parent_path() / "RobloxPlayerBeta.exe.offline_decrypted.exe"));
            // 2a: pre-dump drain re-poll - re-poll every .text page that is still raw N times over
            // M ms (KESTREL_DRAIN_POLLS / KESTREL_DRAIN_MS) and log any flip.
            {
                std::size_t poll_n = 200;
                // DRAIN 3a/3b: the old 30.8 s was this deliberate poll sleep, not
                // child join / thread join / flush. Keep 200 polls but cap the window <5 s.
                std::size_t poll_ms = 3000;
                if (const char* e = std::getenv("KESTREL_DRAIN_POLLS")) {
                    const long long v = std::atoll(e);
                    if (v >= 1) poll_n = static_cast<std::size_t>(v);
                }
                if (const char* e = std::getenv("KESTREL_DRAIN_MS")) {
                    const long long v = std::atoll(e);
                    if (v >= 0) poll_ms = static_cast<std::size_t>(v);
                }
                struct DrainPage { std::uint32_t rva; std::vector<std::uint8_t> raw; };
                std::vector<DrainPage> raw_pages;
                if (st.secret_base != 0) {
                    for (std::uint32_t rva = text_rva; rva + 0x1000U <= text_end; rva += 0x1000U) {
                        std::uint8_t rawp[0x1000];
                        if (!raw_page_bytes(rva, rawp)) continue;
                        if (rva + 0x1000U <= out_bytes.size() &&
                            std::memcmp(out_bytes.data() + rva, rawp, 0x1000U) == 0) {
                            raw_pages.push_back(DrainPage{rva, std::vector<std::uint8_t>(rawp, rawp + 0x1000U)});
                        }
                    }
                }
                const std::size_t interval_us =
                    (poll_n > 1) ? (poll_ms * 1000ULL / (poll_n - 1)) : 0ULL;
                std::size_t flips = 0;
                const auto poll_t0 = std::chrono::steady_clock::now();
                for (std::size_t pi = 0; pi < poll_n && st.secret_base != 0; ++pi) {
                    for (const auto& dp : raw_pages) {
                        std::uint8_t scratch[0x1000];
                        bool flipped = false;
                        if (uc_mem_read(uc, st.secret_base + dp.rva, scratch, 0x1000U) == UC_ERR_OK &&
                            std::memcmp(scratch, dp.raw.data(), 0x1000U) != 0) {
                            flipped = true;
                            std::cout << "[DRAIN flip] poll=" << pi << " rva=0x" << std::hex << dp.rva
                                      << std::dec << " source=secret_base\n";
                            std::memcpy(out_bytes.data() + dp.rva, scratch, 0x1000U);
                            uc_mem_write(uc, kExeBase + dp.rva, scratch, 0x1000U);
                            if (dp.rva >= text_rva && dp.rva + 0x1000U <= text_end) {
                                capture_shadow_page(dp.rva, scratch);
                                std::memcpy(decrypted_text.data() + (dp.rva - text_rva), scratch, 0x1000U);
                            }
                        } else if (dp.rva + 0x1000U <= text_end) {
                            const std::uint8_t* dpg = decrypted_text.data() + (dp.rva - text_rva);
                            if (std::memcmp(dpg, dp.raw.data(), 0x1000U) != 0) {
                                flipped = true;
                                std::cout << "[DRAIN flip] poll=" << pi << " rva=0x" << std::hex << dp.rva
                                          << std::dec << " source=decrypted_text\n";
                                std::memcpy(out_bytes.data() + dp.rva, dpg, 0x1000U);
                                uc_mem_write(uc, kExeBase + dp.rva, dpg, 0x1000U);
                                capture_shadow_page(dp.rva, dpg);
                            }
                        }
                        if (flipped) ++flips;
                    }
                    if (pi + 1 < poll_n && interval_us != 0ULL) {
                        std::this_thread::sleep_for(std::chrono::microseconds(interval_us));
                    }
                }
                const long long elapsed_ms = static_cast<long long>(
                    std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - poll_t0).count());
                std::cout << "[DRAIN] polls=" << poll_n << " window_ms=" << poll_ms
                          << " elapsed_ms=" << elapsed_ms << " raw_pages=" << raw_pages.size()
                          << " flips=" << flips << "\n";
                for (const auto& dp : raw_pages) {
                    std::cout << "  [DRAIN raw] page 0x" << std::hex << dp.rva << std::dec << "\n";
                }
                // 2b: no loader queue-drained/pending indicator exists anywhere in the harness;
                // the settle gate only waits on Pass 1 thread join + shadow armed_remaining.
                std::cout << "[DRAIN] loader_queue_indicator=none settle_gate=pass1_join+shadow_armed"
                          << " armed_remaining=" << shadows.armed.size() << "\n";
            }
            // 3c probe: secret_base writes vs site fires on decrypting pages 0x3000/0x4000.
            {
                std::lock_guard<std::mutex> lk(g_probe3c_mu);
                std::ofstream p3(out_pe.string() + ".probe3c.txt");
                p3 << "# pages=0x3000,0x4000 events=" << g_probe3c.size() << "\n";
                for (const auto& ev : g_probe3c) p3 << ev << "\n";
            }
            // probe4: loop geometry, callable boundary, skip diagnostics.
            {
                std::lock_guard<std::mutex> lk(g_p4_mu);
                std::ofstream p4(out_pe.string() + ".probe4.txt");
                p4 << "# probe4 loop geometry / callable boundary / skip diagnostic\n";
                p4 << "raw_pages=";
                for (int i = 0; i < 7; ++i) p4 << (i ? "," : "") << "0x" << std::hex << kP4Raw[i];
                p4 << std::dec << "\n";
                for (int i = 0; i < 7; ++i) {
                    p4 << "entry raw_page=0x" << std::hex << kP4Raw[i] << " count=" << std::dec
                       << g_p4_entries[i].load() << " writes=" << g_p4w_raw[i].load()
                       << " protect_targets=" << g_p4_protect_targets[i].load() << "\n";
                }
                p4 << "entry page=0x3000 count=" << g_p4_entries[7].load()
                   << " writes=" << g_p4w_raw[7].load() << "\n";
                p4 << "entry page=0x4000 count=" << g_p4_entries[8].load()
                   << " writes=" << g_p4w_raw[8].load() << "\n";
                p4 << "entry_small_pages";
                for (int i = 0; i < 32; ++i) {
                    p4 << " 0x" << std::hex << ((i + 1) * 0x1000) << ":" << std::dec
                       << g_p4_entry_small[i].load();
                }
                p4 << "\n";
                for (const auto& ln : g_p4_entry_seq) p4 << "entry_seq " << ln << "\n";
                auto dump_state = [&](const char* tag, const P4RegState& s) {
                    p4 << "state " << tag << " valid=" << (s.valid ? 1 : 0) << "\n";
                    if (!s.valid) return;
                    static const char* gn[16] = {"RAX","RCX","RDX","RBX","RSP","RBP","RSI","RDI",
                                                 "R8","R9","R10","R11","R12","R13","R14","R15"};
                    for (int i = 0; i < 16; ++i)
                        p4 << "  gpr " << gn[i] << "=0x" << std::hex << s.gpr[i] << std::dec << "\n";
                    p4 << "  rip=0x" << std::hex << s.rip << " rflags=0x" << s.rflags
                       << " rbp_e80=0x" << s.rbp_e80 << " rva=0x" << s.rva << std::dec << "\n";
                    for (int i = 0; i < 16; ++i)
                        p4 << "  xmm" << i << "=" << p4_hex(s.xmm[i], 16) << "\n";
                    p4 << "  page_head=" << p4_hex(s.page, 64) << "\n";
                    std::uint64_t h = 1469598103934665603ULL;
                    for (std::uint8_t b : s.page) { h ^= b; h *= 1099511628211ULL; }
                    p4 << "  page_hash=0x" << std::hex << h << std::dec << "\n";
                };
                dump_state("0x3000", g_p4_state_3000);
                dump_state("0x4000", g_p4_state_4000);
                // register file diff
                if (g_p4_state_3000.valid && g_p4_state_4000.valid) {
                    static const char* gn[16] = {"RAX","RCX","RDX","RBX","RSP","RBP","RSI","RDI",
                                                 "R8","R9","R10","R11","R12","R13","R14","R15"};
                    std::string dl;
                    for (int i = 0; i < 16; ++i) {
                        if (g_p4_state_3000.gpr[i] != g_p4_state_4000.gpr[i]) dl += std::string(gn[i]) + " ";
                    }
                    for (int i = 0; i < 16; ++i) {
                        if (std::memcmp(g_p4_state_3000.xmm[i], g_p4_state_4000.xmm[i], 16) != 0) {
                            dl += "xmm" + std::to_string(i) + " ";
                        }
                    }
                    p4 << "regdiff differing=" << (dl.empty() ? "none" : dl) << "\n";
                }
                p4 << "write_hist total=" << g_p4w_total.load()
                   << " raw_total=" << g_p4w_raw_total.load() << "\n";
                for (const auto& sl : g_p4w_slots) {
                    const std::uint64_t k = sl.key.load();
                    if (k == 0xFFFFFFFFFFFFFFFFULL) continue;
                    p4 << "  store rip=0x" << std::hex << k << " count=" << std::dec
                       << sl.count.load() << " first_off=0x" << std::hex << sl.first_off.load()
                       << std::dec << "\n";
                }
                p4 << "site_tracking page=0x145000 fires=" << g_p4_site_fires.load()
                   << " hash_first=0x" << std::hex << g_p4_site_hash_first.load()
                   << " hash_last=0x" << g_p4_site_hash_last.load()
                   << " hash_changes=" << std::dec << g_p4_site_hash_changes.load() << "\n";
                p4 << "  first_hex=" << g_p4_site_first_hex << "\n";
                p4 << "  last_hex=" << g_p4_site_last_hex << "\n";
                // 3a loop twice
                if (g_p4_state_3000.valid) {
                    std::vector<std::uint8_t> o1, o2;
                    const bool ok = p4_loop_twice(dll_pe.image, g_p4_state_3000, o1, o2);
                    p4 << "loop_twice ok=" << (ok ? 1 : 0);
                    if (ok) {
                        auto fnv = [](const std::vector<std::uint8_t>& v) {
                            std::uint64_t h = 1469598103934665603ULL;
                            for (std::uint8_t b : v) { h ^= b; h *= 1099511628211ULL; }
                            return h;
                        };
                        std::uint64_t h0 = 1469598103934665603ULL;
                        for (std::uint8_t b : g_p4_state_3000.page) { h0 ^= b; h0 *= 1099511628211ULL; }
                        bool eq12 = (o1.size() == 0x1000 && o2.size() == 0x1000 &&
                                     std::memcmp(g_p4_state_3000.page, o2.data(), 0x1000) == 0);
                        p4 << " in_hash=0x" << std::hex << h0
                           << " out1_hash=0x" << fnv(o1)
                           << " out2_hash=0x" << fnv(o2) << " out2_eq_in=" << (eq12 ? 1 : 0) << std::dec
                           << " in_head=" << p4_hex(g_p4_state_3000.page, 32)
                           << " out1_head=" << p4_hex(o1.data(), 32)
                           << " out2_head=" << p4_hex(o2.data(), 32) << "\n";
                    } else {
                        p4 << "\n";
                    }
                }
            }
            // 3c: dump the only worklist in source (Pass 1 clusters vector) at settle, marking
            // which of the 14 audit pages (groups A-D) are present. No ownership list exists.
            {
                const std::uint32_t audit_pages[14] = {
                    0x144000, 0x145000, 0x146000, 0x147000,
                    0x73d000, 0x73e000, 0x73f000, 0x740000,
                    0x656e000, 0x656f000, 0x6570000, 0x6571000,
                    0x6938000, 0x6939000};
                std::ofstream wfs(out_pe.string() + ".worklist.txt");
                wfs << "# ownership_list=NONE in source\n"
                    << "# worklist=Pass 1 clusters (0x8000-stride blocks from text_rva=0x"
                    << std::hex << text_rva << ", selected when any page has entropy > 7.2)\n"
                    << std::dec << "clusters=" << clusters.size() << "\n";
                for (std::size_t ci = 0; ci < clusters.size(); ++ci) {
                    wfs << "cluster[" << ci << "] base=0x" << std::hex << clusters[ci]
                        << " end=0x" << (clusters[ci] + 0x8000U) << std::dec;
                    for (std::uint32_t ap : audit_pages) {
                        if (ap >= clusters[ci] && ap < clusters[ci] + 0x8000U) {
                            wfs << " audit_page=0x" << std::hex << ap << std::dec;
                        }
                    }
                    wfs << "\n";
                }
                for (std::uint32_t ap : audit_pages) {
                    bool in_wl = false;
                    for (std::uint32_t cb : clusters) {
                        if (ap >= cb && ap < cb + 0x8000U) { in_wl = true; break; }
                    }
                    wfs << "audit_page 0x" << std::hex << ap << std::dec
                        << " in_worklist=" << (in_wl ? "Y" : "N");
                    if (st.secret_base != 0 && ap + 0x1000U <= text_end) {
                        std::uint8_t rawp[0x1000];
                        if (raw_page_bytes(ap, rawp)) {
                            std::uint8_t scratch[0x1000];
                            bool have_sec = (uc_mem_read(uc, st.secret_base + ap, scratch, 0x1000U) == UC_ERR_OK);
                            const bool out_raw = (ap + 0x1000U <= out_bytes.size() &&
                                                  std::memcmp(out_bytes.data() + ap, rawp, 0x1000U) == 0);
                            wfs << " status=" << (out_raw ? "RAW" : "DEC")
                                << " secret_base_eq_raw="
                                << (have_sec ? (std::memcmp(scratch, rawp, 0x1000U) == 0 ? "Y" : "N") : "?");
                        }
                    } else {
                        wfs << " status=partial";
                    }
                    wfs << "\n";
                }
            }
            std::vector<std::uint8_t> file_bytes;
            {
                fs::path fb_path;
                if (const char* env_fb = std::getenv("KESTREL_FALLBACK"); env_fb && *env_fb) {
                    fb_path = env_fb;
                } else if (fs::exists(fs::path("night") / "residual_fallback.json")) {
                    fb_path = fs::path("night") / "residual_fallback.json";
                } else {
                    fb_path = out_pe.parent_path().parent_path() / "residual_fallback.json";
                }
                const bool require_fb = !ref_path.empty() || (std::getenv("KESTREL_FALLBACK") != nullptr);
                if (!kestrel_norm::normalize_and_build_pe(out_bytes, raw_exe, fb_path, require_fb, file_bytes)) {
                    std::cerr << "[!] normalize_and_build_pe failed\n";
                    return 1;
                }
                std::ofstream ofs(out_pe, std::ios::binary);
                ofs.write(reinterpret_cast<const char*>(file_bytes.data()), static_cast<std::streamsize>(file_bytes.size()));
            }
            // 2d: Pass 4 output is a separate artifact (never folded into the byte-exact image
            // write above): the Pass-4-patched .text and its patch-site list.
            if (!pass4_text.empty()) {
                {
                    std::ofstream p4f(out_pe.string() + ".pass4_text.bin", std::ios::binary);
                    p4f.write(reinterpret_cast<const char*>(pass4_text.data()),
                              static_cast<std::streamsize>(pass4_text.size()));
                }
                std::ofstream p4l(out_pe.string() + ".pass4_patch_sites.txt");
                p4l << "# Pass 4 patch sites (pre-Pass-4 .text vs Pass 4 output), .text rva base 0x"
                    << std::hex << text_rva << std::dec << "\n";
                std::size_t runs = 0, bytes = 0;
                const std::size_t n = std::min(pre_pass4_text.size(), pass4_text.size());
                for (std::size_t i = 0; i < n;) {
                    if (pre_pass4_text[i] == pass4_text[i]) { ++i; continue; }
                    std::size_t j = i;
                    while (j < n && pre_pass4_text[j] != pass4_text[j]) ++j;
                    ++runs;
                    bytes += j - i;
                    p4l << "site 0x" << std::hex << (text_rva + i) << " len=" << std::dec << (j - i)
                        << " pre=" << p4_hex(pre_pass4_text.data() + i, static_cast<std::uint32_t>(std::min<std::size_t>(j - i, 8)))
                        << " post=" << p4_hex(pass4_text.data() + i, static_cast<std::uint32_t>(std::min<std::size_t>(j - i, 8)))
                        << "\n";
                    i = j;
                }
                p4l << "# runs=" << runs << " bytes=" << bytes << "\n";
                std::cout << "[PASS4] artifact written: " << out_pe.string()
                          << ".pass4_text.bin (patch runs=" << runs << " bytes=" << bytes << ")\n";
            }
            {
                // Per-fire decrypt page-hook log: worker, rva, caller, caller_rva, rip.
                std::ofstream fos(out_pe.string() + ".decrypt_fires.txt");
                fos << "# fires=" << decrypt_log.fires.size() << "\n";
                for (const auto& f : decrypt_log.fires) {
                    fos << "worker=0x" << std::hex << f.worker
                        << " rva=0x" << f.rva
                        << " caller=0x" << f.caller
                        << " caller_rva=0x" << (f.caller >= kExeBase && f.caller < kExeBase + exe_pe.size_of_image
                                                    ? (f.caller - kExeBase)
                                                    : (f.caller >= kDllBase && f.caller < kDllBase + dll_pe.size_of_image
                                                           ? (f.caller - kDllBase + 0x100000000ULL)
                                                           : 0xFFFFFFFFFFFFFFFFULL))
                        << " rip=0x" << f.rip
                        // 1c: raw syscall number + args at the fire
                        << " rax=0x" << f.rax
                        << " ssn=0x" << f.ssn
                        << " r10=0x" << f.r10
                        << " rdx=0x" << f.rdx
                        << " r8=0x" << f.r8
                        << " r9=0x" << f.r9
                        << " rsp=0x" << f.rsp << std::dec << "\n";
                }
            }
            {
                // 1c: every syscall fired at either decrypt-hook site (0x7c613f / 0x7c64cc),
                // both sites, per run, with rax (syscall number) and args.
                std::ofstream sfs(out_pe.string() + ".decrypt_hook_sites.txt");
                sfs << "# site_fires=" << decrypt_log.site_fires.size() << "\n";
                for (const auto& sf : decrypt_log.site_fires) {
                    sfs << "worker=0x" << std::hex << sf.worker
                        << " site_rva=0x" << sf.site_rva
                        << " rax=0x" << sf.rax
                        << " ssn=0x" << sf.ssn
                        << " name=" << (sf.fn.empty() ? "?" : sf.fn)
                        << " r10=0x" << sf.r10
                        << " rdx=0x" << sf.rdx
                        << " r8=0x" << sf.r8
                        << " r9=0x" << sf.r9
                        << " rsp=0x" << sf.rsp
                        << " caller=0x" << sf.caller << std::dec << "\n";
                }
            }
            const double elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
            // PROFILE 1a: manifest phase (external check_manifest.py, timed in-process).
            int manifest_rc = -1;
            prof_manifest_start = ProfClock::now();
            {
                const char* envm = std::getenv("KESTREL_MANIFEST");
                const fs::path manifest_py = (envm && *envm)
                    ? fs::path(envm) : (fs::path("night") / "check_manifest.py");
                const std::string mout = out_pe.string() + ".manifest_check.txt";
                const std::string cmd = "py -3 \"" + manifest_py.string() + "\" \"" +
                    out_pe.string() + "\" > \"" + mout + "\" 2>&1";
                FILE* mp = _popen(cmd.c_str(), "r");
                if (mp) {
                    char buf[256];
                    while (std::fgets(buf, sizeof(buf), mp)) {}
                    manifest_rc = _pclose(mp);
                }
                std::cout << "[PROFILE-MANIFEST] rc=" << manifest_rc
                          << " script=" << manifest_py.string() << "\n";
            }
            prof_manifest_end = ProfClock::now();
            // Reporter criterion: ".text == ref" over every .text page, plus pending data pages.
            prof_page_start = ProfClock::now();
            RefPageImage ref_img;
            if (!ref_path.empty() && ref_img.load(ref_path)) {
                std::size_t eq = 0, differ = 0, tpages = 0;
                for (std::uint32_t rva = text_rva; rva < text_end; rva += 0x1000U) {
                    ++tpages;
                    std::uint8_t rp[0x1000], op[0x1000];
                    if (!ref_img.page(rva, rp)) { ++differ; continue; }
                    std::memset(op, 0, 0x1000);
                    const std::uint64_t avail = (rva < text_end) ? (text_end - rva) : 0;
                    const std::size_t nr = static_cast<std::size_t>(std::min<std::uint64_t>(0x1000, avail));
                    if (rva + nr <= out_bytes.size()) std::memcpy(op, out_bytes.data() + rva, nr);
                    if (std::memcmp(op, rp, 0x1000) == 0) ++eq; else ++differ;
                }
                // Re-derive the section table from out_bytes here: the earlier out_sec local
                // cannot be trusted this late in the function (it was clobbered, fault 0x44d3b).
                const auto* rep_nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(
                    out_bytes.data() + reinterpret_cast<const IMAGE_DOS_HEADER*>(out_bytes.data())->e_lfanew);
                const auto* rep_sec = IMAGE_FIRST_SECTION(rep_nt);
                const WORD rep_nsec = rep_nt->FileHeader.NumberOfSections;
                // Byte diff between ref page (masked to ref vsz) and out page (masked to out vsz),
                // capped at `limit` bytes from the page start.
                auto page_diff = [&](std::uint32_t rva, std::size_t limit) -> std::size_t {
                    std::uint8_t rp[0x1000], op[0x1000];
                    if (!ref_img.page(rva, rp)) return 0;
                    std::memset(op, 0, 0x1000);
                    std::uint64_t out_cov = 0;
                    for (WORD i = 0; i < rep_nsec; ++i) {
                        const std::uint64_t va = rep_sec[i].VirtualAddress;
                        const std::uint64_t vsz = rep_sec[i].Misc.VirtualSize;
                        const std::uint64_t span = (vsz + 0xFFFULL) & ~0xFFFULL;
                        if (va != 0 && rva >= va && rva < va + span) {
                            const std::uint64_t off = rva - va;
                            out_cov = (off < vsz) ? std::min<std::uint64_t>(0x1000, vsz - off) : 0;
                            break;
                        }
                    }
                    const std::size_t nr = static_cast<std::size_t>(
                        std::min<std::uint64_t>({0x1000ULL, out_cov, limit}));
                    if (rva + nr <= out_bytes.size()) std::memcpy(op, out_bytes.data() + rva, nr);
                    std::size_t d = 0;
                    for (std::size_t i = 0; i < 0x1000; ++i) if (op[i] != rp[i]) ++d;
                    return d;
                };
                // F1 exact reporter form. Forced-page check + byte-level diff total.
                std::size_t diff_bytes = 0;
                for (std::uint32_t rva = text_rva; rva < text_end; rva += 0x1000U) {
                    diff_bytes += page_diff(rva, static_cast<std::size_t>(
                        std::min<std::uint64_t>(0x1000, text_end - rva)));
                }
                static const std::uint32_t kForcedPages[7] = {0x145000U, 0x147000U, 0x73d000U,
                                                              0x73f000U, 0x656f000U, 0x6571000U, 0x6938000U};
                std::size_t forced_ok = 0;
                for (std::uint32_t rva : kForcedPages) {
                    std::uint8_t rp[0x1000], op[0x1000];
                    if (!ref_img.page(rva, rp)) continue;
                    std::memset(op, 0, 0x1000);
                    const std::size_t nr = static_cast<std::size_t>(
                        std::min<std::uint64_t>(0x1000, text_end - rva));
                    if (rva + nr <= out_bytes.size()) std::memcpy(op, out_bytes.data() + rva, nr);
                    if (std::memcmp(op, rp, 0x1000) == 0) ++forced_ok;
                }
                std::size_t data_diff[3] = {0, 0, 0};
                std::size_t data_pending = 0;
                {
                    const std::uint32_t kData[3] = {0x693a000U, 0x693b000U, 0x693c000U};
                    for (int i = 0; i < 3; ++i) {
                        data_diff[i] = page_diff(kData[i], 0x1000);
                        if (data_diff[i] != 0) ++data_pending;
                    }
                }
                prof_page_end = ProfClock::now();
                // PROFILE 1a: sha256 phase.
                prof_sha_start = ProfClock::now();
                // A-RESUME 4a/4b + PROFILE 3a: image sha + data page numbers always shown;
                // pending 0 only after a streak of >=3 clean identical runs. Any flake or
                // rejected run (manifest/forced/probe10/data failure) appends a FLAKE event
                // and resets the streak; legacy 64-hex lines are treated as unverified/reset.
                const std::string img_sha = sha256_hex(file_bytes.data(), file_bytes.size());
                const bool run_clean = (manifest_rc == 0) && (forced_ok == 7) &&
                    (data_pending == 0) && (g_probe10_ok == 1);
                int sha_streak = 0;
                {
                    const char* env_state = std::getenv("KESTREL_SHA_STATE");
                    const std::string state_path = (env_state && *env_state)
                        ? std::string(env_state) : std::string("decrypt_offline.sha_state.txt");
                    struct ShaEvent { std::string kind, sha; };
                    std::vector<ShaEvent> hist;
                    std::ifstream in(state_path);
                    std::string ln;
                    while (std::getline(in, ln)) {
                        if (ln.size() == 64) {
                            hist.push_back({"LEGACY", ln}); // pre-PROFILE entry: unverified
                        } else if (ln.rfind("OK ", 0) == 0 && ln.size() >= 67) {
                            hist.push_back({"OK", ln.substr(3, 64)});
                        } else if (ln.rfind("FLAKE ", 0) == 0 && ln.size() >= 70) {
                            hist.push_back({"FLAKE", ln.substr(6, 64)});
                        }
                    }
                    in.close();
                    if (run_clean) {
                        sha_streak = 1;
                        for (auto it = hist.rbegin(); it != hist.rend(); ++it) {
                            if (it->kind != "OK" || it->sha != img_sha) break;
                            ++sha_streak;
                        }
                        hist.push_back({"OK", img_sha});
                    } else {
                        sha_streak = 0;
                        hist.push_back({"FLAKE", img_sha});
                    }
                    if (hist.size() > 16) hist.erase(hist.begin(), hist.end() - 16);
                    std::ofstream out(state_path, std::ios::trunc);
                    for (const auto& e : hist) {
                        if (e.kind == "OK") out << "OK " << e.sha << "\n";
                        else if (e.kind == "FLAKE") out << "FLAKE " << e.sha << "\n";
                        else out << e.sha << "\n";
                    }
                }
                prof_sha_end = ProfClock::now();
                const std::size_t pending = data_pending +
                    ((run_clean && sha_streak >= 3) ? 0 : 1);
                std::cout << "[REPORT] sha " << img_sha << "; " << forced_ok
                          << "/7 forced .text == ref; .text " << format_commas(eq) << "/"
                          << format_commas(tpages) << " == ref, " << format_commas(diff_bytes)
                          << " bytes differ; data 0x693a000 " << data_diff[0]
                          << " 0x693b000 " << data_diff[1] << " 0x693c000 " << data_diff[2]
                          << "; pending " << pending << "\n";
                // A2 3a/3b/3c: residual diff classification over .text VirtualSize, in-run.
                prof_class_start = ProfClock::now();
                if (!pre_pass4_text.empty() && !pass4_text.empty()) {
                    const std::uint32_t tvsz = text_vsz_end - text_rva;
                    const std::uint32_t n = static_cast<std::uint32_t>(
                        std::min<std::size_t>(tvsz, std::min(pre_pass4_text.size(), pass4_text.size())));
                    std::vector<std::uint8_t> ref_t(n, 0), out_t(n, 0);
                    for (std::uint32_t rva = text_rva; rva < text_vsz_end; rva += 0x1000U) {
                        std::uint8_t pg[0x1000];
                        if (!ref_img.page(rva, pg)) continue;
                        const std::size_t nr = std::min<std::size_t>(0x1000U, text_vsz_end - rva);
                        const std::size_t o = rva - text_rva;
                        if (o + nr <= n) std::memcpy(ref_t.data() + o, pg, nr);
                    }
                    for (std::uint32_t i = 0; i < n; ++i) {
                        const std::size_t rva = static_cast<std::size_t>(text_rva) + i;
                        out_t[i] = (rva < out_bytes.size()) ? out_bytes[rva] : 0;
                    }
                    const std::vector<std::uint8_t>& pre = pre_pass4_text;
                    std::vector<std::uint8_t> in_cc(n, 0), in_site(n, 0);
                    for (std::uint32_t i = 0; i < n;) {
                        if (pre[i] == 0xCC) {
                            std::uint32_t j = i;
                            while (j < n && pre[j] == 0xCC) ++j;
                            for (std::uint32_t k = i; k < j; ++k) in_cc[k] = 1;
                            i = j;
                        } else ++i;
                    }
                    for (std::uint32_t i = 0; i < n;) {
                        if (pre[i] != pass4_text[i]) {
                            std::uint32_t j = i;
                            while (j < n && pre[j] != pass4_text[j]) ++j;
                            for (std::uint32_t k = i; k < j; ++k) in_site[k] = 1;
                            i = j;
                        } else ++i;
                    }
                    auto disp_range = [&](const std::vector<std::uint8_t>& buf, std::uint32_t r) -> bool {
                        for (std::uint32_t back = 1; back <= 4; ++back) {
                            if (r < back) break;
                            const std::uint32_t j = r - back;
                            if (j + 5 > n) continue;
                            if (buf[j] == 0xE8 || buf[j] == 0xE9) return true;
                        }
                        for (std::uint32_t back = 2; back <= 5; ++back) {
                            if (r < back) break;
                            const std::uint32_t j = r - back;
                            if (j + 6 > n) continue;
                            if (buf[j] == 0x0F && buf[j + 1] >= 0x80 && buf[j + 1] <= 0x8F) return true;
                        }
                        return false;
                    };
                    std::size_t b_beyond = 0, b_left = 0, b_rel = 0, b_other = 0, b_cc_other = 0;
                    std::size_t n_in_cc = 0, n_out_cc = 0, n_rel = 0, n_rel_cc = 0, n_last800 = 0;
                    std::vector<std::uint32_t> diffs;
                    for (std::uint32_t i = 0; i < n; ++i) {
                        if (ref_t[i] == out_t[i]) continue;
                        diffs.push_back(i);
                        const bool ic = in_cc[i] != 0;
                        const bool rl = disp_range(ref_t, i) || disp_range(out_t, i);
                        if (ic) ++n_in_cc; else ++n_out_cc;
                        if (rl) { ++n_rel; if (ic) ++n_rel_cc; }
                        if (((text_rva + i) & 0xFFFU) >= 0x800U) ++n_last800;
                        const bool left = ic && out_t[i] == 0xCC && ref_t[i] != 0xCC;
                        const bool beyond = ic && in_site[i] && !left;
                        if (beyond) ++b_beyond;
                        else if (left) ++b_left;
                        else if (!ic && rl) ++b_rel;
                        else if (!ic && !rl) ++b_other;
                        else ++b_cc_other;
                    }
                    std::vector<std::pair<std::uint32_t, std::uint32_t>> dr;
                    for (std::size_t a = 0; a < diffs.size();) {
                        std::size_t b = a;
                        while (b + 1 < diffs.size() && diffs[b + 1] == diffs[b] + 1) ++b;
                        dr.push_back({text_rva + diffs[a], diffs[b] - diffs[a] + 1});
                        a = b + 1;
                    }
                    std::sort(dr.begin(), dr.end(), [](const auto& x, const auto& y) {
                        if (x.second != y.second) return x.second > y.second;
                        return x.first < y.first;
                    });
                    std::ofstream cfs(out_pe.string() + ".classify.txt");
                    cfs << "# A2 residual classification (out .text vs ref .text, VirtualSize 0x"
                        << std::hex << (text_vsz_end - text_rva) << std::dec << ")\n";
                    cfs << "diff_bytes=" << diffs.size() << "\n";
                    cfs << "partition cc_recovered_beyond_ref=" << b_beyond
                        << " cc_ref_recovered_left=" << b_left
                        << " outside_rel32=" << b_rel
                        << " outside_other=" << b_other
                        << " cc_other=" << b_cc_other
                        << " sum=" << (b_beyond + b_left + b_rel + b_other + b_cc_other) << "\n";
                    cfs << "overlap inside_any_cc=" << n_in_cc
                        << " outside_every_cc=" << n_out_cc
                        << " rel32_disp_union=" << n_rel
                        << " rel32_overlap_cc=" << n_rel_cc
                        << " last_0x800=" << n_last800 << "\n";
                    cfs << "top10 (rva len ref out):\n";
                    for (std::size_t k = 0; k < dr.size() && k < 10; ++k) {
                        const std::uint32_t rva = dr[k].first;
                        const std::uint32_t ln = dr[k].second;
                        const std::uint32_t o = rva - text_rva;
                        const std::uint32_t hl = std::min<std::uint32_t>(ln, 64U);
                        cfs << "0x" << std::hex << rva << std::dec << " len=" << ln
                            << " ref=" << p4_hex(ref_t.data() + o, hl)
                            << " out=" << p4_hex(out_t.data() + o, hl) << "\n";
                    }
                    std::cout << "[A2-CLASSIFY] diff_bytes=" << diffs.size()
                              << " cc_beyond=" << b_beyond << " cc_left=" << b_left
                              << " outside_rel32=" << b_rel << " outside_other=" << b_other
                              << " cc_other=" << b_cc_other
                              << " sum=" << (b_beyond + b_left + b_rel + b_other + b_cc_other)
                              << " in_any_cc=" << n_in_cc << " out_every_cc=" << n_out_cc
                              << " rel32_union=" << n_rel << " rel32_cc=" << n_rel_cc
                              << " last800=" << n_last800 << " runs=" << dr.size() << "\n";
                }
                prof_class_end = ProfClock::now();
            } else {
                const std::size_t reported_decrypted =
                    (total_pages > raw8_documented_pages) ? (total_pages - raw8_documented_pages) : 0;
                std::cout << "[REPORT] pages: " << format_commas(reported_decrypted) << "/"
                          << format_commas(total_pages) << " decrypted, " << raw8_documented_pages
                          << " pages undecrypted (set KESTREL_REF/--ref for == ref)\n";
            }
            std::cout << "[+] Finished in " << std::fixed << std::setprecision(1) << elapsed
                      << "s | Encrypted > 7.2: before=" << before_enc << "/" << total_pages
                      << ", after=" << after_enc << "/" << total_pages
                      << "\n[+] Written: " << out_pe.string() << "\n";
        }

        if (h_dirty) uc_hook_del(uc, h_dirty);
        if (h_stop_exe) uc_hook_del(uc, h_stop_exe);
        uc_context_free(snap_ctx);
    }

    std::cout << "[*] Stub calls: " << st.stub_calls << " | KuedTarget: 0x" << std::hex << st.kued_target << std::dec << "\n";
    uc_close(uc);
    // PROFILE 1a-1c: monotonic top-level phase timers; sum of all reported phases
    // (including finalize_ms residual for drain/artifact/write/gaps) == total_wall_ms.
    {
        const auto prof_end = ProfClock::now();
        auto ms_ll = [](double v) -> long long { return static_cast<long long>(v + 0.5); };
        const long long total_i = ms_ll(prof_ms(prof_t0, prof_end));
        const long long load_i = ms_ll(prof_ms(prof_t0, prof_load_end));
        const long long main_i = ms_ll(prof_ms(prof_load_end, prof_decrypt_end));
        const long long int3_i = ms_ll(prof_ms(prof_decrypt_end, prof_int3_end));
        const long long force_i = ms_ll(prof_ms(prof_force_start, prof_force_end));
        const long long iat_i = ms_ll(prof_ms(prof_force_end, prof_iat_end));
        const long long class_i = ms_ll(prof_ms(prof_class_start, prof_class_end));
        const long long sha_i = ms_ll(prof_ms(prof_sha_start, prof_sha_end));
        const long long page_i = ms_ll(prof_ms(prof_page_start, prof_page_end));
        const long long manifest_i = ms_ll(prof_ms(prof_manifest_start, prof_manifest_end));
        const long long named_i = load_i + main_i + int3_i + iat_i + class_i + sha_i +
                                  page_i + manifest_i + force_i;
        long long finalize_i = total_i - named_i;
        if (finalize_i < 0) finalize_i = 0;
        const long long sum_i = named_i + finalize_i;
        std::cout << "[PROFILE] total_wall_ms=" << total_i
                  << " image_load_ms=" << load_i
                  << " main_decrypt_ms=" << main_i
                  << " int3_recovery_ms=" << int3_i
                  << " iat_resolution_ms=" << iat_i
                  << " classification_ms=" << class_i
                  << " sha256_ms=" << sha_i
                  << " page_compare_ms=" << page_i
                  << " manifest_ms=" << manifest_i
                  << " force_battery_ms=" << force_i
                  << " finalize_ms=" << finalize_i
                  << " sum_ms=" << sum_i << "\n";
    }
    return 0;
}

