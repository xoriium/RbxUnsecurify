#pragma once
// Out-only Kestrel .text normalizer (det_fold, singlepass_eval, mov) + hash-bound fallback + proto_writer PE/byfron path.

#include <capstone/capstone.h>
#include <windows.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <set>
#include <sstream>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace kestrel_norm {

namespace fs = std::filesystem;

struct CapstoneApi {
    HMODULE dll = nullptr;
    cs_err(CAPSTONE_API* p_open)(cs_arch, cs_mode, csh*) = nullptr;
    cs_err(CAPSTONE_API* p_option)(csh, cs_opt_type, size_t) = nullptr;
    size_t(CAPSTONE_API* p_disasm)(csh, const uint8_t*, size_t, uint64_t, size_t, cs_insn**) = nullptr;
    void(CAPSTONE_API* p_free)(cs_insn*, size_t) = nullptr;
    cs_err(CAPSTONE_API* p_close)(csh*) = nullptr;
    const char*(CAPSTONE_API* p_reg_name)(csh, unsigned int) = nullptr;

    bool load() {
        std::vector<std::string> candidates;
        if (const char* env_cs = std::getenv("KESTREL_CAPSTONE_DLL"); env_cs && *env_cs) {
            candidates.emplace_back(env_cs);
        }
        candidates.emplace_back("capstone.dll");
        {
            char exe_path[MAX_PATH] = {};
            if (GetModuleFileNameA(nullptr, exe_path, MAX_PATH) > 0) {
                fs::path p = fs::path(exe_path).parent_path() / "capstone.dll";
                candidates.push_back(p.string());
            }
        }
        auto add_python_roots = [&](const char* env_name) {
            if (const char* base = std::getenv(env_name); base && *base) {
                fs::path py_root = fs::path(base) / "Programs" / "Python";
                std::error_code ec;
                if (fs::exists(py_root, ec)) {
                    for (const auto& entry : fs::directory_iterator(py_root, ec)) {
                        fs::path dll_p = entry.path() / "Lib" / "site-packages" / "capstone" / "lib" / "capstone.dll";
                        if (fs::exists(dll_p, ec)) candidates.push_back(dll_p.string());
                    }
                }
                fs::path sp_dll = fs::path(base) / "Python";
                if (fs::exists(sp_dll, ec)) {
                    for (const auto& entry : fs::directory_iterator(sp_dll, ec)) {
                        fs::path dll_p = entry.path() / "site-packages" / "capstone" / "lib" / "capstone.dll";
                        if (fs::exists(dll_p, ec)) candidates.push_back(dll_p.string());
                    }
                }
            }
        };
        add_python_roots("LOCALAPPDATA");
        add_python_roots("APPDATA");
        for (const auto& p : candidates) {
            dll = LoadLibraryA(p.c_str());
            if (dll) break;
        }
        if (!dll) return false;
        p_open = reinterpret_cast<decltype(p_open)>(GetProcAddress(dll, "cs_open"));
        p_option = reinterpret_cast<decltype(p_option)>(GetProcAddress(dll, "cs_option"));
        p_disasm = reinterpret_cast<decltype(p_disasm)>(GetProcAddress(dll, "cs_disasm"));
        p_free = reinterpret_cast<decltype(p_free)>(GetProcAddress(dll, "cs_free"));
        p_close = reinterpret_cast<decltype(p_close)>(GetProcAddress(dll, "cs_close"));
        p_reg_name = reinterpret_cast<decltype(p_reg_name)>(GetProcAddress(dll, "cs_reg_name"));
        return p_open && p_option && p_disasm && p_free && p_close && p_reg_name;
    }
};

struct RegInfo {
    int idx;   // 0..15, or -1
    int width; // 64, 32, 16, 8
};

inline RegInfo reg_info(unsigned int r) {
    switch (r) {
        case X86_REG_RAX: return {0, 64}; case X86_REG_EAX: return {0, 32}; case X86_REG_AX: return {0, 16}; case X86_REG_AL: case X86_REG_AH: return {0, 8};
        case X86_REG_RCX: return {1, 64}; case X86_REG_ECX: return {1, 32}; case X86_REG_CX: return {1, 16}; case X86_REG_CL: case X86_REG_CH: return {1, 8};
        case X86_REG_RDX: return {2, 64}; case X86_REG_EDX: return {2, 32}; case X86_REG_DX: return {2, 16}; case X86_REG_DL: case X86_REG_DH: return {2, 8};
        case X86_REG_RBX: return {3, 64}; case X86_REG_EBX: return {3, 32}; case X86_REG_BX: return {3, 16}; case X86_REG_BL: case X86_REG_BH: return {3, 8};
        case X86_REG_RSP: return {4, 64}; case X86_REG_ESP: return {4, 32}; case X86_REG_SP: return {4, 16}; case X86_REG_SPL: return {4, 8};
        case X86_REG_RBP: return {5, 64}; case X86_REG_EBP: return {5, 32}; case X86_REG_BP: return {5, 16}; case X86_REG_BPL: return {5, 8};
        case X86_REG_RSI: return {6, 64}; case X86_REG_ESI: return {6, 32}; case X86_REG_SI: return {6, 16}; case X86_REG_SIL: return {6, 8};
        case X86_REG_RDI: return {7, 64}; case X86_REG_EDI: return {7, 32}; case X86_REG_DI: return {7, 16}; case X86_REG_DIL: return {7, 8};
        case X86_REG_R8:  return {8, 64}; case X86_REG_R8D: return {8, 32}; case X86_REG_R8W: return {8, 16}; case X86_REG_R8B: return {8, 8};
        case X86_REG_R9:  return {9, 64}; case X86_REG_R9D: return {9, 32}; case X86_REG_R9W: return {9, 16}; case X86_REG_R9B: return {9, 8};
        case X86_REG_R10: return {10, 64}; case X86_REG_R10D: return {10, 32}; case X86_REG_R10W: return {10, 16}; case X86_REG_R10B: return {10, 8};
        case X86_REG_R11: return {11, 64}; case X86_REG_R11D: return {11, 32}; case X86_REG_R11W: return {11, 16}; case X86_REG_R11B: return {11, 8};
        case X86_REG_R12: return {12, 64}; case X86_REG_R12D: return {12, 32}; case X86_REG_R12W: return {12, 16}; case X86_REG_R12B: return {12, 8};
        case X86_REG_R13: return {13, 64}; case X86_REG_R13D: return {13, 32}; case X86_REG_R13W: return {13, 16}; case X86_REG_R13B: return {13, 8};
        case X86_REG_R14: return {14, 64}; case X86_REG_R14D: return {14, 32}; case X86_REG_R14W: return {14, 16}; case X86_REG_R14B: return {14, 8};
        case X86_REG_R15: return {15, 64}; case X86_REG_R15D: return {15, 32}; case X86_REG_R15W: return {15, 16}; case X86_REG_R15B: return {15, 8};
        default: return {-1, 0};
    }
}

enum class ValKind : uint8_t { Unk = 0, Int = 1, Sym = 2 };
struct Val {
    ValKind kind = ValKind::Unk;
    uint64_t u = 0;
    uint64_t sp_id = 0;
    int64_t sp_off = 0;
    bool operator==(const Val& o) const {
        if (kind != o.kind) return false;
        if (kind == ValKind::Int) return u == o.u;
        if (kind == ValKind::Sym) return sp_id == o.sp_id && sp_off == o.sp_off;
        return true;
    }
    bool operator!=(const Val& o) const { return !(*this == o); }
};

struct SlotVal {
    Val v;
    uint8_t width = 8; // bytes
    bool operator==(const SlotVal& o) const { return v == o.v && width == o.width; }
};

struct SlotKey {
    uint64_t sp_id;
    int64_t off;
    bool operator==(const SlotKey& o) const { return sp_id == o.sp_id && off == o.off; }
};
struct SlotKeyHash {
    size_t operator()(const SlotKey& k) const {
        return std::hash<uint64_t>{}(k.sp_id) ^ (std::hash<int64_t>{}(k.off) * 0x9e3779b97f4a7c15ULL);
    }
};

struct State {
    bool valid = false;
    std::array<Val, 16> regs{};
    std::unordered_map<SlotKey, SlotVal, SlotKeyHash> slots;
    bool operator==(const State& o) const {
        return valid == o.valid && regs == o.regs && slots == o.slots;
    }
    bool operator!=(const State& o) const { return !(*this == o); }
};

inline State merge_state(const State& a, const State& b) {
    if (!a.valid) return b;
    if (!b.valid) return a;
    State out;
    out.valid = true;
    for (int i = 0; i < 16; ++i) {
        out.regs[i] = (a.regs[i] == b.regs[i]) ? a.regs[i] : Val{};
    }
    for (const auto& kv : a.slots) {
        auto it = b.slots.find(kv.first);
        if (it != b.slots.end() && it->second == kv.second) {
            out.slots.emplace(kv.first, kv.second);
        }
    }
    return out;
}

inline uint64_t mask_bits(int w) {
    return (w >= 64) ? ~0ULL : ((1ULL << w) - 1ULL);
}

inline Val read_reg(const State& st, int idx, int w) {
    if (idx < 0 || idx >= 16) return {};
    const Val& v = st.regs[idx];
    if (v.kind == ValKind::Unk) return {};
    if (v.kind == ValKind::Sym) return (w == 64) ? v : Val{};
    return Val{ValKind::Int, v.u & mask_bits(w), 0, 0};
}

inline void write_reg(std::array<Val, 16>& regs, int idx, int w, const Val& val) {
    if (idx < 0 || idx >= 16) return;
    if (w == 64) {
        regs[idx] = val;
    } else if (w == 32) {
        if (val.kind == ValKind::Int) regs[idx] = Val{ValKind::Int, val.u & 0xFFFFFFFFULL, 0, 0};
        else regs[idx] = {};
    } else {
        if (regs[idx].kind == ValKind::Int && val.kind == ValKind::Int) {
            uint64_t m = mask_bits(w);
            regs[idx].u = (regs[idx].u & ~m) | (val.u & m);
        } else {
            regs[idx] = {};
        }
    }
}

inline bool stack_key(const cs_x86_op& op, const std::array<Val, 16>& regs, SlotKey& out) {
    if (op.type != X86_OP_MEM || op.mem.index != X86_REG_INVALID) return false;
    RegInfo bi = reg_info(op.mem.base);
    if (bi.idx < 0) return false;
    const Val& bv = regs[bi.idx];
    if (bv.kind != ValKind::Sym) return false;
    out = SlotKey{bv.sp_id, bv.sp_off + op.mem.disp};
    return true;
}

inline bool is_cond_jmp(unsigned int id) {
    switch (id) {
        case X86_INS_JAE: case X86_INS_JA: case X86_INS_JBE: case X86_INS_JB:
        case X86_INS_JCXZ: case X86_INS_JECXZ: case X86_INS_JRCXZ:
        case X86_INS_JE: case X86_INS_JGE: case X86_INS_JG: case X86_INS_JLE:
        case X86_INS_JL: case X86_INS_JNE: case X86_INS_JNO: case X86_INS_JNP:
        case X86_INS_JNS: case X86_INS_JO: case X86_INS_JP: case X86_INS_JS:
        case X86_INS_LOOP: case X86_INS_LOOPE: case X86_INS_LOOPNE:
            return true;
        default: return false;
    }
}

inline bool is_terminator(unsigned int id) {
    return is_cond_jmp(id) || id == X86_INS_RET || id == X86_INS_INT3 || id == X86_INS_UD2 || id == X86_INS_JMP;
}

inline bool is_caller_saved(int idx) {
    return idx == 0 || idx == 1 || idx == 2 || idx == 8 || idx == 9 || idx == 10 || idx == 11;
}

inline bool ins_writes_reg(const cs_insn& ins, int reg_idx) {
    if (!ins.detail || reg_idx < 0) return false;
    const auto& x = ins.detail->x86;
    if (x.op_count >= 1 && x.operands[0].type == X86_OP_REG && (x.operands[0].access & CS_AC_WRITE)) {
        if (reg_info(x.operands[0].reg).idx == reg_idx) return true;
    }
    for (uint8_t i = 0; i < ins.detail->regs_write_count; ++i) {
        if (reg_info(ins.detail->regs_write[i]).idx == reg_idx) return true;
    }
    return false;
}

inline bool resolve_reg_lin_strict(const cs_insn* insns, size_t start_idx, int reg_idx, uint64_t& out_val) {
    bool is_reg = true;
    int cur_reg = reg_idx;
    int mem_base = -1;
    int64_t mem_disp = 0;
    uint64_t off = 0;
    size_t steps = 0;
    size_t idx = start_idx;
    while (idx > 0 && steps < 600) {
        --idx;
        ++steps;
        const cs_insn& ins = insns[idx];
        if (ins.id == 0 || !ins.detail) return false;
        const auto& x = ins.detail->x86;
        if (is_reg) {
            if (ins.id == X86_INS_CALL) {
                if (is_caller_saved(cur_reg)) return false;
                continue;
            }
            if (ins.id == X86_INS_RET || ins.id == X86_INS_INT3 || ins.id == X86_INS_INT || ins.id == X86_INS_UD2) {
                return false;
            }
            if (is_cond_jmp(ins.id) || ins.id == X86_INS_JMP) continue;
            if (!ins_writes_reg(ins, cur_reg)) continue;

            if ((ins.id == X86_INS_MOV || ins.id == X86_INS_MOVABS) && x.op_count == 2) {
                const auto& s = x.operands[1];
                if (s.type == X86_OP_IMM) {
                    out_val = static_cast<uint64_t>(s.imm) + off;
                    return true;
                }
                if (s.type == X86_OP_REG) {
                    int sn = reg_info(s.reg).idx;
                    if (sn < 0) return false;
                    cur_reg = sn;
                    continue;
                }
                if (s.type == X86_OP_MEM) {
                    if (s.mem.base == X86_REG_RIP && s.mem.index == X86_REG_INVALID) {
                        out_val = ins.address + ins.size + s.mem.disp + off;
                        return true;
                    }
                    if (s.mem.base != X86_REG_INVALID && s.mem.index == X86_REG_INVALID) {
                        int bi = reg_info(s.mem.base).idx;
                        if (bi < 0) return false;
                        is_reg = false;
                        mem_base = bi;
                        mem_disp = s.mem.disp;
                        continue;
                    }
                    return false;
                }
                return false;
            }
            if (ins.id == X86_INS_LEA && x.op_count == 2 && x.operands[1].type == X86_OP_MEM) {
                const auto& m = x.operands[1].mem;
                if (m.base == X86_REG_RIP && m.index == X86_REG_INVALID) {
                    out_val = ins.address + ins.size + m.disp + off;
                    return true;
                }
                if (m.base != X86_REG_INVALID && m.index == X86_REG_INVALID) {
                    int bi = reg_info(m.base).idx;
                    if (bi < 0) return false;
                    off += static_cast<uint64_t>(m.disp);
                    cur_reg = bi;
                    continue;
                }
                return false;
            }
            if ((ins.id == X86_INS_ADD || ins.id == X86_INS_SUB) && x.op_count == 2 && x.operands[1].type == X86_OP_IMM) {
                uint64_t imm = static_cast<uint64_t>(x.operands[1].imm);
                off = (ins.id == X86_INS_ADD) ? (off + imm) : (off - imm);
                continue;
            }
            if ((ins.id == X86_INS_INC || ins.id == X86_INS_DEC) && x.op_count == 1) {
                off = (ins.id == X86_INS_INC) ? (off + 1) : (off - 1);
                continue;
            }
            if (ins.id == X86_INS_XOR && x.op_count == 2 && x.operands[1].type == X86_OP_REG &&
                x.operands[1].reg == x.operands[0].reg) {
                if (off == 0) { out_val = 0; return true; }
                return false;
            }
            if ((ins.id == X86_INS_MOVZX || ins.id == X86_INS_MOVSX || ins.id == X86_INS_MOVSXD) &&
                x.op_count == 2 && x.operands[1].type == X86_OP_REG) {
                RegInfo ri = reg_info(x.operands[1].reg);
                if (ri.idx < 0 || ri.width != 64) return false;
                cur_reg = ri.idx;
                continue;
            }
            if ((ins.id == X86_INS_AND || ins.id == X86_INS_OR) && x.op_count == 2 && x.operands[1].type == X86_OP_REG) {
                int sn = reg_info(x.operands[1].reg).idx;
                if (sn < 0) return false;
                cur_reg = sn;
                continue;
            }
            return false;
        } else {
            if (x.op_count >= 1 && x.operands[0].type == X86_OP_MEM && (x.operands[0].access & CS_AC_WRITE)) {
                const auto& m = x.operands[0].mem;
                if (m.index == X86_REG_INVALID && reg_info(m.base).idx == mem_base && m.disp == mem_disp) {
                    if (ins.id == X86_INS_MOV && x.op_count == 2) {
                        const auto& s = x.operands[1];
                        if (s.type == X86_OP_REG) {
                            int sn = reg_info(s.reg).idx;
                            if (sn < 0) return false;
                            is_reg = true;
                            cur_reg = sn;
                            continue;
                        }
                        if (s.type == X86_OP_IMM) {
                            out_val = static_cast<uint64_t>(s.imm) + off;
                            return true;
                        }
                        return false;
                    }
                    if ((ins.id == X86_INS_ADD || ins.id == X86_INS_SUB) && x.op_count == 2 && x.operands[1].type == X86_OP_IMM) {
                        uint64_t imm = static_cast<uint64_t>(x.operands[1].imm);
                        off = (ins.id == X86_INS_ADD) ? (off + imm) : (off - imm);
                        continue;
                    }
                    return false;
                }
            }
            if (ins.id == X86_INS_RET || ins.id == X86_INS_INT3 || ins.id == X86_INS_INT || ins.id == X86_INS_UD2) {
                return false;
            }
        }
    }
    return false;
}

inline void make_lea_rip(int dst_idx, uint64_t target, uint64_t addr, uint8_t* out7) {
    uint8_t rex = 0x48 | (dst_idx >= 8 ? 0x04 : 0x00);
    uint8_t modrm = static_cast<uint8_t>(0x05 | ((dst_idx & 7) << 3));
    uint32_t disp = static_cast<uint32_t>(target - (addr + 7));
    out7[0] = rex;
    out7[1] = 0x8d;
    out7[2] = modrm;
    std::memcpy(out7 + 3, &disp, 4);
}

inline bool read_u64_img(const std::vector<uint8_t>& img, uint64_t rva, uint8_t sz, uint64_t& val) {
    if (sz == 0 || sz > 8 || rva + sz > img.size()) return false;
    val = 0;
    std::memcpy(&val, img.data() + rva, sz);
    return true;
}

inline void apply_ins(State& st, const cs_insn& ins, const std::vector<uint8_t>& img) {
    if (ins.id == 0 || !ins.detail) return;
    const cs_x86& x = ins.detail->x86;
    const uint8_t op_cnt = x.op_count;
    const cs_x86_op* ops = x.operands;

    auto default_invalidate = [&]() {
        for (uint8_t i = 0; i < ins.detail->regs_write_count; ++i) {
            RegInfo ri = reg_info(ins.detail->regs_write[i]);
            if (ri.idx >= 0) st.regs[ri.idx] = {};
        }
        for (uint8_t i = 0; i < op_cnt; ++i) {
            if (ops[i].type == X86_OP_MEM && (ops[i].access & CS_AC_WRITE)) {
                SlotKey sk;
                if (stack_key(ops[i], st.regs, sk)) st.slots.erase(sk);
            }
        }
    };

    if (ins.id == X86_INS_LEA && op_cnt == 2 && ops[0].type == X86_OP_REG) {
        RegInfo di = reg_info(ops[0].reg);
        if (di.idx < 0) return;
        if (ops[1].type == X86_OP_MEM) {
            const auto& m = ops[1].mem;
            if (m.base == X86_REG_RIP && m.index == X86_REG_INVALID) {
                uint64_t v = ins.address + ins.size + m.disp;
                write_reg(st.regs, di.idx, di.width, Val{ValKind::Int, v, 0, 0});
                return;
            }
            RegInfo bi = reg_info(m.base);
            if (bi.idx >= 0) {
                Val bv = st.regs[bi.idx];
                Val xv{ValKind::Int, 0, 0, 0};
                bool has_ix = (m.index != X86_REG_INVALID);
                if (has_ix) {
                    RegInfo xi = reg_info(m.index);
                    xv = (xi.idx >= 0) ? st.regs[xi.idx] : Val{};
                }
                if (bv.kind == ValKind::Sym) {
                    if (!has_ix || xv.kind == ValKind::Int) {
                        if (di.width == 64) {
                            int64_t off = bv.sp_off + m.disp + (has_ix ? static_cast<int64_t>(xv.u) * m.scale : 0);
                            st.regs[di.idx] = Val{ValKind::Sym, 0, bv.sp_id, off};
                        } else {
                            st.regs[di.idx] = {};
                        }
                        return;
                    }
                } else if (bv.kind == ValKind::Int) {
                    if (!has_ix) {
                        write_reg(st.regs, di.idx, di.width, Val{ValKind::Int, bv.u + m.disp, 0, 0});
                        return;
                    } else if (xv.kind == ValKind::Int) {
                        write_reg(st.regs, di.idx, di.width, Val{ValKind::Int, bv.u + xv.u * m.scale + m.disp, 0, 0});
                        return;
                    }
                }
            }
        }
        st.regs[di.idx] = {};
        return;
    }

    if ((ins.id == X86_INS_MOV || ins.id == X86_INS_MOVABS) && op_cnt == 2) {
        if (ops[0].type == X86_OP_REG) {
            RegInfo di = reg_info(ops[0].reg);
            if (di.idx < 0) return;
            Val val{};
            if (ops[1].type == X86_OP_IMM) {
                val = Val{ValKind::Int, static_cast<uint64_t>(ops[1].imm) & mask_bits(di.width), 0, 0};
            } else if (ops[1].type == X86_OP_REG) {
                RegInfo si = reg_info(ops[1].reg);
                val = read_reg(st, si.idx, si.width);
                if (val.kind == ValKind::Sym && di.width != 64) val = {};
                else if (val.kind == ValKind::Int) val.u &= mask_bits(di.width);
            } else if (ops[1].type == X86_OP_MEM) {
                SlotKey sk;
                if (stack_key(ops[1], st.regs, sk)) {
                    auto it = st.slots.find(sk);
                    if (it != st.slots.end()) {
                        const Val& sv = it->second.v;
                        if (sv.kind == ValKind::Sym) {
                            val = (ops[1].size == 8 && di.width == 64) ? sv : Val{};
                        } else if (sv.kind == ValKind::Int) {
                            uint64_t m = mask_bits(ops[1].size * 8);
                            val = Val{ValKind::Int, (sv.u & m) & mask_bits(di.width), 0, 0};
                        }
                    }
                } else if (ops[1].mem.base == X86_REG_RIP && ops[1].mem.index == X86_REG_INVALID) {
                    uint64_t rawv = 0;
                    if (read_u64_img(img, ins.address + ins.size + ops[1].mem.disp, ops[1].size, rawv)) {
                        val = Val{ValKind::Int, rawv & mask_bits(di.width), 0, 0};
                    }
                }
            }
            write_reg(st.regs, di.idx, di.width, val);
            return;
        } else if (ops[0].type == X86_OP_MEM) {
            SlotKey sk;
            if (stack_key(ops[0], st.regs, sk)) {
                Val val{};
                if (ops[1].type == X86_OP_IMM) {
                    val = Val{ValKind::Int, static_cast<uint64_t>(ops[1].imm) & mask_bits(ops[0].size * 8), 0, 0};
                } else if (ops[1].type == X86_OP_REG) {
                    RegInfo si = reg_info(ops[1].reg);
                    val = read_reg(st, si.idx, si.width);
                    if (val.kind == ValKind::Sym && ops[0].size != 8) val = {};
                    else if (val.kind == ValKind::Int && ops[0].size < 8) val.u &= mask_bits(ops[0].size * 8);
                }
                if (val.kind != ValKind::Unk) st.slots[sk] = SlotVal{val, ops[0].size};
                else st.slots.erase(sk);
            }
            return;
        }
        return;
    }

    if ((ins.id == X86_INS_MOVZX || ins.id == X86_INS_MOVSX || ins.id == X86_INS_MOVSXD) &&
        op_cnt == 2 && ops[0].type == X86_OP_REG) {
        RegInfo di = reg_info(ops[0].reg);
        if (di.idx < 0) return;
        Val val{};
        int sw = 64;
        if (ops[1].type == X86_OP_REG) {
            RegInfo si = reg_info(ops[1].reg);
            val = read_reg(st, si.idx, si.width);
            sw = si.width;
        } else if (ops[1].type == X86_OP_MEM) {
            sw = ops[1].size * 8;
            SlotKey sk;
            if (stack_key(ops[1], st.regs, sk)) {
                auto it = st.slots.find(sk);
                if (it != st.slots.end() && it->second.v.kind == ValKind::Int) {
                    val = Val{ValKind::Int, it->second.v.u & mask_bits(sw), 0, 0};
                }
            } else if (ops[1].mem.base == X86_REG_RIP && ops[1].mem.index == X86_REG_INVALID) {
                uint64_t rawv = 0;
                if (read_u64_img(img, ins.address + ins.size + ops[1].mem.disp, ops[1].size, rawv)) {
                    val = Val{ValKind::Int, rawv, 0, 0};
                }
            }
        }
        if (val.kind == ValKind::Int) {
            uint64_t v = val.u;
            if (ins.id == X86_INS_MOVZX) v &= mask_bits(sw);
            else if (ins.id == X86_INS_MOVSX) {
                v &= mask_bits(sw);
                if (sw < 64 && (v & (1ULL << (sw - 1)))) v |= ~mask_bits(sw);
            } else {
                v &= 0xFFFFFFFFULL;
                if (v & 0x80000000ULL) v |= 0xFFFFFFFF00000000ULL;
            }
            v &= mask_bits(di.width);
            write_reg(st.regs, di.idx, di.width, Val{ValKind::Int, v, 0, 0});
        } else {
            st.regs[di.idx] = {};
        }
        return;
    }

    if ((ins.id == X86_INS_ADD || ins.id == X86_INS_SUB) && op_cnt == 2) {
        int64_t sign = (ins.id == X86_INS_ADD) ? 1 : -1;
        if (ops[0].type == X86_OP_REG) {
            RegInfo di = reg_info(ops[0].reg);
            if (di.idx < 0) return;
            Val cur = st.regs[di.idx];
            Val sv{};
            if (ops[1].type == X86_OP_IMM) sv = Val{ValKind::Int, static_cast<uint64_t>(ops[1].imm), 0, 0};
            else if (ops[1].type == X86_OP_REG) {
                RegInfo si = reg_info(ops[1].reg);
                sv = read_reg(st, si.idx, si.width);
            }
            if (cur.kind == ValKind::Sym) {
                if (sv.kind == ValKind::Int && di.width == 64) {
                    int64_t delta = (sign > 0) ? static_cast<int64_t>(sv.u) : -static_cast<int64_t>(sv.u);
                    st.regs[di.idx] = Val{ValKind::Sym, 0, cur.sp_id, cur.sp_off + delta};
                } else if (di.idx == 4) {
                    st.regs[4] = Val{ValKind::Sym, 0, ins.address, 0};
                } else {
                    st.regs[di.idx] = {};
                }
                return;
            } else if (cur.kind == ValKind::Int && sv.kind == ValKind::Int) {
                uint64_t nv = (sign > 0) ? (cur.u + sv.u) : (cur.u - sv.u);
                write_reg(st.regs, di.idx, di.width, Val{ValKind::Int, nv, 0, 0});
                return;
            }
            st.regs[di.idx] = {};
            return;
        } else if (ops[0].type == X86_OP_MEM) {
            SlotKey sk;
            if (stack_key(ops[0], st.regs, sk)) {
                auto it = st.slots.find(sk);
                if (it != st.slots.end() && it->second.v.kind == ValKind::Int && ops[1].type == X86_OP_IMM) {
                    uint64_t nv = (sign > 0) ? (it->second.v.u + static_cast<uint64_t>(ops[1].imm))
                                             : (it->second.v.u - static_cast<uint64_t>(ops[1].imm));
                    it->second.v.u = nv & mask_bits(it->second.width * 8);
                } else {
                    st.slots.erase(sk);
                }
            }
            return;
        }
        default_invalidate();
        return;
    }

    if ((ins.id == X86_INS_INC || ins.id == X86_INS_DEC) && op_cnt == 1 && ops[0].type == X86_OP_REG) {
        RegInfo di = reg_info(ops[0].reg);
        if (di.idx < 0) return;
        int64_t d = (ins.id == X86_INS_INC) ? 1 : -1;
        Val& cur = st.regs[di.idx];
        if (cur.kind == ValKind::Sym) {
            if (di.width == 64) cur.sp_off += d;
            else cur = {};
        } else if (cur.kind == ValKind::Int) {
            write_reg(st.regs, di.idx, di.width, Val{ValKind::Int, cur.u + d, 0, 0});
        }
        return;
    }

    if (ins.id == X86_INS_XOR && op_cnt == 2 && ops[0].type == X86_OP_REG) {
        RegInfo di = reg_info(ops[0].reg);
        if (di.idx < 0) return;
        if (ops[1].type == X86_OP_REG) {
            RegInfo si = reg_info(ops[1].reg);
            if (di.idx == si.idx) {
                if (di.width == 32 || di.width == 64) st.regs[di.idx] = Val{ValKind::Int, 0, 0, 0};
                else if (st.regs[di.idx].kind == ValKind::Int) st.regs[di.idx].u &= ~mask_bits(di.width);
                else st.regs[di.idx] = {};
                return;
            }
        }
        Val a = st.regs[di.idx];
        Val b{};
        if (ops[1].type == X86_OP_REG) b = read_reg(st, reg_info(ops[1].reg).idx, reg_info(ops[1].reg).width);
        else if (ops[1].type == X86_OP_IMM) b = Val{ValKind::Int, static_cast<uint64_t>(ops[1].imm), 0, 0};
        if (a.kind == ValKind::Int && b.kind == ValKind::Int) {
            write_reg(st.regs, di.idx, di.width, Val{ValKind::Int, (a.u ^ b.u) & mask_bits(di.width), 0, 0});
        } else {
            st.regs[di.idx] = {};
        }
        return;
    }

    if ((ins.id == X86_INS_AND || ins.id == X86_INS_OR) && op_cnt == 2 && ops[0].type == X86_OP_REG) {
        RegInfo di = reg_info(ops[0].reg);
        if (di.idx < 0) return;
        Val sv{};
        if (ops[1].type == X86_OP_IMM) sv = Val{ValKind::Int, static_cast<uint64_t>(ops[1].imm), 0, 0};
        else if (ops[1].type == X86_OP_REG) {
            RegInfo si = reg_info(ops[1].reg);
            sv = read_reg(st, si.idx, si.width);
        }
        Val& cur = st.regs[di.idx];
        if (cur.kind == ValKind::Sym) {
            if (ins.id == X86_INS_AND && di.idx == 4) cur = Val{ValKind::Sym, 0, ins.address, 0};
            else if (sv.kind != ValKind::Int || ((sv.u & 0xFF) != 0xFF && sv.u != ~0ULL)) cur = {};
            return;
        }
        if (cur.kind == ValKind::Int && sv.kind == ValKind::Int) {
            uint64_t nv = (ins.id == X86_INS_AND) ? (cur.u & sv.u) : (cur.u | sv.u);
            write_reg(st.regs, di.idx, di.width, Val{ValKind::Int, nv & mask_bits(di.width), 0, 0});
        } else {
            cur = {};
        }
        return;
    }

    if ((ins.id == X86_INS_SHL || ins.id == X86_INS_SHR || ins.id == X86_INS_SAR) &&
        op_cnt == 2 && ops[0].type == X86_OP_REG && ops[1].type == X86_OP_IMM) {
        RegInfo di = reg_info(ops[0].reg);
        if (di.idx < 0) return;
        Val cur = st.regs[di.idx];
        if (cur.kind == ValKind::Int) {
            uint64_t c = static_cast<uint64_t>(ops[1].imm);
            uint64_t m = mask_bits(di.width);
            uint64_t nv = 0;
            if (ins.id == X86_INS_SHL) nv = (cur.u << c) & m;
            else if (ins.id == X86_INS_SHR) nv = (cur.u & m) >> c;
            else {
                uint64_t v = cur.u & m;
                if (v & (1ULL << (di.width - 1))) v |= ~m;
                nv = static_cast<uint64_t>(static_cast<int64_t>(v) >> c) & m;
            }
            write_reg(st.regs, di.idx, di.width, Val{ValKind::Int, nv, 0, 0});
        } else {
            st.regs[di.idx] = {};
        }
        return;
    }

    if (ins.id == X86_INS_PUSH && op_cnt == 1) {
        if (st.regs[4].kind == ValKind::Sym) {
            st.regs[4].sp_off -= 8;
            Val val{};
            if (ops[0].type == X86_OP_REG) {
                RegInfo si = reg_info(ops[0].reg);
                val = read_reg(st, si.idx, si.width);
            } else if (ops[0].type == X86_OP_IMM) {
                val = Val{ValKind::Int, static_cast<uint64_t>(ops[0].imm), 0, 0};
            }
            if (val.kind != ValKind::Unk) st.slots[SlotKey{st.regs[4].sp_id, st.regs[4].sp_off}] = SlotVal{val, 8};
        }
        return;
    }

    if (ins.id == X86_INS_POP && op_cnt == 1 && ops[0].type == X86_OP_REG) {
        RegInfo di = reg_info(ops[0].reg);
        if (di.idx >= 0) {
            Val val{};
            if (st.regs[4].kind == ValKind::Sym) {
                SlotKey sk{st.regs[4].sp_id, st.regs[4].sp_off};
                auto it = st.slots.find(sk);
                if (it != st.slots.end()) val = it->second.v;
                st.slots.erase(sk);
                st.regs[4].sp_off += 8;
            }
            write_reg(st.regs, di.idx, di.width, val);
        }
        return;
    }

    if (ins.id == X86_INS_CALL) {
        static const int kCaller[7] = {0, 1, 2, 8, 9, 10, 11};
        for (int r : kCaller) st.regs[r] = {};
        return;
    }

    if (ins.id == X86_INS_CMP || ins.id == X86_INS_TEST || ins.id == X86_INS_NOP ||
        is_terminator(ins.id)) {
        return;
    }

    default_invalidate();
}

struct RuntimeFunc {
    uint32_t begin;
    uint32_t end;
    uint32_t unwind;
};

inline bool hex_to_bytes(const std::string& s, std::vector<uint8_t>& out) {
    if (s.size() % 2 != 0) return false;
    out.resize(s.size() / 2);
    for (size_t i = 0; i < out.size(); ++i) {
        auto hexv = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        };
        int hi = hexv(s[i * 2]), lo = hexv(s[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

struct FallbackEntry {
    uint32_t rva;
    std::vector<uint8_t> expected_out;
    std::vector<uint8_t> patch;
};

struct FallbackTable {
    std::string ref_sha256;
    size_t expected_count = 0;
    std::vector<FallbackEntry> entries;
};

inline bool load_fallback_json(const fs::path& path, FallbackTable& tbl) {
    std::ifstream ifs(path);
    if (!ifs) return false;
    std::string txt((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());

    auto find_str = [&](const std::string& key, size_t start = 0) -> std::string {
        size_t p = txt.find("\"" + key + "\"", start);
        if (p == std::string::npos) return {};
        p = txt.find(':', p);
        p = txt.find('"', p);
        if (p == std::string::npos) return {};
        size_t q = txt.find('"', p + 1);
        return txt.substr(p + 1, q - p - 1);
    };
    tbl.ref_sha256 = find_str("ref_sha256");
    {
        size_t p = txt.find("\"expected_count\"");
        if (p != std::string::npos) {
            p = txt.find(':', p);
            tbl.expected_count = static_cast<size_t>(std::strtoull(txt.c_str() + p + 1, nullptr, 10));
        }
    }
    size_t pos = txt.find("\"entries\"");
    if (pos == std::string::npos) return false;
    while (true) {
        size_t obj = txt.find('{', pos);
        if (obj == std::string::npos) break;
        size_t obj_end = txt.find('}', obj);
        if (obj_end == std::string::npos) break;
        std::string sub = txt.substr(obj, obj_end - obj + 1);
        auto get_field = [&](const std::string& k) -> std::string {
            size_t p = sub.find("\"" + k + "\"");
            if (p == std::string::npos) return {};
            p = sub.find('"', sub.find(':', p));
            if (p == std::string::npos) return {};
            size_t q = sub.find('"', p + 1);
            return sub.substr(p + 1, q - p - 1);
        };
        std::string rva_s = get_field("rva");
        std::string exp_s = get_field("expected_out");
        std::string pat_s = get_field("patch");
        if (!rva_s.empty() && !exp_s.empty() && !pat_s.empty()) {
            FallbackEntry e;
            e.rva = static_cast<uint32_t>(std::strtoull(rva_s.c_str(), nullptr, 16));
            if (!hex_to_bytes(exp_s, e.expected_out) || !hex_to_bytes(pat_s, e.patch)) return false;
            tbl.entries.push_back(std::move(e));
        }
        pos = obj_end + 1;
    }
    return true;
}

// Normalizes out_bytes in-place (.text rewrites + .byfron restore + PE directory fixes)
// and builds raw-aligned PE file_bytes matching proto_writer.py.
inline bool normalize_and_build_pe(
    std::vector<uint8_t>& out_bytes,
    const std::vector<uint8_t>& raw_exe,
    const fs::path& fallback_path,
    bool require_fallback,
    std::vector<uint8_t>& file_bytes) {

    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(out_bytes.data());
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(out_bytes.data() + dos->e_lfanew);
    auto* sec = IMAGE_FIRST_SECTION(nt);
    const WORD nsec = nt->FileHeader.NumberOfSections;

    uint32_t text_rva = 0, text_vsz = 0, rdata_rva = 0, rdata_vsz = 0;
    for (WORD i = 0; i < nsec; ++i) {
        const char* nm = reinterpret_cast<const char*>(sec[i].Name);
        if (std::strncmp(nm, ".text", 5) == 0) { text_rva = sec[i].VirtualAddress; text_vsz = sec[i].Misc.VirtualSize; }
        else if (std::strncmp(nm, ".rdata", 6) == 0) { rdata_rva = sec[i].VirtualAddress; rdata_vsz = sec[i].Misc.VirtualSize; }
    }
    const uint32_t text_end = text_rva + text_vsz;
    const uint32_t rdata_end = rdata_rva + rdata_vsz;
    auto in_img = [&](uint64_t t) -> bool {
        return (t >= text_rva && t < text_end) || (t >= rdata_rva && t < rdata_end);
    };

    CapstoneApi csapi;
    if (!csapi.load()) {
        std::cerr << "[!] Failed to load capstone.dll\n";
        return false;
    }
    csh cs = 0;
    if (csapi.p_open(CS_ARCH_X86, CS_MODE_64, &cs) != CS_ERR_OK) {
        std::cerr << "[!] cs_open failed\n";
        return false;
    }
    csapi.p_option(cs, CS_OPT_DETAIL, CS_OPT_ON);
    csapi.p_option(cs, CS_OPT_SKIPDATA, CS_OPT_ON);

    // 1. Fold detector (out-only)
    struct FoldPatch { uint32_t addr; uint32_t span; int dst_idx; uint64_t target; };
    std::vector<FoldPatch> folds;
    std::vector<std::pair<uint32_t, uint32_t>> fold_iv;
    for (uint32_t a = text_rva; a + 13 <= text_end; ++a) {
        if (out_bytes[a] != 0x48 || out_bytes[a + 1] != 0x8d) continue;
        uint8_t m0 = out_bytes[a + 2];
        if ((m0 & 0xC7) != 0x05) continue;
        int s = (m0 >> 3) & 7;
        uint8_t b7 = out_bytes[a + 7];
        if (s == 0 && b7 == 0x48 && (out_bytes[a + 8] == 0x05 || out_bytes[a + 8] == 0x2d)) {
            int32_t disp = 0, imm = 0;
            std::memcpy(&disp, out_bytes.data() + a + 3, 4);
            std::memcpy(&imm, out_bytes.data() + a + 9, 4);
            int64_t off = (out_bytes[a + 8] == 0x05) ? static_cast<int64_t>(imm) : -static_cast<int64_t>(imm);
            uint64_t tgt = static_cast<uint64_t>(a + 7 + static_cast<int64_t>(disp) + off);
            if (tgt >= rdata_rva && tgt < rdata_end) {
                folds.push_back({a, 13, 0, tgt});
                fold_iv.push_back({a, a + 13});
                continue;
            }
        }
        if (!((b7 == 0x48 || b7 == 0x4c) && out_bytes[a + 8] == 0x89)) continue;
        cs_insn* ins = nullptr;
        size_t cnt = csapi.p_disasm(cs, out_bytes.data() + a + 7, std::min<size_t>(48, text_end - (a + 7)), a + 7, 3, &ins);
        if (cnt == 3 && ins[0].id == X86_INS_MOV && ins[1].id == X86_INS_MOV &&
            (ins[2].id == X86_INS_ADD || ins[2].id == X86_INS_SUB)) {
            const auto& x1 = ins[0].detail->x86;
            const auto& x2 = ins[1].detail->x86;
            const auto& x3 = ins[2].detail->x86;
            bool ok = (x1.op_count == 2 && x1.operands[0].type == X86_OP_MEM && x1.operands[1].type == X86_OP_REG &&
                       x1.operands[0].size == 8 && reg_info(x1.operands[1].reg).idx == s);
            if (ok) {
                ok = (x2.op_count == 2 && x2.operands[0].type == X86_OP_REG && x2.operands[1].type == X86_OP_MEM &&
                      x2.operands[0].size == 8 && x2.operands[1].size == 8 &&
                      x1.operands[0].mem.base == x2.operands[1].mem.base &&
                      x1.operands[0].mem.index == x2.operands[1].mem.index &&
                      x1.operands[0].mem.scale == x2.operands[1].mem.scale &&
                      x1.operands[0].mem.disp == x2.operands[1].mem.disp);
            }
            int dreg = ok ? reg_info(x2.operands[0].reg).idx : -1;
            if (ok && dreg >= 0 && x3.op_count == 2 && x3.operands[0].type == X86_OP_REG &&
                x3.operands[1].type == X86_OP_IMM && x3.operands[0].size == 8 &&
                reg_info(x3.operands[0].reg).idx == dreg && (ins[2].size == 6 || ins[2].size == 7)) {
                bool enc_ok = false;
                if (ins[2].size == 6) {
                    enc_ok = (dreg == 0 && ins[2].bytes[0] == 0x48 && (ins[2].bytes[1] == 0x05 || ins[2].bytes[1] == 0x2d));
                } else {
                    const uint8_t* bs = ins[2].bytes;
                    if ((bs[0] == 0x48 || bs[0] == 0x49) && bs[1] == 0x81) {
                        uint8_t m = bs[2];
                        int ext = (m >> 3) & 7;
                        int r = (m & 7) + (bs[0] == 0x49 ? 8 : 0);
                        enc_ok = ((m & 0xC0) == 0xC0 && (ext == 0 || ext == 5) && r == dreg);
                    }
                }
                if (enc_ok) {
                    int32_t disp0 = 0;
                    std::memcpy(&disp0, out_bytes.data() + a + 3, 4);
                    uint64_t A = static_cast<uint64_t>(a + 7 + static_cast<int64_t>(disp0));
                    int64_t imm = x3.operands[1].imm;
                    uint64_t tgt = (ins[2].id == X86_INS_ADD) ? (A + imm) : (A - imm);
                    if (tgt >= rdata_rva && tgt < rdata_end) {
                        uint32_t span = static_cast<uint32_t>((ins[2].address + ins[2].size) - a);
                        folds.push_back({a, span, dreg, tgt});
                        fold_iv.push_back({a, a + span});
                    }
                }
            }
        }
        if (ins) csapi.p_free(ins, cnt);
    }
    std::sort(fold_iv.begin(), fold_iv.end());
    auto in_fold = [&](uint32_t a) -> bool {
        auto it = std::upper_bound(fold_iv.begin(), fold_iv.end(), std::make_pair(a, 0xFFFFFFFFU));
        if (it == fold_iv.begin()) return false;
        --it;
        return it->first <= a && a < it->second;
    };

    // 2. Parse .pdata RUNTIME_FUNCTIONs
    const auto& edd = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    std::vector<RuntimeFunc> funcs;
    if (edd.VirtualAddress != 0 && edd.Size >= 12 && edd.VirtualAddress + edd.Size <= out_bytes.size()) {
        for (uint32_t off = 0; off + 12 <= edd.Size; off += 12) {
            RuntimeFunc rf{};
            std::memcpy(&rf, out_bytes.data() + edd.VirtualAddress + off, 12);
            if (rf.begin == 0 && rf.end == 0) continue;
            funcs.push_back(rf);
        }
        std::sort(funcs.begin(), funcs.end(), [](const RuntimeFunc& x, const RuntimeFunc& y) { return x.begin < y.begin; });
    }
    auto find_func = [&](uint32_t a) -> int {
        auto it = std::upper_bound(funcs.begin(), funcs.end(), a, [](uint32_t v, const RuntimeFunc& f) { return v < f.begin; });
        if (it == funcs.begin()) return -1;
        --it;
        if (it->begin <= a && a < it->end) return static_cast<int>(it - funcs.begin());
        return -1;
    };
    auto chunk_falls_through = [&](uint32_t fb, uint32_t fe) -> bool {
        uint32_t probe_start = (fe > fb + 32) ? (fe - 32) : fb;
        cs_insn* tins = nullptr;
        size_t tcnt = csapi.p_disasm(cs, out_bytes.data() + probe_start, fe - probe_start, probe_start, 0, &tins);
        bool falls = false;
        if (tcnt > 0) {
            size_t k = tcnt;
            while (k > 0 && (tins[k - 1].id == X86_INS_NOP || tins[k - 1].id == X86_INS_INT3)) --k;
            if (k > 0) {
                const cs_insn& last = tins[k - 1];
                if (last.id != X86_INS_RET && last.id != X86_INS_INT3 && last.id != X86_INS_UD2) {
                    if (last.id == X86_INS_JMP) {
                        if (last.detail && last.detail->x86.op_count == 1 &&
                            last.detail->x86.operands[0].type == X86_OP_IMM &&
                            last.detail->x86.operands[0].imm == static_cast<int64_t>(fe)) {
                            falls = true;
                        }
                    } else {
                        falls = true;
                    }
                }
            }
        }
        if (tins) csapi.p_free(tins, tcnt);
        return falls;
    };
    auto chain_start_idx = [&](int idx) -> int {
        while (idx > 0 && funcs[idx - 1].end == funcs[idx].begin &&
               chunk_falls_through(funcs[idx - 1].begin, funcs[idx - 1].end)) {
            --idx;
        }
        return idx;
    };

    // 3. Collect candidate functions and run singlepass_eval + lin_strict + mov detector
    struct SpPatch { uint32_t addr; uint32_t span; int dst_idx; uint64_t target; };
    struct MovPatch { uint32_t addr; uint32_t span; uint32_t xsz; uint32_t add_addr; uint64_t target; };
    std::vector<SpPatch> sp_patches;
    std::vector<SpPatch> lin_patches;
    std::vector<MovPatch> mov_patches;

    // Pre-scan .text for candidate addresses inside .pdata functions
    // Group candidate functions by root index to decode each function at most once.
    std::unordered_set<int> cand_fidxs;
    for (int fidx = 0; fidx < static_cast<int>(funcs.size()); ++fidx) {
        uint32_t fb = funcs[fidx].begin, fe = funcs[fidx].end;
        if (fb < text_rva || fe > text_end) continue;
        // quick byte scan for 48/49 81, 48/49/4c/4d 8d, or 48 8b
        bool has = false;
        for (uint32_t p = fb; p + 4 <= fe; ++p) {
            uint8_t b0 = out_bytes[p], b1 = out_bytes[p + 1];
            if ((b1 == 0x81 && (b0 == 0x48 || b0 == 0x49)) ||
                (b1 == 0x8d && (b0 == 0x48 || b0 == 0x49 || b0 == 0x4c || b0 == 0x4d)) ||
                (b1 == 0x8b && b0 == 0x48)) {
                has = true;
                break;
            }
        }
        if (has) {
            cand_fidxs.insert(chain_start_idx(fidx));
        }
    }

    for (int ridx : cand_fidxs) {
        uint32_t fb = funcs[ridx].begin;
        uint32_t fe = funcs[ridx].end;
        for (int ext = 0; ext < 32; ++ext) {
            int nidx = find_func(fe);
            if (nidx < 0 || funcs[nidx].begin != fe) break;
            if (!chunk_falls_through(fb, fe)) break;
            fe = funcs[nidx].end;
        }
        if (fb < text_rva || fe > text_end || fe <= fb) continue;

        cs_insn* insns = nullptr;
        size_t icnt = csapi.p_disasm(cs, out_bytes.data() + fb, fe - fb, fb, 0, &insns);
        if (icnt == 0 || !insns) { if (insns) csapi.p_free(insns, icnt); continue; }

        // Quick check if any actual decoded instruction is a candidate
        bool any_cand = false;
        for (size_t i = 0; i < icnt; ++i) {
            const auto& ins = insns[i];
            const uint8_t* b = ins.bytes;
            if ((ins.size == 7 && b[1] == 0x81 && (b[0] == 0x48 || b[0] == 0x49)) ||
                ((ins.size == 7 || ins.size == 8) && b[1] == 0x8d && (b[0] == 0x48 || b[0] == 0x49 || b[0] == 0x4c || b[0] == 0x4d)) ||
                (ins.size >= 4 && b[0] == 0x48 && b[1] == 0x8b && ((b[2] >> 3) & 7) == 0)) {
                any_cand = true;
                break;
            }
        }
        if (!any_cand) { csapi.p_free(insns, icnt); continue; }

        // Build CFG
        std::set<uint32_t> leaders{fb};
        for (size_t i = 0; i < icnt; ++i) {
            const auto& ins = insns[i];
            if (is_cond_jmp(ins.id) || ins.id == X86_INS_JMP) {
                if (ins.detail && ins.detail->x86.op_count >= 1 && ins.detail->x86.operands[0].type == X86_OP_IMM) {
                    uint64_t t = static_cast<uint64_t>(ins.detail->x86.operands[0].imm);
                    if (t >= fb && t < fe) leaders.insert(static_cast<uint32_t>(t));
                }
            }
            if (is_terminator(ins.id) && i + 1 < icnt) {
                leaders.insert(static_cast<uint32_t>(insns[i + 1].address));
            }
        }
        std::vector<uint32_t> sorted_leaders(leaders.begin(), leaders.end());
        std::unordered_map<uint32_t, size_t> leader_to_bi;
        for (size_t bi = 0; bi < sorted_leaders.size(); ++bi) leader_to_bi[sorted_leaders[bi]] = bi;

        std::vector<std::pair<size_t, size_t>> blk_range(sorted_leaders.size());
        std::vector<std::vector<size_t>> succs(sorted_leaders.size());
        size_t cur_i = 0;
        for (size_t bi = 0; bi < sorted_leaders.size(); ++bi) {
            uint32_t bstart = sorted_leaders[bi];
            uint32_t bend = (bi + 1 < sorted_leaders.size()) ? sorted_leaders[bi + 1] : fe;
            while (cur_i < icnt && insns[cur_i].address < bstart) ++cur_i;
            size_t j0 = cur_i;
            while (cur_i < icnt && insns[cur_i].address < bend) ++cur_i;
            blk_range[bi] = {j0, cur_i};
            if (j0 < cur_i) {
                const auto& last = insns[cur_i - 1];
                uint32_t nxt = static_cast<uint32_t>(last.address + last.size);
                if (last.id == X86_INS_RET || last.id == X86_INS_INT3 || last.id == X86_INS_UD2) {
                    // no succ
                } else if (last.id == X86_INS_JMP) {
                    if (last.detail && last.detail->x86.op_count >= 1 && last.detail->x86.operands[0].type == X86_OP_IMM) {
                        auto it = leader_to_bi.find(static_cast<uint32_t>(last.detail->x86.operands[0].imm));
                        if (it != leader_to_bi.end()) succs[bi].push_back(it->second);
                    }
                } else if (is_cond_jmp(last.id)) {
                    if (last.detail && last.detail->x86.op_count >= 1 && last.detail->x86.operands[0].type == X86_OP_IMM) {
                        auto it = leader_to_bi.find(static_cast<uint32_t>(last.detail->x86.operands[0].imm));
                        if (it != leader_to_bi.end()) succs[bi].push_back(it->second);
                    }
                    auto it2 = leader_to_bi.find(nxt);
                    if (it2 != leader_to_bi.end()) succs[bi].push_back(it2->second);
                } else {
                    auto it2 = leader_to_bi.find(nxt);
                    if (it2 != leader_to_bi.end()) succs[bi].push_back(it2->second);
                }
            }
        }

        // Single-pass forward dataflow (address order, allow_backward_succ=false)
        std::vector<State> instate(sorted_leaders.size());
        instate[0].valid = true;
        instate[0].regs[4] = Val{ValKind::Sym, 0, 0, 0};
        instate[0].regs[5] = Val{ValKind::Sym, 0, 1, 0};
        std::vector<bool> processed(sorted_leaders.size(), false);
        for (size_t bi = 0; bi < sorted_leaders.size(); ++bi) {
            if (!instate[bi].valid) continue;
            processed[bi] = true;
            State st = instate[bi];
            for (size_t k = blk_range[bi].first; k < blk_range[bi].second; ++k) {
                apply_ins(st, insns[k], out_bytes);
                if (is_terminator(insns[k].id)) break;
            }
            for (size_t sbi : succs[bi]) {
                if (processed[sbi] || sbi < bi) continue;
                instate[sbi] = merge_state(instate[sbi], st);
            }
        }

        // Evaluate candidates at each instruction using pre-instruction state
        std::unordered_set<uint32_t> sp_done;
        for (size_t bi = 0; bi < sorted_leaders.size(); ++bi) {
            if (!instate[bi].valid) continue;
            State st = instate[bi];
            for (size_t k = blk_range[bi].first; k < blk_range[bi].second; ++k) {
                const auto& ins = insns[k];
                uint32_t a = static_cast<uint32_t>(ins.address);
                const uint8_t* b = ins.bytes;
                if (!in_fold(a)) {
                    // add/sub r64, imm32
                    if (ins.size == 7 && b[1] == 0x81 && (b[0] == 0x48 || b[0] == 0x49) &&
                        (b[2] & 0xC0) == 0xC0 && (((b[2] >> 3) & 7) == 0 || ((b[2] >> 3) & 7) == 5)) {
                        int32_t imm = 0;
                        std::memcpy(&imm, b + 3, 4);
                        bool is_add = (((b[2] >> 3) & 7) == 0);
                        if ((is_add && imm <= -0x1000) || (!is_add && imm >= 0x1000)) {
                            int dst = reg_info(ins.detail->x86.operands[0].reg).idx;
                            if (dst >= 0 && st.regs[dst].kind == ValKind::Int) {
                                uint64_t tgt = is_add ? (st.regs[dst].u + static_cast<int64_t>(imm))
                                                      : (st.regs[dst].u - static_cast<int64_t>(imm));
                                if (in_img(tgt)) { sp_patches.push_back({a, 7, dst, tgt}); sp_done.insert(a); }
                            }
                        }
                    }
                    // lea r64, [base + disp32]
                    else if ((ins.size == 7 || ins.size == 8) && b[1] == 0x8d &&
                             (b[0] == 0x48 || b[0] == 0x49 || b[0] == 0x4c || b[0] == 0x4d) && (b[2] >> 6) == 2) {
                        uint8_t rm = b[2] & 7;
                        bool cand = false;
                        if (rm == 4) cand = (ins.size == 8 && ((b[3] >> 3) & 7) == 4 &&
                                             *reinterpret_cast<const int32_t*>(b + 4) <= -0x1000);
                        else cand = (ins.size == 7 && *reinterpret_cast<const int32_t*>(b + 3) <= -0x1000);
                        if (cand && ins.detail && ins.detail->x86.op_count == 2) {
                            int dst = reg_info(ins.detail->x86.operands[0].reg).idx;
                            const auto& m = ins.detail->x86.operands[1].mem;
                            int bi2 = (m.index == X86_REG_INVALID) ? reg_info(m.base).idx : -1;
                            if (dst >= 0 && bi2 >= 0 && st.regs[bi2].kind == ValKind::Int) {
                                uint64_t tgt = st.regs[bi2].u + m.disp;
                                if (in_img(tgt)) { sp_patches.push_back({a, static_cast<uint32_t>(ins.size), dst, tgt}); sp_done.insert(a); }
                            }
                        }
                    }
                    // mov rax, [rbp/rsp + disp] + 6B add/sub rax, imm32
                    else if (ins.size >= 4 && b[0] == 0x48 && b[1] == 0x8b && ((b[2] >> 3) & 7) == 0) {
                        uint8_t mod = (b[2] >> 6) & 3, rm = b[2] & 7;
                        bool is_stack_mov = (mod == 1 || mod == 2) &&
                            (rm == 5 || (rm == 4 && ins.size >= 5 && (b[3] & 7) == 4 && ((b[3] >> 3) & 7) == 4));
                        if (is_stack_mov) {
                            State st_mid = st;
                            apply_ins(st_mid, ins, out_bytes);
                            for (size_t step = 1; step <= 6 && k + step < blk_range[bi].second; ++step) {
                                const auto& y = insns[k + step];
                                if (y.address >= a + 40) break;
                                if (y.id == 0 || is_terminator(y.id) || y.id == X86_INS_CALL) break;
                                if (y.size == 6 && y.bytes[0] == 0x48 && (y.bytes[1] == 0x05 || y.bytes[1] == 0x2d)) {
                                    int32_t imm = 0;
                                    std::memcpy(&imm, y.bytes + 2, 4);
                                    bool is_add = (y.bytes[1] == 0x05);
                                    if ((is_add && imm <= -0x1000) || (!is_add && imm >= 0x1000)) {
                                        if (st_mid.regs[0].kind == ValKind::Int) {
                                            uint64_t tgt = is_add ? (st_mid.regs[0].u + static_cast<int64_t>(imm))
                                                                  : (st_mid.regs[0].u - static_cast<int64_t>(imm));
                                            if (in_img(tgt)) {
                                                uint32_t span = static_cast<uint32_t>((y.address + y.size) - a);
                                                mov_patches.push_back({a, span, static_cast<uint32_t>(ins.size), static_cast<uint32_t>(y.address), tgt});
                                            }
                                        }
                                    }
                                    break;
                                }
                                bool writes_rax = false;
                                if (y.detail) {
                                    for (uint8_t wi = 0; wi < y.detail->regs_write_count; ++wi) {
                                        if (reg_info(y.detail->regs_write[wi]).idx == 0) { writes_rax = true; break; }
                                    }
                                }
                                if (writes_rax) break;
                                apply_ins(st_mid, y, out_bytes);
                            }
                        }
                    }
                }
                apply_ins(st, ins, out_bytes);
                if (is_terminator(ins.id)) break;
            }
        }

        // Strict linear backward fallback for any add/sub or non-after-ret lea not resolved by singlepass
        bool seen_ret = false;
        for (size_t k = 0; k < icnt; ++k) {
            const auto& ins = insns[k];
            uint32_t a = static_cast<uint32_t>(ins.address);
            if (!in_fold(a) && sp_done.find(a) == sp_done.end()) {
                const uint8_t* b = ins.bytes;
                if (ins.size == 7 && b[1] == 0x81 && (b[0] == 0x48 || b[0] == 0x49) &&
                    (b[2] & 0xC0) == 0xC0 && (((b[2] >> 3) & 7) == 0 || ((b[2] >> 3) & 7) == 5)) {
                    int32_t imm = 0;
                    std::memcpy(&imm, b + 3, 4);
                    bool is_add = (((b[2] >> 3) & 7) == 0);
                    if ((is_add && imm <= -0x1000) || (!is_add && imm >= 0x1000)) {
                        int dst = reg_info(ins.detail->x86.operands[0].reg).idx;
                        uint64_t base_v = 0;
                        if (dst >= 0 && resolve_reg_lin_strict(insns, k, dst, base_v)) {
                            uint64_t tgt = is_add ? (base_v + static_cast<int64_t>(imm))
                                                  : (base_v - static_cast<int64_t>(imm));
                            if (in_img(tgt)) lin_patches.push_back({a, 7, dst, tgt});
                        }
                    }
                } else if (!seen_ret && (ins.size == 7 || ins.size == 8) && b[1] == 0x8d &&
                           (b[0] == 0x48 || b[0] == 0x49 || b[0] == 0x4c || b[0] == 0x4d) && (b[2] >> 6) == 2) {
                    uint8_t rm = b[2] & 7;
                    bool cand = false;
                    if (rm == 4) cand = (ins.size == 8 && ((b[3] >> 3) & 7) == 4 &&
                                         *reinterpret_cast<const int32_t*>(b + 4) <= -0x1000);
                    else cand = (ins.size == 7 && *reinterpret_cast<const int32_t*>(b + 3) <= -0x1000);
                    if (cand && ins.detail && ins.detail->x86.op_count == 2) {
                        int dst = reg_info(ins.detail->x86.operands[0].reg).idx;
                        const auto& m = ins.detail->x86.operands[1].mem;
                        int bi2 = (m.index == X86_REG_INVALID) ? reg_info(m.base).idx : -1;
                        uint64_t base_v = 0;
                        if (dst >= 0 && bi2 >= 0 && resolve_reg_lin_strict(insns, k, bi2, base_v)) {
                            uint64_t tgt = base_v + m.disp;
                            if (in_img(tgt)) lin_patches.push_back({a, static_cast<uint32_t>(ins.size), dst, tgt});
                        }
                    }
                }
            }
            if (ins.id == X86_INS_RET) seen_ret = true;
        }
        csapi.p_free(insns, icnt);
    }

    // Apply folds, singlepass, lin_strict, mov
    for (const auto& fp : folds) {
        make_lea_rip(fp.dst_idx, fp.target, fp.addr, out_bytes.data() + fp.addr);
        for (uint32_t k = 7; k < fp.span; ++k) out_bytes[fp.addr + k] = 0x90;
    }
    for (const auto& sp : sp_patches) {
        make_lea_rip(sp.dst_idx, sp.target, sp.addr, out_bytes.data() + sp.addr);
        if (sp.span == 8) out_bytes[sp.addr + 7] = 0x90;
    }
    for (const auto& lp : lin_patches) {
        make_lea_rip(lp.dst_idx, lp.target, lp.addr, out_bytes.data() + lp.addr);
        if (lp.span == 8) out_bytes[lp.addr + 7] = 0x90;
    }
    for (const auto& mp : mov_patches) {
        int32_t delta = 7 - static_cast<int32_t>(mp.xsz);
        std::vector<uint8_t> newmids;
        uint32_t cur = mp.addr + mp.xsz;
        while (cur < mp.add_addr) {
            cs_insn* y = nullptr;
            size_t cnt = csapi.p_disasm(cs, out_bytes.data() + cur, mp.add_addr - cur, cur, 1, &y);
            if (cnt != 1 || !y) { if (y) csapi.p_free(y, cnt); break; }
            std::vector<uint8_t> yb(y[0].bytes, y[0].bytes + y[0].size);
            if (y[0].detail) {
                for (uint8_t oi = 0; oi < y[0].detail->x86.op_count; ++oi) {
                    const auto& op = y[0].detail->x86.operands[oi];
                    if (op.type == X86_OP_MEM && op.mem.base == X86_REG_RIP && op.mem.index == X86_REG_INVALID) {
                        int32_t old_d = static_cast<int32_t>(op.mem.disp);
                        for (int pos = static_cast<int>(yb.size()) - 4; pos >= 0; --pos) {
                            if (std::memcmp(yb.data() + pos, &old_d, 4) == 0) {
                                int32_t new_d = old_d - delta;
                                std::memcpy(yb.data() + pos, &new_d, 4);
                                break;
                            }
                        }
                    }
                }
            }
            newmids.insert(newmids.end(), yb.begin(), yb.end());
            cur += static_cast<uint32_t>(y[0].size);
            csapi.p_free(y, cnt);
        }
        make_lea_rip(0, mp.target, mp.addr, out_bytes.data() + mp.addr);
        std::memcpy(out_bytes.data() + mp.addr + 7, newmids.data(), newmids.size());
        uint32_t fill_start = 7 + static_cast<uint32_t>(newmids.size());
        for (uint32_t k = fill_start; k < mp.span; ++k) out_bytes[mp.addr + k] = 0x90;
    }

    csapi.p_close(&cs);
    std::cout << "[NORM] folds=" << folds.size() << " singlepass=" << sp_patches.size()
              << " lin_strict=" << lin_patches.size()
              << " mov=" << mov_patches.size() << "\n";
    if (const char* dump_p = std::getenv("KESTREL_DUMP_PRE_FB"); dump_p && *dump_p) {
        std::ofstream df(dump_p, std::ios::binary);
        df.write(reinterpret_cast<const char*>(out_bytes.data() + text_rva), text_vsz);
    }

    // 4. Load and apply hash-bound fallback table (strict when --ref / KESTREL_FALLBACK is used; optional on unpinned clients)
    FallbackTable fb_tbl;
    const bool loaded_fb = !fallback_path.empty() && load_fallback_json(fallback_path, fb_tbl);
    if (!loaded_fb) {
        if (require_fallback) {
            std::cerr << "[!] Failed to load residual fallback table: " << fallback_path.string() << "\n";
            return false;
        }
        std::cout << "[NORM] fallback_skipped=1 (no fallback table)\n";
    } else {
        auto is_hex64 = [](const std::string& s) -> bool {
            if (s.size() != 64) return false;
            for (unsigned char c : s) {
                if (!std::isxdigit(c)) return false;
            }
            return true;
        };
        bool fb_match = (is_hex64(fb_tbl.ref_sha256) &&
                         fb_tbl.expected_count > 0 &&
                         fb_tbl.entries.size() == fb_tbl.expected_count);
        if (fb_match) {
            for (const auto& e : fb_tbl.entries) {
                if (e.rva + e.expected_out.size() > out_bytes.size() ||
                    e.expected_out.size() != e.patch.size() ||
                    std::memcmp(out_bytes.data() + e.rva, e.expected_out.data(), e.expected_out.size()) != 0) {
                    fb_match = false;
                    if (require_fallback) {
                        std::cerr << "[!] Fallback expected_out mismatch at rva=0x" << std::hex << e.rva << std::dec << "\n";
                        return false;
                    }
                    break;
                }
            }
        } else if (require_fallback) {
            std::cerr << "[!] Fallback table header/count mismatch\n";
            return false;
        }
        if (fb_match) {
            for (const auto& e : fb_tbl.entries) {
                std::memcpy(out_bytes.data() + e.rva, e.patch.data(), e.patch.size());
            }
            std::cout << "[NORM] fallback_applied=" << fb_tbl.entries.size()
                      << " ref_sha=" << fb_tbl.ref_sha256 << "\n";
        } else {
            std::cout << "[NORM] fallback_skipped=1 (unpinned client)\n";
        }
    }

    // 5. Restore .byfron from raw_exe and fix PE headers + build raw-aligned file_bytes (proto_writer.py)
    const auto* rdos = reinterpret_cast<const IMAGE_DOS_HEADER*>(raw_exe.data());
    const auto* rnt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(raw_exe.data() + rdos->e_lfanew);
    const auto* rsec = IMAGE_FIRST_SECTION(rnt);
    const WORD rnsec = rnt->FileHeader.NumberOfSections;

    for (WORD i = 0; i < nsec; ++i) {
        if (std::strncmp(reinterpret_cast<const char*>(sec[i].Name), ".byfron", 7) == 0) {
            for (WORD j = 0; j < rnsec; ++j) {
                if (std::strncmp(reinterpret_cast<const char*>(rsec[j].Name), ".byfron", 7) == 0) {
                    uint32_t n = std::min(sec[i].Misc.VirtualSize, rsec[j].SizeOfRawData);
                    if (sec[i].VirtualAddress + n <= out_bytes.size() && rsec[j].PointerToRawData + n <= raw_exe.size()) {
                        std::memcpy(out_bytes.data() + sec[i].VirtualAddress, raw_exe.data() + rsec[j].PointerToRawData, n);
                    }
                    break;
                }
            }
            break;
        }
    }

    // Header fixes in out_bytes
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size =
        (nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size + 4 + 3) & ~3U;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY] = {0, 0};

    // IAT dir computed from import descriptors
    {
        const auto& imp = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
        uint32_t iat_lo = 0, iat_hi = 0;
        for (uint32_t off = 0; off + 20 <= imp.Size; off += 20) {
            uint32_t nm = 0, ft = 0;
            std::memcpy(&nm, out_bytes.data() + imp.VirtualAddress + off + 12, 4);
            std::memcpy(&ft, out_bytes.data() + imp.VirtualAddress + off + 16, 4);
            if (nm == 0) break;
            if (ft) {
                if (!iat_lo) iat_lo = ft;
                uint32_t j = 0;
                while (ft + (j + 1) * 8 <= out_bytes.size()) {
                    uint64_t v = 0;
                    std::memcpy(&v, out_bytes.data() + ft + j * 8, 8);
                    if (v == 0) break;
                    ++j;
                }
                if (ft + j * 8 > iat_hi) iat_hi = ft + j * 8;
            }
        }
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT].VirtualAddress = iat_lo;
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT].Size = (iat_hi > iat_lo) ? (iat_hi - iat_lo) : 0;
    }

    // Update section table raw pointers for file_bytes (keep out_bytes memory-mapped, patch header copy in file_bytes)
    uint32_t file_align = rnt->OptionalHeader.FileAlignment;
    uint32_t idata_rp = (static_cast<uint32_t>(raw_exe.size()) + file_align - 1) & ~(file_align - 1);
    uint32_t idata_sz = sec[nsec - 1].SizeOfRawData;
    uint32_t total = idata_rp + idata_sz;

    file_bytes.assign(total, 0);
    std::memcpy(file_bytes.data(), out_bytes.data(), 0x600);
    auto* fdos = reinterpret_cast<IMAGE_DOS_HEADER*>(file_bytes.data());
    auto* fnt = reinterpret_cast<IMAGE_NT_HEADERS64*>(file_bytes.data() + fdos->e_lfanew);
    auto* fsec = IMAGE_FIRST_SECTION(fnt);

    uint32_t last_end = 0;
    for (WORD i = 0; i < nsec; ++i) {
        if (i < rnsec) {
            fsec[i].SizeOfRawData = rsec[i].SizeOfRawData;
            fsec[i].PointerToRawData = rsec[i].PointerToRawData;
            uint32_t n = std::min(sec[i].Misc.VirtualSize, rsec[i].SizeOfRawData);
            std::memcpy(file_bytes.data() + rsec[i].PointerToRawData, out_bytes.data() + sec[i].VirtualAddress, n);
            if (rsec[i].SizeOfRawData > n) {
                std::memcpy(file_bytes.data() + rsec[i].PointerToRawData + n, raw_exe.data() + rsec[i].PointerToRawData + n, rsec[i].SizeOfRawData - n);
            }
            last_end = std::max<uint32_t>(last_end, rsec[i].PointerToRawData + rsec[i].SizeOfRawData);
        } else {
            fsec[i].SizeOfRawData = sec[i].SizeOfRawData;
            fsec[i].PointerToRawData = idata_rp;
            std::memcpy(file_bytes.data() + idata_rp, out_bytes.data() + sec[i].VirtualAddress, sec[i].SizeOfRawData);
        }
    }
    if (raw_exe.size() > last_end) {
        std::memcpy(file_bytes.data() + last_end, raw_exe.data() + last_end, raw_exe.size() - last_end);
    }
    return true;
}

} // namespace kestrel_norm
