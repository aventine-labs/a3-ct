// ==============================================================================
// AEGIS A3-CT: ZERO-DEPENDENCY COMPILED-BINARY CONSTANT-TIME VERIFIER ENGINE
//
// Two-Layer Constant-Time Assurance for C / C++ / Precompiled ELF & Mach-O:
//   Layer 1 (Static Machine-Code Disassembly Inspection):
//     Inspects emitted x86-64 or ARM64 machine code via objdump (argv execvp,
//     zero shell interpolation) and flags compiler-introduced:
//       - Conditional branches (x86-64 jcc / loop*; ARM64 cbz/cbnz/tbz/b.*)
//       - Variable-latency division (x86-64 div*/idiv*; ARM64 udiv/sdiv)
//       - Indirect jumps/calls (x86-64 jmp*/call*; ARM64 br/blr)
//       - Secret-indexed table/S-box loads (x86-64 SIB indexed / gather;
//         ARM64 register-indexed ldr/ldrb/ldrh)
//   Layer 2 (Empirical Welch's t-Test / dudect Statistical Timing Harness):
//     Runs interleaved fixed-vs-random timing trials using fenced cycle
//     counters (lfence+rdtsc on x86-64, isb+cntvct_el0 on ARM64).
//     Explicitly labeled EMPIRICAL_STATISTICAL_CHECK_NOT_MATHEMATICAL_PROOF.
//
// License: Apache-2.0
// Strict Rule 6: Zero em-dashes and zero en-dashes across all source/comments.
// ==============================================================================

#ifndef A3_CT_ENGINE_HPP_INCLUDED
#define A3_CT_ENGINE_HPP_INCLUDED

#include "a3_ct_policy_kernel.hpp"

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace Aegis::Ct {

constexpr const char* kVersion = "0.1.0";

struct ExecResult {
    int exit_code = -1;
    bool timed_out = false;
    std::string stdout_text;
    std::string stderr_text;
};

struct CtOptions {
    std::string compiler;            // Auto-detect gcc/g++/clang/clang++ if empty
    std::string opt_level = "-O3";   // Compiler optimization level under test
    bool run_dudect = true;          // Run empirical fixed-vs-random Welch's t-test
    bool strict_sbox = true;         // Flag register-indexed table/S-box memory loads
    double dudect_threshold = 4.5;   // Standard dudect |t| cutoff
    int64_t dudect_samples = 8000;   // Samples per class (fixed vs random)
    std::vector<std::string> extra_cflags;
};

struct BinaryCtReport {
    bool ok = false;
    int64_t verdict = -642001;
    std::string verdict_name = "CT_ERR_DISASM_UNAVAILABLE";
    std::string mode = "verify-binary";
    std::string source_file;
    std::string symbol_name;
    std::string arch = "unknown";
    std::string compiler_used;
    std::string opt_level = "-O3";
    std::string epistemic_tier = "EMPIRICAL_STATISTICAL_CHECK_NOT_MATHEMATICAL_PROOF";
    std::string tcb_note =
        "Layer 1 checks emitted machine instructions for branches, variable-latency div, indirect jumps, "
        "and indexed table loads. Layer 2 (dudect) provides empirical timing evidence only and is NOT "
        "a mathematical proof against all microarchitectural side channels.";
    bool disasm_ok = false;
    bool strict_sbox = true;
    int64_t total_insns = 0;
    int64_t branch_insns = 0;
    int64_t var_div_insns = 0;
    int64_t indirect_jmp_insns = 0;
    int64_t indexed_load_insns = 0;
    int64_t cmov_insns = 0;
    bool dudect_ran = false;
    double dudect_abs_t = 0.0;
    double dudect_threshold = 4.5;
    int64_t dudect_samples_per_class = 0;
    std::vector<std::string> offending_insns;
    std::string detail;
};

inline std::string json_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 16);
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    return out;
}

inline std::string verdict_code_name(int64_t code) {
    switch (code) {
        case 1: return "CT_PASS";
        case -642001: return "CT_ERR_DISASM_UNAVAILABLE";
        case -642002: return "CT_ERR_COMPILED_BRANCH_DETECTED";
        case -642003: return "CT_ERR_COMPILED_VAR_DIV_DETECTED";
        case -642004: return "CT_ERR_COMPILED_INDIRECT_JUMP";
        case -642005: return "CT_ERR_SECRET_INDEXED_TABLE_LOAD";
        case -642006: return "CT_ERR_DUDECT_TIMING_LEAK";
        default: return "CT_ERR_UNKNOWN";
    }
}

inline bool is_valid_symbol_name(const std::string& sym) noexcept {
    if (sym.empty() || sym.size() > 256u) return false;
    for (unsigned char c : sym) {
        if (!(std::isalnum(c) || c == '_' || c == '.' || c == '$' || c == '@')) {
            return false;
        }
    }
    return true;
}

// Shell-free argv execution with timeout & separate stdout/stderr pipe capture.
inline ExecResult run_execvp_capture(const std::vector<std::string>& argv, int timeout_sec = 20) {
    ExecResult res{};
    if (argv.empty()) return res;

    int out_pipe[2]{-1, -1};
    int err_pipe[2]{-1, -1};
    if (::pipe(out_pipe) != 0) return res;
    if (::pipe(err_pipe) != 0) {
        ::close(out_pipe[0]);
        ::close(out_pipe[1]);
        return res;
    }

    const pid_t pid = ::fork();
    if (pid < 0) {
        ::close(out_pipe[0]); ::close(out_pipe[1]);
        ::close(err_pipe[0]); ::close(err_pipe[1]);
        return res;
    }

    if (pid == 0) {
        ::dup2(out_pipe[1], STDOUT_FILENO);
        ::dup2(err_pipe[1], STDERR_FILENO);
        ::close(out_pipe[0]); ::close(out_pipe[1]);
        ::close(err_pipe[0]); ::close(err_pipe[1]);
        int devnull = ::open("/dev/null", O_RDONLY);
        if (devnull >= 0) {
            ::dup2(devnull, STDIN_FILENO);
            ::close(devnull);
        }
        std::vector<char*> cargv;
        cargv.reserve(argv.size() + 1);
        for (const auto& s : argv) cargv.push_back(const_cast<char*>(s.c_str()));
        cargv.push_back(nullptr);
        ::execvp(cargv[0], cargv.data());
        ::_exit(127);
    }

    ::close(out_pipe[1]);
    ::close(err_pipe[1]);
    ::fcntl(out_pipe[0], F_SETFL, O_NONBLOCK);
    ::fcntl(err_pipe[0], F_SETFL, O_NONBLOCK);

    bool out_open = true;
    bool err_open = true;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(timeout_sec);
    char buf[4096];

    while (out_open || err_open) {
        struct pollfd fds[2];
        int nfds = 0;
        int out_idx = -1;
        int err_idx = -1;
        if (out_open) {
            out_idx = nfds;
            fds[nfds].fd = out_pipe[0];
            fds[nfds].events = POLLIN;
            fds[nfds].revents = 0;
            ++nfds;
        }
        if (err_open) {
            err_idx = nfds;
            fds[nfds].fd = err_pipe[0];
            fds[nfds].events = POLLIN;
            fds[nfds].revents = 0;
            ++nfds;
        }
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            res.timed_out = true;
            ::kill(pid, SIGKILL);
            break;
        }
        const int rem_ms = static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
        const int pr = ::poll(fds, static_cast<nfds_t>(nfds), std::min(rem_ms, 200));
        if (pr < 0) continue;

        if (out_idx >= 0 && (fds[out_idx].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t n = 0;
            while ((n = ::read(out_pipe[0], buf, sizeof(buf))) > 0) {
                if (res.stdout_text.size() < 4u * 1024u * 1024u) {
                    res.stdout_text.append(buf, static_cast<size_t>(n));
                }
            }
            if (n == 0 || (fds[out_idx].revents & POLLHUP)) {
                out_open = false;
            }
        }
        if (err_idx >= 0 && (fds[err_idx].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t n = 0;
            while ((n = ::read(err_pipe[0], buf, sizeof(buf))) > 0) {
                if (res.stderr_text.size() < 1u * 1024u * 1024u) {
                    res.stderr_text.append(buf, static_cast<size_t>(n));
                }
            }
            if (n == 0 || (fds[err_idx].revents & POLLHUP)) {
                err_open = false;
            }
        }
    }

    ::close(out_pipe[0]);
    ::close(err_pipe[0]);

    int status = 0;
    ::waitpid(pid, &status, 0);
    if (res.timed_out) {
        res.exit_code = 124;
    } else if (WIFEXITED(status)) {
        res.exit_code = WEXITSTATUS(status);
    } else {
        res.exit_code = 128 + WTERMSIG(status);
    }
    return res;
}

class BinaryCtVerifier {
public:
    static std::string host_arch() {
#if defined(__x86_64__) || defined(_M_X64)
        return "x86_64";
#elif defined(__aarch64__) || defined(__arm64__)
        return "aarch64";
#else
        return "other";
#endif
    }

    static std::string to_lower_copy(const std::string& s) {
        std::string out = s;
        for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        return out;
    }

    static bool is_conditional_branch_mnemonic(const std::string& m_raw) noexcept {
        const std::string m = to_lower_copy(m_raw);
        static const std::set<std::string> kX86Jcc = {
            "je", "jne", "jz", "jnz", "jg", "jge", "jl", "jle",
            "ja", "jae", "jb", "jbe", "js", "jns", "jo", "jno",
            "jp", "jnp", "jpe", "jpo", "jcxz", "jecxz", "jrcxz",
            "jna", "jnae", "jnb", "jnbe", "jng", "jnge", "jnl", "jnle", "jc", "jnc",
            "loop", "loope", "loopz", "loopne", "loopnz"
        };
        if (kX86Jcc.count(m) > 0u) return true;
        // ARM64 conditional branches: b.eq, b.ne, cbz, cbnz, tbz, tbnz
        if (m == "cbz" || m == "cbnz" || m == "tbz" || m == "tbnz") return true;
        if (m.size() >= 4 && m.rfind("b.", 0) == 0 && m != "b.al") return true;
        return false;
    }

    static bool is_var_div_mnemonic(const std::string& m_raw) noexcept {
        const std::string m = to_lower_copy(m_raw);
        return (m == "div" || m == "divb" || m == "divw" || m == "divl" || m == "divq" ||
                m == "idiv" || m == "idivb" || m == "idivw" || m == "idivl" || m == "idivq" ||
                m == "udiv" || m == "sdiv");
    }

    static bool is_indirect_jump_or_call(const std::string& m_raw, const std::string& rest) noexcept {
        const std::string m = to_lower_copy(m_raw);
        if ((m == "jmp" || m == "jmpq" || m == "call" || m == "callq") &&
            rest.find('*') != std::string::npos) {
            return true;
        }
        // ARM64 indirect register branches/calls
        if (m == "br" || m == "blr" || m == "braa" || m == "brab" || m == "blraa" || m == "blrab") {
            return true;
        }
        return false;
    }

    static bool is_cmov_or_csel(const std::string& m_raw) noexcept {
        const std::string m = to_lower_copy(m_raw);
        return (m.rfind("cmov", 0) == 0 || m == "csel" || m == "csinc" || m == "csinv" || m == "csneg" || m == "cset");
    }

    // Detect register-indexed table/S-box memory dereferences while allowing:
    //   - Address calculations (`lea*`, `adr*`) that do not touch memory
    //   - Fixed-offset stack/RIP/base loads (`mov 0x8(%rsp)`, `mov (%rdi)`, `mov foo(%rip)`)
    static bool is_indexed_table_load(const std::string& m_raw, const std::string& rest) noexcept {
        const std::string m = to_lower_copy(m_raw);
        // Never flag address-only instructions (lea/leaq/leal/adr/adrp) or nops
        if (m.rfind("lea", 0) == 0 || m == "nop" || m == "nopw" || m == "nopl" ||
            m == "adr" || m == "adrp" || m == "endbr64" || m == "ret" || m == "retq") {
            return false;
        }
        // Hardware vector gather instructions are inherently indexed memory loads.
        if (m.find("gather") != std::string::npos) {
            return true;
        }
        // x86-64 AT&T syntax: SIB indexed memory operand contains a comma inside `(...)`:
        //   e.g. `(%rax,%rdi,1)`, `0x0(,%rdi,4)`, `sbox(%rax,%rcx,1)`
        const size_t lp = rest.find('(');
        if (lp != std::string::npos) {
            const size_t rp = rest.find(')', lp + 1u);
            if (rp != std::string::npos) {
                const std::string inner = rest.substr(lp + 1u, rp - lp - 1u);
                if (inner.find(',') != std::string::npos) {
                    return true;
                }
            }
        }
        // ARM64 register-indexed load: `ldr* ..., [xN, xM...]` or `[xN, wM...]`
        if (m.rfind("ldr", 0) == 0) {
            const size_t lb = rest.find('[');
            if (lb != std::string::npos) {
                const size_t rb = rest.find(']', lb + 1u);
                if (rb != std::string::npos) {
                    const std::string inner = to_lower_copy(rest.substr(lb + 1u, rb - lb - 1u));
                    const size_t comma = inner.find(',');
                    if (comma != std::string::npos) {
                        size_t p = comma + 1u;
                        while (p < inner.size() && (inner[p] == ' ' || inner[p] == '\t')) ++p;
                        if (p < inner.size() && (inner[p] == 'x' || inner[p] == 'w')) {
                            return true;
                        }
                    }
                }
            }
        }
        return false;
    }

    static std::string find_disassembler() {
        for (const char* cand : {"/usr/bin/objdump", "/usr/local/bin/objdump", "objdump", "llvm-objdump"}) {
            if (cand[0] == '/') {
                if (::access(cand, X_OK) == 0) return cand;
            } else {
                const auto probe = run_execvp_capture({cand, "--version"}, 5);
                if (probe.exit_code == 0) return cand;
            }
        }
        return "objdump";
    }

    static bool inspect_disassembly_text(
        const std::string& disasm_stdout,
        const std::string& symbol_name,
        BinaryCtReport& rep
    ) {
        rep.disasm_ok = false;
        rep.total_insns = 0;
        rep.branch_insns = 0;
        rep.var_div_insns = 0;
        rep.indirect_jmp_insns = 0;
        rep.indexed_load_insns = 0;
        rep.cmov_insns = 0;
        rep.offending_insns.clear();
        rep.detail.clear();

        const std::string elf_tag = "<" + symbol_name + ">:";
        const std::string macho_tag = "<_" + symbol_name + ">:";
        const std::string plain_elf = symbol_name + ":";
        const std::string plain_macho = "_" + symbol_name + ":";

        auto trim_line = [](const std::string& s) -> std::string {
            size_t b = 0;
            while (b < s.size() && (s[b] == ' ' || s[b] == '\t' || s[b] == '\r')) ++b;
            size_t e = s.size();
            while (e > b && (s[e - 1] == ' ' || s[e - 1] == '\t' || s[e - 1] == '\r')) --e;
            return s.substr(b, e - b);
        };

        auto is_symbol_header_line = [&](const std::string& trimmed) -> bool {
            if (trimmed.empty()) return false;
            if (trimmed.find(">:") != std::string::npos && trimmed.find('<') != std::string::npos) {
                return true;
            }
            if (trimmed.back() == ':' &&
                trimmed.find(' ') == std::string::npos &&
                trimmed.find('\t') == std::string::npos) {
                for (size_t i = 0; i + 1 < trimmed.size(); ++i) {
                    const unsigned char ch = static_cast<unsigned char>(trimmed[i]);
                    if ((ch >= 'g' && ch <= 'z') || (ch >= 'G' && ch <= 'Z') || ch == '_') {
                        return true;
                    }
                }
            }
            return false;
        };

        auto matches_target_header = [&](const std::string& ln, const std::string& trimmed) -> bool {
            return (ln.find(elf_tag) != std::string::npos) ||
                   (ln.find(macho_tag) != std::string::npos) ||
                   (trimmed == plain_macho) ||
                   (trimmed == plain_elf);
        };

        bool found_header = false;
        bool in_fn = false;
        std::istringstream iss(disasm_stdout);
        std::string ln;
        while (std::getline(iss, ln)) {
            const std::string trimmed = trim_line(ln);
            if (!in_fn) {
                if (matches_target_header(ln, trimmed)) {
                    found_header = true;
                    in_fn = true;
                }
                continue;
            }
            if (trimmed.empty()) break;
            // Stop if a new symbol label begins (ELF `<sym>:` or Mach-O `_sym:`)
            if (is_symbol_header_line(trimmed)) break;

            size_t p = 0;
            const size_t colon = ln.find(':');
            if (colon != std::string::npos) {
                p = colon + 1u;
            } else {
                // Mach-O `objdump --macho -d --no-show-raw-insn` format: `<hex_addr>\t<mnem>\t<operands>`
                while (p < ln.size() && (ln[p] == ' ' || ln[p] == '\t')) ++p;
                const size_t hex_start = p;
                while (p < ln.size() && std::isxdigit(static_cast<unsigned char>(ln[p]))) ++p;
                if (p == hex_start || p >= ln.size() || (ln[p] != ' ' && ln[p] != '\t')) continue;
            }
            while (p < ln.size() && (ln[p] == ' ' || ln[p] == '\t')) ++p;
            if (p >= ln.size()) continue;
            size_t e = p;
            while (e < ln.size() && ln[e] != ' ' && ln[e] != '\t' && ln[e] != '\r') ++e;
            const std::string mnem = ln.substr(p, e - p);
            if (mnem.empty() || mnem[0] == '.') continue;
            std::string rest = (e < ln.size()) ? ln.substr(e) : "";
            // Strip trailing comments `# ...` or `; ...`
            const size_t hash_pos = rest.find('#');
            if (hash_pos != std::string::npos) rest.resize(hash_pos);

            ++rep.total_insns;
            if (is_cmov_or_csel(mnem)) {
                ++rep.cmov_insns;
            }
            if (is_conditional_branch_mnemonic(mnem)) {
                ++rep.branch_insns;
                if (rep.offending_insns.size() < 24u) {
                    rep.offending_insns.push_back("BRANCH:" + mnem + rest);
                }
            } else if (is_var_div_mnemonic(mnem)) {
                ++rep.var_div_insns;
                if (rep.offending_insns.size() < 24u) {
                    rep.offending_insns.push_back("VAR_DIV:" + mnem + rest);
                }
            } else if (is_indirect_jump_or_call(mnem, rest)) {
                ++rep.indirect_jmp_insns;
                if (rep.offending_insns.size() < 24u) {
                    rep.offending_insns.push_back("INDIRECT:" + mnem + rest);
                }
            } else if (is_indexed_table_load(mnem, rest)) {
                ++rep.indexed_load_insns;
                if (rep.offending_insns.size() < 24u) {
                    rep.offending_insns.push_back("INDEXED_LOAD:" + mnem + rest);
                }
            }
        }
        if (!found_header) {
            rep.disasm_ok = false;
            rep.detail = "Disassembler did not find symbol '" + symbol_name + "'";
            return false;
        }
        rep.disasm_ok = (rep.total_insns > 0);
        if (!rep.disasm_ok && rep.detail.empty()) {
            rep.detail = "Symbol '" + symbol_name + "' contained 0 decoded instructions";
        }
        return rep.disasm_ok;
    }

    static bool inspect_object_file(
        const std::filesystem::path& obj_path,
        const std::string& symbol_name,
        BinaryCtReport& rep
    ) {
        const std::string dis = find_disassembler();
        // 1. ELF symbol-filtered disassembly
        auto r = run_execvp_capture(
            {dis, "-d", "--no-show-raw-insn", "--disassemble=" + symbol_name, obj_path.string()}, 15);
        if (r.exit_code == 0 && inspect_disassembly_text(r.stdout_text, symbol_name, rep)) {
            return true;
        }
        // 2. Mach-O underscore-prefixed symbol-filtered disassembly (bypasses offset-0 `ltmp0` alias)
        r = run_execvp_capture(
            {dis, "-d", "--no-show-raw-insn", "--disassemble=_" + symbol_name, obj_path.string()}, 15);
        if (r.exit_code == 0 && inspect_disassembly_text(r.stdout_text, symbol_name, rep)) {
            return true;
        }
        // 3. Mach-O native llvm-objdump parser (`--macho -d` resolves offset-0 symbols past `ltmp0`)
        r = run_execvp_capture(
            {dis, "--macho", "-d", "--no-show-raw-insn", obj_path.string()}, 15);
        if (r.exit_code == 0 && inspect_disassembly_text(r.stdout_text, symbol_name, rep)) {
            return true;
        }
        // 4. Full ELF/generic disassembly fallback
        r = run_execvp_capture({dis, "-d", "--no-show-raw-insn", obj_path.string()}, 15);
        if (r.exit_code != 0) {
            rep.disasm_ok = false;
            rep.detail = "objdump failed (exit=" + std::to_string(r.exit_code) + "): " + r.stderr_text.substr(0, 300);
            return false;
        }
        return inspect_disassembly_text(r.stdout_text, symbol_name, rep);
    }

    static void finalize_verdict(BinaryCtReport& rep) {
        const int64_t abs_t_x100 = std::clamp<int64_t>(
            static_cast<int64_t>(std::llround(rep.dudect_abs_t * 100.0)), 0, 1000000);
        const int64_t thresh_x100 = std::clamp<int64_t>(
            static_cast<int64_t>(std::llround(rep.dudect_threshold * 100.0)), 100, 10000);

        rep.verdict = Aegis::Quant::a3_ct_eval_binary_verdict(
            rep.disasm_ok ? 1 : 0,
            std::min<int64_t>(rep.branch_insns, 100000),
            std::min<int64_t>(rep.var_div_insns, 100000),
            std::min<int64_t>(rep.indirect_jmp_insns, 100000),
            rep.strict_sbox ? 1 : 0,
            std::min<int64_t>(rep.indexed_load_insns, 100000),
            rep.dudect_ran ? 1 : 0,
            abs_t_x100,
            thresh_x100
        );
        rep.verdict_name = verdict_code_name(rep.verdict);
        rep.ok = (rep.verdict == 1);
        if (rep.ok) {
            std::ostringstream ds;
            ds << std::fixed << std::setprecision(3);
            ds << "Disassembly clean (" << rep.total_insns << " insns, cmov/csel=" << rep.cmov_insns
               << ", branches=0, varDiv=0, indirect=0, indexedLoads=" << rep.indexed_load_insns << ")";
            if (rep.dudect_ran) {
                ds << "; empirical dudect |t|=" << rep.dudect_abs_t << " <= " << rep.dudect_threshold;
            }
            rep.detail = ds.str();
        } else if (rep.detail.empty()) {
            std::ostringstream ds;
            ds << std::fixed << std::setprecision(3);
            ds << rep.verdict_name << " (verdict=" << rep.verdict
               << ", branches=" << rep.branch_insns
               << ", varDiv=" << rep.var_div_insns
               << ", indirect=" << rep.indirect_jmp_insns
               << ", indexedLoads=" << rep.indexed_load_insns
               << ", dudectAbsT=" << rep.dudect_abs_t << ")";
            rep.detail = ds.str();
        }
    }

    // Verify a precompiled object/shared-library/binary (static disassembly Layer 1 only).
    static BinaryCtReport verify_object(
        const std::filesystem::path& obj_path,
        const std::string& symbol_name,
        const CtOptions& opts = CtOptions{}
    ) {
        BinaryCtReport rep{};
        rep.mode = "verify-obj";
        rep.source_file = obj_path.string();
        rep.symbol_name = symbol_name;
        rep.arch = host_arch();
        rep.strict_sbox = opts.strict_sbox;
        rep.dudect_threshold = opts.dudect_threshold;

        if (!is_valid_symbol_name(symbol_name)) {
            rep.detail = "Invalid or empty symbol name";
            finalize_verdict(rep);
            return rep;
        }
        if (!std::filesystem::exists(obj_path)) {
            rep.detail = "Object file not found: " + obj_path.string();
            finalize_verdict(rep);
            return rep;
        }
        (void)inspect_object_file(obj_path, symbol_name, rep);
        finalize_verdict(rep);
        return rep;
    }

    // Compile a C/C++ source exporting `extern "C" uint64_t <fn>(uint64_t secret_word)`
    // at -O3 (or opts.opt_level), run Layer 1 disassembly inspection AND optional Layer 2 dudect.
    static BinaryCtReport verify_source(
        const std::filesystem::path& source_path,
        const std::string& symbol_name,
        const CtOptions& opts = CtOptions{}
    ) {
        BinaryCtReport rep{};
        rep.mode = "verify-binary";
        rep.source_file = source_path.string();
        rep.symbol_name = symbol_name;
        rep.arch = host_arch();
        rep.opt_level = opts.opt_level;
        rep.strict_sbox = opts.strict_sbox;
        rep.dudect_threshold = opts.dudect_threshold;

        if (!is_valid_symbol_name(symbol_name)) {
            rep.detail = "Invalid or empty symbol name (use --fn <symbol>)";
            finalize_verdict(rep);
            return rep;
        }
        if (!std::filesystem::exists(source_path)) {
            rep.detail = "Source file not found: " + source_path.string();
            finalize_verdict(rep);
            return rep;
        }

        static std::atomic<uint64_t> seq{0};
        const std::filesystem::path wdir =
            std::filesystem::temp_directory_path() /
            ("a3_ct_" + std::to_string(static_cast<long>(::getpid())) + "_" + std::to_string(++seq));
        std::error_code ec;
        std::filesystem::create_directories(wdir, ec);

        const bool is_c = (source_path.extension() == ".c");
        std::string comp = opts.compiler;
        if (comp.empty()) {
            comp = is_c ? "gcc" : "g++";
        }
        rep.compiler_used = comp;

        const std::filesystem::path obj_path = wdir / "target.o";
        std::vector<std::string> compile_args = {
            comp,
            is_c ? "-std=c11" : "-std=c++20",
            opts.opt_level,
            "-fno-stack-protector",
            "-fno-omit-frame-pointer"
        };
        for (const auto& f : opts.extra_cflags) compile_args.push_back(f);
        compile_args.push_back("-c");
        compile_args.push_back(source_path.string());
        compile_args.push_back("-o");
        compile_args.push_back(obj_path.string());

        const auto cr = run_execvp_capture(compile_args, 20);
        if (cr.exit_code != 0 || !std::filesystem::exists(obj_path)) {
            rep.detail = "Failed to compile target (" + comp + " exit=" + std::to_string(cr.exit_code) +
                         "): " + cr.stderr_text.substr(0, 400);
            std::filesystem::remove_all(wdir, ec);
            finalize_verdict(rep);
            return rep;
        }

        (void)inspect_object_file(obj_path, symbol_name, rep);

        // Layer 2: Empirical Welch's t-test (fixed vs random)
        if (opts.run_dudect && rep.disasm_ok) {
            const std::filesystem::path d_cpp = wdir / "dudect_driver.cpp";
            const std::filesystem::path d_bin = wdir / "dudect_driver";
            const int64_t n_samples = std::clamp<int64_t>(opts.dudect_samples, 500, 100000);
            {
                std::ofstream df(d_cpp, std::ios::binary | std::ios::trunc);
                df << "#include <algorithm>\n#include <cmath>\n#include <cstdint>\n#include <cstdio>\n"
                   << "#include <ctime>\n#include <vector>\n"
                   << "extern \"C\" uint64_t " << symbol_name << "(uint64_t secret_word);\n"
                   << "static inline uint64_t fenced_timer() noexcept {\n"
                   << "#if defined(__x86_64__) || defined(_M_X64)\n"
                   << "    uint32_t lo = 0, hi = 0;\n"
                   << "    __asm__ __volatile__(\"lfence\\n\\trdtsc\\n\\tlfence\" : \"=a\"(lo), \"=d\"(hi) :: \"memory\");\n"
                   << "    return (uint64_t(hi) << 32u) | uint64_t(lo);\n"
                   << "#elif defined(__aarch64__) || defined(__arm64__)\n"
                   << "    uint64_t cnt = 0;\n"
                   << "    __asm__ __volatile__(\"isb\\n\\tmrs %0, cntvct_el0\\n\\tisb\" : \"=r\"(cnt) :: \"memory\");\n"
                   << "    return cnt;\n"
                   << "#else\n"
                   << "    struct timespec ts{}; ::clock_gettime(CLOCK_MONOTONIC_RAW, &ts);\n"
                   << "    return uint64_t(ts.tv_sec) * 1000000000ULL + uint64_t(ts.tv_nsec);\n"
                   << "#endif\n}\n"
                   << "static inline uint64_t xs64(uint64_t& s) noexcept { s ^= s << 13u; s ^= s >> 7u; s ^= s << 17u; return s; }\n"
                   << "int main() {\n"
                   << "    constexpr size_t N = " << n_samples << "u;\n"
                   << "    std::vector<double> c0; c0.reserve(N);\n"
                   << "    std::vector<double> c1; c1.reserve(N);\n"
                   << "    uint64_t rng = 0xA3C7931123456789ULL;\n"
                   << "    volatile uint64_t sink = 0;\n"
                   << "    for (size_t w = 0; w < 1000u; ++w) sink ^= " << symbol_name << "(xs64(rng));\n"
                   << "    for (size_t i = 0; i < N * 2u; ++i) {\n"
                   << "        const bool cls = (i & 1u) != 0u;\n"
                   << "        const uint64_t sec = cls ? (xs64(rng) | 1ULL) : 0ULL;\n"
                   << "        const uint64_t t0 = fenced_timer();\n"
                   << "        sink ^= " << symbol_name << "(sec);\n"
                   << "        const uint64_t t1 = fenced_timer();\n"
                   << "        const double dt = static_cast<double>(t1 >= t0 ? (t1 - t0) : 0ULL);\n"
                   << "        if (cls) c1.push_back(dt); else c0.push_back(dt);\n"
                   << "    }\n"
                   << "    auto trimmed_stats = [](std::vector<double>& v, double& mean, double& var, size_t& cnt) {\n"
                   << "        std::sort(v.begin(), v.end());\n"
                   << "        const size_t lo = v.size() / 20u, hi = (v.size() * 19u) / 20u;\n"
                   << "        cnt = (hi > lo) ? (hi - lo) : v.size();\n"
                   << "        double sum = 0.0; for (size_t i = lo; i < lo + cnt; ++i) sum += v[i];\n"
                   << "        mean = sum / double(cnt);\n"
                   << "        double sq = 0.0; for (size_t i = lo; i < lo + cnt; ++i) { double d = v[i] - mean; sq += d * d; }\n"
                   << "        var = (cnt > 1u) ? (sq / double(cnt - 1u)) : 0.0;\n"
                   << "    };\n"
                   << "    double m0 = 0, v0 = 0, m1 = 0, v1 = 0; size_t n0 = 0, n1 = 0;\n"
                   << "    trimmed_stats(c0, m0, v0, n0); trimmed_stats(c1, m1, v1, n1);\n"
                   << "    const double denom = std::sqrt((v0 / double(n0)) + (v1 / double(n1)) + 1e-12);\n"
                   << "    const double abs_t = std::fabs(m0 - m1) / denom;\n"
                   << "    std::printf(\"DUDECT_T=%.4f N=%zu\\n\", abs_t, n0);\n"
                   << "    return (sink == 0xdeadbeefcafebabeULL) ? 1 : 0;\n"
                   << "}\n";
            }
            const std::string cxx_linker = (comp.find("clang") != std::string::npos) ? "clang++" : "g++";
            const auto dc = run_execvp_capture(
                {cxx_linker, "-std=c++20", "-O2", d_cpp.string(), obj_path.string(), "-o", d_bin.string()}, 20);
            if (dc.exit_code == 0 && std::filesystem::exists(d_bin)) {
                const auto dr = run_execvp_capture({d_bin.string()}, 15);
                double tval = 0.0;
                unsigned long long nsamp = 0;
                if (std::sscanf(dr.stdout_text.c_str(), "DUDECT_T=%lf N=%llu", &tval, &nsamp) == 2) {
                    rep.dudect_ran = true;
                    rep.dudect_abs_t = tval;
                    rep.dudect_samples_per_class = static_cast<int64_t>(nsamp);
                }
            }
        }

        finalize_verdict(rep);
        std::filesystem::remove_all(wdir, ec);
        return rep;
    }

    static std::string to_json(const BinaryCtReport& r) {
        std::ostringstream o;
        o << std::fixed << std::setprecision(3);
        o << "{"
          << "\"tool\":\"a3-ct\""
          << ",\"version\":\"" << kVersion << "\""
          << ",\"ok\":" << (r.ok ? "true" : "false")
          << ",\"mode\":\"" << json_escape(r.mode) << "\""
          << ",\"verdict\":" << r.verdict
          << ",\"verdictName\":\"" << json_escape(r.verdict_name) << "\""
          << ",\"sourceFile\":\"" << json_escape(r.source_file) << "\""
          << ",\"symbol\":\"" << json_escape(r.symbol_name) << "\""
          << ",\"arch\":\"" << json_escape(r.arch) << "\""
          << ",\"compiler\":\"" << json_escape(r.compiler_used) << "\""
          << ",\"optLevel\":\"" << json_escape(r.opt_level) << "\""
          << ",\"epistemicTier\":\"" << json_escape(r.epistemic_tier) << "\""
          << ",\"tcbNote\":\"" << json_escape(r.tcb_note) << "\""
          << ",\"disasmOk\":" << (r.disasm_ok ? "true" : "false")
          << ",\"strictSbox\":" << (r.strict_sbox ? "true" : "false")
          << ",\"totalInsns\":" << r.total_insns
          << ",\"compiledBranchInsns\":" << r.branch_insns
          << ",\"compiledVarDivInsns\":" << r.var_div_insns
          << ",\"compiledIndirectJmpInsns\":" << r.indirect_jmp_insns
          << ",\"compiledIndexedLoadInsns\":" << r.indexed_load_insns
          << ",\"cmovInsns\":" << r.cmov_insns
          << ",\"dudectRan\":" << (r.dudect_ran ? "true" : "false")
          << ",\"dudectAbsT\":" << r.dudect_abs_t
          << ",\"dudectThreshold\":" << r.dudect_threshold
          << ",\"dudectSamplesPerClass\":" << r.dudect_samples_per_class
          << ",\"offendingInsns\":[";
        for (size_t i = 0; i < r.offending_insns.size(); ++i) {
            if (i > 0) o << ",";
            o << "\"" << json_escape(r.offending_insns[i]) << "\"";
        }
        o << "],\"detail\":\"" << json_escape(r.detail) << "\"}";
        return o.str();
    }

    static std::string to_sarif(const BinaryCtReport& r) {
        std::ostringstream o;
        o << "{\"version\":\"2.1.0\",\"$schema\":\"https://json.schemastore.org/sarif-2.1.0.json\",\"runs\":[{"
          << "\"tool\":{\"driver\":{\"name\":\"a3-ct\",\"version\":\"" << kVersion
          << "\",\"informationUri\":\"https://github.com/aventine-labs/a3-ct\",\"rules\":["
          << "{\"id\":\"CT-BRANCH\",\"name\":\"SecretDependentBranch\",\"shortDescription\":{\"text\":\"Conditional branch emitted in constant-time symbol (CWE-208)\"}},"
          << "{\"id\":\"CT-VARDIV\",\"name\":\"VariableLatencyDivision\",\"shortDescription\":{\"text\":\"Variable-latency division instruction emitted in constant-time symbol (CWE-208)\"}},"
          << "{\"id\":\"CT-INDIRECT\",\"name\":\"IndirectJumpOrCall\",\"shortDescription\":{\"text\":\"Indirect jump or call emitted in constant-time symbol (CWE-208)\"}},"
          << "{\"id\":\"CT-SBOX\",\"name\":\"SecretIndexedTableLoad\",\"shortDescription\":{\"text\":\"Register-indexed memory table load (cache-timing side channel, CWE-208)\"}},"
          << "{\"id\":\"CT-DUDECT\",\"name\":\"EmpiricalTimingLeak\",\"shortDescription\":{\"text\":\"Empirical Welch's t-test exceeded constant-time threshold (CWE-208)\"}},"
          << "{\"id\":\"CT-DISASM\",\"name\":\"DisassemblyUnavailable\",\"shortDescription\":{\"text\":\"Fail-closed: target symbol could not be compiled or disassembled\"}}"
          << "]}},\"results\":[";
        if (!r.ok) {
            std::string rule_id = "CT-DISASM";
            if (r.verdict == -642002) rule_id = "CT-BRANCH";
            else if (r.verdict == -642003) rule_id = "CT-VARDIV";
            else if (r.verdict == -642004) rule_id = "CT-INDIRECT";
            else if (r.verdict == -642005) rule_id = "CT-SBOX";
            else if (r.verdict == -642006) rule_id = "CT-DUDECT";
            o << "{\"ruleId\":\"" << rule_id << "\",\"level\":\"error\","
              << "\"message\":{\"text\":\"" << json_escape(r.symbol_name + ": " + r.detail) << "\"},"
              << "\"locations\":[{\"physicalLocation\":{\"artifactLocation\":{\"uri\":\""
              << json_escape(r.source_file) << "\"},\"region\":{\"startLine\":1}}}]}";
        }
        o << "]}]}";
        return o.str();
    }

    static std::string to_text(const BinaryCtReport& r) {
        std::ostringstream o;
        o << std::fixed << std::setprecision(3);
        o << "[" << (r.ok ? "PASS" : "FAIL") << "] a3-ct " << r.mode << " (" << r.symbol_name << ")\n"
          << "  File        : " << r.source_file << "\n"
          << "  Verdict     : " << r.verdict_name << " (" << r.verdict << ")\n"
          << "  Arch / Opt  : " << r.arch << " / " << (r.opt_level.empty() ? "prebuilt" : r.opt_level) << "\n"
          << "  Disassembly : total=" << r.total_insns
          << " branches=" << r.branch_insns
          << " varDiv=" << r.var_div_insns
          << " indirect=" << r.indirect_jmp_insns
          << " indexedLoads=" << r.indexed_load_insns
          << " cmov/csel=" << r.cmov_insns << "\n";
        if (r.dudect_ran) {
            o << "  Dudect |t|  : " << r.dudect_abs_t << " (threshold <= " << r.dudect_threshold
              << ", N=" << r.dudect_samples_per_class << "/class)\n";
        }
        if (!r.offending_insns.empty()) {
            o << "  Offending   :\n";
            for (const auto& ins : r.offending_insns) {
                o << "    - " << ins << "\n";
            }
        }
        o << "  Detail      : " << r.detail << "\n"
          << "  Epistemic   : " << r.epistemic_tier << "\n";
        return o.str();
    }
};

} // namespace Aegis::Ct

#endif // A3_CT_ENGINE_HPP_INCLUDED
