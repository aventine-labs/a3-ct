// ==============================================================================
// ARCH-30 ZERO-SHARED-CODE FALSIFICATION & 6-MUTANT ORACLE FOR a3-ct
//   - 5,000-Vector Differential Verification against Z3-verified a3_ct_policy_kernel
//   - Live End-to-End Real-Compiler (-O3) Mutant Falsification (M-CT-1..6):
//       M-CT-1: Secret-dependent branch -> CT_ERR_COMPILED_BRANCH_DETECTED (-642002)
//       M-CT-2: Variable-latency division -> CT_ERR_COMPILED_VAR_DIV_DETECTED (-642003)
//       M-CT-3: Indirect function-pointer jump -> CT_ERR_COMPILED_INDIRECT_JUMP (-642004)
//       M-CT-4: Secret-indexed AES S-box load -> CT_ERR_SECRET_INDEXED_TABLE_LOAD (-642005)
//       M-CT-5: True branchless constant-time mask/XOR passes (-O3 + empirical dudect)
//       M-CT-6: Missing symbol/file fails closed (-642001) + SARIF 2.1.0 & ARM64 parser
//
// Strict Rule 6: Zero em-dashes and zero en-dashes.
// ==============================================================================

#include "../include/a3_ct_engine.hpp"

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <random>
#include <string>

namespace {

int64_t refVerdict(
    int64_t disasm_ok,
    int64_t branch_insns,
    int64_t var_div_insns,
    int64_t indirect_jmp_insns,
    int64_t strict_sbox,
    int64_t indexed_load_insns,
    int64_t dudect_ran,
    int64_t dudect_abs_t_x100,
    int64_t dudect_thresh_x100
) {
    if (disasm_ok != 1) return -642001;
    if (branch_insns > 0) return -642002;
    if (var_div_insns > 0) return -642003;
    if (indirect_jmp_insns > 0) return -642004;
    if (strict_sbox == 1 && indexed_load_insns > 0) return -642005;
    if (dudect_ran == 1 && dudect_abs_t_x100 > dudect_thresh_x100) return -642006;
    return 1;
}

void must(bool cond, const std::string& msg) {
    if (!cond) {
        std::cerr << "[ARCH-30 A3-CT FAIL] " << msg << "\n";
        std::exit(1);
    }
}

void verify5000DifferentialVectors() {
    std::mt19937_64 rng(0xA3C70001ULL);
    for (int i = 0; i < 5000; ++i) {
        const int64_t dok = (i % 13 == 0) ? 0 : 1;
        const int64_t br = (i % 7 == 0) ? static_cast<int64_t>((rng() % 5ULL) + 1ULL) : 0;
        const int64_t dv = (i % 11 == 0) ? static_cast<int64_t>((rng() % 4ULL) + 1ULL) : 0;
        const int64_t ind = (i % 17 == 0) ? static_cast<int64_t>((rng() % 3ULL) + 1ULL) : 0;
        const int64_t ss = static_cast<int64_t>(rng() % 2ULL);
        const int64_t idx = (i % 5 == 0) ? static_cast<int64_t>((rng() % 4ULL) + 1ULL) : 0;
        const int64_t dr = static_cast<int64_t>(rng() % 2ULL);
        const int64_t t = static_cast<int64_t>(rng() % 900ULL);
        const int64_t th = static_cast<int64_t>(100ULL + (rng() % 900ULL));

        const int64_t got = Aegis::Quant::a3_ct_eval_binary_verdict(dok, br, dv, ind, ss, idx, dr, t, th);
        const int64_t exp = refVerdict(dok, br, dv, ind, ss, idx, dr, t, th);
        must(got == exp, "Differential drift at iter=" + std::to_string(i));
    }
}

void verifyArm64DisasmParser() {
    // Independent ARM64 synthetic disassembly verification (works on x86-64 CI hosts too!)
    const std::string arm_branch =
        "0000000000000000 <_arm_leaky_br>:\n"
        "       0: cbz x0, 0x10\n"
        "       4: add x0, x0, #1\n"
        "       8: ret\n";
    Aegis::Ct::BinaryCtReport r1{};
    must(Aegis::Ct::BinaryCtVerifier::inspect_disassembly_text(arm_branch, "arm_leaky_br", r1), "ARM64 branch disasm parse");
    Aegis::Ct::BinaryCtVerifier::finalize_verdict(r1);
    must(!r1.ok && r1.verdict == -642002 && r1.branch_insns == 1, "ARM64 cbz must trigger -642002");

    const std::string arm_div =
        "0000000000000000 <arm_leaky_div>:\n"
        "       0: udiv x0, x0, x1\n"
        "       4: ret\n";
    Aegis::Ct::BinaryCtReport r2{};
    must(Aegis::Ct::BinaryCtVerifier::inspect_disassembly_text(arm_div, "arm_leaky_div", r2), "ARM64 div disasm parse");
    Aegis::Ct::BinaryCtVerifier::finalize_verdict(r2);
    must(!r2.ok && r2.verdict == -642003 && r2.var_div_insns == 1, "ARM64 udiv must trigger -642003");

    const std::string arm_sbox =
        "0000000000000000 <arm_leaky_sbox>:\n"
        "       0: adrp x1, 0x0\n"
        "       4: ldrb w0, [x1, x0]\n"
        "       8: ret\n";
    Aegis::Ct::BinaryCtReport r3{};
    r3.strict_sbox = true;
    must(Aegis::Ct::BinaryCtVerifier::inspect_disassembly_text(arm_sbox, "arm_leaky_sbox", r3), "ARM64 sbox disasm parse");
    Aegis::Ct::BinaryCtVerifier::finalize_verdict(r3);
    must(!r3.ok && r3.verdict == -642005 && r3.indexed_load_insns == 1, "ARM64 ldrb [x1, x0] must trigger -642005");

    const std::string arm_clean =
        "0000000000000000 <arm_ct_clean>:\n"
        "       0: and x1, x0, #1\n"
        "       4: cmp x1, #0\n"
        "       8: csel x0, x0, x1, ne\n"
        "       c: ret\n";
    Aegis::Ct::BinaryCtReport r4{};
    r4.strict_sbox = true;
    must(Aegis::Ct::BinaryCtVerifier::inspect_disassembly_text(arm_clean, "arm_ct_clean", r4), "ARM64 clean disasm parse");
    Aegis::Ct::BinaryCtVerifier::finalize_verdict(r4);
    must(r4.ok && r4.verdict == 1 && r4.cmov_insns == 1, "ARM64 csel must pass CT_PASS");

    // Mach-O `objdump --macho -d --no-show-raw-insn` format (plain `_sym:` header + tab-separated addr/mnemonic)
    const std::string macho_disasm =
        "target.o:\n"
        "(__TEXT,__text) section\n"
        "_ct_select_u64:\n"
        "0000000000000000\tand\tx8, x0, #0x1\n"
        "0000000000000004\tcmp\tx8, #0x0\n"
        "0000000000000008\tcsel\tx0, x1, x2, ne\n"
        "000000000000000c\tret\n"
        "_leaky_branch_compare:\n"
        "0000000000000010\tcbz\tx0, 0x1c\n"
        "0000000000000014\tret\n";
    Aegis::Ct::BinaryCtReport r5{};
    r5.strict_sbox = true;
    must(Aegis::Ct::BinaryCtVerifier::inspect_disassembly_text(macho_disasm, "ct_select_u64", r5), "Mach-O clean parse");
    Aegis::Ct::BinaryCtVerifier::finalize_verdict(r5);
    must(r5.ok && r5.verdict == 1 && r5.total_insns == 4 && r5.cmov_insns == 1 && r5.branch_insns == 0,
         "Mach-O _ct_select_u64 must stop before _leaky_branch_compare and pass CT_PASS");

    Aegis::Ct::BinaryCtReport r6{};
    r6.strict_sbox = true;
    must(Aegis::Ct::BinaryCtVerifier::inspect_disassembly_text(macho_disasm, "leaky_branch_compare", r6), "Mach-O branch parse");
    Aegis::Ct::BinaryCtVerifier::finalize_verdict(r6);
    must(!r6.ok && r6.verdict == -642002 && r6.branch_insns == 1, "Mach-O _leaky_branch_compare must trigger -642002");
}

void verifyLive6Mutants() {
    namespace fs = std::filesystem;
    const fs::path wdir = fs::temp_directory_path() / ("a3_ct_oracle_" + std::to_string(static_cast<long>(::getpid())));
    std::error_code ec;
    fs::create_directories(wdir, ec);

    const fs::path src = wdir / "mutants.c";
    {
        std::ofstream f(src, std::ios::binary | std::ios::trunc);
        f << "#include <stdint.h>\n"
          << "static const uint8_t SBOX[256] = { 0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76 };\n"
          << "static volatile uint64_t g_v = 0;\n"
          << "typedef uint64_t (*fn_t)(uint64_t);\n"
          << "__attribute__((noinline)) static uint64_t h0(uint64_t x) { return x ^ 1ULL; }\n"
          << "__attribute__((noinline)) static uint64_t h1(uint64_t x) { return x ^ 3ULL; }\n"
          << "static fn_t volatile g_tbl[2] = { h0, h1 };\n"
          << "__attribute__((noinline)) uint64_t m1_branch(uint64_t s) {\n"
          << "  if ((s & 0xFFULL) == 0x42ULL) { g_v = s; return s + 9ULL; }\n"
          << "  return s ^ 0x99ULL;\n"
          << "}\n"
          << "__attribute__((noinline)) uint64_t m2_vardiv(uint64_t s) {\n"
          << "  uint32_t d = ((uint32_t)(s & 0xFFFFU)) | 1U;\n"
          << "  return (uint64_t)(0x12345678U / d);\n"
          << "}\n"
          << "__attribute__((noinline)) uint64_t m3_indirect(uint64_t s) {\n"
          << "  fn_t f = g_tbl[0];\n"
          << "  return f(s);\n"
          << "}\n"
          << "__attribute__((noinline)) uint64_t m4_sbox(uint64_t s) {\n"
          << "  return (uint64_t)SBOX[s & 0xFFULL] ^ ((uint64_t)SBOX[(s >> 8) & 0xFFULL] << 8);\n"
          << "}\n"
          << "__attribute__((noinline)) uint64_t m5_clean_ct(uint64_t s) {\n"
          << "  uint64_t mask = 0ULL - (s & 1ULL);\n"
          << "  uint64_t a = (s ^ 0xA5A5A5A5A5A5A5A5ULL) * 0x9E3779B97F4A7C15ULL;\n"
          << "  uint64_t b = (s >> 13) ^ (s << 7);\n"
          << "  return (a & mask) | (b & ~mask);\n"
          << "}\n";
    }

    Aegis::Ct::CtOptions static_opts{};
    static_opts.run_dudect = false;

    // M-CT-1: Secret branch caught
    const auto r1 = Aegis::Ct::BinaryCtVerifier::verify_source(src, "m1_branch", static_opts);
    must(!r1.ok && r1.verdict == -642002 && r1.branch_insns > 0, "M-CT-1 failed: " + r1.detail);

    // M-CT-2: Variable-latency division caught
    const auto r2 = Aegis::Ct::BinaryCtVerifier::verify_source(src, "m2_vardiv", static_opts);
    must(!r2.ok && r2.verdict == -642003 && r2.var_div_insns > 0, "M-CT-2 failed: " + r2.detail);

    // M-CT-3: Indirect jump/call caught
    const auto r3 = Aegis::Ct::BinaryCtVerifier::verify_source(src, "m3_indirect", static_opts);
    must(!r3.ok && r3.verdict == -642004 && r3.indirect_jmp_insns > 0, "M-CT-3 failed: " + r3.detail);

    // M-CT-4: Secret-indexed S-box load caught in strict mode, allowed with --allow-indexed-loads
    const auto r4 = Aegis::Ct::BinaryCtVerifier::verify_source(src, "m4_sbox", static_opts);
    must(!r4.ok && r4.verdict == -642005 && r4.indexed_load_insns > 0, "M-CT-4 failed: " + r4.detail);
    Aegis::Ct::CtOptions relaxed_opts = static_opts;
    relaxed_opts.strict_sbox = false;
    const auto r4_rel = Aegis::Ct::BinaryCtVerifier::verify_source(src, "m4_sbox", relaxed_opts);
    must(r4_rel.ok && r4_rel.verdict == 1, "M-CT-4 relaxed mode should pass when strict_sbox=false: " + r4_rel.detail);

    // M-CT-5: Genuine constant-time bitwise mask passes BOTH disassembly AND live dudect timing check
    Aegis::Ct::CtOptions live_opts{};
    live_opts.run_dudect = true;
    live_opts.dudect_samples = 4000;
    live_opts.dudect_threshold = 6.0; // Generous CI noise margin on shared runners; verifies harness runs cleanly
    const auto r5 = Aegis::Ct::BinaryCtVerifier::verify_source(src, "m5_clean_ct", live_opts);
    must(r5.ok && r5.verdict == 1 && r5.disasm_ok && r5.dudect_ran && r5.branch_insns == 0 && r5.var_div_insns == 0 && r5.indexed_load_insns == 0,
         "M-CT-5 clean CT failed: " + r5.detail);

    // M-CT-6: Missing symbol fails closed (-642001) + SARIF 2.1.0 schema check
    const auto r6 = Aegis::Ct::BinaryCtVerifier::verify_source(src, "nonexistent_symbol_xyz", static_opts);
    must(!r6.ok && r6.verdict == -642001, "M-CT-6 missing symbol must fail closed with -642001");
    const std::string sarif = Aegis::Ct::BinaryCtVerifier::to_sarif(r1);
    must(sarif.find("\"version\":\"2.1.0\"") != std::string::npos && sarif.find("\"ruleId\":\"CT-BRANCH\"") != std::string::npos,
         "SARIF 2.1.0 output missing expected version or CT-BRANCH ruleId");

    // Live CLI crucible check
    const auto cli_res = Aegis::Ct::run_execvp_capture({"./bin/a3-ct", "crucible", "--no-dudect", "--json"}, 25);
    must(cli_res.exit_code == 0 && cli_res.stdout_text.find("\"ok\":true") != std::string::npos,
         "CLI crucible failed (exit=" + std::to_string(cli_res.exit_code) + "): " + cli_res.stdout_text + cli_res.stderr_text);

    fs::remove_all(wdir, ec);
}

} // namespace

int main() {
    verify5000DifferentialVectors();
    verifyArm64DisasmParser();
    verifyLive6Mutants();
    std::cout << "[ARCH-30 A3-CT PASS] 5,000 differential vectors + ARM64 parser + 6/6 live -O3 mutants (M-CT-1..6) + CLI crucible verified.\n";
    return 0;
}
