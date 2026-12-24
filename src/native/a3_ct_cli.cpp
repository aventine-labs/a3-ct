// ==============================================================================
// AEGIS A3-CT CLI: STANDALONE ZERO-DEP CONSTANT-TIME BINARY CRYPTO VERIFIER
// Commands:
//   a3-ct verify-binary <file.c|.cpp> --fn <symbol> [--cc gcc|clang] [--opt -O3]
//                       [--no-dudect] [--allow-indexed-loads] [--threshold 4.5]
//                       [--samples 8000] [--format text|json|sarif] [--out <path>]
//   a3-ct verify-obj    <file.o|.so|bin> --fn <symbol> [--allow-indexed-loads]
//                       [--format text|json|sarif] [--out <path>]
//   a3-ct crucible      [--cc gcc] [--opt -O3] [--no-dudect] [--json]
//   a3-ct --version | --help
//
// License: Apache-2.0
// Strict Rule 6: Zero em-dashes and zero en-dashes.
// ==============================================================================

#include "../../include/a3_ct_engine.hpp"

#include <cstdlib>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace {

void print_usage() {
    std::cout
        << "a3-ct " << Aegis::Ct::kVersion << " - Zero-Dependency Compiled-Binary Constant-Time Crypto Verifier\n\n"
        << "Usage:\n"
        << "  a3-ct verify-binary <file.c|.cpp> --fn <symbol> [options]\n"
        << "  a3-ct verify-obj    <file.o|.so|bin> --fn <symbol> [options]\n"
        << "  a3-ct crucible      [--cc <compiler>] [--opt -O3] [--no-dudect] [--json]\n"
        << "  a3-ct --version | --help\n\n"
        << "Options:\n"
        << "  --fn <symbol>           Target C/C++ extern \"C\" symbol name to verify\n"
        << "  --cc <compiler>         Compiler binary (default: gcc for .c, g++ for .cpp)\n"
        << "  --opt <level>           Optimization flag (default: -O3)\n"
        << "  --no-dudect             Skip Layer 2 empirical Welch's t-test timing harness\n"
        << "  --allow-indexed-loads   Allow register-indexed table loads (disable strict S-box check)\n"
        << "  --threshold <float>     Dudect |t| failure threshold (default: 4.5)\n"
        << "  --samples <int>         Dudect samples per class (default: 8000)\n"
        << "  --format <fmt>          Output format: text | json | sarif (default: text)\n"
        << "  --json                  Shorthand for --format json\n"
        << "  --out <path>            Write formatted output to file in addition to stdout\n";
}

int emit_report(const Aegis::Ct::BinaryCtReport& rep, const std::string& format, const std::string& out_path) {
    std::string rendered;
    if (format == "json") {
        rendered = Aegis::Ct::BinaryCtVerifier::to_json(rep) + "\n";
    } else if (format == "sarif") {
        rendered = Aegis::Ct::BinaryCtVerifier::to_sarif(rep) + "\n";
    } else {
        rendered = Aegis::Ct::BinaryCtVerifier::to_text(rep);
    }
    if (!out_path.empty()) {
        std::ofstream ofs(out_path, std::ios::binary | std::ios::trunc);
        if (!ofs) {
            std::cerr << "ERROR: Failed to write output file: " << out_path << "\n";
            return 1;
        }
        ofs << rendered;
    }
    std::cout << rendered;
    return rep.ok ? 0 : 2;
}

int run_crucible(const Aegis::Ct::CtOptions& base_opts, bool json_out) {
    namespace fs = std::filesystem;
    const fs::path wdir =
        fs::temp_directory_path() / ("a3_ct_crucible_" + std::to_string(static_cast<long>(::getpid())));
    std::error_code ec;
    fs::create_directories(wdir, ec);

    const fs::path src = wdir / "crucible_cases.c";
    {
        std::ofstream f(src, std::ios::binary | std::ios::trunc);
        f << "#include <stdint.h>\n"
          << "static const uint8_t SBOX[256] = {\n"
          << "  0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,\n"
          << "  0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,\n"
          << "  0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,\n"
          << "  0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,\n"
          << "  0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,\n"
          << "  0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,\n"
          << "  0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,\n"
          << "  0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,\n"
          << "  0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,\n"
          << "  0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,\n"
          << "  0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,\n"
          << "  0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,\n"
          << "  0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,\n"
          << "  0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,\n"
          << "  0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,\n"
          << "  0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16\n"
          << "};\n"
          << "static volatile uint64_t g_sink = 0;\n"
          << "__attribute__((noinline)) uint64_t ct_select_u64(uint64_t secret) {\n"
          << "  uint64_t mask = 0ULL - (secret & 1ULL);\n"
          << "  uint64_t a = secret ^ 0xA5A5A5A55A5A5A5AULL;\n"
          << "  uint64_t b = (secret >> 7) ^ 0x3C3C3C3CC3C3C3C3ULL;\n"
          << "  return (a & mask) | (b & ~mask);\n"
          << "}\n"
          << "__attribute__((noinline)) uint64_t leaky_branch_compare(uint64_t secret) {\n"
          << "  if ((secret & 0xFFULL) == 0x5AULL) {\n"
          << "    g_sink = secret ^ 0x1111ULL;\n"
          << "    return secret + 7ULL;\n"
          << "  }\n"
          << "  return secret ^ 0x2222ULL;\n"
          << "}\n"
          << "__attribute__((noinline)) uint64_t leaky_var_div_mod(uint64_t secret) {\n"
          << "  uint32_t d = ((uint32_t)(secret & 0xFFFFU)) | 1U;\n"
          << "  return (uint64_t)(0xFEDCBA98U / d) ^ (uint64_t)(((uint32_t)secret) % d);\n"
          << "}\n"
          << "__attribute__((noinline)) uint64_t leaky_sbox_lookup(uint64_t secret) {\n"
          << "  uint64_t acc = SBOX[secret & 0xFFULL];\n"
          << "  acc ^= (uint64_t)SBOX[(secret >> 8) & 0xFFULL] << 8;\n"
          << "  return acc;\n"
          << "}\n";
    }

    struct CaseSpec {
        const char* fn;
        bool expect_ok;
        int64_t expect_verdict;
    };
    const CaseSpec cases[4] = {
        {"ct_select_u64", true, 1},
        {"leaky_branch_compare", false, -642002},
        {"leaky_var_div_mod", false, -642003},
        {"leaky_sbox_lookup", false, -642005}
    };

    bool all_matched = true;
    std::vector<Aegis::Ct::BinaryCtReport> reports;
    for (const auto& c : cases) {
        Aegis::Ct::CtOptions o = base_opts;
        // For leaky cases skip dudect so crucible runs deterministically in <1s
        if (!c.expect_ok) o.run_dudect = false;
        auto rep = Aegis::Ct::BinaryCtVerifier::verify_source(src, c.fn, o);
        const bool matched = (rep.ok == c.expect_ok) && (rep.verdict == c.expect_verdict);
        if (!matched) all_matched = false;
        reports.push_back(std::move(rep));
    }
    fs::remove_all(wdir, ec);

    if (json_out) {
        std::cout << "{\"tool\":\"a3-ct\",\"command\":\"crucible\",\"ok\":"
                  << (all_matched ? "true" : "false") << ",\"cases\":[";
        for (size_t i = 0; i < reports.size(); ++i) {
            if (i > 0) std::cout << ",";
            std::cout << Aegis::Ct::BinaryCtVerifier::to_json(reports[i]);
        }
        std::cout << "]}\n";
    } else {
        std::cout << "=== a3-ct Live CWE-208 Constant-Time Crucible (" << Aegis::Ct::BinaryCtVerifier::host_arch() << ") ===\n";
        for (size_t i = 0; i < reports.size(); ++i) {
            const bool matched = (reports[i].ok == cases[i].expect_ok) && (reports[i].verdict == cases[i].expect_verdict);
            std::cout << (matched ? "[OK]   " : "[MISS] ")
                      << cases[i].fn << " -> " << reports[i].verdict_name
                      << " (" << reports[i].verdict << ") | " << reports[i].detail << "\n";
        }
        std::cout << "Crucible Result: " << (all_matched ? "4/4 PASSED" : "FAILED") << "\n";
    }
    return all_matched ? 0 : 1;
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        print_usage();
        return 1;
    }

    const std::string cmd = argv[1];
    if (cmd == "--version" || cmd == "-v") {
        std::cout << "a3-ct " << Aegis::Ct::kVersion << " (" << Aegis::Ct::BinaryCtVerifier::host_arch()
                  << ", zero-dep C++20)\n";
        return 0;
    }
    if (cmd == "--help" || cmd == "-h") {
        print_usage();
        return 0;
    }

    Aegis::Ct::CtOptions opts{};
    std::string target_file;
    std::string fn_name;
    std::string format = "text";
    std::string out_path;

    int i = 2;
    if ((cmd == "verify-binary" || cmd == "verify-obj") && i < argc && argv[i][0] != '-') {
        target_file = argv[i++];
    }

    for (; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--fn" && i + 1 < argc) {
            fn_name = argv[++i];
        } else if (a == "--cc" && i + 1 < argc) {
            opts.compiler = argv[++i];
        } else if (a == "--opt" && i + 1 < argc) {
            opts.opt_level = argv[++i];
        } else if (a == "--no-dudect") {
            opts.run_dudect = false;
        } else if (a == "--allow-indexed-loads") {
            opts.strict_sbox = false;
        } else if (a == "--threshold" && i + 1 < argc) {
            opts.dudect_threshold = std::strtod(argv[++i], nullptr);
        } else if (a == "--samples" && i + 1 < argc) {
            opts.dudect_samples = std::strtoll(argv[++i], nullptr, 10);
        } else if (a == "--format" && i + 1 < argc) {
            format = argv[++i];
        } else if (a == "--json") {
            format = "json";
        } else if (a == "--out" && i + 1 < argc) {
            out_path = argv[++i];
        } else {
            std::cerr << "Unknown or incomplete argument: " << a << "\n";
            return 1;
        }
    }

    if (cmd == "crucible") {
        return run_crucible(opts, format == "json");
    }
    if (cmd == "verify-binary") {
        if (target_file.empty() || fn_name.empty()) {
            std::cerr << "ERROR: verify-binary requires <file.c|.cpp> and --fn <symbol>\n";
            return 1;
        }
        const auto rep = Aegis::Ct::BinaryCtVerifier::verify_source(target_file, fn_name, opts);
        return emit_report(rep, format, out_path);
    }
    if (cmd == "verify-obj") {
        if (target_file.empty() || fn_name.empty()) {
            std::cerr << "ERROR: verify-obj requires <file.o|.so|bin> and --fn <symbol>\n";
            return 1;
        }
        const auto rep = Aegis::Ct::BinaryCtVerifier::verify_object(target_file, fn_name, opts);
        return emit_report(rep, format, out_path);
    }

    std::cerr << "Unknown command: " << cmd << "\n";
    print_usage();
    return 1;
}
