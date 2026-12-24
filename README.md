# `a3-ct`: Zero-Dependency Compiled-Binary Constant-Time Crypto Verifier

[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Standard](https://img.shields.io/badge/C%2B%2B-20-blue.svg)](Makefile)
[![Dependencies](https://img.shields.io/badge/runtime%20deps-0-brightgreen.svg)](Makefile)

**Verify the compiled machine code your compiler actually emitted, not the C source code you hoped it would keep branchless.**

Modern optimizing compilers (`gcc -O3`, `clang -O3`, LLVM) routinely transform hand-written bitwise constant-time code back into secret-dependent conditional jumps (`je`/`jne`/`cbz`), variable-latency division instructions (`div`/`idiv`/`udiv`), indirect calls, or cache-leaking S-box lookups (CWE-208).

`a3-ct` is a **zero-dependency, zero-telemetry native C++20 CLI and GitHub Action** that audits **emitted x86-64 and ARM64 machine code** and pairs static disassembly verification with an empirical fixed-vs-random Welch's t-test (`dudect`) timing harness.

---

## Why `a3-ct`?

| Layer | Mechanism | What It Catches | Epistemic Boundary |
| :--- | :--- | :--- | :--- |
| **Layer 1: Static Machine-Code Disassembly** | Shell-free `execvp` invocation of `objdump` on compiled `.o`/`.so`/ELF/Mach-O | Conditional branches (`jcc`, `loop*`, `cbz`/`cbnz`/`tbz`/`b.*`), variable-latency division (`div*`/`idiv*`/`udiv`/`sdiv`), indirect jumps/calls (`jmp*`/`call*`/`br`/`blr`), and register-indexed S-box table loads (x86-64 SIB / `gather`, ARM64 `ldr [xN, xM]`) | Deterministic structural proof over the disassembled symbol instructions |
| **Layer 2: Empirical `dudect` Welch's t-Test** | Interleaved fixed (`0`) vs random (`rng \| 1`) trials with fenced cycle counters (`lfence+rdtsc` / `isb+cntvct_el0`) and 5% trimmed statistics | Large observable wall-clock/cycle timing leaks on host silicon (`\|t\| > 4.5`) | `EMPIRICAL_STATISTICAL_CHECK_NOT_MATHEMATICAL_PROOF` (statistical evidence only; not a proof against all microarchitectural or physical channels) |
| **Z3-Verified Verdict Kernel** | `src/aegis/a3_ct_policy_kernel.aeg` compiled to `include/a3_ct_policy_kernel.hpp` | Fail-closed verdict algebra (`1` pass vs `-642001..-642006` fail) | Z3 UNSAT proved |

---

## Quick Start (60 Seconds)

### Build from Source (Zero External Dependencies)

```bash
git clone https://github.com/aventine-labs/a3-ct.git
cd a3-ct
make build
```

### Run the Live 4-Case CWE-208 Crucible

Compiles 4 real C crypto kernels at `-O3` (`ct_select_u64`, `leaky_branch_compare`, `leaky_var_div_mod`, `leaky_sbox_lookup`) and verifies each one live:

```bash
./bin/a3-ct crucible
```

### Audit Your Own C/C++ Crypto Function at `-O3`

```bash
# Audit a C/C++ source file exporting `extern "C" uint64_t my_ct_fn(uint64_t secret)`
./bin/a3-ct verify-binary crypto.c --fn my_ct_fn --opt -O3 --format text

# Emit SARIF 2.1.0 for GitHub Code Scanning
./bin/a3-ct verify-binary crypto.c --fn my_ct_fn --format sarif --out a3-ct.sarif

# Audit an already-compiled .o, .so, or ELF/Mach-O binary directly (static Layer 1)
./bin/a3-ct verify-obj build/libcrypto.o --fn ct_verify_mac --format json
```

### Install via Homebrew

```bash
brew tap aventine-labs/tap
brew install a3-ct
```

---

## GitHub Action Integration

Add `a3-ct` directly to your CI workflow to block compiler regressions that silently break constant-time guarantees:

```yaml
- name: Verify Constant-Time Binary Codegen
  uses: aventine-labs/a3-ct@v0.1.0
  with:
    file: src/crypto_primitives.c
    symbol: ct_select_u64
    opt: '-O3'
    format: sarif
    output-file: a3-ct.sarif
```

---

## Fail-Closed Verdict Codes

| Code | Verdict Name | Meaning |
| :---: | :--- | :--- |
| `1` | `CT_PASS` | Emitted instructions clean (0 branches, 0 var-div, 0 indirect jumps, 0 indexed S-box loads) and empirical `dudect \|t\| <= threshold` |
| `-642001` | `CT_ERR_DISASM_UNAVAILABLE` | Fail-closed: source failed to compile, symbol not found, or disassembler unavailable |
| `-642002` | `CT_ERR_COMPILED_BRANCH_DETECTED` | Conditional branch emitted (`je`/`jne`/`cbz`/`b.eq`/etc.) |
| `-642003` | `CT_ERR_COMPILED_VAR_DIV_DETECTED` | Variable-latency division emitted (`div`/`idiv`/`udiv`/`sdiv`) |
| `-642004` | `CT_ERR_COMPILED_INDIRECT_JUMP` | Indirect jump or call emitted (`jmp *`/`call *`/`br`/`blr`) |
| `-642005` | `CT_ERR_SECRET_INDEXED_TABLE_LOAD` | Register-indexed memory table/S-box load emitted (disable with `--allow-indexed-loads` if intentional) |
| `-642006` | `CT_ERR_DUDECT_TIMING_LEAK` | Empirical Welch's t-test `\|t\|` exceeded threshold |

---

## Verification & Adversarial Testing

```bash
# Syntax lint, zero-dep build, and 6-mutant ASan+UBSan oracle (5,000 differential vectors + ARM64 parser + live -O3 mutants)
make lint
make build
make test
```

---

## Honest Scope & Limitations

- Passing Layer 1 guarantees the disassembled symbol contains zero conditional branches, variable-latency division instructions, indirect jumps/calls, and (in strict mode) register-indexed memory loads on the target compiler and optimization flag.
- Passing Layer 2 (`dudect`) provides **empirical statistical timing evidence** for the fixed-vs-random input classes on the host CPU. It is **not** a mathematical proof against silent-store / data-memory-dependent prefetcher (DMP) channels, Spectre/transient execution, cache-bank contention, or power/EM side channels.
- `verify-binary` requires `gcc`/`g++`/`clang` and `objdump` (or `llvm-objdump`) on `PATH`. `verify-obj` requires only `objdump`.

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
