# Changelog

All notable changes to `a3-ct` are documented in this file.

## [0.1.0] - 2026-12-23

### Added
- Zero-dependency ISO C++20 compiled-binary constant-time verifier CLI (`a3-ct`).
- Layer 1 static disassembly analyzer supporting both x86-64 and ARM64 (`objdump` via shell-free `execvp`): flags conditional branches, variable-latency division, indirect jumps/calls, and register-indexed S-box table loads.
- Layer 2 empirical Welch's t-test (`dudect`) fixed-vs-random timing harness with fenced cycle timers (`lfence+rdtsc` / `isb+cntvct_el0`) and explicit `EMPIRICAL_STATISTICAL_CHECK_NOT_MATHEMATICAL_PROOF` labeling.
- Live 4-case CWE-208 `crucible` command verified across both GCC (`-O3`) and Clang (`-O3`).
- SARIF 2.1.0, JSON, and text output formats plus composite GitHub Action (`action.yml`) and SHA-pinned CI/Release/Scorecard workflows.
- Z3-verified fail-closed verdict kernel (`a3_ct_policy_kernel.aeg`) and 6-mutant `ASan+UBSan` oracle (`M-CT-1..6`, 5,000 differential vectors).
