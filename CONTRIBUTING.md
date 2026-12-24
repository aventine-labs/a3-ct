# Contributing to `a3-ct`

We welcome bug reports, new architecture disassembly tests (x86-64, ARM64, RISC-V), and compiler-regression reproducers (GCC, Clang/LLVM, MSVC).

## Requirements

- ISO C++20 compiler (`g++` or `clang++`) and `objdump` (or `llvm-objdump`).
- Zero external runtime dependencies.
- All pull requests must pass:

```bash
make lint
make build
./bin/a3-ct crucible --no-dudect
make test
```

## False-Negative Reports

If an optimizing compiler emits a secret-dependent branch, variable-latency instruction, or indexed table load that `a3-ct` fails to flag, please include the minimal C/C++ reproducer, compiler version, flags, and `objdump -d --no-show-raw-insn` snippet in a GitHub Security Advisory or pull request test case.
