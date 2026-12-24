# Patent Boundary & Open-Core Audit (`a3-ct`)

**Repository:** `aventine-labs/a3-ct`  
**License:** `Apache-2.0`  
**Audit Status:** `CLEAN (OPEN-SOURCE SAFE)`  
**Proprietary Patent Overlap:** `NONE`

## Scope Verification

`a3-ct` implements strictly well-known, non-proprietary compiled-binary constant-time verification techniques:
1. Static disassembly inspection of x86-64 and ARM64 machine instructions (`objdump`) for conditional jumps, variable-latency division instructions, indirect jumps/calls, and register-indexed memory loads.
2. Publicly published Welch's t-test empirical timing leakage detection (`dudect`, Reparaz et al., DATE 2017).
3. Standard SARIF 2.1.0, JSON, and plain-text reporting.

## Excluded Proprietary Subsystems

This repository contains **zero** code, schemas, proofs, or references to any Aventine Labs proprietary or patent-pending subsystem, including enclave hardware seals, lattice cryptography, multi-party secret sharing, zero-network release signing authorities, or commercial compliance vaults.
