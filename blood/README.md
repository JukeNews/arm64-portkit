# arm64-portkit Blood register ABI component 0.1.0 — source-only candidate

Original scalar oracle baseline: JukeNews/arm64-portkit @05d483e1ac173a8d1af693d3166bd0d783f5c442.

Add-only experimental overlay refreshed against JukeNews/arm64-portkit @d83e11bc1dec1e5f3f33b4d7eec5fba18f7ef25c. The original implementation used as scalar reference remains byte-identical.
Actual repository license: LicenseRef-MITNC-1.0; exact notice included. This is not the unmodified MIT license. No game assets, donor code, signing material, credentials, third-party compiler or linked binary are included.

## Narrow scope
Blood-native bit-width narrowing interoperable with the existing C++17 header. Original constexpr template remains available; this is an additive language binding, not a replacement for the ARM64 runtime, atomics, GPU, shader or Android layers.

Pinned compiler: official Blood 0.0.24 (store vintage #e480e909). Clean source-only package and native Linux ABI parity also reproduced on official 0.0.22 and 0.0.23. Native host proof used Clang 19.1.7 and Linux x86-64. Windows-target IR and genuine AMD64 COFF definitions were verified locally, but linking could not complete without the Windows SDK libraries. Actual native Windows execution, Android packaging, hosted CI, performance, and integration into current repository release builds remain unverified. No new required dependency for existing users. Obtain the compiler from the official source separately; do not redistribute it with this component.

## Reproduce
From this directory, on a supported compiler host:

    blood check
    blood --frozen check
    blood --frozen test --engine vm

Optional native build on a Clang 16+ host:

    blood --frozen build --emit cdylib -o component.so --emit-header component.h

Use the generated platform header as API authority.

uint64_t portkit_register_{bool,u8,u16,u32,u64}_v1(uint64_t value). bool returns numeric 0/1. Only unsigned widths and bool are specified. Signed C++17 narrowing is deliberately outside this binding.

Require each calling thread to register via blood_thread_enter() (return 0 is success) and leave via blood_thread_leave(). Use fixed-width integer argument and return types. Reject non-integer, negative and >uint64 inputs in dynamic-language host adapters before crossing the ABI boundary. Inspect blood_last_trap_code() after every invocation; refused calls can return a zero sentinel even when 0 is a valid ordinary result. Do not silently fall back after a native trap.

## Evidence
10/10 suites, 730 exact assertions from 146 compiled C++17 reference inputs x5 forms. 3,650 exact exported function calls on the main thread plus four concurrently registered worker threads; 30 combined bad host inputs refused. No platform/packaging claim beyond this local Linux host. Do not replace the existing language implementation before independent repository CI and an explicit release decision.

Experimental CI is read-only and runs only on pushes to `experiment/blood-0.0.24-source`. The Linux job verifies the exact official archive and compiler, runs the frozen VM and all native ABI assertions in an isolated copy, and uploads only an allowlisted source ZIP. The separate Windows x64 job requires an actual native Windows host, validates the staged compiler and checks the real executable and DLL; it uploads only a JSON receipt. No binaries are distributed by these new workflows. Hosted CI, including Windows execution, has not run yet.
