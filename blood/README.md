# arm64-portkit Blood register ABI component 0.1.0 — source-only candidate

Original scalar oracle baseline: JukeNews/arm64-portkit @05d483e1ac173a8d1af693d3166bd0d783f5c442.

Add-only experimental overlay refreshed against JukeNews/arm64-portkit @d83e11bc1dec1e5f3f33b4d7eec5fba18f7ef25c. The original implementation used as scalar reference remains byte-identical.
Actual repository license: LicenseRef-MITNC-1.0; exact notice included. This is not the unmodified MIT license. No game assets, donor code, signing material, credentials, third-party compiler or linked binary are included.

## Narrow scope
Blood-native bit-width narrowing interoperable with the existing C++17 header. Original constexpr template remains available; this is an additive language binding, not a replacement for the ARM64 runtime, atomics, GPU, shader or Android layers.

## Compiler candidate
This isolated branch qualifies official Blood 0.0.28 against the unchanged component and reference fixtures. It does not change the repository's normal application, compiler dependencies, or releases. Linux x86-64 and native Windows x64 must each pass on the exact tested commit; neither can certify Android or native Windows ARM64. The version lock and CI contain the official archives and compiler identities.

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
The [0.0.24 Windows baseline](https://github.com/JukeNews/arm64-portkit/actions/runs/52789088497) passed 10 VM suites and 730 register vectors (3,650 calls) on the main thread plus four registered workers. That is not proof for 0.0.28. [Latest branch checks](https://github.com/JukeNews/arm64-portkit/actions?query=branch%3Aexperiment%2Fblood-0.0.28-source) report 0.0.28 by commit. Linux produces a source-only ZIP; Windows produces a JSON receipt, never the compiler or a linked binary. A passing port-component test is not application integration, performance, clean-install, or release qualification.

## Optional compiled C++ consumer
Run either native CI driver from the full experimental checkout with `--native --cpp-consumer`. It builds a small C++17 host against the generated public C header and the existing portkit constexpr reference, then checks 21,450 return values and trap codes. Shared library loading is limited to the explicitly supplied, locally built component. This is an opt-in interoperability test, not a replacement for header-only use or a performance claim. The standalone source ZIP and the normal application need no C++/Blood migration.
