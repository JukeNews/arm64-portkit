# arm64-portkit Blood register ABI component 0.1.0 — source-only candidate

Original scalar oracle baseline: JukeNews/arm64-portkit @05d483e1ac173a8d1af693d3166bd0d783f5c442.

Experimental overlay refreshed against JukeNews/arm64-portkit @d83e11bc1dec1e5f3f33b4d7eec5fba18f7ef25c. The original scalar semantics are retained for unsigned widths and bool. The 0.0.28 source baseline @a76f497f1016a49bcf3b60b63d4b799ded360f9c already modifies `modules/02_arm64_recomp_rt/include/abi_mask.hpp`: the full-width `if constexpr` branch has an explicit `else` so its discarded narrowing expression does not instantiate a shift by 64. Thus the header is not byte-identical to the original reference. The 0.0.30 host-validation branches add only host-specific proof files relative to that 0.0.28 baseline, with no further changes to the register implementation or fixture sources.
Actual repository license: LicenseRef-MITNC-1.0; exact notice included. This is not the unmodified MIT license. No game assets, donor code, signing material, credentials, third-party compiler or linked binary are included.

## Narrow scope
Blood-native bit-width narrowing interoperable with the existing C++17 header. Original constexpr template remains available; this is an additive language binding, not a replacement for the ARM64 runtime, atomics, GPU, shader or Android layers.

## Compiler candidate
The historical `experiment/blood-0.0.28-source` branch's `blood/toolchain.lock.json` and original source/Windows CI remain pinned to the official 0.0.28 compiler. Keep these historical reproducibility inputs separate from the 0.0.30 host-specific profiles under `blood/arm030/`, `blood/macos030/` and `blood/windows030/` on their respective experimental branches. The 0.0.30 proofs use explicit, authenticated local compilers and standard stores; no bulk repin, application dependency change, or release follows from these checks.

## Reproduce historical component checks
From this directory, with the appropriate authenticated compiler and matching standard store for the selected experiment:

    blood check
    blood --frozen check
    blood --frozen test --engine vm

Optional native build on a Clang 16+ host:

    blood --frozen build --emit cdylib -o component.so --emit-header component.h

Use the generated platform header as API authority.

uint64_t portkit_register_{bool,u8,u16,u32,u64}_v1(uint64_t value). bool returns numeric 0/1. Only unsigned widths and bool are specified. Signed C++17 narrowing is deliberately outside this binding.

Require each calling thread to register via blood_thread_enter() (return 0 is success) and leave via blood_thread_leave(). Use fixed-width integer argument and return types. Reject non-integer, negative and >uint64 inputs in dynamic-language host adapters before crossing the ABI boundary. Inspect blood_last_trap_code() after every invocation; refused calls can return a zero sentinel even when 0 is a valid ordinary result. Do not silently fall back after a native trap.

## Evidence
The [0.0.24 Windows baseline](https://github.com/JukeNews/arm64-portkit/actions/runs/52789088497) passed 10 VM suites and 730 register vectors (3,650 calls) on the main thread plus four registered workers. That is not proof for later compilers. [Historical 0.0.28 branch checks](https://github.com/JukeNews/arm64-portkit/actions?query=branch%3Aexperiment%2Fblood-0.0.28-source) report 0.0.28 by commit, while its historical Linux workflow produces a source-only ZIP and its Windows workflow produces a JSON receipt.

Official Blood 0.0.30 validation is separately recorded on exact successful commits (each runs 10 suites with VM/dev, native/dev and native/release; no skipped/refused tests):

| Actual native host | Exact tested commit | Compiler build / store vintage | Native register calls | C++17 consumer | Successful CI |
| --- | --- | --- | ---: | ---: | --- |
| Linux ARM64 | `e679a7815f0d6a8bdde395b013c571408aa3b3d0` | `a0f93d20` / `0a10e4f8` | 730 | 21,450 | [53089983590](https://github.com/JukeNews/arm64-portkit/actions/runs/53089983590) |
| macOS ARM64 (not translated) | `a70caee847da4e29f7d0c71c65ee1a46e9c99d07` | `76630ce8` / `0a10e4f8` | 730 | 21,450 | [53095928238](https://github.com/JukeNews/arm64-portkit/actions/runs/53095928238) |
| Windows x64 | `64fcf664d6c25b10796c8e8dcc4b1ec130c7aacf` | `29ac5249` / `0a10e4f8` | 3,650 (730 on each of five registered threads) | 21,450 | [53091809555](https://github.com/JukeNews/arm64-portkit/actions/runs/53091809555) |

These observed runs use the same pinned component and corrected C++ reference from the historical 0.0.28 baseline. Their receipts report generated-file hashes and actual native execution; they are component checks, not a shared binary or a release. They do not qualify Android, native Windows ARM64, application integration, performance, clean installation or an end-user product. Use the exact branch and matching host profile for reproduction, never the old 0.0.28 lock as a 0.0.30 receipt.

## Optional compiled C++ consumer
Run either native CI driver from the full experimental checkout with `--native --cpp-consumer`. It builds a small C++17 host against the generated public C header and the existing portkit constexpr reference, then checks 21,450 return values and trap codes. Shared library loading is limited to the explicitly supplied, locally built component. This is an opt-in interoperability test, not a replacement for header-only use or a performance claim. The standalone source ZIP and the normal application need no C++/Blood migration.
