# Independent reproducible native Linux x86_64 scalar ABI proof

This hosted proof uses the unchanged corrected 0.0.28 source baseline
`a76f497f1016a49bcf3b60b63d4b799ded360f9c`, as already used by the native
0.0.30 Linux ARM64, macOS ARM64 and Windows x64 component checks. The immediate
parent is the green macOS proof `a70caee847da4e29f7d0c71c65ee1a46e9c99d07`.
Earlier local x86_64 work is separate; its exact same-source receipt is not
retained in the current hosted evidence ledger, so no prior coverage or
lack-of-testing claim is made.

The exact official 0.0.30 Linux x86_64 census and profile are from the
successful Dashboard source-only proof
`JukeNews/Dashboard@4540e76f13e27d4af7e1774124c5b8378ee62a2e`.
The identical original repository license notices remain unchanged.

The native gate uses only the pure unsigned/bool scalar reference and
synthetic values: 730 independently checked scalar calls across five exported
symbols with both trap queries, plus the unchanged C++17 consumer's 21,450
register comparisons. No application, actual game, emulator, loader,
protected input, Android, package, installer or release qualification is
asserted. No compiled product is distributed; logs retain the exact proof.
