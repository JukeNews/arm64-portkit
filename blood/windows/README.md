# Native Windows x64 qualification

The [0.0.24 baseline](https://github.com/JukeNews/arm64-portkit/actions/runs/52789088497) remains intact. The experimental 0.0.28 branch must qualify independently, with a native x64 Python process on a native x64 Windows host, Clang, lld-link and the x64 SDK. arm64-portkit is a project name, not evidence for Windows ARM64.

The verifier authenticates the official archive, inner PE files and notices; stages the compiler and restores proof timestamps in a disposable directory outside the component source; runs the frozen VM fixtures; compiles and executes a native EXE; and loads the generated DLL from five distinct registered threads, checking every result and trap. Only the JSON receipt is uploaded by this workflow. `--inspect-only` cannot qualify native execution. No installer, global settings change, bundled compiler or binary distribution.

[0.0.28 release and upstream caveats](https://github.com/anomalyco/blood/releases/tag/v0.0.28). This project does not use its TLS or cryptography components.
