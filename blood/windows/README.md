# Native Windows x64 qualification

The [0.0.24 baseline](https://github.com/JukeNews/arm64-portkit/actions/runs/52789088497) remains intact. The experimental 0.0.28 branch must qualify independently, with a native x64 Python process on a native x64 Windows host, Clang, lld-link and the x64 SDK. arm64-portkit is a project name, not evidence for Windows ARM64.

The verifier authenticates the official archive, inner PE files and notices; stages the compiler and restores proof timestamps in a disposable directory outside the component source; runs the frozen VM fixtures; compiles and executes a native EXE; and loads the generated DLL from five distinct registered threads, checking every result and trap. Only the JSON receipt is uploaded by this workflow. `--inspect-only` cannot qualify native execution. No installer, global settings change, bundled compiler or binary distribution.

[0.0.28 release and upstream caveats](https://github.com/anomalyco/blood/releases/tag/v0.0.28). This project does not use its TLS or cryptography components.

### Separate ARM-host compatibility experiment

The `experiment/blood-0.0.28-windows-arm-compat` branch explicitly requires the actual host machine to be ARM64 and the matching Python caller, compiler and generated PE files to be x64. Run the isolated proof from the repository root using a 64-bit **x64** Python interpreter (not native ARM64 Python) and the pinned official Windows compiler ZIP: `python -B blood/windows/ci_windows.py --archive <path-to-zip> --project blood --receipt <new-json-path> --arm-compat --cpp-consumer`. Check the reported process route, PE hashes and executed results. A result on this branch reports compatibility only; never native ARM64 or a full application release. The native Windows x64 and Linux branch is unchanged. Keep DLLs loaded for their process lifetime on Windows; hot-unload and reloading are not qualified. No global install, signing, or auto-release.

### Optional developer DLL kit

The temporary `experiment/blood-0.0.28-windows-developer-kit` branch packages only the exact x64 DLL and generated header after native component tests, together with source/ABI/dependency provenance, license and upstream notices. It exercises extracted bytes in two fresh process lifetimes with independent integer oracles and a C++17 generated-header consumer, then repeats against the exact native-built archive on an actual ARM64 host using its x64 compatibility layer. No compiler or SDK binaries, installer, default branch, production release or native ARM64 qualification. Keep the DLL loaded until process exit; no hot-unload or reload.
