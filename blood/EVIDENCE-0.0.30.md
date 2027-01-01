# Unsigned/bool scalar ABI — four hosted native Blood 0.0.30 receipts

All runs use the exact corrected, source-only 0.0.28 scalar baseline
`a76f497f1016a49bcf3b60b63d4b799ded360f9c`, unchanged register component,
literal vectors, C++ consumer and scalar reference. Relative to the original
reference at `d83e11bc1dec1e5f3f33b4d7eec5fba18f7ef25c`, the historical
0.0.28 baseline already added an explicit `else` to the full-width
`if constexpr` branch in `modules/02_arm64_recomp_rt/include/abi_mask.hpp`,
preventing instantiation of a shift by 64. Its original unsigned and bool
semantics are retained, but the header bytes differ from the older reference.
The four 0.0.30 experiments add only host-specific proof files to that corrected
baseline; the historical 0.0.28 compiler lock remains unchanged.

## Actual hosted native evidence

| Native host | Exact tested commit | Successful CI | Compiler build / store vintage | Actual scalar ABI calls | C++17 comparisons |
| --- | --- | --- | --- | ---: | ---: |
| Linux ARM64 | `e679a7815f0d6a8bdde395b013c571408aa3b3d0` | [53089983590](https://github.com/JukeNews/arm64-portkit/actions/runs/53089983590) | `a0f93d20` / `0a10e4f8` | 730 | 21,450 |
| macOS ARM64 (not translated) | `a70caee847da4e29f7d0c71c65ee1a46e9c99d07` | [53095928238](https://github.com/JukeNews/arm64-portkit/actions/runs/53095928238) | `76630ce8` / `0a10e4f8` | 730 | 21,450 |
| Windows x64 | `64fcf664d6c25b10796c8e8dcc4b1ec130c7aacf` | [53091809555](https://github.com/JukeNews/arm64-portkit/actions/runs/53091809555) | `29ac5249` / `0a10e4f8` | 3,650 (five registered threads, 730 each) | 21,450 |
| Linux x86_64 | `82e10b7b60bafda1a466539286674657277bfeac` | [53102824442](https://github.com/JukeNews/arm64-portkit/actions/runs/53102824442) | `b47e811c` / `0a10e4f8` | 730 | 21,450 |

Each hosted run passed all ten suites in VM/dev, native/dev and
native/release (30 executions per host, no skips, refusals or failures).
The 730 distinct, typed scalar vectors comprise 146 cases each for bool,
u8, u16, u32 and u64. Linux x86_64 independently checked each expected
value against the unsigned mask oracle, all actual native results matched
the vector SHA-256 below and four receipt-negative controls passed. The
generated C header hash matched all four hosts exactly. Every host performed
the actual unchanged C++17 consumer comparisons; Windows also exercised
five distinct registered native caller threads. The Linux x86_64 runner
verified actual loaded-symbol identities and both trap queries in the
scalar caller.

- Exact typed-vector SHA-256: `c0cbef22990e1055d8b884977449a549f1d31078e234db504f304a7eac905d36`
- Generated public C-header SHA-256 (all four hosts): `b84d6beb984ca4473ea7ac370a0da93bb1b2893b700b559b4f5e532136eb62da`

## Official toolchain and native library identities

| Host | Archive SHA-256 | Standard-store SHA-256 | Actual component library SHA-256 |
| --- | --- | --- | --- |
| Linux ARM64 | `db755c912a1de54152ba1cb7bebcc0cf7266356416df4f29e650df3bae96a387` | `07907a13f59d6c757905e263680cfd702aa2190943c924c059077da155757414` | `9f4285a1a50eec994c7b9f834f960685e1c3b35e1f3acc8ac743f5c8adab551e` |
| macOS ARM64 | `302e8fa1c7cdf15822870f8c4577eb7fd1f4796f06beedba6f545f2ac55007ed` | `200a672d7c351b09bdfee10c856b131f05e7f9937d4a1aa6e0e0f8a2844b9024` | `844a1c3ec44fc622cf2880737b421c5b4011f97bd7ca53f62a484b72ea3a164a` |
| Windows x64 | `cd2afe5aeeb4a63d72cf7800b27bb349a99b069ddbae7592852778dbf9fddbec` | `d38ca5365b9f53000c72fba54d249bae3fe527cb021a64beb2f229758f86518e` | `8740ae9ee690f54585ccc29642fb9c2e6ac8b9272a7b67019911cf1258133e10` |
| Linux x86_64 | `634709a5df3dcea0b6922ad6d48c426cfe92987f1457c4a13e678ab4915cf1ab` | `15566757746fd75ac8c4f19610eb5ddc523a4fc22cdfca8f5a33debdecf73364` | `8b172a7a8f3f2ec5adaff08cff45c358f39e27984a9a8c4bd92911d8b2c2098a` |

The hosted receipts authenticate the matching official compiler/store per
host and record real native component execution. Earlier local Linux x64
work is separate: the exact same-source local receipt is not retained in
the current ledger, and this independent hosted result does not imply
the platform was previously untested. Different native library hashes
reflect platform-specific binaries, not a shared distributable.

This evidence covers pure synthetic unsigned/bool bit-width narrowing,
not signed conversion, Android, emulator/game/loader functionality,
graphics, performance, application or clean-install qualification, native
Windows ARM64, or a product release. No game or protected inputs were read,
and no toolchain or linked binary was distributed. The CI logs are the
retained evidence.
