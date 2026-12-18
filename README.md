# phare

Zero-dependency, `no_std`/`no_alloc`-capable, `#![forbid(unsafe_code)]`, link-time `no-panic`-proven DNS protocol stack in Rust.

## Crates

| Crate | Description |
|---|---|
| [`dns-proto`](dns-proto/) | Zero-dependency, bare `no_std` + `no_alloc` DNS wire parser and encoder covering RFC 1035, 1982, 3403, 3596, 3597, 4034, 4255, 4343, 5155, 6672, 6698, 6762, 6763, 6891, 7828, 7830, 7871, 7873, 8659, 8914, 8945, 9460, and 9461. |

## Verification

- `#![forbid(unsafe_code)]` verified across all library crates by `xtask unsafe-check`.
- Independent feature tiers (`--no-default-features`, `alloc`, `no-atomic`, `std`, and optional `cower`) verified via `cargo hack --feature-powerset` and embedded cross-compilation (`thumbv6m-none-eabi`, `thumbv7em-none-eabihf`, `wasm32-unknown-unknown`).
- Link-time panic-freedom proved under release fat-LTO via `no-panic` (`tests/no_panic.rs` and `tests/no_panic_cower.rs`) plus a must-fail `shim_lie` guard and `xtask shim-check`.
- Miri (Stacked Borrows and Tree Borrows), `cargo-fuzz` smoke testing, `xtask doc-check`, `xtask quote-check`, and deterministic `perf/` (`peak_alloc`, `wall_clock`, Callgrind `icount`) benchmarks.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or <https://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or <https://opensource.org/licenses/MIT>)

at your option.
