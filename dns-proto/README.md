# dns-proto

Zero-dependency, `no_std`/`no_alloc`-capable, `#![forbid(unsafe_code)]`, panic-free DNS wire parser and encoder.

## Feature Tiers

- `--no-default-features`: bare `no_std` + `no_alloc`, zero runtime dependencies.
- `alloc`: enables heap-backed helpers without `std`.
- `no-atomic`: enables heap-backed helpers for targets without native atomic CAS (such as `thumbv6m-none-eabi`).
- `std` *(default)*: enables `std` support; independent of `alloc`.

## Safety and Verification

- `#![forbid(unsafe_code)]` across the entire crate.
- Static panic-freedom enforced via crate-root Clippy restriction lints.
- Link-time panic-freedom verified on release fat-LTO builds via `no-panic`.
