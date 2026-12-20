# dns-proto

Zero-dependency, `no_std`/`no_alloc`-capable, `#![forbid(unsafe_code)]`, panic-free DNS wire parser and encoder.

## Highlights

- **Zero runtime dependencies** on default (`std`), `alloc`, `no-atomic`, and bare `--no-default-features` tiers.
- **Zero-copy single-pass parser** (`MessageView`) with O(1) section bounds, bounded 32-hop pointer decompression, cycle/forward-pointer rejection, and arbitrary 8-bit RFC 1035 labels.
- **Bare `no_alloc` wire encoder** (`MessageBuilder`) with byte-verified 14-bit compression (`CompressionMode::Unicast`, `CompressionMode::Mdns`, `CompressionMode::None`), section ordering enforcement, and atomic `BuilderCheckpoint` rollback.
- **Broad RFC wire coverage:**
  - Core framing & names: RFC 1035, RFC 1982 (`Serial`), RFC 3596 (`AAAA`), RFC 3597 (unknown RR transparency & receive decompression), RFC 4034 §6.1 (canonical name ordering), RFC 4343 (ASCII case-insensitivity), RFC 6762 / RFC 6763 (mDNS bit-15 class helpers & RFC 6762 §18.14 compression).
  - EDNS0 (RFC 6891, 7828, 7830, 7871, 7873, 8914): `OptRef`, 12-bit extended RCODE, `NSID`, `DAU`, `DHU`, `N3U`, `ECS`, `COOKIE`, `TCP Keepalive`, `Padding`, `EDE`, and lossless unknown options.
  - Core & modern RDATA: `A`, `AAAA`, `NS`, `CNAME`, `SOA`, `PTR`, `HINFO`, `MX`, `TXT`, `SRV`, `DNAME`, multi-window `NSEC` (`TypeBitmap`), `SVCB`/`HTTPS` (RFC 9460 & RFC 9461 `dohpath` with O(1)-stack `SvcParams` validation), `CAA` (RFC 8659), `NAPTR` (RFC 3403), `TLSA` (RFC 6698), `SSHFP` (RFC 4255).
  - Pure-wire DNSSEC & TSIG (zero cryptography): `DS`, `RRSIG`, `DNSKEY` (with RFC 4034 Appendix B `key_tag`), `NSEC3`, `NSEC3PARAM`, `TSIG`.
  - Unified canonical RDATA decompression (`CanonicalRdataForm`, `RecordRef::write_canonical_rdata_into`) supporting both unicast DNS (RFC 3597 §4) and Multicast DNS (RFC 6762 §18.14).
- **Redacted `Debug`:** Every payload-bearing view withholds raw domain-name, RDATA, option, key, MAC, and cookie bytes from `Debug` output.

## Quickstart (`no_std` + `no_alloc`)

```rust
use dns_proto::{
  DnsClass, Header, MessageBuilder, MessageView, Rdata, RdataWrite, RecordSection, ResourceType,
};
use core::net::Ipv4Addr;

let mut buf = [0u8; 256];
let mut builder = MessageBuilder::<16>::try_new(&mut buf, Header::query(0x1234))?;
builder.push_question("example.com.", ResourceType::A, DnsClass::In)?;
builder.push_record(
  RecordSection::Answer,
  "example.com.",
  ResourceType::A,
  DnsClass::In,
  60,
  &RdataWrite::A(Ipv4Addr::new(192, 0, 2, 1)),
)?;
let len = builder.finish()?;

let view = MessageView::try_parse(&buf[..len])?;
let answer = view.answers().next().expect("answer present");
assert!(matches!(answer.rdata_view()?, Rdata::A(a) if a.addr() == Ipv4Addr::new(192, 0, 2, 1)));
# Ok::<(), Box<dyn core::error::Error>>(())
```

## Feature Tiers

| Feature | Allocator | Runtime Deps | Enables |
|---|---|---|---|
| `--no-default-features` | None | `0` | Complete wire parser, `NameRef`, `MessageView`, `MessageBuilder`, all typed RDATA & EDNS0 views/encoders, `CanonicalRdataForm` |
| `alloc` | `alloc` | `0` | Owned `Name`, `Vec`-backed canonical RDATA helper |
| `no-atomic` | `alloc` (no atomic CAS) | `0` | Same heap API as `alloc`, verified on `thumbv6m-none-eabi` |
| `std` *(default)* | `std` | `0` | Full `std` support; independent of `alloc` |
| `cower` | Optional (forwards weakly) | `cower` | Policy-based `cower::Cow` presentation, wire, and canonical RDATA helpers |

## Safety and Verification

- `#![forbid(unsafe_code)]` across the entire crate.
- Static panic-freedom enforced via crate-root Clippy restriction lints.
- Link-time panic-freedom verified on release fat-LTO builds via `no-panic` (with a must-fail `shim_lie` control).
- Continuous `cargo-fuzz` smoke runs and Miri checks under both Stacked Borrows and Tree Borrows.

## License

Licensed under either of
[Apache License, Version 2.0](https://www.apache.org/licenses/LICENSE-2.0) or
[MIT license](https://opensource.org/licenses/MIT) at your option.
