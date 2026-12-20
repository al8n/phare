//! Link-time panic-freedom verification for `dns-proto` core wire primitives.
//!
//! Built in `--release` with `CARGO_PROFILE_RELEASE_LTO=fat` so the optimizer
//! proves every shimmed entry point across the crate boundary lowers to zero
//! panic branches. Audited by `xtask shim-check` and paired with the must-fail
//! `test-no-panic-lie` control (`shim_lie`).

#![cfg(feature = "test-no-panic")]

macro_rules! no_panic_shim {
  ($(#[$meta:meta])* fn $name:ident ($($arg:tt)*) $(-> $ret:ty)? $body:block) => {
    $(#[$meta])*
    #[cfg_attr(not(debug_assertions), no_panic::no_panic)]
    #[inline(never)]
    fn $name($($arg)*) $(-> $ret)? {
      ::core::hint::black_box($body)
    }
  };
}

use core::hint::black_box;
use dns_proto::{
  __no_panic_internals as internal, CompressionProfile, DnsClass, Flags, FrameStatus, Header,
  MdnsClass, Opcode, RdataCompression, ResourceType, ResponseCode, TcpFrame,
};

no_panic_shim! {
  /// Shim over `Header::try_parse`, `Header::response_for`, and `Header::write_into`.
  fn shim_header_roundtrip(input: &[u8], out: &mut [u8]) -> usize {
    match Header::try_parse(input) {
      Ok(hdr) => {
        let resp = Header::response_for(&hdr)
          .with_question_count(hdr.question_count())
          .with_answer_count(hdr.answer_count())
          .with_authority_count(hdr.authority_count())
          .with_additional_count(hdr.additional_count());
        match resp.write_into(out) {
          Ok(n) => n,
          Err(err) => usize::from(matches!(err, dns_proto::EncodeError::BufferTooSmall(_))),
        }
      }
      Err(_) => 0,
    }
  }
}

no_panic_shim! {
  /// Shim over `Flags` getters, mutators, and consuming builders.
  fn shim_flags_ops(raw: u16, op: u8, rc: u8, bit: bool) -> u16 {
    let mut flags = Flags::from_u16(raw)
      .with_response(bit)
      .with_opcode(Opcode::from_u8(op))
      .with_authoritative(bit)
      .with_truncated(!bit)
      .with_recursion_desired(bit)
      .with_recursion_available(!bit)
      .with_z(bit)
      .with_authentic_data(!bit)
      .with_checking_disabled(bit)
      .with_response_code(ResponseCode::from_u8(rc));
    flags.set_truncated(flags.is_response() ^ flags.is_authoritative());
    flags.to_u16()
  }
}

no_panic_shim! {
  /// Shim over `ResponseCode`, `DnsClass`, and `MdnsClass` bit-15 conversions.
  fn shim_rcode_and_class(raw_class: u16, high_bit: bool, lo4: u8, hi8: u8) -> u16 {
    let rc = ResponseCode::from_parts(lo4, hi8);
    let mdns = MdnsClass::from_raw(raw_class);
    let norm = MdnsClass::new(DnsClass::from_u16(raw_class), high_bit);
    let rebuilt = mdns.class().with_mdns_bit(high_bit ^ mdns.high_bit());
    let (cls, _) = DnsClass::split_mdns_bit(rebuilt);
    cls.to_u16() ^ norm.to_raw() ^ rc.to_u16()
  }
}

no_panic_shim! {
  /// Shim over `ResourceType::from_u16` and `RdataCompression::for_type`.
  fn shim_rtype_compression(raw_type: u16, profile: CompressionProfile) -> usize {
    let rt = ResourceType::from_u16(raw_type);
    match rt.rdata_compression(profile) {
      RdataCompression::Opaque => usize::from(rt.to_u16()),
      RdataCompression::LeadNames(layout) => layout.lead().wrapping_add(usize::from(layout.names())),
      RdataCompression::Naptr => 35,
    }
  }
}

no_panic_shim! {
  /// Shim over `TcpFrame::try_parse`, `encode_prefix`, `prefix_bytes`, and `build_into`.
  fn shim_tcp_frame(input: &[u8], out: &mut [u8]) -> usize {
    let parsed = match TcpFrame::try_parse(input) {
      FrameStatus::Incomplete(need) => need,
      FrameStatus::Complete(frame) => frame.consumed().wrapping_add(frame.payload().len()),
    };
    let prefix_ok = usize::from(TcpFrame::prefix_bytes(parsed).is_ok());
    let wrote_prefix = TcpFrame::encode_prefix(12, out).unwrap_or(0);
    let built = TcpFrame::build_into(out, |body| Header::query(0x1234).write_into(body)).unwrap_or(0);
    parsed
      .wrapping_add(prefix_ok)
      .wrapping_add(wrote_prefix)
      .wrapping_add(built)
  }
}

no_panic_shim! {
  /// Shim over safe 64-bit SWAR case folding, comparison, and boundary scanning.
  fn shim_swar_ops(a: &[u8], b: &[u8], scratch: &mut [u8]) -> usize {
    internal::swar_make_ascii_lowercase(scratch);
    let eq = usize::from(internal::swar_eq_ignore_ascii_case(a, b));
    let found = internal::swar_find_dot_or_backslash(a).unwrap_or(0);
    eq.wrapping_add(found).wrapping_add(scratch.len())
  }
}

#[test]
fn core_primitives_are_panic_free() {
  let wire = Header::query(0x1234).with_question_count(1).to_bytes();
  let mut out = [0u8; 32];
  assert_eq!(
    shim_header_roundtrip(black_box(wire.as_slice()), black_box(out.as_mut_slice())),
    12
  );
  assert_eq!(
    shim_header_roundtrip(black_box(&wire[..4]), black_box(out.as_mut_slice())),
    0
  );

  let mut tiny = [0u8; 4];
  assert_eq!(
    shim_header_roundtrip(black_box(wire.as_slice()), black_box(tiny.as_mut_slice())),
    1
  );

  assert!(
    shim_flags_ops(
      black_box(0x0100),
      black_box(0),
      black_box(3),
      black_box(true)
    ) > 0
  );
  assert!(
    shim_rcode_and_class(
      black_box(0x8001),
      black_box(true),
      black_box(7),
      black_box(1)
    ) > 0
  );

  for profile in [
    CompressionProfile::UnicastEmit,
    CompressionProfile::UnicastReceive,
    CompressionProfile::Mdns,
  ] {
    assert!(shim_rtype_compression(black_box(33), black_box(profile)) > 0);
    assert!(shim_rtype_compression(black_box(35), black_box(profile)) > 0);
    assert!(shim_rtype_compression(black_box(65), black_box(profile)) > 0);
  }

  let framed = [0x00, 0x04, 0xAA, 0xBB, 0xCC, 0xDD];
  assert!(shim_tcp_frame(black_box(framed.as_slice()), black_box(out.as_mut_slice())) > 0);
  assert!(shim_tcp_frame(black_box(&framed[..1]), black_box(tiny.as_mut_slice())) > 0);

  let mut scratch = *b"Example.COM\\001xyz";
  assert!(
    shim_swar_ops(
      black_box(b"Example.COM\\001xyz".as_slice()),
      black_box(b"example.com\\001XYZ".as_slice()),
      black_box(scratch.as_mut_slice())
    ) > 0
  );
}

// ── the lie-check: this file's own guard against going vacuous ────────────────
#[cfg(feature = "test-no-panic-lie")]
no_panic_shim! {
  /// A shim with a REACHABLE panic, fed the same way the real ones are.
  #[allow(clippy::indexing_slicing)]
  fn shim_lie(input: &[u8]) -> u8 {
    input[0]
  }
}

/// Building this test with `--features test-no-panic-lie --release` MUST FAIL
/// to link.
#[cfg(feature = "test-no-panic-lie")]
#[test]
fn the_link_proof_is_not_vacuous() {
  assert_eq!(shim_lie(black_box(b"x")), b'x');
}
