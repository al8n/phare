//! Lossless 16-bit DNS class (`DnsClass`) and Multicast DNS bit-15 helpers
//! (`MdnsClass`, RFC 1035 §3.2.4, RFC 2136, RFC 6762 §5.4 & §10.2).

use crate::constants::MDNS_HIGH_BIT;
use core::fmt;

/// Lossless 16-bit DNS resource class (`CLASS` / `QCLASS`).
///
/// [`DnsClass::from_u16`] never strips bit 15 so raw 16-bit values (such as
/// EDNS0 `OPT` UDP payload sizes or mDNS high-bit flags) round-trip verbatim.
/// For Multicast DNS QU / Cache-Flush bit-15 handling, use
/// [`DnsClass::split_mdns_bit`], [`DnsClass::with_mdns_bit`], or [`MdnsClass`].
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash, Ord, PartialOrd)]
#[non_exhaustive]
pub enum DnsClass {
  /// Internet (`1`, RFC 1035 §3.2.4).
  In,
  /// Chaos (`3`, RFC 1035 §3.2.4).
  Ch,
  /// Hesiod (`4`, RFC 1035 §3.2.4).
  Hs,
  /// None (`254`, RFC 2136 §2.4).
  None,
  /// Any class (`255`, RFC 1035 §3.2.5).
  Any,
  /// Any other raw 16-bit class value, preserved losslessly.
  Unknown(u16),
}

impl DnsClass {
  /// Decodes a raw 16-bit wire class value without masking bit 15.
  #[inline]
  pub const fn from_u16(raw: u16) -> Self {
    match raw {
      1 => Self::In,
      3 => Self::Ch,
      4 => Self::Hs,
      254 => Self::None,
      255 => Self::Any,
      other => Self::Unknown(other),
    }
  }

  /// Returns the raw 16-bit wire representation.
  #[inline]
  pub const fn to_u16(self) -> u16 {
    match self {
      Self::In => 1,
      Self::Ch => 3,
      Self::Hs => 4,
      Self::None => 254,
      Self::Any => 255,
      Self::Unknown(v) => v,
    }
  }

  /// Splits a raw 16-bit wire class into `(class_without_bit15, bit15_set)`
  /// for Multicast DNS (RFC 6762 §5.4 QU / §10.2 Cache-Flush).
  #[inline]
  pub const fn split_mdns_bit(raw: u16) -> (Self, bool) {
    (
      Self::from_u16(raw & !MDNS_HIGH_BIT),
      (raw & MDNS_HIGH_BIT) != 0,
    )
  }

  /// Encodes this class with bit 15 set (`high_bit == true`) or cleared
  /// (`false`).
  #[inline]
  pub const fn with_mdns_bit(self, high_bit: bool) -> u16 {
    let base = self.to_u16() & !MDNS_HIGH_BIT;
    if high_bit { base | MDNS_HIGH_BIT } else { base }
  }

  /// Returns the canonical uppercase DNS mnemonic for known classes, or
  /// `"UNKNOWN"`.
  pub const fn as_str(&self) -> &'static str {
    match self {
      Self::In => "IN",
      Self::Ch => "CH",
      Self::Hs => "HS",
      Self::None => "NONE",
      Self::Any => "ANY",
      Self::Unknown(_) => "UNKNOWN",
    }
  }
}

impl fmt::Display for DnsClass {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Unknown(v) => write!(f, "CLASS{v}"),
      _ => f.write_str(self.as_str()),
    }
  }
}

/// Multicast DNS class paired with wire bit 15 (RFC 6762 §5.4 QU in questions,
/// §10.2 Cache-Flush in resource records).
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct MdnsClass {
  class: DnsClass,
  high_bit: bool,
}

impl MdnsClass {
  /// Constructs an [`MdnsClass`] from a base class and bit-15 flag.
  ///
  /// Any bit 15 already present on `class` is cleared and normalized to the
  /// canonical 15-bit [`DnsClass`] so `MdnsClass::from_raw(m.to_raw()) == m`
  /// holds for all inputs.
  #[inline]
  pub const fn new(class: DnsClass, high_bit: bool) -> Self {
    Self::from_raw(class.with_mdns_bit(high_bit))
  }

  /// Decodes a raw 16-bit wire class field by splitting bit 15.
  #[inline]
  pub const fn from_raw(raw: u16) -> Self {
    let (class, high_bit) = DnsClass::split_mdns_bit(raw);
    Self { class, high_bit }
  }

  /// Encodes back into the raw 16-bit wire class field.
  #[inline]
  pub const fn to_raw(self) -> u16 {
    self.class.with_mdns_bit(self.high_bit)
  }

  /// Returns the base 15-bit [`DnsClass`].
  #[inline]
  pub const fn class(self) -> DnsClass {
    self.class
  }

  /// Returns `true` when bit 15 is set (QU in questions, Cache-Flush in
  /// resource records).
  #[inline]
  pub const fn high_bit(self) -> bool {
    self.high_bit
  }
}

#[cfg(test)]
mod tests {
  use super::{DnsClass, MdnsClass};
  use crate::debug_probe::Rendered;

  #[test]
  fn lossless_dns_class_and_mdns_bit_roundtrip() {
    assert_eq!(DnsClass::from_u16(1), DnsClass::In);
    assert_eq!(DnsClass::from_u16(3), DnsClass::Ch);
    assert_eq!(DnsClass::from_u16(4), DnsClass::Hs);
    assert_eq!(DnsClass::from_u16(254), DnsClass::None);
    assert_eq!(DnsClass::from_u16(255), DnsClass::Any);

    // Bit 15 is preserved losslessly by DnsClass::from_u16.
    assert_eq!(DnsClass::from_u16(0x8001), DnsClass::Unknown(0x8001));
    assert_eq!(DnsClass::from_u16(0x8001).to_u16(), 0x8001);
    assert_eq!(DnsClass::from_u16(1232).to_u16(), 1232);

    // MdnsClass splits and reassembles bit 15 cleanly.
    let flush_in = MdnsClass::from_raw(0x8001);
    assert_eq!(flush_in.class(), DnsClass::In);
    assert!(flush_in.high_bit());
    assert_eq!(flush_in.to_raw(), 0x8001);

    let normal_in = MdnsClass::new(DnsClass::In, false);
    assert_eq!(normal_in.to_raw(), 0x0001);
    assert_eq!(DnsClass::In.with_mdns_bit(true), 0x8001);
    assert_eq!(DnsClass::In.with_mdns_bit(false), 0x0001);
    assert_eq!(DnsClass::split_mdns_bit(0x80FF), (DnsClass::Any, true));

    // MdnsClass::new normalizes high-bit and raw-known DnsClass inputs so wire
    // round trips preserve equality and hashing.
    let norm_clear = MdnsClass::new(DnsClass::from_u16(0x8001), false);
    assert_eq!(norm_clear.class(), DnsClass::In);
    assert!(!norm_clear.high_bit());
    assert_eq!(norm_clear.to_raw(), 0x0001);
    assert_eq!(norm_clear, MdnsClass::from_raw(norm_clear.to_raw()));
    assert_eq!(norm_clear, normal_in);

    let norm_set = MdnsClass::new(DnsClass::from_u16(0x8001), true);
    assert_eq!(norm_set.class(), DnsClass::In);
    assert!(norm_set.high_bit());
    assert_eq!(norm_set.to_raw(), 0x8001);
    assert_eq!(norm_set, MdnsClass::from_raw(norm_set.to_raw()));
    assert_eq!(norm_set, flush_in);

    let norm_unknown = MdnsClass::new(DnsClass::from_u16(0x802A), false);
    assert_eq!(norm_unknown.class(), DnsClass::Unknown(0x002A));
    assert!(!norm_unknown.high_bit());
    assert_eq!(norm_unknown, MdnsClass::from_raw(norm_unknown.to_raw()));

    assert_eq!(
      MdnsClass::new(DnsClass::Unknown(1), true),
      MdnsClass::from_raw(0x8001)
    );

    assert_eq!(
      Rendered::new(format_args!("{}", DnsClass::In)).as_str(),
      "IN"
    );
    assert_eq!(
      Rendered::new(format_args!("{}", DnsClass::Unknown(42))).as_str(),
      "CLASS42"
    );
  }
}
