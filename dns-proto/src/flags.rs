//! Packed 16-bit DNS header flags bitfield (RFC 1035 §4.1.1, RFC 4035 §3.2).

use crate::{Opcode, ResponseCode};

const QR_BIT: u16 = 1 << 15;
const OPCODE_SHIFT: u32 = 11;
const OPCODE_MASK: u16 = 0x0F << OPCODE_SHIFT;
const AA_BIT: u16 = 1 << 10;
const TC_BIT: u16 = 1 << 9;
const RD_BIT: u16 = 1 << 8;
const RA_BIT: u16 = 1 << 7;
const Z_BIT: u16 = 1 << 6;
const AD_BIT: u16 = 1 << 5;
const CD_BIT: u16 = 1 << 4;
const RCODE_MASK: u16 = 0x000F;

/// Packed 16-bit DNS header flags field.
///
/// Bit layout (MSB = bit 15, LSB = bit 0):
///
/// ```text
///  15  14  13  12  11  10   9   8   7   6   5   4   3   2   1   0
/// +---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+
/// |QR |    Opcode     |AA |TC |RD |RA | Z |AD |CD |     RCODE     |
/// +---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+
/// ```
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash, Default)]
pub struct Flags {
  bits: u16,
}

impl Flags {
  /// Returns zeroed flags (standard query, `NOERROR`, all bits clear).
  #[inline]
  pub const fn new() -> Self {
    Self { bits: 0 }
  }

  /// Constructs [`Flags`] from its raw big-endian wire bit pattern.
  #[inline]
  pub const fn from_u16(bits: u16) -> Self {
    Self { bits }
  }

  /// Returns the raw 16-bit wire representation.
  #[inline]
  pub const fn to_u16(self) -> u16 {
    self.bits
  }

  /// Returns `true` when the `QR` bit is set (message is a response).
  #[inline]
  pub const fn is_response(&self) -> bool {
    (self.bits & QR_BIT) != 0
  }

  /// Returns the 4-bit [`Opcode`].
  #[inline]
  pub const fn opcode(&self) -> Opcode {
    Opcode::from_u8(((self.bits & OPCODE_MASK) >> OPCODE_SHIFT) as u8)
  }

  /// Returns `true` when the `AA` (Authoritative Answer) bit is set.
  #[inline]
  pub const fn is_authoritative(&self) -> bool {
    (self.bits & AA_BIT) != 0
  }

  /// Returns `true` when the `TC` (TrunCation) bit is set.
  #[inline]
  pub const fn is_truncated(&self) -> bool {
    (self.bits & TC_BIT) != 0
  }

  /// Returns `true` when the `RD` (Recursion Desired) bit is set.
  #[inline]
  pub const fn is_recursion_desired(&self) -> bool {
    (self.bits & RD_BIT) != 0
  }

  /// Returns `true` when the `RA` (Recursion Available) bit is set.
  #[inline]
  pub const fn is_recursion_available(&self) -> bool {
    (self.bits & RA_BIT) != 0
  }

  /// Returns `true` when the reserved `Z` bit (bit 6) is set.
  #[inline]
  pub const fn is_z(&self) -> bool {
    (self.bits & Z_BIT) != 0
  }

  /// Returns `true` when the `AD` (Authentic Data) bit is set.
  #[inline]
  pub const fn is_authentic_data(&self) -> bool {
    (self.bits & AD_BIT) != 0
  }

  /// Returns `true` when the `CD` (Checking Disabled) bit is set.
  #[inline]
  pub const fn is_checking_disabled(&self) -> bool {
    (self.bits & CD_BIT) != 0
  }

  /// Returns the 4-bit header [`ResponseCode`] (`0..=15`).
  ///
  /// For the full 12-bit extended RCODE, combine this with the EDNS0 `OPT`
  /// record's upper 8 bits via [`ResponseCode::from_parts`].
  #[inline]
  pub const fn response_code(&self) -> ResponseCode {
    ResponseCode::from_u8((self.bits & RCODE_MASK) as u8)
  }

  /// Sets or clears the `QR` bit in place.
  #[inline]
  pub const fn set_response(&mut self, value: bool) -> &mut Self {
    self.set_bit(QR_BIT, value);
    self
  }

  /// Sets the 4-bit `OPCODE` field in place.
  #[inline]
  pub const fn set_opcode(&mut self, opcode: Opcode) -> &mut Self {
    self.bits =
      (self.bits & !OPCODE_MASK) | (((opcode.to_u8() as u16) << OPCODE_SHIFT) & OPCODE_MASK);
    self
  }

  /// Sets or clears the `AA` bit in place.
  #[inline]
  pub const fn set_authoritative(&mut self, value: bool) -> &mut Self {
    self.set_bit(AA_BIT, value);
    self
  }

  /// Sets or clears the `TC` bit in place.
  #[inline]
  pub const fn set_truncated(&mut self, value: bool) -> &mut Self {
    self.set_bit(TC_BIT, value);
    self
  }

  /// Sets or clears the `RD` bit in place.
  #[inline]
  pub const fn set_recursion_desired(&mut self, value: bool) -> &mut Self {
    self.set_bit(RD_BIT, value);
    self
  }

  /// Sets or clears the `RA` bit in place.
  #[inline]
  pub const fn set_recursion_available(&mut self, value: bool) -> &mut Self {
    self.set_bit(RA_BIT, value);
    self
  }

  /// Sets or clears the reserved `Z` bit in place.
  #[inline]
  pub const fn set_z(&mut self, value: bool) -> &mut Self {
    self.set_bit(Z_BIT, value);
    self
  }

  /// Sets or clears the `AD` bit in place.
  #[inline]
  pub const fn set_authentic_data(&mut self, value: bool) -> &mut Self {
    self.set_bit(AD_BIT, value);
    self
  }

  /// Sets or clears the `CD` bit in place.
  #[inline]
  pub const fn set_checking_disabled(&mut self, value: bool) -> &mut Self {
    self.set_bit(CD_BIT, value);
    self
  }

  /// Writes the low 4 bits of `rcode` into the header `RCODE` field in place.
  #[inline]
  pub const fn set_response_code(&mut self, rcode: ResponseCode) -> &mut Self {
    self.bits = (self.bits & !RCODE_MASK) | (rcode.header_low4() as u16);
    self
  }

  /// Consuming builder setting or clearing the `QR` bit.
  #[must_use]
  #[inline]
  pub const fn with_response(mut self, value: bool) -> Self {
    self.set_response(value);
    self
  }

  /// Consuming builder setting the 4-bit `OPCODE`.
  #[must_use]
  #[inline]
  pub const fn with_opcode(mut self, opcode: Opcode) -> Self {
    self.set_opcode(opcode);
    self
  }

  /// Consuming builder setting or clearing the `AA` bit.
  #[must_use]
  #[inline]
  pub const fn with_authoritative(mut self, value: bool) -> Self {
    self.set_authoritative(value);
    self
  }

  /// Consuming builder setting or clearing the `TC` bit.
  #[must_use]
  #[inline]
  pub const fn with_truncated(mut self, value: bool) -> Self {
    self.set_truncated(value);
    self
  }

  /// Consuming builder setting or clearing the `RD` bit.
  #[must_use]
  #[inline]
  pub const fn with_recursion_desired(mut self, value: bool) -> Self {
    self.set_recursion_desired(value);
    self
  }

  /// Consuming builder setting or clearing the `RA` bit.
  #[must_use]
  #[inline]
  pub const fn with_recursion_available(mut self, value: bool) -> Self {
    self.set_recursion_available(value);
    self
  }

  /// Consuming builder setting or clearing the reserved `Z` bit.
  #[must_use]
  #[inline]
  pub const fn with_z(mut self, value: bool) -> Self {
    self.set_z(value);
    self
  }

  /// Consuming builder setting or clearing the `AD` bit.
  #[must_use]
  #[inline]
  pub const fn with_authentic_data(mut self, value: bool) -> Self {
    self.set_authentic_data(value);
    self
  }

  /// Consuming builder setting or clearing the `CD` bit.
  #[must_use]
  #[inline]
  pub const fn with_checking_disabled(mut self, value: bool) -> Self {
    self.set_checking_disabled(value);
    self
  }

  /// Consuming builder setting the low 4 bits of `rcode`.
  #[must_use]
  #[inline]
  pub const fn with_response_code(mut self, rcode: ResponseCode) -> Self {
    self.set_response_code(rcode);
    self
  }

  #[inline]
  const fn set_bit(&mut self, mask: u16, value: bool) {
    if value {
      self.bits |= mask;
    } else {
      self.bits &= !mask;
    }
  }
}

#[cfg(test)]
mod tests {
  use super::Flags;
  use crate::{Opcode, ResponseCode};

  #[test]
  fn individual_bit_positions_match_rfc_1035_and_dnssec() {
    assert_eq!(Flags::new().with_response(true).to_u16(), 0x8000);
    assert_eq!(Flags::new().with_opcode(Opcode::Update).to_u16(), 5 << 11);
    assert_eq!(Flags::new().with_authoritative(true).to_u16(), 0x0400);
    assert_eq!(Flags::new().with_truncated(true).to_u16(), 0x0200);
    assert_eq!(Flags::new().with_recursion_desired(true).to_u16(), 0x0100);
    assert_eq!(Flags::new().with_recursion_available(true).to_u16(), 0x0080);
    assert_eq!(Flags::new().with_z(true).to_u16(), 0x0040);
    assert_eq!(Flags::new().with_authentic_data(true).to_u16(), 0x0020);
    assert_eq!(Flags::new().with_checking_disabled(true).to_u16(), 0x0010);
    assert_eq!(
      Flags::new()
        .with_response_code(ResponseCode::NxDomain)
        .to_u16(),
      0x0003
    );
  }

  #[test]
  fn setting_and_clearing_every_field_preserves_neighbors() {
    let mut flags = Flags::from_u16(0xFFFF);
    flags
      .set_response(false)
      .set_opcode(Opcode::Query)
      .set_authoritative(false)
      .set_truncated(false)
      .set_recursion_desired(false)
      .set_recursion_available(false)
      .set_z(false)
      .set_authentic_data(false)
      .set_checking_disabled(false)
      .set_response_code(ResponseCode::NoError);
    assert_eq!(flags.to_u16(), 0);

    let combined = Flags::new()
      .with_response(true)
      .with_opcode(Opcode::Notify)
      .with_authoritative(true)
      .with_truncated(false)
      .with_recursion_desired(true)
      .with_recursion_available(true)
      .with_z(false)
      .with_authentic_data(true)
      .with_checking_disabled(false)
      .with_response_code(ResponseCode::BadCookie);
    assert!(combined.is_response());
    assert_eq!(combined.opcode(), Opcode::Notify);
    assert!(combined.is_authoritative());
    assert!(!combined.is_truncated());
    assert!(combined.is_recursion_desired());
    assert!(combined.is_recursion_available());
    assert!(!combined.is_z());
    assert!(combined.is_authentic_data());
    assert!(!combined.is_checking_disabled());
    // Low 4 bits of BadCookie (23) == 7 (YxRrset).
    assert_eq!(combined.response_code(), ResponseCode::YxRrset);
  }
}
