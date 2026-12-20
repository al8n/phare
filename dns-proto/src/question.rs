//! Zero-copy DNS question entry (`QuestionRef`, RFC 1035 §4.1.2).

use crate::{
  class::{DnsClass, MdnsClass},
  constants::HEADER_SIZE,
  error::{BufferTooShortDetail, ParseError},
  name::NameRef,
  rtype::ResourceType,
};
use core::fmt;

/// Zero-copy view of one entry in a DNS Question section (RFC 1035 §4.1.2).
///
/// [`fmt::Debug`] is redacted through [`NameRef`] and never prints raw domain
/// name bytes.
#[derive(Copy, Clone)]
pub struct QuestionRef<'a> {
  qname: NameRef<'a>,
  qtype: ResourceType,
  raw_qclass: u16,
}

impl fmt::Debug for QuestionRef<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("QuestionRef")
      .field("qname", &self.qname)
      .field("qtype", &self.qtype)
      .field("raw_qclass", &self.raw_qclass)
      .finish()
  }
}

impl<'a> QuestionRef<'a> {
  /// Parses a single question entry starting at `offset` in `message`,
  /// returning `(QuestionRef, bytes_consumed)`.
  pub fn try_parse(message: &'a [u8], offset: usize) -> Result<(Self, usize), ParseError> {
    Self::try_parse_with_min_target(message, offset, 0)
  }

  /// Parses a single question entry inside a full DNS message where compression
  /// pointers must target offsets at or after [`HEADER_SIZE`].
  pub(crate) fn try_parse_in_message(
    message: &'a [u8],
    offset: usize,
  ) -> Result<(Self, usize), ParseError> {
    #[allow(clippy::cast_possible_truncation)]
    Self::try_parse_with_min_target(message, offset, HEADER_SIZE as u16)
  }

  fn try_parse_with_min_target(
    message: &'a [u8],
    offset: usize,
    min_pointer_target: u16,
  ) -> Result<(Self, usize), ParseError> {
    let (qname, name_len) =
      NameRef::try_parse_with_min_target(message, offset, min_pointer_target)?;
    let fixed_start = offset.saturating_add(name_len);
    let tail = message.get(fixed_start..).unwrap_or(&[]);
    let Some(&[t0, t1, c0, c1]) = tail.first_chunk::<4>() else {
      return Err(ParseError::BufferTooShort(BufferTooShortDetail::new(
        4,
        fixed_start,
        tail.len(),
      )));
    };
    let qtype = ResourceType::from_u16(u16::from_be_bytes([t0, t1]));
    let raw_qclass = u16::from_be_bytes([c0, c1]);
    Ok((
      Self {
        qname,
        qtype,
        raw_qclass,
      },
      name_len.saturating_add(4),
    ))
  }

  /// Queried domain name (`QNAME`).
  #[inline]
  pub const fn qname(&self) -> NameRef<'a> {
    self.qname
  }

  /// Queried resource record type (`QTYPE`).
  #[inline]
  pub const fn qtype(&self) -> ResourceType {
    self.qtype
  }

  /// Lossless queried class (`QCLASS`, bit 15 preserved verbatim).
  #[inline]
  pub const fn qclass(&self) -> DnsClass {
    DnsClass::from_u16(self.raw_qclass)
  }

  /// Raw 16-bit `QCLASS` wire field.
  #[inline]
  pub const fn raw_qclass(&self) -> u16 {
    self.raw_qclass
  }

  /// Multicast DNS class view splitting bit 15 (`QU` unicast-response bit,
  /// RFC 6762 §5.4) from the base 15-bit class.
  #[inline]
  pub const fn mdns_class(&self) -> MdnsClass {
    MdnsClass::from_raw(self.raw_qclass)
  }
}

#[cfg(test)]
mod tests {
  use super::QuestionRef;
  use crate::{
    class::{DnsClass, MdnsClass},
    debug_probe,
    error::ParseError,
    rtype::ResourceType,
  };

  #[test]
  fn parse_question_unicast_and_mdns_qu_bit() {
    let wire = b"\x07Example\x03COM\x00\x00\x41\x80\x01";
    let (q, consumed) = QuestionRef::try_parse(wire, 0).unwrap();
    assert_eq!(consumed, wire.len());
    assert_eq!(q.qtype(), ResourceType::Https);
    assert_eq!(q.raw_qclass(), 0x8001);
    assert_eq!(q.qclass(), DnsClass::Unknown(0x8001));
    assert_eq!(q.mdns_class(), MdnsClass::new(DnsClass::In, true));

    debug_probe::assert_withholds_all(&q, wire, &["Example", "COM"]);

    // Truncated QTYPE/QCLASS rejected.
    assert!(matches!(
      QuestionRef::try_parse(&wire[..wire.len() - 1], 0),
      Err(ParseError::BufferTooShort(_))
    ));
  }
}
