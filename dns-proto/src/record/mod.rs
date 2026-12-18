//! Zero-copy DNS resource record framing (`RecordRef`, RFC 1035 §4.1.3).

use crate::{
  class::{DnsClass, MdnsClass},
  error::{BufferTooShortDetail, ParseError, RdlengthOverrunDetail},
  name::NameRef,
  rtype::ResourceType,
};
use core::fmt;

/// Zero-copy view of one resource record in Answer, Authority, or Additional
/// sections (RFC 1035 §4.1.3).
///
/// [`fmt::Debug`] is redacted and never prints raw owner-name or RDATA bytes.
#[derive(Copy, Clone)]
pub struct RecordRef<'a> {
  message: &'a [u8],
  name: NameRef<'a>,
  rtype: ResourceType,
  raw_rclass: u16,
  ttl: u32,
  rdata_start: u16,
  rdlength: u16,
}

impl fmt::Debug for RecordRef<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("RecordRef")
      .field("name", &self.name)
      .field("rtype", &self.rtype)
      .field("raw_rclass", &self.raw_rclass)
      .field("ttl", &self.ttl)
      .field("rdlength", &self.rdlength)
      .finish()
  }
}

impl<'a> RecordRef<'a> {
  /// Parses one resource record starting at `offset` in `message`, returning
  /// `(RecordRef, bytes_consumed)`.
  pub fn try_parse(message: &'a [u8], offset: usize) -> Result<(Self, usize), ParseError> {
    let (name, name_len) = NameRef::try_parse(message, offset)?;
    let fixed_start = offset.saturating_add(name_len);
    let tail = message.get(fixed_start..).unwrap_or(&[]);
    let Some(&[t0, t1, c0, c1, ttl0, ttl1, ttl2, ttl3, l0, l1]) = tail.first_chunk::<10>() else {
      return Err(ParseError::BufferTooShort(BufferTooShortDetail::new(
        10,
        fixed_start,
        tail.len(),
      )));
    };

    let rtype = ResourceType::from_u16(u16::from_be_bytes([t0, t1]));
    let raw_rclass = u16::from_be_bytes([c0, c1]);
    let ttl = u32::from_be_bytes([ttl0, ttl1, ttl2, ttl3]);
    let rdlength = u16::from_be_bytes([l0, l1]);

    let rdata_start = fixed_start.saturating_add(10);
    let rem = message.len().saturating_sub(rdata_start);
    let rdlen_usize = usize::from(rdlength);
    if rdlen_usize > rem {
      return Err(ParseError::RdlengthOverrun(RdlengthOverrunDetail::new(
        rdlength,
        rdata_start,
        rem,
      )));
    }
    let Ok(rdata_start_u16) = u16::try_from(rdata_start) else {
      return Err(ParseError::MessageTooLarge(rdata_start));
    };
    let consumed = name_len.saturating_add(10).saturating_add(rdlen_usize);
    Ok((
      Self {
        message,
        name,
        rtype,
        raw_rclass,
        ttl,
        rdata_start: rdata_start_u16,
        rdlength,
      },
      consumed,
    ))
  }

  /// Owner domain name (`NAME`).
  #[inline]
  pub const fn name(&self) -> NameRef<'a> {
    self.name
  }

  /// Resource record type (`TYPE`).
  #[inline]
  pub const fn rtype(&self) -> ResourceType {
    self.rtype
  }

  /// Lossless resource record class (`CLASS`, bit 15 preserved verbatim).
  #[inline]
  pub const fn rclass(&self) -> DnsClass {
    DnsClass::from_u16(self.raw_rclass)
  }

  /// Raw 16-bit `CLASS` wire field (UDP payload size for `OPT` records).
  #[inline]
  pub const fn raw_rclass(&self) -> u16 {
    self.raw_rclass
  }

  /// Multicast DNS class view splitting bit 15 (`Cache-Flush`, RFC 6762 §10.2)
  /// from the base 15-bit class.
  #[inline]
  pub const fn mdns_class(&self) -> MdnsClass {
    MdnsClass::from_raw(self.raw_rclass)
  }

  /// Raw 32-bit `TTL` wire field (extended RCODE/version/flags for `OPT`).
  #[inline]
  pub const fn ttl(&self) -> u32 {
    self.ttl
  }

  /// Raw `RDATA` payload slice (exact length `RDLENGTH`).
  #[inline]
  pub fn rdata(&self) -> &'a [u8] {
    let start = usize::from(self.rdata_start);
    let end = start.saturating_add(usize::from(self.rdlength));
    self.message.get(start..end).unwrap_or(&[])
  }

  /// Byte offset within the backing message where [`Self::rdata`] starts.
  #[inline]
  pub const fn rdata_offset(&self) -> usize {
    self.rdata_start as usize
  }
}

#[cfg(test)]
mod tests {
  use super::RecordRef;
  use crate::{
    class::{DnsClass, MdnsClass},
    debug_probe,
    error::ParseError,
    rtype::ResourceType,
  };

  #[test]
  fn parse_record_and_reject_rdlength_overrun() {
    let wire = b"\x04host\x05local\x00\x00\x01\x80\x01\x00\x00\x00\x78\x00\x04\xC0\x00\x02\x01";
    let (rr, consumed) = RecordRef::try_parse(wire, 0).unwrap();
    assert_eq!(consumed, wire.len());
    assert_eq!(rr.rtype(), ResourceType::A);
    assert_eq!(rr.raw_rclass(), 0x8001);
    assert_eq!(rr.rclass(), DnsClass::Unknown(0x8001));
    assert_eq!(rr.mdns_class(), MdnsClass::new(DnsClass::In, true));
    assert_eq!(rr.ttl(), 120);
    assert_eq!(rr.rdata(), &[192, 0, 2, 1]);
    assert_eq!(rr.rdata_offset(), wire.len() - 4);

    debug_probe::assert_withholds_all(&rr, wire, &["host", "local"]);

    // RDLENGTH overrun rejected cleanly.
    assert!(matches!(
      RecordRef::try_parse(&wire[..wire.len() - 1], 0),
      Err(ParseError::RdlengthOverrun(d)) if d.rdlen() == 4 && d.rem() == 3
    ));
  }
}
