//! Core DNS resource record views (`A`, `AAAA`, `NS`, `CNAME`, `SOA`, `PTR`,
//! `HINFO`, `MX`, `TXT`, `SRV`, `DNAME`) and RFC 1982 [`Serial`].

use crate::{
  error::{BufferTooShortDetail, ParseError, TrailingRdataDetail},
  name::NameRef,
};
use core::{
  fmt,
  iter::FusedIterator,
  net::{Ipv4Addr, Ipv6Addr},
};

/// Parses a single `<character-string>` (`len: u8` followed by `len` octets)
/// from `buf` starting at logical byte `offset`, returning `(payload, rest)`.
#[inline]
pub(crate) fn parse_character_string(
  buf: &[u8],
  offset: usize,
) -> Result<(&[u8], &[u8]), ParseError> {
  let Some((&len, after_len)) = buf.split_first() else {
    return Err(ParseError::BufferTooShort(BufferTooShortDetail::new(
      1, offset, 0,
    )));
  };
  let len_usize = usize::from(len);
  let Some((value, rest)) = after_len.split_at_checked(len_usize) else {
    return Err(ParseError::BufferTooShort(BufferTooShortDetail::new(
      len_usize,
      offset.saturating_add(1),
      after_len.len(),
    )));
  };
  Ok((value, rest))
}

/// Validates that `rdata_start..rdata_start+rdata_len` lies within `message`
/// and returns `rdata_start + rdata_len`.
#[inline]
pub(crate) fn checked_rdata_bounds(
  message: &[u8],
  rdata_start: usize,
  rdata_len: usize,
) -> Result<usize, ParseError> {
  if rdata_start > message.len() {
    return Err(ParseError::BufferTooShort(BufferTooShortDetail::new(
      rdata_len,
      rdata_start,
      0,
    )));
  }
  let rem = message.len().saturating_sub(rdata_start);
  if rdata_len > rem {
    return Err(ParseError::BufferTooShort(BufferTooShortDetail::new(
      rdata_len,
      rdata_start,
      rem,
    )));
  }
  Ok(rdata_start.saturating_add(rdata_len))
}

/// Parses a single domain name starting at `rdata_start + prefix_len` that must
/// fill the remainder of `rdata_start..rdata_start+rdata_len` exactly.
#[inline]
fn parse_exact_name<'a>(
  message: &'a [u8],
  rdata_start: usize,
  prefix_len: usize,
  rdata_len: usize,
  min_pointer_target: u16,
) -> Result<NameRef<'a>, ParseError> {
  let rdata_end = checked_rdata_bounds(message, rdata_start, rdata_len)?;
  let rdata_prefix = message.get(..rdata_end).unwrap_or(message);
  let name_start = rdata_start.saturating_add(prefix_len);
  let rem_len = rdata_len.saturating_sub(prefix_len);
  let (name, consumed) =
    NameRef::try_parse_with_min_target(rdata_prefix, name_start, min_pointer_target)?;
  if consumed > rem_len {
    return Err(ParseError::BufferTooShort(BufferTooShortDetail::new(
      consumed, name_start, rem_len,
    )));
  }
  if consumed < rem_len {
    return Err(ParseError::TrailingRdata(TrailingRdataDetail::new(
      prefix_len.saturating_add(consumed),
      rdata_len,
    )));
  }
  Ok(name)
}

/// `A` resource record view (IPv4 address, RFC 1035 §3.4.1).
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct A {
  addr: Ipv4Addr,
}

impl A {
  /// Constructs an [`A`] view from an [`Ipv4Addr`].
  #[inline]
  pub const fn new(addr: Ipv4Addr) -> Self {
    Self { addr }
  }

  /// Parses an exact 4-byte `A` RDATA slice.
  pub fn try_parse(rdata: &[u8]) -> Result<Self, ParseError> {
    let Some(&octets) = rdata.first_chunk::<4>() else {
      return Err(ParseError::BufferTooShort(BufferTooShortDetail::new(
        4,
        0,
        rdata.len(),
      )));
    };
    if rdata.len() != 4 {
      return Err(ParseError::TrailingRdata(TrailingRdataDetail::new(
        4,
        rdata.len(),
      )));
    }
    Ok(Self {
      addr: Ipv4Addr::from(octets),
    })
  }

  /// IPv4 host address.
  #[inline]
  pub const fn addr(self) -> Ipv4Addr {
    self.addr
  }
}

/// `AAAA` resource record view (IPv6 address, RFC 3596 §2.2).
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct Aaaa {
  addr: Ipv6Addr,
}

impl Aaaa {
  /// Constructs an [`Aaaa`] view from an [`Ipv6Addr`].
  #[inline]
  pub const fn new(addr: Ipv6Addr) -> Self {
    Self { addr }
  }

  /// Parses an exact 16-byte `AAAA` RDATA slice.
  pub fn try_parse(rdata: &[u8]) -> Result<Self, ParseError> {
    let Some(&octets) = rdata.first_chunk::<16>() else {
      return Err(ParseError::BufferTooShort(BufferTooShortDetail::new(
        16,
        0,
        rdata.len(),
      )));
    };
    if rdata.len() != 16 {
      return Err(ParseError::TrailingRdata(TrailingRdataDetail::new(
        16,
        rdata.len(),
      )));
    }
    Ok(Self {
      addr: Ipv6Addr::from(octets),
    })
  }

  /// IPv6 host address.
  #[inline]
  pub const fn addr(self) -> Ipv6Addr {
    self.addr
  }
}

/// `NS` resource record view (authoritative name server, RFC 1035 §3.3.11).
#[derive(Debug, Copy, Clone)]
pub struct Ns<'a> {
  target: NameRef<'a>,
}

impl<'a> Ns<'a> {
  /// Parses an `NS` record's `RDATA` at `rdata_start..rdata_start+rdata_len`
  /// inside `message` (or at `0..rdata.len()` for a detached uncompressed slice).
  pub fn try_parse(
    message: &'a [u8],
    rdata_start: usize,
    rdata_len: usize,
  ) -> Result<Self, ParseError> {
    Self::try_parse_with_min_target(message, rdata_start, rdata_len, 0)
  }

  pub(crate) fn try_parse_with_min_target(
    message: &'a [u8],
    rdata_start: usize,
    rdata_len: usize,
    min_pointer_target: u16,
  ) -> Result<Self, ParseError> {
    Ok(Self {
      target: parse_exact_name(message, rdata_start, 0, rdata_len, min_pointer_target)?,
    })
  }

  /// Authoritative name server domain name (`NSDNAME`).
  #[inline]
  pub const fn target(&self) -> NameRef<'a> {
    self.target
  }
}

/// `CNAME` resource record view (canonical name alias, RFC 1035 §3.3.1).
#[derive(Debug, Copy, Clone)]
pub struct Cname<'a> {
  target: NameRef<'a>,
}

impl<'a> Cname<'a> {
  /// Parses a `CNAME` record's `RDATA` at `rdata_start..rdata_start+rdata_len`
  /// inside `message` (or at `0..rdata.len()` for a detached uncompressed slice).
  pub fn try_parse(
    message: &'a [u8],
    rdata_start: usize,
    rdata_len: usize,
  ) -> Result<Self, ParseError> {
    Self::try_parse_with_min_target(message, rdata_start, rdata_len, 0)
  }

  pub(crate) fn try_parse_with_min_target(
    message: &'a [u8],
    rdata_start: usize,
    rdata_len: usize,
    min_pointer_target: u16,
  ) -> Result<Self, ParseError> {
    Ok(Self {
      target: parse_exact_name(message, rdata_start, 0, rdata_len, min_pointer_target)?,
    })
  }

  /// Canonical target domain name (`CNAME`).
  #[inline]
  pub const fn target(&self) -> NameRef<'a> {
    self.target
  }
}

/// `PTR` resource record view (domain name pointer, RFC 1035 §3.3.12).
#[derive(Debug, Copy, Clone)]
pub struct Ptr<'a> {
  target: NameRef<'a>,
}

impl<'a> Ptr<'a> {
  /// Parses a `PTR` record's `RDATA` at `rdata_start..rdata_start+rdata_len`
  /// inside `message` (or at `0..rdata.len()` for a detached uncompressed slice).
  pub fn try_parse(
    message: &'a [u8],
    rdata_start: usize,
    rdata_len: usize,
  ) -> Result<Self, ParseError> {
    Self::try_parse_with_min_target(message, rdata_start, rdata_len, 0)
  }

  pub(crate) fn try_parse_with_min_target(
    message: &'a [u8],
    rdata_start: usize,
    rdata_len: usize,
    min_pointer_target: u16,
  ) -> Result<Self, ParseError> {
    Ok(Self {
      target: parse_exact_name(message, rdata_start, 0, rdata_len, min_pointer_target)?,
    })
  }

  /// Target domain name (`PTRDNAME`).
  #[inline]
  pub const fn target(&self) -> NameRef<'a> {
    self.target
  }
}

/// `DNAME` resource record view (delegation name, RFC 6672 §2.1).
#[derive(Debug, Copy, Clone)]
pub struct Dname<'a> {
  target: NameRef<'a>,
}

impl<'a> Dname<'a> {
  /// Parses a `DNAME` record's `RDATA` at `rdata_start..rdata_start+rdata_len`
  /// inside `message` (or at `0..rdata.len()` for a detached uncompressed slice).
  pub fn try_parse(
    message: &'a [u8],
    rdata_start: usize,
    rdata_len: usize,
  ) -> Result<Self, ParseError> {
    Self::try_parse_with_min_target(message, rdata_start, rdata_len, 0)
  }

  pub(crate) fn try_parse_with_min_target(
    message: &'a [u8],
    rdata_start: usize,
    rdata_len: usize,
    min_pointer_target: u16,
  ) -> Result<Self, ParseError> {
    Ok(Self {
      target: parse_exact_name(message, rdata_start, 0, rdata_len, min_pointer_target)?,
    })
  }

  /// Target subtree domain name.
  #[inline]
  pub const fn target(&self) -> NameRef<'a> {
    self.target
  }
}

/// 32-bit DNS serial number with RFC 1982 §3.2 wrap-around comparison.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash, Default)]
pub struct Serial(u32);

impl Serial {
  /// Constructs a [`Serial`] from a raw `u32`.
  #[inline]
  pub const fn new(value: u32) -> Self {
    Self(value)
  }

  /// Returns the underlying `u32` value.
  #[inline]
  pub const fn to_u32(self) -> u32 {
    self.0
  }

  /// Returns `true` when `self < other` under RFC 1982 §3.2 serial number
  /// arithmetic.
  ///
  /// When `|self - other| == 2^31`, ordering is undefined by RFC 1982 §3.2 and
  /// both [`Self::serial_lt`] and [`Self::serial_gt`] return `false`.
  #[inline]
  pub const fn serial_lt(self, other: Self) -> bool {
    let diff = other.0.wrapping_sub(self.0);
    diff != 0 && diff < 0x8000_0000
  }

  /// Returns `true` when `self > other` under RFC 1982 §3.2 serial number
  /// arithmetic.
  #[inline]
  pub const fn serial_gt(self, other: Self) -> bool {
    other.serial_lt(self)
  }

  /// Returns `true` when `self == other` or `self.serial_lt(other)`.
  #[inline]
  pub const fn serial_le(self, other: Self) -> bool {
    self.0 == other.0 || self.serial_lt(other)
  }

  /// Returns `true` when `self == other` or `self.serial_gt(other)`.
  #[inline]
  pub const fn serial_ge(self, other: Self) -> bool {
    self.0 == other.0 || self.serial_gt(other)
  }
}

impl fmt::Display for Serial {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "{}", self.0)
  }
}

/// `SOA` resource record view (Start of a Zone of Authority, RFC 1035 §3.3.13).
#[derive(Debug, Copy, Clone)]
pub struct Soa<'a> {
  mname: NameRef<'a>,
  rname: NameRef<'a>,
  serial: Serial,
  refresh: u32,
  retry: u32,
  expire: u32,
  minimum: u32,
}

impl<'a> Soa<'a> {
  /// Parses an `SOA` record's `RDATA` at `rdata_start..rdata_start+rdata_len`
  /// inside `message` (or at `0..rdata.len()` for a detached uncompressed slice).
  pub fn try_parse(
    message: &'a [u8],
    rdata_start: usize,
    rdata_len: usize,
  ) -> Result<Self, ParseError> {
    Self::try_parse_with_min_target(message, rdata_start, rdata_len, 0)
  }

  pub(crate) fn try_parse_with_min_target(
    message: &'a [u8],
    rdata_start: usize,
    rdata_len: usize,
    min_pointer_target: u16,
  ) -> Result<Self, ParseError> {
    let timers_end = checked_rdata_bounds(message, rdata_start, rdata_len)?;
    let rdata_prefix = message.get(..timers_end).unwrap_or(message);
    let (mname, n1) =
      NameRef::try_parse_with_min_target(rdata_prefix, rdata_start, min_pointer_target)?;
    if n1 > rdata_len {
      return Err(ParseError::BufferTooShort(BufferTooShortDetail::new(
        n1,
        rdata_start,
        rdata_len,
      )));
    }
    let rname_start = rdata_start.saturating_add(n1);
    let rem_after_n1 = rdata_len.saturating_sub(n1);
    let (rname, n2) =
      NameRef::try_parse_with_min_target(rdata_prefix, rname_start, min_pointer_target)?;
    if n2 > rem_after_n1 {
      return Err(ParseError::BufferTooShort(BufferTooShortDetail::new(
        n2,
        rname_start,
        rem_after_n1,
      )));
    }

    let timers_start = rname_start.saturating_add(n2);
    let rem_timers = rem_after_n1.saturating_sub(n2);
    let timers_slice = message.get(timers_start..timers_end).unwrap_or(&[]);
    let Some(
      &[
        s0,
        s1,
        s2,
        s3,
        rf0,
        rf1,
        rf2,
        rf3,
        rt0,
        rt1,
        rt2,
        rt3,
        ex0,
        ex1,
        ex2,
        ex3,
        mn0,
        mn1,
        mn2,
        mn3,
      ],
    ) = timers_slice.first_chunk::<20>()
    else {
      return Err(ParseError::BufferTooShort(BufferTooShortDetail::new(
        20,
        timers_start,
        rem_timers,
      )));
    };
    if rem_timers != 20 {
      return Err(ParseError::TrailingRdata(TrailingRdataDetail::new(
        n1.saturating_add(n2).saturating_add(20),
        rdata_len,
      )));
    }
    Ok(Self {
      mname,
      rname,
      serial: Serial::new(u32::from_be_bytes([s0, s1, s2, s3])),
      refresh: u32::from_be_bytes([rf0, rf1, rf2, rf3]),
      retry: u32::from_be_bytes([rt0, rt1, rt2, rt3]),
      expire: u32::from_be_bytes([ex0, ex1, ex2, ex3]),
      minimum: u32::from_be_bytes([mn0, mn1, mn2, mn3]),
    })
  }

  /// Primary master name server (`MNAME`).
  #[inline]
  pub const fn mname(&self) -> NameRef<'a> {
    self.mname
  }

  /// Responsible mailbox domain name (`RNAME`).
  #[inline]
  pub const fn rname(&self) -> NameRef<'a> {
    self.rname
  }

  /// Zone serial number (`SERIAL`, RFC 1982).
  #[inline]
  pub const fn serial(&self) -> Serial {
    self.serial
  }

  /// Refresh interval in seconds (`REFRESH`).
  #[inline]
  pub const fn refresh(&self) -> u32 {
    self.refresh
  }

  /// Retry interval in seconds (`RETRY`).
  #[inline]
  pub const fn retry(&self) -> u32 {
    self.retry
  }

  /// Expiry limit in seconds (`EXPIRE`).
  #[inline]
  pub const fn expire(&self) -> u32 {
    self.expire
  }

  /// Negative caching minimum TTL in seconds (`MINIMUM`, RFC 2308).
  #[inline]
  pub const fn minimum(&self) -> u32 {
    self.minimum
  }
}

/// `HINFO` resource record view (host CPU and OS, RFC 1035 §3.3.2).
///
/// [`fmt::Debug`] is redacted and never prints raw CPU or OS octets.
#[derive(Copy, Clone, Eq, PartialEq, Hash)]
pub struct Hinfo<'a> {
  cpu: &'a [u8],
  os: &'a [u8],
}

impl fmt::Debug for Hinfo<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Hinfo")
      .field("cpu_len", &self.cpu.len())
      .field("os_len", &self.os.len())
      .finish()
  }
}

impl<'a> Hinfo<'a> {
  /// Parses an exact `HINFO` RDATA slice consisting of `CPU` and `OS`
  /// `<character-string>` fields.
  pub fn try_parse(rdata: &'a [u8]) -> Result<Self, ParseError> {
    let (cpu, rest) = parse_character_string(rdata, 0)?;
    let os_offset = 1usize.saturating_add(cpu.len());
    let (os, trailing) = parse_character_string(rest, os_offset)?;
    if !trailing.is_empty() {
      return Err(ParseError::TrailingRdata(TrailingRdataDetail::new(
        rdata.len().saturating_sub(trailing.len()),
        rdata.len(),
      )));
    }
    Ok(Self { cpu, os })
  }

  /// Raw `CPU` `<character-string>` octets.
  #[inline]
  pub const fn cpu(&self) -> &'a [u8] {
    self.cpu
  }

  /// Raw `OS` `<character-string>` octets.
  #[inline]
  pub const fn os(&self) -> &'a [u8] {
    self.os
  }
}

/// `MX` resource record view (mail exchange, RFC 1035 §3.3.9).
#[derive(Debug, Copy, Clone)]
pub struct Mx<'a> {
  preference: u16,
  exchange: NameRef<'a>,
}

impl<'a> Mx<'a> {
  /// Parses an `MX` record's `RDATA` at `rdata_start..rdata_start+rdata_len`
  /// inside `message` (or at `0..rdata.len()` for a detached uncompressed slice).
  pub fn try_parse(
    message: &'a [u8],
    rdata_start: usize,
    rdata_len: usize,
  ) -> Result<Self, ParseError> {
    Self::try_parse_with_min_target(message, rdata_start, rdata_len, 0)
  }

  pub(crate) fn try_parse_with_min_target(
    message: &'a [u8],
    rdata_start: usize,
    rdata_len: usize,
    min_pointer_target: u16,
  ) -> Result<Self, ParseError> {
    let rdata_end = checked_rdata_bounds(message, rdata_start, rdata_len)?;
    let rdata = message.get(rdata_start..rdata_end).unwrap_or(&[]);
    let Some(&[p0, p1]) = rdata.first_chunk::<2>() else {
      return Err(ParseError::BufferTooShort(BufferTooShortDetail::new(
        2,
        rdata_start,
        rdata_len,
      )));
    };
    let exchange = parse_exact_name(message, rdata_start, 2, rdata_len, min_pointer_target)?;
    Ok(Self {
      preference: u16::from_be_bytes([p0, p1]),
      exchange,
    })
  }

  /// Mail exchange preference (lower values are preferred).
  #[inline]
  pub const fn preference(&self) -> u16 {
    self.preference
  }

  /// Mail exchange domain name (`EXCHANGE`).
  #[inline]
  pub const fn exchange(&self) -> NameRef<'a> {
    self.exchange
  }
}

/// `SRV` resource record view (service locator, RFC 2782).
#[derive(Debug, Copy, Clone)]
pub struct Srv<'a> {
  priority: u16,
  weight: u16,
  port: u16,
  target: NameRef<'a>,
}

impl<'a> Srv<'a> {
  /// Parses an `SRV` record's `RDATA` at `rdata_start..rdata_start+rdata_len`
  /// inside `message` (or at `0..rdata.len()` for a detached uncompressed slice).
  pub fn try_parse(
    message: &'a [u8],
    rdata_start: usize,
    rdata_len: usize,
  ) -> Result<Self, ParseError> {
    Self::try_parse_with_min_target(message, rdata_start, rdata_len, 0)
  }

  pub(crate) fn try_parse_with_min_target(
    message: &'a [u8],
    rdata_start: usize,
    rdata_len: usize,
    min_pointer_target: u16,
  ) -> Result<Self, ParseError> {
    let rdata_end = checked_rdata_bounds(message, rdata_start, rdata_len)?;
    let rdata = message.get(rdata_start..rdata_end).unwrap_or(&[]);
    let Some(&[p0, p1, w0, w1, pt0, pt1]) = rdata.first_chunk::<6>() else {
      return Err(ParseError::BufferTooShort(BufferTooShortDetail::new(
        6,
        rdata_start,
        rdata_len,
      )));
    };
    let target = parse_exact_name(message, rdata_start, 6, rdata_len, min_pointer_target)?;
    Ok(Self {
      priority: u16::from_be_bytes([p0, p1]),
      weight: u16::from_be_bytes([w0, w1]),
      port: u16::from_be_bytes([pt0, pt1]),
      target,
    })
  }

  /// Service priority (lower values are tried first).
  #[inline]
  pub const fn priority(&self) -> u16 {
    self.priority
  }

  /// Relative load-balancing weight among records of equal priority.
  #[inline]
  pub const fn weight(&self) -> u16 {
    self.weight
  }

  /// Target TCP or UDP port number.
  #[inline]
  pub const fn port(&self) -> u16 {
    self.port
  }

  /// Target host domain name.
  #[inline]
  pub const fn target(&self) -> NameRef<'a> {
    self.target
  }
}

/// Validated `TXT` resource record view (sequence of `<character-string>`
/// segments, RFC 1035 §3.3.14 / RFC 6763 §6).
///
/// [`fmt::Debug`] is redacted and never prints raw TXT payload bytes.
#[derive(Copy, Clone, Eq, PartialEq, Hash)]
pub struct Txt<'a> {
  rdata: &'a [u8],
}

impl fmt::Debug for Txt<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Txt")
      .field("rdata_len", &self.rdata.len())
      .finish()
  }
}

impl<'a> Txt<'a> {
  /// Validates that `rdata` consists of zero or more exact length-prefixed
  /// `<character-string>` segments with no truncation.
  pub fn try_parse(rdata: &'a [u8]) -> Result<Self, ParseError> {
    let mut rest = rdata;
    let mut offset = 0usize;
    while !rest.is_empty() {
      let (seg, next_rest) = parse_character_string(rest, offset)?;
      offset = offset.saturating_add(1).saturating_add(seg.len());
      rest = next_rest;
    }
    Ok(Self { rdata })
  }

  /// Raw validated `TXT` `RDATA` octets.
  #[inline]
  pub const fn as_bytes(&self) -> &'a [u8] {
    self.rdata
  }

  /// Returns `true` when `RDATA` has zero bytes (zero segments).
  #[inline]
  pub const fn is_empty(&self) -> bool {
    self.rdata.is_empty()
  }

  /// Returns a fused zero-copy iterator over each `<character-string>` segment.
  #[inline]
  pub const fn segments(&self) -> TxtSegments<'a> {
    TxtSegments { rest: self.rdata }
  }
}

/// Fused zero-copy iterator over the `<character-string>` segments of a [`Txt`]
/// record.
#[derive(Copy, Clone)]
pub struct TxtSegments<'a> {
  rest: &'a [u8],
}

impl fmt::Debug for TxtSegments<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("TxtSegments")
      .field("remaining_len", &self.rest.len())
      .finish()
  }
}

impl<'a> Iterator for TxtSegments<'a> {
  type Item = &'a [u8];

  fn next(&mut self) -> Option<Self::Item> {
    if self.rest.is_empty() {
      return None;
    }
    match parse_character_string(self.rest, 0) {
      Ok((seg, next_rest)) => {
        self.rest = next_rest;
        Some(seg)
      }
      Err(_) => {
        self.rest = &[];
        None
      }
    }
  }
}

impl FusedIterator for TxtSegments<'_> {}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::debug_probe;

  #[test]
  fn serial_rfc1982_wrap_around_and_undefined_midpoint() {
    let s0 = Serial::new(0);
    let s1 = Serial::new(1);
    let smax = Serial::new(u32::MAX);
    let smid = Serial::new(0x8000_0000);
    let sjust_below = Serial::new(0x7FFF_FFFF);
    let sjust_above = Serial::new(0x8000_0001);

    assert!(s0.serial_lt(s1));
    assert!(s1.serial_gt(s0));
    assert!(smax.serial_lt(s0));
    assert!(s0.serial_gt(smax));
    assert!(s0.serial_lt(sjust_below));
    assert!(s0.serial_gt(sjust_above));
    // RFC 1982 §3.2: difference == 2^31 is undefined (neither < nor >).
    assert!(!s0.serial_lt(smid));
    assert!(!s0.serial_gt(smid));
    assert!(s0.serial_le(s0));
    assert!(s0.serial_ge(s0));
  }

  #[test]
  fn core_views_reject_truncation_and_trailing_bytes() {
    assert!(matches!(
      A::try_parse(&[1, 2, 3]),
      Err(ParseError::BufferTooShort(_))
    ));
    assert!(matches!(
      A::try_parse(&[1, 2, 3, 4, 5]),
      Err(ParseError::TrailingRdata(_))
    ));
    assert_eq!(
      A::try_parse(&[192, 0, 2, 1]).unwrap().addr(),
      Ipv4Addr::new(192, 0, 2, 1)
    );

    assert!(matches!(
      Aaaa::try_parse(&[0u8; 15]),
      Err(ParseError::BufferTooShort(_))
    ));
    assert!(matches!(
      Aaaa::try_parse(&[0u8; 17]),
      Err(ParseError::TrailingRdata(_))
    ));

    // HINFO exact & redacted Debug
    let hinfo_raw = b"\x05ARM64\x05Linux";
    let hinfo = Hinfo::try_parse(hinfo_raw).unwrap();
    assert_eq!(hinfo.cpu(), b"ARM64");
    assert_eq!(hinfo.os(), b"Linux");
    debug_probe::assert_withholds_all(&hinfo, hinfo_raw, &["ARM64", "Linux"]);
    assert!(matches!(
      Hinfo::try_parse(b"\x05ARM64\x05Linux\x00"),
      Err(ParseError::TrailingRdata(_))
    ));

    // TXT valid, empty, truncated & redacted Debug
    let txt_raw = b"\x05hello\x00\x05world";
    let txt = Txt::try_parse(txt_raw).unwrap();
    let mut segs = txt.segments();
    assert_eq!(segs.next(), Some(b"hello".as_slice()));
    assert_eq!(segs.next(), Some(b"".as_slice()));
    assert_eq!(segs.next(), Some(b"world".as_slice()));
    assert_eq!(segs.next(), None);
    debug_probe::assert_withholds_all(&txt, txt_raw, &["hello", "world"]);
    debug_probe::assert_withholds_all(&txt.segments(), txt_raw, &["hello", "world"]);

    assert!(Txt::try_parse(b"").unwrap().is_empty());
    assert!(matches!(
      Txt::try_parse(b"\x05ab"),
      Err(ParseError::BufferTooShort(_))
    ));
  }

  #[test]
  fn standalone_try_parse_detached_slices_and_bounds_checks() {
    use crate::debug_probe::Rendered;

    let wire_name = b"\x04host\x05local\x00";
    let ptr = Ptr::try_parse(wire_name, 0, wire_name.len()).unwrap();
    let ns = Ns::try_parse(wire_name, 0, wire_name.len()).unwrap();
    let cname = Cname::try_parse(wire_name, 0, wire_name.len()).unwrap();
    let dname = Dname::try_parse(wire_name, 0, wire_name.len()).unwrap();
    let mut rendered = Rendered::empty();
    ptr.target().write_presentation(&mut rendered).unwrap();
    assert_eq!(rendered.as_str(), "host.local.");
    assert_eq!(ns.target().eq_ignore_ascii_case(&ptr.target()), Ok(true));
    assert_eq!(cname.target().eq_ignore_ascii_case(&ptr.target()), Ok(true));
    assert_eq!(dname.target().eq_ignore_ascii_case(&ptr.target()), Ok(true));

    // SRV detached uncompressed slice.
    let srv_wire = b"\x00\x0a\x00\x14\x1f\x90\x04host\x05local\x00";
    let srv = Srv::try_parse(srv_wire, 0, srv_wire.len()).unwrap();
    assert_eq!(srv.priority(), 10);
    assert_eq!(srv.weight(), 20);
    assert_eq!(srv.port(), 8080);
    assert_eq!(srv.target().eq_ignore_ascii_case(&ptr.target()), Ok(true));

    // MX detached uncompressed slice.
    let mx_wire = b"\x00\x05\x04host\x05local\x00";
    let mx = Mx::try_parse(mx_wire, 0, mx_wire.len()).unwrap();
    assert_eq!(mx.preference(), 5);
    assert_eq!(mx.exchange().eq_ignore_ascii_case(&ptr.target()), Ok(true));

    // SOA detached uncompressed slice.
    let mut soa_wire = [0u8; 44];
    soa_wire[..12].copy_from_slice(wire_name);
    soa_wire[12..24].copy_from_slice(wire_name);
    soa_wire[24..28].copy_from_slice(&1u32.to_be_bytes());
    soa_wire[28..32].copy_from_slice(&3600u32.to_be_bytes());
    soa_wire[32..36].copy_from_slice(&600u32.to_be_bytes());
    soa_wire[36..40].copy_from_slice(&86400u32.to_be_bytes());
    soa_wire[40..44].copy_from_slice(&300u32.to_be_bytes());
    let soa = Soa::try_parse(&soa_wire, 0, soa_wire.len()).unwrap();
    assert_eq!(soa.serial(), Serial::new(1));
    assert_eq!(soa.refresh(), 3600);
    assert_eq!(soa.retry(), 600);
    assert_eq!(soa.expire(), 86400);
    assert_eq!(soa.minimum(), 300);

    // Out-of-bounds rdata_start / rdata_len must be rejected cleanly.
    assert!(matches!(
      Ptr::try_parse(wire_name, 0, wire_name.len() + 1),
      Err(ParseError::BufferTooShort(_))
    ));
    assert!(matches!(
      Ptr::try_parse(wire_name, wire_name.len() + 1, 0),
      Err(ParseError::BufferTooShort(_))
    ));
    assert!(matches!(
      Srv::try_parse(srv_wire, 0, srv_wire.len() + 1),
      Err(ParseError::BufferTooShort(_))
    ));
    assert!(matches!(
      Mx::try_parse(mx_wire, 0, mx_wire.len() + 1),
      Err(ParseError::BufferTooShort(_))
    ));
    assert!(matches!(
      Soa::try_parse(&soa_wire, 0, soa_wire.len() + 1),
      Err(ParseError::BufferTooShort(_))
    ));
  }
}
