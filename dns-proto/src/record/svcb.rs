//! `SVCB` (`64`) and `HTTPS` (`65`) service-binding resource record views,
//! zero-copy `SvcParams` iterator, O(1)-stack validator, and bare `no_alloc`
//! encoder (RFC 9460 & RFC 9461).

use crate::{
  builder::MessageBuilder,
  error::{
    BufferTooShortDetail, EncodeError, ParseError, SvcParamErrorDetail, SvcParamErrorReason,
  },
  name::NameRef,
  record::{NameInput, core::checked_rdata_bounds},
};
use core::{
  fmt,
  iter::FusedIterator,
  net::{Ipv4Addr, Ipv6Addr},
};

/// `SvcParamKey` for `mandatory` (`0`, RFC 9460 §8).
pub const SVC_PARAM_MANDATORY: u16 = 0;
/// `SvcParamKey` for `alpn` (`1`, RFC 9460 §7.1.1).
pub const SVC_PARAM_ALPN: u16 = 1;
/// `SvcParamKey` for `no-default-alpn` (`2`, RFC 9460 §7.1.1).
pub const SVC_PARAM_NO_DEFAULT_ALPN: u16 = 2;
/// `SvcParamKey` for `port` (`3`, RFC 9460 §7.2).
pub const SVC_PARAM_PORT: u16 = 3;
/// `SvcParamKey` for `ipv4hint` (`4`, RFC 9460 §7.3).
pub const SVC_PARAM_IPV4HINT: u16 = 4;
/// `SvcParamKey` for `ech` (`5`, RFC 9460 §14.3.2).
pub const SVC_PARAM_ECH: u16 = 5;
/// `SvcParamKey` for `ipv6hint` (`6`, RFC 9460 §7.3).
pub const SVC_PARAM_IPV6HINT: u16 = 6;
/// `SvcParamKey` for `dohpath` (`7`, RFC 9461 §5).
pub const SVC_PARAM_DOHPATH: u16 = 7;
/// Reserved invalid `SvcParamKey` (`65535`, RFC 9460 §14.3.2).
pub const SVC_PARAM_INVALID: u16 = 65_535;

/// Zero-copy iterator over the strictly ascending 16-bit keys listed in a
/// `mandatory` (`0`) `SvcParam`.
///
/// RFC 9460 §8: "In wire format, the keys are represented by their numeric
/// values in network byte order, concatenated in strictly increasing numeric
/// order."
///
/// RFC 9460 §8: "This SvcParamKey is always automatically mandatory and MUST
/// NOT appear in its own value-list."
#[derive(Copy, Clone, Eq, PartialEq, Hash)]
pub struct MandatoryKeys<'a> {
  rest: &'a [u8],
}

impl fmt::Debug for MandatoryKeys<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("MandatoryKeys")
      .field("count", &(self.rest.len() >> 1))
      .finish()
  }
}

impl<'a> MandatoryKeys<'a> {
  /// Raw validated network-order 16-bit key bytes.
  #[inline]
  pub const fn as_bytes(&self) -> &'a [u8] {
    self.rest
  }
}

impl Iterator for MandatoryKeys<'_> {
  type Item = u16;

  fn next(&mut self) -> Option<Self::Item> {
    let (&[hi, lo], next_rest) = self.rest.split_first_chunk::<2>()?;
    self.rest = next_rest;
    Some(u16::from_be_bytes([hi, lo]))
  }
}

impl FusedIterator for MandatoryKeys<'_> {}

/// Zero-copy iterator over the protocol identifiers inside an `alpn` (`1`)
/// `SvcParam`.
///
/// RFC 9460 §7.1.1: "The wire-format value for `alpn` consists of at least one
/// alpn-id prefixed by its length as a single octet, and these length-value
/// pairs are concatenated to form the SvcParamValue. These pairs MUST exactly
/// fill the SvcParamValue; otherwise, the SvcParamValue is malformed."
///
/// [`fmt::Debug`] is redacted and never prints raw ALPN bytes.
#[derive(Copy, Clone, Eq, PartialEq, Hash)]
pub struct AlpnList<'a> {
  rest: &'a [u8],
}

impl fmt::Debug for AlpnList<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("AlpnList")
      .field("remaining_len", &self.rest.len())
      .finish()
  }
}

impl<'a> AlpnList<'a> {
  /// Raw validated ALPN wire bytes.
  #[inline]
  pub const fn as_bytes(&self) -> &'a [u8] {
    self.rest
  }
}

impl<'a> Iterator for AlpnList<'a> {
  type Item = &'a [u8];

  fn next(&mut self) -> Option<Self::Item> {
    let (&len, after_len) = self.rest.split_first()?;
    let (id, next_rest) = after_len.split_at_checked(usize::from(len))?;
    self.rest = next_rest;
    Some(id)
  }
}

impl FusedIterator for AlpnList<'_> {}

/// Zero-copy iterator over IPv4 addresses inside an `ipv4hint` (`4`)
/// `SvcParam` (RFC 9460 §7.3).
///
/// RFC 9460 §7.3: "The wire format for each parameter is a sequence of IP
/// addresses in network byte order (for the respective address family)."
#[derive(Copy, Clone, Eq, PartialEq, Hash)]
pub struct Ipv4Hints<'a> {
  rest: &'a [u8],
}

impl fmt::Debug for Ipv4Hints<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Ipv4Hints")
      .field("count", &(self.rest.len() >> 2))
      .finish()
  }
}

impl Iterator for Ipv4Hints<'_> {
  type Item = Ipv4Addr;

  fn next(&mut self) -> Option<Self::Item> {
    let (&octets, next_rest) = self.rest.split_first_chunk::<4>()?;
    self.rest = next_rest;
    Some(Ipv4Addr::from(octets))
  }
}

impl FusedIterator for Ipv4Hints<'_> {}

/// Zero-copy iterator over IPv6 addresses inside an `ipv6hint` (`6`)
/// `SvcParam` (RFC 9460 §7.3).
#[derive(Copy, Clone, Eq, PartialEq, Hash)]
pub struct Ipv6Hints<'a> {
  rest: &'a [u8],
}

impl fmt::Debug for Ipv6Hints<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Ipv6Hints")
      .field("count", &(self.rest.len() >> 4))
      .finish()
  }
}

impl Iterator for Ipv6Hints<'_> {
  type Item = Ipv6Addr;

  fn next(&mut self) -> Option<Self::Item> {
    let (&octets, next_rest) = self.rest.split_first_chunk::<16>()?;
    self.rest = next_rest;
    Some(Ipv6Addr::from(octets))
  }
}

impl FusedIterator for Ipv6Hints<'_> {}

/// Unrecognized `SvcParam` preserved losslessly (`key != 65535`).
///
/// [`fmt::Debug`] is redacted and never prints raw parameter value bytes.
#[derive(Copy, Clone, Eq, PartialEq, Hash)]
pub struct UnknownSvcParam<'a> {
  key: u16,
  value: &'a [u8],
}

impl fmt::Debug for UnknownSvcParam<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("UnknownSvcParam")
      .field("key", &self.key)
      .field("value_len", &self.value.len())
      .finish()
  }
}

impl<'a> UnknownSvcParam<'a> {
  /// Constructs an [`UnknownSvcParam`].
  #[inline]
  pub const fn new(key: u16, value: &'a [u8]) -> Self {
    Self { key, value }
  }

  /// 16-bit `SvcParamKey`.
  #[inline]
  pub const fn key(&self) -> u16 {
    self.key
  }

  /// Raw `SvcParamValue` octets.
  #[inline]
  pub const fn value(&self) -> &'a [u8] {
    self.value
  }
}

/// Typed zero-copy `SvcParam` view yielded by [`SvcParams`].
///
/// [`fmt::Debug`] is redacted and withholds raw parameter bytes.
#[derive(Copy, Clone, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum SvcParam<'a> {
  /// Mandatory keys (`0`, RFC 9460 §8).
  Mandatory(MandatoryKeys<'a>),
  /// Application-Layer Protocol Negotiation IDs (`1`, RFC 9460 §7.1.1).
  Alpn(AlpnList<'a>),
  /// No default ALPN (`2`, RFC 9460 §7.1.1).
  ///
  /// RFC 9460 §7.1.1: "For `no-default-alpn`, the presentation and wire-format
  /// values MUST be empty."
  NoDefaultAlpn,
  /// Port for alternative endpoint (`3`, RFC 9460 §7.2).
  Port(u16),
  /// IPv4 address hints (`4`, RFC 9460 §7.3).
  Ipv4Hint(Ipv4Hints<'a>),
  /// Raw TLS `ECHConfigList` wire octets (`5`, RFC 9460 §14.3.2).
  Ech(&'a [u8]),
  /// IPv6 address hints (`6`, RFC 9460 §7.3).
  Ipv6Hint(Ipv6Hints<'a>),
  /// DoH URI template (`7`, RFC 9461 §5).
  ///
  /// RFC 9461 §5: "`dohpath` is a single-valued SvcParamKey whose value (in
  /// both presentation format and wire format) MUST be a URI Template in
  /// relative form (\[RFC6570\], Section 1.1) encoded in UTF-8 \[RFC3629\]."
  DohPath(&'a str),
  /// Unrecognized `SvcParamKey` (`!= 65535`) preserved losslessly.
  Unknown(UnknownSvcParam<'a>),
}

impl fmt::Debug for SvcParam<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Mandatory(v) => fmt::Debug::fmt(v, f),
      Self::Alpn(v) => fmt::Debug::fmt(v, f),
      Self::NoDefaultAlpn => f.write_str("NoDefaultAlpn"),
      Self::Port(p) => f.debug_tuple("Port").field(p).finish(),
      Self::Ipv4Hint(v) => fmt::Debug::fmt(v, f),
      Self::Ech(b) => f.debug_struct("Ech").field("len", &b.len()).finish(),
      Self::Ipv6Hint(v) => fmt::Debug::fmt(v, f),
      Self::DohPath(s) => f.debug_struct("DohPath").field("len", &s.len()).finish(),
      Self::Unknown(v) => fmt::Debug::fmt(v, f),
    }
  }
}

impl SvcParam<'_> {
  /// Returns the 16-bit numeric `SvcParamKey`.
  #[inline]
  pub const fn key(&self) -> u16 {
    match self {
      Self::Mandatory(_) => SVC_PARAM_MANDATORY,
      Self::Alpn(_) => SVC_PARAM_ALPN,
      Self::NoDefaultAlpn => SVC_PARAM_NO_DEFAULT_ALPN,
      Self::Port(_) => SVC_PARAM_PORT,
      Self::Ipv4Hint(_) => SVC_PARAM_IPV4HINT,
      Self::Ech(_) => SVC_PARAM_ECH,
      Self::Ipv6Hint(_) => SVC_PARAM_IPV6HINT,
      Self::DohPath(_) => SVC_PARAM_DOHPATH,
      Self::Unknown(u) => u.key(),
    }
  }
}

/// Fused zero-copy iterator over validated `SvcParams` of a ServiceMode
/// [`Svcb`] / `HTTPS` record.
#[derive(Copy, Clone)]
pub struct SvcParams<'a> {
  rest: &'a [u8],
}

impl fmt::Debug for SvcParams<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("SvcParams")
      .field("remaining_len", &self.rest.len())
      .finish()
  }
}

impl<'a> Iterator for SvcParams<'a> {
  type Item = SvcParam<'a>;

  fn next(&mut self) -> Option<Self::Item> {
    let (&[k0, k1, l0, l1], after_hdr) = self.rest.split_first_chunk::<4>()?;
    let key = u16::from_be_bytes([k0, k1]);
    let len = usize::from(u16::from_be_bytes([l0, l1]));
    let (val, next_rest) = after_hdr.split_at_checked(len)?;
    self.rest = next_rest;
    let param = match key {
      SVC_PARAM_MANDATORY => SvcParam::Mandatory(MandatoryKeys { rest: val }),
      SVC_PARAM_ALPN => SvcParam::Alpn(AlpnList { rest: val }),
      SVC_PARAM_NO_DEFAULT_ALPN => SvcParam::NoDefaultAlpn,
      SVC_PARAM_PORT => {
        let Some(&[p0, p1]) = val.first_chunk::<2>() else {
          self.rest = &[];
          return None;
        };
        SvcParam::Port(u16::from_be_bytes([p0, p1]))
      }
      SVC_PARAM_IPV4HINT => SvcParam::Ipv4Hint(Ipv4Hints { rest: val }),
      SVC_PARAM_ECH => SvcParam::Ech(val),
      SVC_PARAM_IPV6HINT => SvcParam::Ipv6Hint(Ipv6Hints { rest: val }),
      SVC_PARAM_DOHPATH => {
        let Ok(s) = core::str::from_utf8(val) else {
          self.rest = &[];
          return None;
        };
        SvcParam::DohPath(s)
      }
      other => SvcParam::Unknown(UnknownSvcParam::new(other, val)),
    };
    Some(param)
  }
}

impl FusedIterator for SvcParams<'_> {}

/// Validated zero-copy `SVCB` (`64`) / `HTTPS` (`65`) resource record view
/// (RFC 9460 & RFC 9461).
///
/// RFC 9460 §2.4.1: "When SvcPriority is 0, the SVCB record is in AliasMode
/// (Section 2.4.2). Otherwise, it is in ServiceMode (Section 2.4.3)."
///
/// RFC 9460 §2.4.2: "In AliasMode, recipients MUST ignore any SvcParams that
/// are present."
///
/// [`fmt::Debug`] is redacted and never prints raw target or `SvcParams` bytes.
#[derive(Copy, Clone)]
pub struct Svcb<'a> {
  priority: u16,
  target: NameRef<'a>,
  params_raw: &'a [u8],
}

impl fmt::Debug for Svcb<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Svcb")
      .field("priority", &self.priority)
      .field("target", &self.target)
      .field("params_len", &self.params_raw.len())
      .finish()
  }
}

impl<'a> Svcb<'a> {
  /// Parses and validates an `SVCB` or `HTTPS` record's `RDATA` at
  /// `rdata_start..rdata_start+rdata_len` inside `message`.
  ///
  /// Rejects compressed `TargetName` per RFC 9460 §2.2
  /// (`ParseError::UnexpectedCompression`), ignores any `SvcParams` in
  /// AliasMode (`priority` `0`), and runs full O(1)-stack RFC 9460 / RFC 9461
  /// validation in ServiceMode (`priority` non-zero).
  pub fn try_parse(
    message: &'a [u8],
    rdata_start: usize,
    rdata_len: usize,
  ) -> Result<Self, ParseError> {
    let rdata_end = checked_rdata_bounds(message, rdata_start, rdata_len)?;
    let rdata_prefix = message.get(..rdata_end).unwrap_or(message);
    let rdata = message.get(rdata_start..rdata_end).unwrap_or(&[]);
    let Some(&[p0, p1]) = rdata.first_chunk::<2>() else {
      return Err(ParseError::BufferTooShort(BufferTooShortDetail::new(
        2,
        rdata_start,
        rdata_len,
      )));
    };
    let priority = u16::from_be_bytes([p0, p1]);

    let name_start = rdata_start.saturating_add(2);
    let (target, name_len) = NameRef::try_parse_uncompressed(rdata_prefix, name_start)?;
    let rem_after_prio = rdata_len.saturating_sub(2);
    if name_len > rem_after_prio {
      return Err(ParseError::BufferTooShort(BufferTooShortDetail::new(
        name_len,
        name_start,
        rem_after_prio,
      )));
    }

    let params_start = name_start.saturating_add(name_len);
    let params_raw = message.get(params_start..rdata_end).unwrap_or(&[]);
    if priority != 0 {
      validate_svc_params_wire(params_raw)?;
    }

    Ok(Self {
      priority,
      target,
      params_raw,
    })
  }

  /// Service priority (`0` = AliasMode, `1..=65535` = ServiceMode).
  #[inline]
  pub const fn priority(&self) -> u16 {
    self.priority
  }

  /// Returns `true` when `priority` is `0` (AliasMode, RFC 9460 §2.4.2).
  #[inline]
  pub const fn is_alias_mode(&self) -> bool {
    self.priority == 0
  }

  /// Returns `true` when `priority` is non-zero (ServiceMode, RFC 9460 §2.4.3).
  #[inline]
  pub const fn is_service_mode(&self) -> bool {
    self.priority != 0
  }

  /// Uncompressed target domain name (`TargetName`).
  #[inline]
  pub const fn target(&self) -> NameRef<'a> {
    self.target
  }

  /// Raw `SvcParams` octets as received on the wire.
  #[inline]
  pub const fn params_raw(&self) -> &'a [u8] {
    self.params_raw
  }

  /// Returns a fused zero-copy iterator over validated `SvcParams`.
  ///
  /// For AliasMode (`priority` `0`), always yields an empty iterator per
  /// RFC 9460 §2.4.2.
  #[inline]
  pub const fn params(&self) -> SvcParams<'a> {
    if self.priority == 0 {
      SvcParams { rest: &[] }
    } else {
      SvcParams {
        rest: self.params_raw,
      }
    }
  }
}

/// Complete O(1)-stack RFC 9460 §2.2 / §7 / §8 & RFC 9461 `SvcParams` wire
/// validator.
///
/// RFC 9460 §2.2: "SvcParamKeys SHALL appear in increasing numeric order."
fn validate_svc_params_wire(raw: &[u8]) -> Result<(), ParseError> {
  let mut rest = raw;
  let mut prev_key: Option<u16> = None;
  let mut saw_alpn = false;
  let mut saw_no_default_alpn = false;
  let mut mandatory_raw: Option<&[u8]> = None;

  while !rest.is_empty() {
    let Some((&[k0, k1, l0, l1], after_hdr)) = rest.split_first_chunk::<4>() else {
      return Err(ParseError::MalformedSvcParam(SvcParamErrorDetail::new(
        0,
        SvcParamErrorReason::Truncated,
      )));
    };
    let key = u16::from_be_bytes([k0, k1]);
    let len = usize::from(u16::from_be_bytes([l0, l1]));
    let Some((val, next_rest)) = after_hdr.split_at_checked(len) else {
      return Err(ParseError::MalformedSvcParam(SvcParamErrorDetail::new(
        key,
        SvcParamErrorReason::Truncated,
      )));
    };

    if key == SVC_PARAM_INVALID {
      return Err(ParseError::MalformedSvcParam(SvcParamErrorDetail::new(
        key,
        SvcParamErrorReason::ReservedKey,
      )));
    }
    if let Some(prev) = prev_key
      && key <= prev
    {
      return Err(ParseError::MalformedSvcParam(SvcParamErrorDetail::new(
        key,
        SvcParamErrorReason::KeyOrder,
      )));
    }

    match key {
      SVC_PARAM_MANDATORY => {
        if val.is_empty() || (val.len() & 1) != 0 {
          return Err(ParseError::MalformedSvcParam(SvcParamErrorDetail::new(
            key,
            SvcParamErrorReason::MandatoryOrder,
          )));
        }
        let mut m_rest = val;
        let mut m_prev: Option<u16> = None;
        while let Some((&[a, b], next_m)) = m_rest.split_first_chunk::<2>() {
          let mk = u16::from_be_bytes([a, b]);
          if mk == SVC_PARAM_MANDATORY {
            return Err(ParseError::MalformedSvcParam(SvcParamErrorDetail::new(
              key,
              SvcParamErrorReason::MandatorySelf,
            )));
          }
          if mk == SVC_PARAM_INVALID {
            return Err(ParseError::MalformedSvcParam(SvcParamErrorDetail::new(
              mk,
              SvcParamErrorReason::ReservedKey,
            )));
          }
          if let Some(mp) = m_prev
            && mk <= mp
          {
            return Err(ParseError::MalformedSvcParam(SvcParamErrorDetail::new(
              key,
              SvcParamErrorReason::MandatoryOrder,
            )));
          }
          m_prev = Some(mk);
          m_rest = next_m;
        }
        mandatory_raw = Some(val);
      }
      SVC_PARAM_ALPN => {
        if val.is_empty() {
          return Err(ParseError::MalformedSvcParam(SvcParamErrorDetail::new(
            key,
            SvcParamErrorReason::InvalidValue,
          )));
        }
        let mut a_rest = val;
        while !a_rest.is_empty() {
          let Some((&alen, after_len)) = a_rest.split_first() else {
            return Err(ParseError::MalformedSvcParam(SvcParamErrorDetail::new(
              key,
              SvcParamErrorReason::InvalidValue,
            )));
          };
          if alen == 0 {
            return Err(ParseError::MalformedSvcParam(SvcParamErrorDetail::new(
              key,
              SvcParamErrorReason::InvalidValue,
            )));
          }
          let Some((_, next_a)) = after_len.split_at_checked(usize::from(alen)) else {
            return Err(ParseError::MalformedSvcParam(SvcParamErrorDetail::new(
              key,
              SvcParamErrorReason::InvalidValue,
            )));
          };
          a_rest = next_a;
        }
        saw_alpn = true;
      }
      SVC_PARAM_NO_DEFAULT_ALPN => {
        if !val.is_empty() {
          return Err(ParseError::MalformedSvcParam(SvcParamErrorDetail::new(
            key,
            SvcParamErrorReason::InvalidValue,
          )));
        }
        saw_no_default_alpn = true;
      }
      SVC_PARAM_PORT => {
        if val.len() != 2 {
          return Err(ParseError::MalformedSvcParam(SvcParamErrorDetail::new(
            key,
            SvcParamErrorReason::InvalidValue,
          )));
        }
      }
      SVC_PARAM_IPV4HINT => {
        if val.is_empty() || (val.len() & 3) != 0 {
          return Err(ParseError::MalformedSvcParam(SvcParamErrorDetail::new(
            key,
            SvcParamErrorReason::InvalidValue,
          )));
        }
      }
      SVC_PARAM_ECH => {
        if val.is_empty() {
          return Err(ParseError::MalformedSvcParam(SvcParamErrorDetail::new(
            key,
            SvcParamErrorReason::InvalidValue,
          )));
        }
      }
      SVC_PARAM_IPV6HINT => {
        if val.is_empty() || (val.len() & 15) != 0 {
          return Err(ParseError::MalformedSvcParam(SvcParamErrorDetail::new(
            key,
            SvcParamErrorReason::InvalidValue,
          )));
        }
      }
      SVC_PARAM_DOHPATH => {
        let Ok(template) = core::str::from_utf8(val) else {
          return Err(ParseError::MalformedSvcParam(SvcParamErrorDetail::new(
            key,
            SvcParamErrorReason::InvalidUtf8,
          )));
        };
        if !is_valid_dohpath_template(template) {
          return Err(ParseError::MalformedSvcParam(SvcParamErrorDetail::new(
            key,
            SvcParamErrorReason::InvalidValue,
          )));
        }
      }
      _ => {}
    }

    prev_key = Some(key);
    rest = next_rest;
  }

  if saw_no_default_alpn && !saw_alpn {
    return Err(ParseError::MalformedSvcParam(SvcParamErrorDetail::new(
      SVC_PARAM_NO_DEFAULT_ALPN,
      SvcParamErrorReason::MissingAlpn,
    )));
  }

  // O(M + P) two-cursor merge scan verifying every mandatory key is present.
  if let Some(mut m_rest) = mandatory_raw {
    let mut p_rest = raw;
    while let Some((&[a, b], next_m)) = m_rest.split_first_chunk::<2>() {
      let mk = u16::from_be_bytes([a, b]);
      let mut matched = false;
      while let Some((&[k0, k1, l0, l1], after_hdr)) = p_rest.split_first_chunk::<4>() {
        let pk = u16::from_be_bytes([k0, k1]);
        let plen = usize::from(u16::from_be_bytes([l0, l1]));
        let Some((_, next_p)) = after_hdr.split_at_checked(plen) else {
          break;
        };
        if pk < mk {
          p_rest = next_p;
        } else if pk == mk {
          p_rest = next_p;
          matched = true;
          break;
        } else {
          break;
        }
      }
      if !matched {
        return Err(ParseError::MalformedSvcParam(SvcParamErrorDetail::new(
          SVC_PARAM_MANDATORY,
          SvcParamErrorReason::MandatoryMissingKey,
        )));
      }
      m_rest = next_m;
    }
  }

  Ok(())
}

/// Tracks the leading two octets produced by an RFC 6570 expansion.
#[derive(Copy, Clone)]
struct PrefixState {
  first: u8,
  second: u8,
  len: u8,
}

impl PrefixState {
  #[inline]
  const fn empty() -> Self {
    Self {
      first: 0,
      second: 0,
      len: 0,
    }
  }

  #[inline]
  const fn push(&mut self, b: u8) {
    if self.len == 0 {
      self.first = b;
      self.len = 1;
    } else if self.len == 1 {
      self.second = b;
      self.len = 2;
    }
  }

  /// Returns `true` when the expanded prefix starts with a single `'/'`
  /// (non-empty HTTP `:path` origin-form, not scheme-relative `"//"`).
  #[inline]
  const fn is_valid_http_path(self) -> bool {
    self.len >= 1 && self.first == b'/' && (self.len == 1 || self.second != b'/')
  }
}

/// Validates an RFC 9461 §5 `dohpath` relative URI Template (RFC 6570) without
/// heap allocation.
///
/// Tracks the leading characters of both RFC 8484 §4.1 expansions — GET (only
/// `dns` defined to non-empty base64url) and POST (no variables defined) — and
/// requires both to yield a non-empty origin-form HTTP `:path` starting with a
/// single `'/'`, valid RFC 6570 literals and expressions without `#` fragments,
/// and at least one unprefixed `"dns"` variable.
fn is_valid_dohpath_template(template: &str) -> bool {
  let bytes = template.as_bytes();
  if bytes.is_empty() {
    return false;
  }

  let mut i = 0usize;
  let mut has_unprefixed_dns = false;
  let mut get_prefix = PrefixState::empty();
  let mut post_prefix = PrefixState::empty();

  while let Some(&b) = bytes.get(i) {
    if b == b'{' {
      let expr_start = i.saturating_add(1);
      let mut j = expr_start;
      while let Some(&c) = bytes.get(j) {
        if c == b'}' {
          break;
        }
        j = j.saturating_add(1);
      }
      if bytes.get(j) != Some(&b'}') {
        return false;
      }
      let expr = bytes.get(expr_start..j).unwrap_or(&[]);
      let Some((op, expr_has_dns, expr_has_unprefixed_dns)) = validate_uri_template_expr(expr)
      else {
        return false;
      };
      if expr_has_dns {
        // Under GET only `dns` is defined (non-empty base64url, never `'/'`).
        match op {
          Some(b'/') => {
            get_prefix.push(b'/');
            get_prefix.push(b'd');
          }
          Some(b'.') => {
            get_prefix.push(b'.');
            get_prefix.push(b'd');
          }
          Some(b';') => {
            get_prefix.push(b';');
            get_prefix.push(b'd');
          }
          Some(b'?') => {
            get_prefix.push(b'?');
            get_prefix.push(b'd');
          }
          Some(b'&') => {
            get_prefix.push(b'&');
            get_prefix.push(b'd');
          }
          Some(b'+') | None => {
            get_prefix.push(b'd');
            get_prefix.push(b'd');
          }
          Some(_) => return false,
        }
      }
      // Under POST no variables are defined, so every expression expands to "".
      has_unprefixed_dns |= expr_has_unprefixed_dns;
      i = j.saturating_add(1);
    } else if b == b'}' {
      return false;
    } else if b == b'%' {
      let Some(&h1) = bytes.get(i.saturating_add(1)) else {
        return false;
      };
      let Some(&h2) = bytes.get(i.saturating_add(2)) else {
        return false;
      };
      if !h1.is_ascii_hexdigit() || !h2.is_ascii_hexdigit() {
        return false;
      }
      get_prefix.push(b'%');
      post_prefix.push(b'%');
      i = i.saturating_add(3);
    } else if b < 0x80 {
      if !is_rfc6570_ascii_literal(b) {
        return false;
      }
      get_prefix.push(b);
      post_prefix.push(b);
      i = i.saturating_add(1);
    } else {
      let Some(ch) = template.get(i..).and_then(|s| s.chars().next()) else {
        return false;
      };
      if !is_rfc6570_unicode_literal(ch) {
        return false;
      }
      get_prefix.push(b'u');
      post_prefix.push(b'u');
      i = i.saturating_add(ch.len_utf8());
    }
  }
  has_unprefixed_dns && get_prefix.is_valid_http_path() && post_prefix.is_valid_http_path()
}

/// Returns `true` for ASCII octets permitted in both RFC 6570 §2.1 literals
/// and RFC 3986 §3.3/§3.4 HTTP path and query characters, excluding `#`, `[`,
/// and `]` which RFC 6570 §3.1 copies unescaped.
#[inline]
const fn is_rfc6570_ascii_literal(b: u8) -> bool {
  matches!(
    b,
    0x21 | 0x24 | 0x26 | 0x28..=0x3B | 0x3D | 0x3F..=0x5A | 0x5F | 0x61..=0x7A | 0x7E
  )
}

/// Returns `true` for non-ASCII Unicode scalars in RFC 6570 §1.5 `ucschar / iprivate`.
#[inline]
const fn is_rfc6570_unicode_literal(ch: char) -> bool {
  let u = ch as u32;
  matches!(
    u,
    0x00A0..=0xD7FF
      | 0xF900..=0xFDCF
      | 0xFDF0..=0xFFEF
      | 0x10000..=0x1FFFD
      | 0x20000..=0x2FFFD
      | 0x30000..=0x3FFFD
      | 0x40000..=0x4FFFD
      | 0x50000..=0x5FFFD
      | 0x60000..=0x6FFFD
      | 0x70000..=0x7FFFD
      | 0x80000..=0x8FFFD
      | 0x90000..=0x9FFFD
      | 0xA0000..=0xAFFFD
      | 0xB0000..=0xBFFFD
      | 0xC0000..=0xCFFFD
      | 0xD0000..=0xDFFFD
      | 0xE1000..=0xEFFFD
      | 0xE000..=0xF8FF
      | 0xF0000..=0xFFFFD
      | 0x100000..=0x10FFFD
  )
}

/// Validates an RFC 6570 §2.2 expression body (without braces), returning
/// `Some((operator, has_any_dns, has_unprefixed_dns))` when valid or `None`
/// when malformed.
fn validate_uri_template_expr(expr: &[u8]) -> Option<(Option<u8>, bool, bool)> {
  let (&first, after_first) = expr.split_first()?;
  let (op, varlist) = match first {
    b'+' | b'#' | b'.' | b'/' | b';' | b'?' | b'&' => (Some(first), after_first),
    b'=' | b',' | b'!' | b'@' | b'|' => return None,
    _ => (None, expr),
  };
  if varlist.is_empty() {
    return None;
  }
  let mut has_any_dns = false;
  let mut has_unprefixed_dns = false;
  for spec in varlist.split(|&b| b == b',') {
    if spec.is_empty() {
      return None;
    }
    let (varname, has_prefix_mod) = if let Some(prefix) = spec.strip_suffix(b"*") {
      (prefix, false)
    } else if let Some(colon_pos) = spec.iter().position(|&b| b == b':') {
      let name = spec.get(..colon_pos)?;
      let digits = spec.get(colon_pos.saturating_add(1)..)?;
      if digits.is_empty() || digits.len() > 4 {
        return None;
      }
      if !matches!(digits.first(), Some(b'1'..=b'9')) || !digits.iter().all(u8::is_ascii_digit) {
        return None;
      }
      (name, true)
    } else {
      (spec, false)
    };
    if !is_valid_uri_template_varname(varname) {
      return None;
    }
    if varname == b"dns" {
      has_any_dns = true;
      if !has_prefix_mod {
        has_unprefixed_dns = true;
      }
    }
  }
  Some((op, has_any_dns, has_unprefixed_dns))
}

/// Validates an RFC 6570 §2.3 variable name consisting of dot-separated
/// alphanumeric, underscore, or percent-encoded segments.
fn is_valid_uri_template_varname(name: &[u8]) -> bool {
  if name.is_empty() || name.first() == Some(&b'.') || name.last() == Some(&b'.') {
    return false;
  }
  let mut i = 0usize;
  let mut prev_dot = false;
  while let Some(&b) = name.get(i) {
    if b == b'.' {
      if prev_dot {
        return false;
      }
      prev_dot = true;
      i = i.saturating_add(1);
    } else if b == b'%' {
      let Some(&h1) = name.get(i.saturating_add(1)) else {
        return false;
      };
      let Some(&h2) = name.get(i.saturating_add(2)) else {
        return false;
      };
      if !h1.is_ascii_hexdigit() || !h2.is_ascii_hexdigit() {
        return false;
      }
      prev_dot = false;
      i = i.saturating_add(3);
    } else if b.is_ascii_alphanumeric() || b == b'_' {
      prev_dot = false;
      i = i.saturating_add(1);
    } else {
      return false;
    }
  }
  true
}

/// Zero-allocation `SvcParam` input for [`SvcbWrite`].
///
/// [`fmt::Debug`] is redacted and never prints raw value bytes.
#[derive(Copy, Clone)]
#[non_exhaustive]
pub enum SvcParamWrite<'a> {
  /// Mandatory keys (`0`): non-empty, strictly ascending, never listing `0`.
  Mandatory(&'a [u16]),
  /// ALPN protocol IDs (`1`): non-empty, each `1..=255` octets.
  Alpn(&'a [&'a [u8]]),
  /// No default ALPN (`2`): requires `Alpn` (`1`) in the same record.
  NoDefaultAlpn,
  /// Port (`3`).
  Port(u16),
  /// IPv4 hints (`4`): non-empty.
  Ipv4Hint(&'a [Ipv4Addr]),
  /// Raw `ECHConfigList` bytes (`5`): non-empty.
  Ech(&'a [u8]),
  /// IPv6 hints (`6`): non-empty.
  Ipv6Hint(&'a [Ipv6Addr]),
  /// DoH URI template (`7`): non-empty UTF-8.
  DohPath(&'a str),
  /// Unknown `SvcParam` (`key >= 8 && key != 65535`).
  Unknown(UnknownSvcParam<'a>),
}

impl fmt::Debug for SvcParamWrite<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Mandatory(k) => f
        .debug_struct("Mandatory")
        .field("count", &k.len())
        .finish(),
      Self::Alpn(a) => f.debug_struct("Alpn").field("count", &a.len()).finish(),
      Self::NoDefaultAlpn => f.write_str("NoDefaultAlpn"),
      Self::Port(p) => f.debug_tuple("Port").field(p).finish(),
      Self::Ipv4Hint(v) => f.debug_struct("Ipv4Hint").field("count", &v.len()).finish(),
      Self::Ech(b) => f.debug_struct("Ech").field("len", &b.len()).finish(),
      Self::Ipv6Hint(v) => f.debug_struct("Ipv6Hint").field("count", &v.len()).finish(),
      Self::DohPath(s) => f.debug_struct("DohPath").field("len", &s.len()).finish(),
      Self::Unknown(u) => fmt::Debug::fmt(u, f),
    }
  }
}

impl SvcParamWrite<'_> {
  /// Returns the 16-bit numeric `SvcParamKey`.
  #[inline]
  pub const fn key(&self) -> u16 {
    match self {
      Self::Mandatory(_) => SVC_PARAM_MANDATORY,
      Self::Alpn(_) => SVC_PARAM_ALPN,
      Self::NoDefaultAlpn => SVC_PARAM_NO_DEFAULT_ALPN,
      Self::Port(_) => SVC_PARAM_PORT,
      Self::Ipv4Hint(_) => SVC_PARAM_IPV4HINT,
      Self::Ech(_) => SVC_PARAM_ECH,
      Self::Ipv6Hint(_) => SVC_PARAM_IPV6HINT,
      Self::DohPath(_) => SVC_PARAM_DOHPATH,
      Self::Unknown(u) => u.key(),
    }
  }
}

/// Zero-allocation builder input for `SVCB` (`64`) and `HTTPS` (`65`) records.
#[derive(Copy, Clone)]
pub struct SvcbWrite<'a> {
  priority: u16,
  target: NameInput<'a>,
  params: &'a [SvcParamWrite<'a>],
}

impl fmt::Debug for SvcbWrite<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("SvcbWrite")
      .field("priority", &self.priority)
      .field("target", &self.target)
      .field("params_count", &self.params.len())
      .finish()
  }
}

impl<'a> SvcbWrite<'a> {
  /// Constructs a ServiceMode or AliasMode [`SvcbWrite`].
  #[inline]
  pub const fn new(priority: u16, target: NameInput<'a>, params: &'a [SvcParamWrite<'a>]) -> Self {
    Self {
      priority,
      target,
      params,
    }
  }

  /// Constructs an AliasMode (`priority` `0`) [`SvcbWrite`] with no params.
  #[inline]
  pub const fn alias(target: NameInput<'a>) -> Self {
    Self {
      priority: 0,
      target,
      params: &[],
    }
  }
}

/// Validates and encodes an [`SvcbWrite`] into `builder`, emitting `TargetName`
/// uncompressed per RFC 9460 §2.2.
pub(crate) fn encode_svcb_write<const COMP_N: usize>(
  builder: &mut MessageBuilder<'_, COMP_N>,
  svcb: &SvcbWrite<'_>,
) -> Result<(), EncodeError> {
  builder.write_u16(svcb.priority)?;
  // RFC 9460 §2.2: TargetName MUST NOT be compressed.
  builder.write_name(&svcb.target, false)?;
  if svcb.priority == 0 {
    if let Some(first) = svcb.params.first() {
      return Err(EncodeError::InvalidSvcParam(SvcParamErrorDetail::new(
        first.key(),
        SvcParamErrorReason::InvalidValue,
      )));
    }
    return Ok(());
  }

  // Validate ordering, cross-parameter constraints, and mandatory presence.
  let mut prev_key: Option<u16> = None;
  let mut saw_alpn = false;
  let mut saw_no_default_alpn = false;
  let mut mandatory_keys: Option<&[u16]> = None;

  for param in svcb.params {
    let key = param.key();
    if key == SVC_PARAM_INVALID {
      return Err(EncodeError::InvalidSvcParam(SvcParamErrorDetail::new(
        key,
        SvcParamErrorReason::ReservedKey,
      )));
    }
    if let Some(prev) = prev_key
      && key <= prev
    {
      return Err(EncodeError::InvalidSvcParam(SvcParamErrorDetail::new(
        key,
        SvcParamErrorReason::KeyOrder,
      )));
    }
    match param {
      SvcParamWrite::Mandatory(keys) => {
        if keys.is_empty() {
          return Err(EncodeError::InvalidSvcParam(SvcParamErrorDetail::new(
            key,
            SvcParamErrorReason::MandatoryOrder,
          )));
        }
        let mut mp: Option<u16> = None;
        for &mk in *keys {
          if mk == SVC_PARAM_MANDATORY {
            return Err(EncodeError::InvalidSvcParam(SvcParamErrorDetail::new(
              key,
              SvcParamErrorReason::MandatorySelf,
            )));
          }
          if mk == SVC_PARAM_INVALID {
            return Err(EncodeError::InvalidSvcParam(SvcParamErrorDetail::new(
              mk,
              SvcParamErrorReason::ReservedKey,
            )));
          }
          if let Some(prev_mk) = mp
            && mk <= prev_mk
          {
            return Err(EncodeError::InvalidSvcParam(SvcParamErrorDetail::new(
              key,
              SvcParamErrorReason::MandatoryOrder,
            )));
          }
          mp = Some(mk);
        }
        mandatory_keys = Some(keys);
      }
      SvcParamWrite::Alpn(_) => saw_alpn = true,
      SvcParamWrite::NoDefaultAlpn => saw_no_default_alpn = true,
      SvcParamWrite::Unknown(_) if key <= SVC_PARAM_DOHPATH => {
        return Err(EncodeError::InvalidSvcParam(SvcParamErrorDetail::new(
          key,
          SvcParamErrorReason::InvalidValue,
        )));
      }
      _ => {}
    }
    prev_key = Some(key);
  }

  if saw_no_default_alpn && !saw_alpn {
    return Err(EncodeError::InvalidSvcParam(SvcParamErrorDetail::new(
      SVC_PARAM_NO_DEFAULT_ALPN,
      SvcParamErrorReason::MissingAlpn,
    )));
  }

  if let Some(mkeys) = mandatory_keys {
    let mut p_idx = 0usize;
    for &mk in mkeys {
      let mut found = false;
      while let Some(p) = svcb.params.get(p_idx) {
        let pk = p.key();
        if pk < mk {
          p_idx = p_idx.wrapping_add(1);
        } else if pk == mk {
          p_idx = p_idx.wrapping_add(1);
          found = true;
          break;
        } else {
          break;
        }
      }
      if !found {
        return Err(EncodeError::InvalidSvcParam(SvcParamErrorDetail::new(
          SVC_PARAM_MANDATORY,
          SvcParamErrorReason::MandatoryMissingKey,
        )));
      }
    }
  }

  // Emit each validated parameter.
  for param in svcb.params {
    let key = param.key();
    match param {
      SvcParamWrite::Mandatory(keys) => {
        let byte_len = keys
          .len()
          .checked_mul(2)
          .and_then(|n| u16::try_from(n).ok())
          .ok_or_else(|| {
            EncodeError::InvalidSvcParam(SvcParamErrorDetail::new(
              key,
              SvcParamErrorReason::InvalidValue,
            ))
          })?;
        builder.write_u16(key)?;
        builder.write_u16(byte_len)?;
        for &mk in *keys {
          builder.write_u16(mk)?;
        }
      }
      SvcParamWrite::Alpn(ids) => {
        if ids.is_empty() {
          return Err(EncodeError::InvalidSvcParam(SvcParamErrorDetail::new(
            key,
            SvcParamErrorReason::InvalidValue,
          )));
        }
        let mut total = 0usize;
        for &id in *ids {
          if id.is_empty() || id.len() > 255 {
            return Err(EncodeError::InvalidSvcParam(SvcParamErrorDetail::new(
              key,
              SvcParamErrorReason::InvalidValue,
            )));
          }
          total = total.saturating_add(1).saturating_add(id.len());
        }
        let Ok(total_u16) = u16::try_from(total) else {
          return Err(EncodeError::InvalidSvcParam(SvcParamErrorDetail::new(
            key,
            SvcParamErrorReason::InvalidValue,
          )));
        };
        builder.write_u16(key)?;
        builder.write_u16(total_u16)?;
        for &id in *ids {
          let Ok(len_u8) = u8::try_from(id.len()) else {
            return Err(EncodeError::InvalidSvcParam(SvcParamErrorDetail::new(
              key,
              SvcParamErrorReason::InvalidValue,
            )));
          };
          builder.write_u8(len_u8)?;
          builder.write_slice(id)?;
        }
      }
      SvcParamWrite::NoDefaultAlpn => {
        builder.write_u16(key)?;
        builder.write_u16(0)?;
      }
      SvcParamWrite::Port(port) => {
        let [k0, k1] = key.to_be_bytes();
        let [p0, p1] = port.to_be_bytes();
        builder.write_slice(&[k0, k1, 0, 2, p0, p1])?;
      }
      SvcParamWrite::Ipv4Hint(addrs) => {
        if addrs.is_empty() {
          return Err(EncodeError::InvalidSvcParam(SvcParamErrorDetail::new(
            key,
            SvcParamErrorReason::InvalidValue,
          )));
        }
        let byte_len = addrs
          .len()
          .checked_mul(4)
          .and_then(|n| u16::try_from(n).ok())
          .ok_or_else(|| {
            EncodeError::InvalidSvcParam(SvcParamErrorDetail::new(
              key,
              SvcParamErrorReason::InvalidValue,
            ))
          })?;
        builder.write_u16(key)?;
        builder.write_u16(byte_len)?;
        for addr in *addrs {
          builder.write_slice(&addr.octets())?;
        }
      }
      SvcParamWrite::Ech(bytes) => {
        if bytes.is_empty() {
          return Err(EncodeError::InvalidSvcParam(SvcParamErrorDetail::new(
            key,
            SvcParamErrorReason::InvalidValue,
          )));
        }
        let Ok(len_u16) = u16::try_from(bytes.len()) else {
          return Err(EncodeError::InvalidSvcParam(SvcParamErrorDetail::new(
            key,
            SvcParamErrorReason::InvalidValue,
          )));
        };
        builder.write_u16(key)?;
        builder.write_u16(len_u16)?;
        builder.write_slice(bytes)?;
      }
      SvcParamWrite::Ipv6Hint(addrs) => {
        if addrs.is_empty() {
          return Err(EncodeError::InvalidSvcParam(SvcParamErrorDetail::new(
            key,
            SvcParamErrorReason::InvalidValue,
          )));
        }
        let byte_len = addrs
          .len()
          .checked_mul(16)
          .and_then(|n| u16::try_from(n).ok())
          .ok_or_else(|| {
            EncodeError::InvalidSvcParam(SvcParamErrorDetail::new(
              key,
              SvcParamErrorReason::InvalidValue,
            ))
          })?;
        builder.write_u16(key)?;
        builder.write_u16(byte_len)?;
        for addr in *addrs {
          builder.write_slice(&addr.octets())?;
        }
      }
      SvcParamWrite::DohPath(template) => {
        if !is_valid_dohpath_template(template) {
          return Err(EncodeError::InvalidSvcParam(SvcParamErrorDetail::new(
            key,
            SvcParamErrorReason::InvalidValue,
          )));
        }
        let Ok(len_u16) = u16::try_from(template.len()) else {
          return Err(EncodeError::InvalidSvcParam(SvcParamErrorDetail::new(
            key,
            SvcParamErrorReason::InvalidValue,
          )));
        };
        builder.write_u16(key)?;
        builder.write_u16(len_u16)?;
        builder.write_slice(template.as_bytes())?;
      }
      SvcParamWrite::Unknown(u) => {
        if key <= SVC_PARAM_DOHPATH {
          return Err(EncodeError::InvalidSvcParam(SvcParamErrorDetail::new(
            key,
            SvcParamErrorReason::InvalidValue,
          )));
        }
        let Ok(len_u16) = u16::try_from(u.value().len()) else {
          return Err(EncodeError::InvalidSvcParam(SvcParamErrorDetail::new(
            key,
            SvcParamErrorReason::InvalidValue,
          )));
        };
        builder.write_u16(key)?;
        builder.write_u16(len_u16)?;
        builder.write_slice(u.value())?;
      }
    }
  }

  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::{
    DnsClass, Header, MessageBuilder, MessageView, Rdata, RdataWrite, RecordSection, ResourceType,
    debug_probe::{self, Rendered},
  };

  fn decode_hex<const N: usize>(hex: &str) -> [u8; N] {
    let bytes = hex.as_bytes();
    assert_eq!(bytes.len(), N * 2);
    let mut out = [0u8; N];
    for i in 0..N {
      let hi = hex_nibble(bytes[i * 2]);
      let lo = hex_nibble(bytes[i * 2 + 1]);
      out[i] = (hi << 4) | lo;
    }
    out
  }

  fn hex_nibble(b: u8) -> u8 {
    match b {
      b'0'..=b'9' => b - b'0',
      b'a'..=b'f' => b - b'a' + 10,
      b'A'..=b'F' => b - b'A' + 10,
      _ => panic!("bad hex byte"),
    }
  }

  fn encode_https_rdata(write: SvcbWrite<'_>, out: &mut [u8]) -> usize {
    let mut msg = [0u8; 256];
    let mut b = MessageBuilder::<8>::try_new(&mut msg, Header::query(1)).unwrap();
    b.push_record(
      RecordSection::Answer,
      ".",
      ResourceType::Https,
      DnsClass::In,
      60,
      &RdataWrite::Https(write),
    )
    .unwrap();
    let n = b.finish().unwrap();
    let view = MessageView::try_parse(&msg[..n]).unwrap();
    let rdata = view.answers().next().unwrap().rdata();
    out[..rdata.len()].copy_from_slice(rdata);
    rdata.len()
  }

  // Appendix B §B.6 V-S1 through V-S10: all 10 positive RFC 9460/9461 vectors + encode round-trips.
  #[test]
  fn vectors_s1_through_s10_positive_parse_and_encode() {
    // V-S1: RFC 9460 Fig. 2 (AliasMode)
    let v1: [u8; 19] = decode_hex("000003666f6f076578616d706c6503636f6d00");
    let s1 = Svcb::try_parse(&v1, 0, v1.len()).unwrap();
    assert!(s1.is_alias_mode());
    assert!(!s1.is_service_mode());
    assert_eq!(s1.priority(), 0);
    let mut pres = Rendered::empty();
    s1.target().write_presentation(&mut pres).unwrap();
    assert_eq!(pres.as_str(), "foo.example.com.");
    assert!(s1.params().next().is_none());
    let mut enc = [0u8; 128];
    let n = encode_https_rdata(SvcbWrite::alias("foo.example.com.".into()), &mut enc);
    assert_eq!(&enc[..n], &v1);

    // AliasMode MUST ignore even invalid trailing SvcParams (RFC 9460 §2.4.2).
    let mut alias_junk = [0u8; 23];
    alias_junk[..19].copy_from_slice(&v1);
    alias_junk[19..23].copy_from_slice(&[0xFF, 0xFF, 0x00, 0x99]);
    let s1_junk = Svcb::try_parse(&alias_junk, 0, alias_junk.len()).unwrap();
    assert!(s1_junk.is_alias_mode());
    assert!(s1_junk.params().next().is_none());

    // V-S2: RFC 9460 Fig. 3 (Target `.`)
    let v2: [u8; 3] = decode_hex("000100");
    let s2 = Svcb::try_parse(&v2, 0, v2.len()).unwrap();
    assert_eq!(s2.priority(), 1);
    assert!(s2.target().is_root());
    assert!(s2.params().next().is_none());
    let n = encode_https_rdata(SvcbWrite::new(1, ".".into(), &[]), &mut enc);
    assert_eq!(&enc[..n], &v2);

    // V-S3: RFC 9460 Fig. 4 (port=53)
    let v3: [u8; 25] = decode_hex("001003666f6f076578616d706c6503636f6d00000300020035");
    let s3 = Svcb::try_parse(&v3, 0, v3.len()).unwrap();
    assert_eq!(s3.priority(), 16);
    let mut p3 = s3.params();
    assert_eq!(p3.next(), Some(SvcParam::Port(53)));
    assert!(p3.next().is_none());
    let n = encode_https_rdata(
      SvcbWrite::new(16, "foo.example.com.".into(), &[SvcParamWrite::Port(53)]),
      &mut enc,
    );
    assert_eq!(&enc[..n], &v3);

    // V-S4: RFC 9460 Fig. 5 (key667=hello)
    let v4: [u8; 28] = decode_hex("000103666f6f076578616d706c6503636f6d00029b000568656c6c6f");
    let s4 = Svcb::try_parse(&v4, 0, v4.len()).unwrap();
    let Some(SvcParam::Unknown(u4)) = s4.params().next() else {
      panic!("expected Unknown(667)");
    };
    assert_eq!(u4.key(), 667);
    assert_eq!(u4.value(), b"hello");
    debug_probe::assert_withholds_all(&u4, b"hello", &["hello"]);
    let n = encode_https_rdata(
      SvcbWrite::new(
        1,
        "foo.example.com.".into(),
        &[SvcParamWrite::Unknown(UnknownSvcParam::new(667, b"hello"))],
      ),
      &mut enc,
    );
    assert_eq!(&enc[..n], &v4);

    // V-S5: RFC 9460 Fig. 6 (key667="hello\210qoo")
    let v5: [u8; 32] =
      decode_hex("000103666f6f076578616d706c6503636f6d00029b000968656c6c6fd2716f6f");
    let s5 = Svcb::try_parse(&v5, 0, v5.len()).unwrap();
    let Some(SvcParam::Unknown(u5)) = s5.params().next() else {
      panic!("expected Unknown(667)");
    };
    assert_eq!(u5.value(), b"hello\xd2qoo");

    // V-S6: RFC 9460 Fig. 7 (2x ipv6hint)
    let v6: [u8; 55] = decode_hex(
      "000103666f6f076578616d706c6503636f6d000006002020010db800000000000000000000000120010db8000000000000000000530001",
    );
    let s6 = Svcb::try_parse(&v6, 0, v6.len()).unwrap();
    let Some(SvcParam::Ipv6Hint(mut h6)) = s6.params().next() else {
      panic!("expected Ipv6Hint");
    };
    let a6_1 = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1);
    let a6_2 = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0x53, 1);
    assert_eq!(h6.next(), Some(a6_1));
    assert_eq!(h6.next(), Some(a6_2));
    assert_eq!(h6.next(), None);
    let n = encode_https_rdata(
      SvcbWrite::new(
        1,
        "foo.example.com.".into(),
        &[SvcParamWrite::Ipv6Hint(&[a6_1, a6_2])],
      ),
      &mut enc,
    );
    assert_eq!(&enc[..n], &v6);

    // V-S7: RFC 9460 Fig. 8 (IPv6 embed IPv4)
    let v7: [u8; 35] =
      decode_hex("0001076578616d706c6503636f6d000006001020010db80122034400000000c0000221");
    let s7 = Svcb::try_parse(&v7, 0, v7.len()).unwrap();
    let Some(SvcParam::Ipv6Hint(mut h7)) = s7.params().next() else {
      panic!("expected Ipv6Hint");
    };
    assert_eq!(
      h7.next(),
      Some(Ipv6Addr::new(
        0x2001, 0x0db8, 0x0122, 0x0344, 0, 0, 0xc000, 0x0221
      ))
    );

    // V-S8: RFC 9460 Fig. 9 (mandatory + alpn + ipv4hint)
    let v8: [u8; 48] = decode_hex(
      "001003666f6f076578616d706c65036f7267000000000400010004000100090268320568332d313900040004c0000201",
    );
    let s8 = Svcb::try_parse(&v8, 0, v8.len()).unwrap();
    let mut p8 = s8.params();
    let Some(SvcParam::Mandatory(mut m8)) = p8.next() else {
      panic!("expected Mandatory");
    };
    assert_eq!(m8.next(), Some(1));
    assert_eq!(m8.next(), Some(4));
    assert_eq!(m8.next(), None);
    let Some(SvcParam::Alpn(mut alpn8)) = p8.next() else {
      panic!("expected Alpn");
    };
    assert_eq!(alpn8.next(), Some(b"h2".as_slice()));
    assert_eq!(alpn8.next(), Some(b"h3-19".as_slice()));
    assert_eq!(alpn8.next(), None);
    let Some(SvcParam::Ipv4Hint(mut v4_8)) = p8.next() else {
      panic!("expected Ipv4Hint");
    };
    assert_eq!(v4_8.next(), Some(Ipv4Addr::new(192, 0, 2, 1)));
    assert_eq!(v4_8.next(), None);
    assert!(p8.next().is_none());
    let n = encode_https_rdata(
      SvcbWrite::new(
        16,
        "foo.example.org.".into(),
        &[
          SvcParamWrite::Mandatory(&[1, 4]),
          SvcParamWrite::Alpn(&[b"h2", b"h3-19"]),
          SvcParamWrite::Ipv4Hint(&[Ipv4Addr::new(192, 0, 2, 1)]),
        ],
      ),
      &mut enc,
    );
    assert_eq!(&enc[..n], &v8);

    // V-S9: RFC 9460 Fig. 10 (escaped alpn)
    let v9: [u8; 35] =
      decode_hex("001003666f6f076578616d706c65036f7267000001000c08665c6f6f2c626172026832");
    let s9 = Svcb::try_parse(&v9, 0, v9.len()).unwrap();
    let Some(SvcParam::Alpn(mut alpn9)) = s9.params().next() else {
      panic!("expected Alpn");
    };
    assert_eq!(alpn9.next(), Some(b"f\\oo,bar".as_slice()));
    assert_eq!(alpn9.next(), Some(b"h2".as_slice()));
    assert_eq!(alpn9.next(), None);

    // V-S10: HTTPS alpn + ech + dohpath (RFC 9461)
    let v10: [u8; 41] = decode_hex(
      "0001000001000602683202683300050004deadbeef000700102f646e732d71756572797b3f646e737d",
    );
    let s10 = Svcb::try_parse(&v10, 0, v10.len()).unwrap();
    let mut p10 = s10.params();
    let Some(SvcParam::Alpn(mut alpn10)) = p10.next() else {
      panic!("expected Alpn");
    };
    assert_eq!(alpn10.next(), Some(b"h2".as_slice()));
    assert_eq!(alpn10.next(), Some(b"h3".as_slice()));
    let Some(SvcParam::Ech(ech10)) = p10.next() else {
      panic!("expected Ech");
    };
    assert_eq!(ech10, &[0xde, 0xad, 0xbe, 0xef]);
    let Some(SvcParam::DohPath(doh10)) = p10.next() else {
      panic!("expected DohPath");
    };
    assert_eq!(doh10, "/dns-query{?dns}");
    assert!(p10.next().is_none());
    debug_probe::assert_withholds_all(&s10, &v10, &["dns-query"]);
    debug_probe::assert_withholds_all(&SvcParam::DohPath(doh10), doh10.as_bytes(), &["dns-query"]);
    debug_probe::assert_withholds_all(
      &SvcParam::Ech(b"secret-ech"),
      b"secret-ech",
      &["secret-ech"],
    );

    let n = encode_https_rdata(
      SvcbWrite::new(
        1,
        ".".into(),
        &[
          SvcParamWrite::Alpn(&[b"h2", b"h3"]),
          SvcParamWrite::Ech(&[0xde, 0xad, 0xbe, 0xef]),
          SvcParamWrite::DohPath("/dns-query{?dns}"),
        ],
      ),
      &mut enc,
    );
    assert_eq!(&enc[..n], &v10);
  }

  // Appendix B §B.6 V-SF1 through V-SF10: all 10 negative RFC 9460 vectors.
  #[test]
  fn vectors_sf1_through_sf10_negative_rejections() {
    type ErrCheck = fn(&ParseError) -> bool;
    let cases: [(&str, ErrCheck); 10] = [
      // V-SF1: duplicate key 123 (Fig. 11)
      (
        "000100007b000161007b000162",
        |e| matches!(e, ParseError::MalformedSvcParam(d) if d.reason() == SvcParamErrorReason::KeyOrder),
      ),
      // V-SF2: descending keys 3 then 1
      (
        "00010000030002005000010003026832",
        |e| matches!(e, ParseError::MalformedSvcParam(d) if d.reason() == SvcParamErrorReason::KeyOrder),
      ),
      // V-SF3: empty port (Fig. 12)
      (
        "00010000030000",
        |e| matches!(e, ParseError::MalformedSvcParam(d) if d.reason() == SvcParamErrorReason::InvalidValue),
      ),
      // V-SF4: non-empty no-default-alpn (Fig. 13)
      (
        "0001000001000302683200020003616263",
        |e| matches!(e, ParseError::MalformedSvcParam(d) if d.reason() == SvcParamErrorReason::InvalidValue),
      ),
      // V-SF5: no-default-alpn without alpn (§7.1.1)
      (
        "00010000020000",
        |e| matches!(e, ParseError::MalformedSvcParam(d) if d.reason() == SvcParamErrorReason::MissingAlpn),
      ),
      // V-SF6: mandatory references absent key 123 (Fig. 14)
      (
        "00010000000002007b",
        |e| matches!(e, ParseError::MalformedSvcParam(d) if d.reason() == SvcParamErrorReason::MandatoryMissingKey),
      ),
      // V-SF7: mandatory lists itself 0 (Fig. 15)
      (
        "000100000000020000",
        |e| matches!(e, ParseError::MalformedSvcParam(d) if d.reason() == SvcParamErrorReason::MandatorySelf),
      ),
      // V-SF8: duplicate key inside mandatory (Fig. 16)
      (
        "00010000000004007b007b007b000161",
        |e| matches!(e, ParseError::MalformedSvcParam(d) if d.reason() == SvcParamErrorReason::MandatoryOrder),
      ),
      // V-SF9: reserved invalid key 65535
      (
        "000100ffff0000",
        |e| matches!(e, ParseError::MalformedSvcParam(d) if d.reason() == SvcParamErrorReason::ReservedKey),
      ),
      // V-SF10: compressed TargetName (§2.2)
      ("0001c000", |e| {
        matches!(e, ParseError::UnexpectedCompression(2))
      }),
    ];

    for (idx, (hex, check)) in cases.iter().enumerate() {
      let mut buf = [0u8; 64];
      let len = hex.len() / 2;
      let bytes = hex.as_bytes();
      for i in 0..len {
        buf[i] = (hex_nibble(bytes[i * 2]) << 4) | hex_nibble(bytes[i * 2 + 1]);
      }
      let err = Svcb::try_parse(&buf[..len], 0, len).unwrap_err();
      assert!(check(&err), "V-SF{} unexpected error: {err:?}", idx + 1);
    }

    // Builder also rejects unsorted params, missing alpn, and missing mandatory key.
    let mut out = [0u8; 128];
    let mut b = MessageBuilder::<8>::try_new(&mut out, Header::query(1)).unwrap();
    assert!(matches!(
      b.push_record(
        RecordSection::Answer,
        "example.com.",
        ResourceType::Svcb,
        DnsClass::In,
        60,
        &RdataWrite::Svcb(SvcbWrite::new(
          1,
          "example.com.".into(),
          &[SvcParamWrite::NoDefaultAlpn]
        )),
      ),
      Err(EncodeError::InvalidSvcParam(d)) if d.reason() == SvcParamErrorReason::MissingAlpn
    ));
    // Verify valid SVCB/HTTPS dispatches via RecordRef::rdata_view with uncompressed target!
    b.push_question("example.com.", ResourceType::Https, DnsClass::In)
      .unwrap();
    b.push_record(
      RecordSection::Answer,
      "example.com.",
      ResourceType::Https,
      DnsClass::In,
      60,
      &RdataWrite::Https(SvcbWrite::new(
        1,
        "example.com.".into(),
        &[SvcParamWrite::Alpn(&[b"h2"]), SvcParamWrite::NoDefaultAlpn],
      )),
    )
    .unwrap();
    let n = b.finish().unwrap();
    let view = MessageView::try_parse(&out[..n]).unwrap();
    let Rdata::Https(https) = view.answers().next().unwrap().rdata_view().unwrap() else {
      panic!("expected Https");
    };
    assert!(https.target().as_uncompressed_wire().is_some());
  }

  #[test]
  fn dohpath_template_validation_on_parse_and_encode() {
    // Malformed `/{` (000100000700022f7b) rejected on wire parse.
    let bad_unterminated: [u8; 9] = [0x00, 0x01, 0x00, 0x00, 0x07, 0x00, 0x02, 0x2F, 0x7B];
    assert!(matches!(
      Svcb::try_parse(&bad_unterminated, 0, bad_unterminated.len()),
      Err(ParseError::MalformedSvcParam(d))
        if d.key() == SVC_PARAM_DOHPATH && d.reason() == SvcParamErrorReason::InvalidValue
    ));

    // Valid relative templates containing an unprefixed `dns` variable succeed on encode + parse.
    let mut enc = [0u8; 128];
    for good in [
      "/dns-query{?dns}",
      "/{?dns}",
      "{/dns}/query",
      "/dns-query{?dns,extra}",
      "/dns-query{?dns:4}{&dns}",
      "/dns%20query{?dns*}",
      "/q%5B1%5D{?dns}",
      "/dns-query{?dns}{#unused}",
    ] {
      let n = encode_https_rdata(
        SvcbWrite::new(1, ".".into(), &[SvcParamWrite::DohPath(good)]),
        &mut enc,
      );
      let parsed = Svcb::try_parse(&enc[..n], 0, n).unwrap();
      assert_eq!(parsed.params().next(), Some(SvcParam::DohPath(good)));
    }

    // Invalid templates rejected on encode, parse, and canonicalization.
    let mut out = [0u8; 128];
    for bad in [
      "",
      "/{",
      "/dns-query",
      "{/unused}{?dns}",
      "{/dns}",
      "/{/dns}",
      "/dns-query{?dns:1}",
      "/dns-query{?dns:128}",
      "/q[1]{?dns}",
      "/q?a=[1]{&dns}",
      "/q]{?dns}",
      "https://example.com/dns-query{?dns}",
      "//example.com/dns-query{?dns}",
      "dns-query{?dns}",
      "/dns-query#frag{?dns}",
      "/dns-query{#dns}",
      "/dns-query{?dns}{#dns}",
      "/dns-query%ZZ{?dns}",
      "/dns-query{?dns:0}",
      "/dns-query{?dns,}",
      "/dns-query}{?dns}",
    ] {
      let mut b = MessageBuilder::<8>::try_new(&mut out, Header::query(1)).unwrap();
      assert!(
        matches!(
          b.push_record(
            RecordSection::Answer,
            ".",
            ResourceType::Https,
            DnsClass::In,
            60,
            &RdataWrite::Https(SvcbWrite::new(
              1,
              ".".into(),
              &[SvcParamWrite::DohPath(bad)],
            )),
          ),
          Err(EncodeError::InvalidSvcParam(d))
            if d.key() == SVC_PARAM_DOHPATH && d.reason() == SvcParamErrorReason::InvalidValue
        ),
        "expected dohpath rejection for {bad:?}"
      );
      let mut raw = [0u8; 96];
      let total = 7 + bad.len();
      raw[..7].copy_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x07, 0x00, bad.len() as u8]);
      raw[7..total].copy_from_slice(bad.as_bytes());
      assert!(
        matches!(
          Svcb::try_parse(&raw[..total], 0, total),
          Err(ParseError::MalformedSvcParam(d))
            if d.key() == SVC_PARAM_DOHPATH && d.reason() == SvcParamErrorReason::InvalidValue
        ),
        "expected wire dohpath rejection for {bad:?}"
      );
    }

    // AliasMode still ignores malformed dohpath on receive (RFC 9460 §2.4.2).
    let alias_bad: [u8; 9] = [0x00, 0x00, 0x00, 0x00, 0x07, 0x00, 0x02, 0x2F, 0x7B];
    let alias = Svcb::try_parse(&alias_bad, 0, alias_bad.len()).unwrap();
    assert!(alias.is_alias_mode());
    assert!(alias.params().next().is_none());
  }
}
