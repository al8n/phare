//! EDNS0 (`OPT` pseudo-RR, RFC 6891) wire views, option iterators, and
//! zero-allocation builders.

use crate::{
  error::{EdnsErrorReason, EdnsOptionErrorDetail, EncodeError, ParseError},
  rcode::ResponseCode,
  record::RecordRef,
  rtype::ResourceType,
};
use core::{
  fmt,
  iter::FusedIterator,
  net::{Ipv4Addr, Ipv6Addr},
};

/// EDNS0 option code for Name Server Identifier (RFC 5001).
pub const EDNS_OPTION_NSID: u16 = 3;
/// EDNS0 option code for DNSSEC Algorithm Understood (RFC 6975).
pub const EDNS_OPTION_DAU: u16 = 5;
/// EDNS0 option code for DS Hash Understood (RFC 6975).
pub const EDNS_OPTION_DHU: u16 = 6;
/// EDNS0 option code for NSEC3 Hash Understood (RFC 6975).
pub const EDNS_OPTION_N3U: u16 = 7;
/// EDNS0 option code for EDNS Client Subnet (RFC 7871).
pub const EDNS_OPTION_ECS: u16 = 8;
/// EDNS0 option code for DNS Cookies (RFC 7873).
pub const EDNS_OPTION_COOKIE: u16 = 10;
/// EDNS0 option code for edns-tcp-keepalive (RFC 7828).
pub const EDNS_OPTION_KEEPALIVE: u16 = 11;
/// EDNS0 option code for EDNS(0) Padding (RFC 7830).
pub const EDNS_OPTION_PADDING: u16 = 12;
/// EDNS0 option code for Extended DNS Errors (RFC 8914).
pub const EDNS_OPTION_EDE: u16 = 15;

/// IANA Address Family Number for IPv4 (used in EDNS Client Subnet).
pub const ECS_FAMILY_IPV4: u16 = 1;
/// IANA Address Family Number for IPv6 (used in EDNS Client Subnet).
pub const ECS_FAMILY_IPV6: u16 = 2;

/// Zero-copy view of an EDNS0 `OPT` pseudo-RR (RFC 6891 §6.1.2).
///
/// RFC 6891 §6.1.2: "The variable part of an OPT RR may contain zero or more
/// options in the RDATA. Each option MUST be treated as a bit field."
///
/// [`fmt::Debug`] is redacted and never prints raw option payload bytes.
#[derive(Copy, Clone, Eq, PartialEq)]
pub struct OptRef<'a> {
  udp_payload_size: u16,
  raw_ttl: u32,
  rdata: &'a [u8],
}

impl fmt::Debug for OptRef<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("OptRef")
      .field("udp_payload_size", &self.udp_payload_size)
      .field("extended_rcode_upper", &self.extended_rcode_upper())
      .field("version", &self.version())
      .field("dnssec_ok", &self.dnssec_ok())
      .field("z_flags", &self.z_flags())
      .field("options_len", &self.rdata.len())
      .finish()
  }
}

impl<'a> OptRef<'a> {
  /// Validates a parsed [`RecordRef`] as an EDNS0 `OPT` pseudo-RR.
  pub fn from_record(rr: RecordRef<'a>) -> Result<Self, ParseError> {
    if rr.rtype() != ResourceType::Opt {
      return Err(ParseError::MalformedRdata(ResourceType::Opt));
    }
    if !rr.name().is_root() {
      return Err(ParseError::OptNonRootName);
    }
    Ok(Self::from_validated_record(
      rr.raw_rclass(),
      rr.ttl(),
      rr.rdata(),
    ))
  }

  /// Internal constructor from an already-verified root `OPT` record.
  #[inline]
  pub(crate) const fn from_validated_record(
    udp_payload_size: u16,
    raw_ttl: u32,
    rdata: &'a [u8],
  ) -> Self {
    Self {
      udp_payload_size,
      raw_ttl,
      rdata,
    }
  }

  /// Requestor's UDP payload size (`CLASS` field, RFC 6891 §6.1.2).
  #[inline]
  pub const fn udp_payload_size(&self) -> u16 {
    self.udp_payload_size
  }

  /// Upper 8 bits of the 12-bit extended RCODE (`TTL` bits 31..24).
  ///
  /// RFC 6891 §6.1.3: "Forms the upper 8 bits of extended 12-bit RCODE
  /// (together with the 4 bits defined in \[RFC1035\]. Note that EXTENDED-RCODE
  /// value 0 indicates that an unextended RCODE is in use (values 0 through
  /// 15)."
  #[inline]
  #[allow(clippy::cast_possible_truncation)]
  pub const fn extended_rcode_upper(&self) -> u8 {
    ((self.raw_ttl >> 24) & 0xFF) as u8
  }

  /// EDNS version number (`TTL` bits 23..16; `0` for EDNS0).
  #[inline]
  #[allow(clippy::cast_possible_truncation)]
  pub const fn version(&self) -> u8 {
    ((self.raw_ttl >> 16) & 0xFF) as u8
  }

  /// `DO` (DNSSEC OK) bit (`TTL` bit 15, RFC 3225 / RFC 6891 §6.1.3).
  #[inline]
  pub const fn dnssec_ok(&self) -> bool {
    (self.raw_ttl & 0x8000) != 0
  }

  /// Reserved `Z` flags (`TTL` bits 14..0).
  #[inline]
  #[allow(clippy::cast_possible_truncation)]
  pub const fn z_flags(&self) -> u16 {
    (self.raw_ttl & 0x7FFF) as u16
  }

  /// Raw 32-bit `TTL` wire field carrying extended RCODE, version, DO, and Z.
  #[inline]
  pub const fn raw_ttl(&self) -> u32 {
    self.raw_ttl
  }

  /// Raw `OPT` `RDATA` octets containing zero or more option TLVs.
  #[inline]
  pub const fn options_raw(&self) -> &'a [u8] {
    self.rdata
  }

  /// Returns a fused zero-copy iterator over the EDNS0 options in this record.
  #[inline]
  pub const fn options(&self) -> EdnsOptions<'a> {
    EdnsOptions {
      rest: self.rdata,
      done: false,
    }
  }
}

/// Fused zero-copy iterator over EDNS0 options inside an [`OptRef`].
#[derive(Copy, Clone)]
pub struct EdnsOptions<'a> {
  rest: &'a [u8],
  done: bool,
}

impl fmt::Debug for EdnsOptions<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("EdnsOptions")
      .field("remaining_len", &self.rest.len())
      .field("done", &self.done)
      .finish()
  }
}

impl<'a> Iterator for EdnsOptions<'a> {
  type Item = Result<EdnsOption<'a>, ParseError>;

  fn next(&mut self) -> Option<Self::Item> {
    if self.done || self.rest.is_empty() {
      self.done = true;
      return None;
    }
    let Some((&[c0, c1, l0, l1], after_hdr)) = self.rest.split_first_chunk::<4>() else {
      self.done = true;
      return Some(Err(ParseError::MalformedEdnsOption(
        EdnsOptionErrorDetail::new(0, EdnsErrorReason::Truncated),
      )));
    };
    let code = u16::from_be_bytes([c0, c1]);
    let len = usize::from(u16::from_be_bytes([l0, l1]));
    let Some((data, next_rest)) = after_hdr.split_at_checked(len) else {
      self.done = true;
      return Some(Err(ParseError::MalformedEdnsOption(
        EdnsOptionErrorDetail::new(code, EdnsErrorReason::Truncated),
      )));
    };
    self.rest = next_rest;
    match EdnsOption::try_parse(code, data) {
      Ok(opt) => Some(Ok(opt)),
      Err(err) => {
        self.done = true;
        Some(Err(err))
      }
    }
  }
}

impl FusedIterator for EdnsOptions<'_> {}

/// EDNS Client Subnet option view (code `8`, RFC 7871 §6).
///
/// RFC 7871 §6: "A server receiving an ECS option that uses either too few or
/// too many ADDRESS octets, or that has non-zero ADDRESS bits set beyond SOURCE
/// PREFIX-LENGTH, SHOULD return FORMERR to reject the packet, as a signal to
/// the software developer making the request to fix their implementation."
///
/// [`fmt::Debug`] is redacted and withholds raw client address octets.
#[derive(Copy, Clone, Eq, PartialEq, Hash)]
pub struct ClientSubnet<'a> {
  family: u16,
  source_prefix_len: u8,
  scope_prefix_len: u8,
  address: &'a [u8],
}

impl fmt::Debug for ClientSubnet<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ClientSubnet")
      .field("family", &self.family)
      .field("source_prefix_len", &self.source_prefix_len)
      .field("scope_prefix_len", &self.scope_prefix_len)
      .field("address_len", &self.address.len())
      .finish()
  }
}

impl<'a> ClientSubnet<'a> {
  /// Validates and constructs a [`ClientSubnet`] for encoding.
  pub fn new(
    family: u16,
    source_prefix_len: u8,
    scope_prefix_len: u8,
    address: &'a [u8],
  ) -> Result<Self, EncodeError> {
    validate_ecs_fields(family, source_prefix_len, scope_prefix_len, address).map_err(
      |reason| EncodeError::InvalidEdnsOption(EdnsOptionErrorDetail::new(EDNS_OPTION_ECS, reason)),
    )?;
    Ok(Self {
      family,
      source_prefix_len,
      scope_prefix_len,
      address,
    })
  }

  /// Parses and validates an ECS option payload.
  pub(crate) fn try_parse(data: &'a [u8]) -> Result<Self, ParseError> {
    let Some((&[f0, f1, src, scope], addr)) = data.split_first_chunk::<4>() else {
      return Err(ParseError::MalformedEdnsOption(EdnsOptionErrorDetail::new(
        EDNS_OPTION_ECS,
        EdnsErrorReason::InvalidLength,
      )));
    };
    let family = u16::from_be_bytes([f0, f1]);
    validate_ecs_fields(family, src, scope, addr).map_err(|reason| {
      ParseError::MalformedEdnsOption(EdnsOptionErrorDetail::new(EDNS_OPTION_ECS, reason))
    })?;
    Ok(Self {
      family,
      source_prefix_len: src,
      scope_prefix_len: scope,
      address: addr,
    })
  }

  /// IANA address family (`1` = IPv4, `2` = IPv6).
  #[inline]
  pub const fn family(&self) -> u16 {
    self.family
  }

  /// Source prefix length in bits.
  #[inline]
  pub const fn source_prefix_len(&self) -> u8 {
    self.source_prefix_len
  }

  /// Scope prefix length in bits.
  #[inline]
  pub const fn scope_prefix_len(&self) -> u8 {
    self.scope_prefix_len
  }

  /// Truncated network-order address prefix octets.
  #[inline]
  pub const fn address_bytes(&self) -> &'a [u8] {
    self.address
  }

  /// Zero-pads the IPv4 prefix on the stack and returns `Some(Ipv4Addr)` when
  /// `family == 1`.
  pub fn as_ipv4(&self) -> Option<Ipv4Addr> {
    if self.family != ECS_FAMILY_IPV4 {
      return None;
    }
    let mut octets = [0u8; 4];
    let len = self.address.len().min(4);
    if let (Some(src), Some(dst)) = (self.address.get(..len), octets.get_mut(..len))
      && dst.len() == src.len()
    {
      dst.copy_from_slice(src);
    }
    Some(Ipv4Addr::from(octets))
  }

  /// Zero-pads the IPv6 prefix on the stack and returns `Some(Ipv6Addr)` when
  /// `family == 2`.
  pub fn as_ipv6(&self) -> Option<Ipv6Addr> {
    if self.family != ECS_FAMILY_IPV6 {
      return None;
    }
    let mut octets = [0u8; 16];
    let len = self.address.len().min(16);
    if let (Some(src), Some(dst)) = (self.address.get(..len), octets.get_mut(..len))
      && dst.len() == src.len()
    {
      dst.copy_from_slice(src);
    }
    Some(Ipv6Addr::from(octets))
  }
}

fn validate_ecs_fields(
  family: u16,
  src: u8,
  scope: u8,
  addr: &[u8],
) -> Result<(), EdnsErrorReason> {
  let max_bits = match family {
    ECS_FAMILY_IPV4 => 32u8,
    ECS_FAMILY_IPV6 => 128u8,
    _ => return Ok(()),
  };
  if src > max_bits || scope > max_bits {
    return Err(EdnsErrorReason::InvalidPrefixLength);
  }
  let expected_len = usize::from(src).wrapping_add(7) >> 3;
  if addr.len() != expected_len {
    return Err(EdnsErrorReason::InvalidLength);
  }
  let rem_bits = src & 7;
  if rem_bits != 0 {
    let host_mask = 0xFFu8.wrapping_shr(u32::from(rem_bits));
    if let Some(&last) = addr.last()
      && (last & host_mask) != 0
    {
      return Err(EdnsErrorReason::NonZeroHostBits);
    }
  }
  Ok(())
}

/// DNS Cookie option view (code `10`, RFC 7873 §4).
///
/// RFC 7873 §4: "The Server Cookie is an integer number of bytes, with a
/// minimum size of 8 bytes for security and a maximum size of 32 bytes for
/// convenience of implementation."
///
/// [`fmt::Debug`] is redacted and never prints client or server cookie bytes.
#[derive(Copy, Clone, Eq, PartialEq, Hash)]
pub struct DnsCookie<'a> {
  client: [u8; 8],
  server: Option<&'a [u8]>,
}

impl fmt::Debug for DnsCookie<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("DnsCookie")
      .field("has_server", &self.server.is_some())
      .field("server_len", &self.server.map_or(0, <[u8]>::len))
      .finish()
  }
}

impl<'a> DnsCookie<'a> {
  /// Constructs a validated [`DnsCookie`] (`server` must be `None` or `8..=32`
  /// octets).
  pub fn new(client: [u8; 8], server: Option<&'a [u8]>) -> Result<Self, EncodeError> {
    if let Some(srv) = server
      && !(8..=32).contains(&srv.len())
    {
      return Err(EncodeError::InvalidEdnsOption(EdnsOptionErrorDetail::new(
        EDNS_OPTION_COOKIE,
        EdnsErrorReason::InvalidLength,
      )));
    }
    Ok(Self { client, server })
  }

  /// Parses and validates a DNS Cookie option payload (`8` or `16..=40` bytes).
  pub(crate) fn try_parse(data: &'a [u8]) -> Result<Self, ParseError> {
    let Some((&client, rest)) = data.split_first_chunk::<8>() else {
      return Err(ParseError::MalformedEdnsOption(EdnsOptionErrorDetail::new(
        EDNS_OPTION_COOKIE,
        EdnsErrorReason::InvalidLength,
      )));
    };
    if rest.is_empty() {
      Ok(Self {
        client,
        server: None,
      })
    } else if (8..=32).contains(&rest.len()) {
      Ok(Self {
        client,
        server: Some(rest),
      })
    } else {
      Err(ParseError::MalformedEdnsOption(EdnsOptionErrorDetail::new(
        EDNS_OPTION_COOKIE,
        EdnsErrorReason::InvalidLength,
      )))
    }
  }

  /// Fixed 8-octet client cookie.
  #[inline]
  pub const fn client(&self) -> [u8; 8] {
    self.client
  }

  /// Optional 8..=32-octet server cookie.
  #[inline]
  pub const fn server(&self) -> Option<&'a [u8]> {
    self.server
  }
}

/// EDNS TCP Keepalive option (code `11`, RFC 7828 §3.1).
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct KeepaliveTimeout {
  timeout_100ms: Option<u16>,
}

impl KeepaliveTimeout {
  /// Constructs a [`KeepaliveTimeout`] (`None` for a client signal, `Some(n)`
  /// for an idle timeout in units of 100 milliseconds).
  #[inline]
  pub const fn new(timeout_100ms: Option<u16>) -> Self {
    Self { timeout_100ms }
  }

  /// Parses an edns-tcp-keepalive option payload (`0` or `2` bytes).
  pub(crate) fn try_parse(data: &[u8]) -> Result<Self, ParseError> {
    match data {
      [] => Ok(Self {
        timeout_100ms: None,
      }),
      &[hi, lo] => Ok(Self {
        timeout_100ms: Some(u16::from_be_bytes([hi, lo])),
      }),
      _ => Err(ParseError::MalformedEdnsOption(EdnsOptionErrorDetail::new(
        EDNS_OPTION_KEEPALIVE,
        EdnsErrorReason::InvalidLength,
      ))),
    }
  }

  /// Idle timeout in units of 100 ms (`None` when omitted by client).
  #[inline]
  pub const fn timeout_100ms(self) -> Option<u16> {
    self.timeout_100ms
  }
}

/// Extended DNS Error info code (RFC 8914 §4 and IANA registry).
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash, Ord, PartialOrd)]
#[non_exhaustive]
pub enum EdeCode {
  /// Other Error (`0`).
  Other,
  /// Unsupported DNSKEY Algorithm (`1`).
  UnsupportedDnskeyAlgorithm,
  /// Unsupported DS Digest Type (`2`).
  UnsupportedDsDigestType,
  /// Stale Answer (`3`).
  StaleAnswer,
  /// Forged Answer (`4`).
  ForgedAnswer,
  /// DNSSEC Indeterminate (`5`).
  DnssecIndeterminate,
  /// DNSSEC Bogus (`6`).
  DnssecBogus,
  /// Signature Expired (`7`).
  SignatureExpired,
  /// Signature Not Yet Valid (`8`).
  SignatureNotYetValid,
  /// DNSKEY Missing (`9`).
  DnskeyMissing,
  /// RRSIGs Missing (`10`).
  RrsigsMissing,
  /// No Zone Key Bit Set (`11`).
  NoZoneKeyBitSet,
  /// NSEC Missing (`12`).
  NsecMissing,
  /// Cached Error (`13`).
  CachedError,
  /// Not Ready (`14`).
  NotReady,
  /// Blocked (`15`).
  Blocked,
  /// Censored (`16`).
  Censored,
  /// Filtered (`17`).
  Filtered,
  /// Prohibited (`18`).
  Prohibited,
  /// Stale NXDOMAIN Answer (`19`).
  StaleNxdomainAnswer,
  /// Not Authoritative (`20`).
  NotAuthoritative,
  /// Not Supported (`21`).
  NotSupported,
  /// No Reachable Authority (`22`).
  NoReachableAuthority,
  /// Network Error (`23`).
  NetworkError,
  /// Invalid Data (`24`).
  InvalidData,
  /// Signature Expired before Valid (`25`).
  SignatureExpiredBeforeValid,
  /// Too Early (`26`).
  TooEarly,
  /// Unsupported NSEC3 Iterations Value (`27`).
  UnsupportedNsec3IterationsValue,
  /// Unable to conform to policy (`28`).
  UnableToConformToPolicy,
  /// Synthesized (`29`).
  Synthesized,
  /// Unrecognized 16-bit EDE info code, preserved losslessly.
  Unknown(u16),
}

impl EdeCode {
  /// Decodes a 16-bit EDE info code.
  #[inline]
  pub const fn from_u16(raw: u16) -> Self {
    match raw {
      0 => Self::Other,
      1 => Self::UnsupportedDnskeyAlgorithm,
      2 => Self::UnsupportedDsDigestType,
      3 => Self::StaleAnswer,
      4 => Self::ForgedAnswer,
      5 => Self::DnssecIndeterminate,
      6 => Self::DnssecBogus,
      7 => Self::SignatureExpired,
      8 => Self::SignatureNotYetValid,
      9 => Self::DnskeyMissing,
      10 => Self::RrsigsMissing,
      11 => Self::NoZoneKeyBitSet,
      12 => Self::NsecMissing,
      13 => Self::CachedError,
      14 => Self::NotReady,
      15 => Self::Blocked,
      16 => Self::Censored,
      17 => Self::Filtered,
      18 => Self::Prohibited,
      19 => Self::StaleNxdomainAnswer,
      20 => Self::NotAuthoritative,
      21 => Self::NotSupported,
      22 => Self::NoReachableAuthority,
      23 => Self::NetworkError,
      24 => Self::InvalidData,
      25 => Self::SignatureExpiredBeforeValid,
      26 => Self::TooEarly,
      27 => Self::UnsupportedNsec3IterationsValue,
      28 => Self::UnableToConformToPolicy,
      29 => Self::Synthesized,
      other => Self::Unknown(other),
    }
  }

  /// Returns the 16-bit wire numeric value.
  #[inline]
  pub const fn to_u16(self) -> u16 {
    match self {
      Self::Other => 0,
      Self::UnsupportedDnskeyAlgorithm => 1,
      Self::UnsupportedDsDigestType => 2,
      Self::StaleAnswer => 3,
      Self::ForgedAnswer => 4,
      Self::DnssecIndeterminate => 5,
      Self::DnssecBogus => 6,
      Self::SignatureExpired => 7,
      Self::SignatureNotYetValid => 8,
      Self::DnskeyMissing => 9,
      Self::RrsigsMissing => 10,
      Self::NoZoneKeyBitSet => 11,
      Self::NsecMissing => 12,
      Self::CachedError => 13,
      Self::NotReady => 14,
      Self::Blocked => 15,
      Self::Censored => 16,
      Self::Filtered => 17,
      Self::Prohibited => 18,
      Self::StaleNxdomainAnswer => 19,
      Self::NotAuthoritative => 20,
      Self::NotSupported => 21,
      Self::NoReachableAuthority => 22,
      Self::NetworkError => 23,
      Self::InvalidData => 24,
      Self::SignatureExpiredBeforeValid => 25,
      Self::TooEarly => 26,
      Self::UnsupportedNsec3IterationsValue => 27,
      Self::UnableToConformToPolicy => 28,
      Self::Synthesized => 29,
      Self::Unknown(v) => v,
    }
  }

  /// Returns a short description for known EDE codes, or `"Unknown"`.
  pub const fn as_str(&self) -> &'static str {
    match self {
      Self::Other => "Other Error",
      Self::UnsupportedDnskeyAlgorithm => "Unsupported DNSKEY Algorithm",
      Self::UnsupportedDsDigestType => "Unsupported DS Digest Type",
      Self::StaleAnswer => "Stale Answer",
      Self::ForgedAnswer => "Forged Answer",
      Self::DnssecIndeterminate => "DNSSEC Indeterminate",
      Self::DnssecBogus => "DNSSEC Bogus",
      Self::SignatureExpired => "Signature Expired",
      Self::SignatureNotYetValid => "Signature Not Yet Valid",
      Self::DnskeyMissing => "DNSKEY Missing",
      Self::RrsigsMissing => "RRSIGs Missing",
      Self::NoZoneKeyBitSet => "No Zone Key Bit Set",
      Self::NsecMissing => "NSEC Missing",
      Self::CachedError => "Cached Error",
      Self::NotReady => "Not Ready",
      Self::Blocked => "Blocked",
      Self::Censored => "Censored",
      Self::Filtered => "Filtered",
      Self::Prohibited => "Prohibited",
      Self::StaleNxdomainAnswer => "Stale NXDOMAIN Answer",
      Self::NotAuthoritative => "Not Authoritative",
      Self::NotSupported => "Not Supported",
      Self::NoReachableAuthority => "No Reachable Authority",
      Self::NetworkError => "Network Error",
      Self::InvalidData => "Invalid Data",
      Self::SignatureExpiredBeforeValid => "Signature Expired before Valid",
      Self::TooEarly => "Too Early",
      Self::UnsupportedNsec3IterationsValue => "Unsupported NSEC3 Iterations Value",
      Self::UnableToConformToPolicy => "Unable to conform to policy",
      Self::Synthesized => "Synthesized",
      Self::Unknown(_) => "Unknown",
    }
  }
}

impl fmt::Display for EdeCode {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Unknown(v) => write!(f, "EDE({v})"),
      _ => f.write_str(self.as_str()),
    }
  }
}

/// Extended DNS Error option view (code `15`, RFC 8914 §2).
///
/// RFC 8914 §2: "EDE text may be null terminated but MUST NOT be assumed to be;
/// the length MUST be derived from the OPTION-LENGTH field."
///
/// [`fmt::Debug`] is redacted and never prints `extra_text` octets.
#[derive(Copy, Clone, Eq, PartialEq, Hash)]
pub struct ExtendedDnsError<'a> {
  info_code: EdeCode,
  extra_text: &'a [u8],
}

impl fmt::Debug for ExtendedDnsError<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ExtendedDnsError")
      .field("info_code", &self.info_code)
      .field("extra_text_len", &self.extra_text.len())
      .finish()
  }
}

impl<'a> ExtendedDnsError<'a> {
  /// Constructs an [`ExtendedDnsError`] from an [`EdeCode`] and extra text
  /// bytes.
  #[inline]
  pub const fn new(info_code: EdeCode, extra_text: &'a [u8]) -> Self {
    Self {
      info_code,
      extra_text,
    }
  }

  /// Parses an EDE option payload (`len >= 2`).
  pub(crate) fn try_parse(data: &'a [u8]) -> Result<Self, ParseError> {
    let Some((&[hi, lo], rest)) = data.split_first_chunk::<2>() else {
      return Err(ParseError::MalformedEdnsOption(EdnsOptionErrorDetail::new(
        EDNS_OPTION_EDE,
        EdnsErrorReason::InvalidLength,
      )));
    };
    Ok(Self {
      info_code: EdeCode::from_u16(u16::from_be_bytes([hi, lo])),
      extra_text: rest,
    })
  }

  /// 16-bit EDE info code.
  #[inline]
  pub const fn info_code(&self) -> EdeCode {
    self.info_code
  }

  /// Raw `EXTRA-TEXT` octets (length strictly derived from `OPTION-LENGTH`).
  #[inline]
  pub const fn extra_text_bytes(&self) -> &'a [u8] {
    self.extra_text
  }

  /// Decodes `EXTRA-TEXT` as UTF-8.
  #[inline]
  pub fn extra_text(&self) -> Result<&'a str, core::str::Utf8Error> {
    core::str::from_utf8(self.extra_text)
  }
}

/// Unrecognized EDNS0 option preserved losslessly.
///
/// [`fmt::Debug`] is redacted and never prints raw option payload bytes.
#[derive(Copy, Clone, Eq, PartialEq, Hash)]
pub struct UnknownEdnsOption<'a> {
  code: u16,
  data: &'a [u8],
}

impl fmt::Debug for UnknownEdnsOption<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("UnknownEdnsOption")
      .field("code", &self.code)
      .field("data_len", &self.data.len())
      .finish()
  }
}

impl<'a> UnknownEdnsOption<'a> {
  /// Constructs an [`UnknownEdnsOption`].
  #[inline]
  pub const fn new(code: u16, data: &'a [u8]) -> Self {
    Self { code, data }
  }

  /// 16-bit EDNS0 option code.
  #[inline]
  pub const fn code(&self) -> u16 {
    self.code
  }

  /// Raw option payload bytes.
  #[inline]
  pub const fn data(&self) -> &'a [u8] {
    self.data
  }
}

/// Typed zero-copy EDNS0 option view (RFC 6891 §6.1.2).
///
/// [`fmt::Debug`] is redacted and never prints raw option payload bytes.
#[derive(Copy, Clone, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum EdnsOption<'a> {
  /// Name Server Identifier (`3`, RFC 5001).
  Nsid(&'a [u8]),
  /// DNSSEC Algorithm Understood (`5`, RFC 6975).
  Dau(&'a [u8]),
  /// DS Hash Understood (`6`, RFC 6975).
  Dhu(&'a [u8]),
  /// NSEC3 Hash Understood (`7`, RFC 6975).
  N3u(&'a [u8]),
  /// EDNS Client Subnet (`8`, RFC 7871).
  Ecs(ClientSubnet<'a>),
  /// DNS Cookie (`10`, RFC 7873).
  Cookie(DnsCookie<'a>),
  /// EDNS TCP Keepalive (`11`, RFC 7828).
  Keepalive(KeepaliveTimeout),
  /// EDNS(0) Padding (`12`, RFC 7830).
  Padding(&'a [u8]),
  /// Extended DNS Error (`15`, RFC 8914).
  Ede(ExtendedDnsError<'a>),
  /// Unrecognized option code preserved losslessly.
  Unknown(UnknownEdnsOption<'a>),
}

impl fmt::Debug for EdnsOption<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Nsid(b) => f.debug_struct("Nsid").field("len", &b.len()).finish(),
      Self::Dau(b) => f.debug_struct("Dau").field("len", &b.len()).finish(),
      Self::Dhu(b) => f.debug_struct("Dhu").field("len", &b.len()).finish(),
      Self::N3u(b) => f.debug_struct("N3u").field("len", &b.len()).finish(),
      Self::Ecs(v) => fmt::Debug::fmt(v, f),
      Self::Cookie(v) => fmt::Debug::fmt(v, f),
      Self::Keepalive(v) => fmt::Debug::fmt(v, f),
      Self::Padding(b) => f.debug_struct("Padding").field("len", &b.len()).finish(),
      Self::Ede(v) => fmt::Debug::fmt(v, f),
      Self::Unknown(v) => fmt::Debug::fmt(v, f),
    }
  }
}

impl<'a> EdnsOption<'a> {
  /// Parses one EDNS0 option TLV given its `code` and exact `data` slice.
  pub(crate) fn try_parse(code: u16, data: &'a [u8]) -> Result<Self, ParseError> {
    match code {
      EDNS_OPTION_NSID => Ok(Self::Nsid(data)),
      EDNS_OPTION_DAU => Ok(Self::Dau(data)),
      EDNS_OPTION_DHU => Ok(Self::Dhu(data)),
      EDNS_OPTION_N3U => Ok(Self::N3u(data)),
      EDNS_OPTION_ECS => Ok(Self::Ecs(ClientSubnet::try_parse(data)?)),
      EDNS_OPTION_COOKIE => Ok(Self::Cookie(DnsCookie::try_parse(data)?)),
      EDNS_OPTION_KEEPALIVE => Ok(Self::Keepalive(KeepaliveTimeout::try_parse(data)?)),
      EDNS_OPTION_PADDING => Ok(Self::Padding(data)),
      EDNS_OPTION_EDE => Ok(Self::Ede(ExtendedDnsError::try_parse(data)?)),
      other => Ok(Self::Unknown(UnknownEdnsOption::new(other, data))),
    }
  }

  /// Returns the 16-bit EDNS0 option code for this option.
  #[inline]
  pub const fn code(&self) -> u16 {
    match self {
      Self::Nsid(_) => EDNS_OPTION_NSID,
      Self::Dau(_) => EDNS_OPTION_DAU,
      Self::Dhu(_) => EDNS_OPTION_DHU,
      Self::N3u(_) => EDNS_OPTION_N3U,
      Self::Ecs(_) => EDNS_OPTION_ECS,
      Self::Cookie(_) => EDNS_OPTION_COOKIE,
      Self::Keepalive(_) => EDNS_OPTION_KEEPALIVE,
      Self::Padding(_) => EDNS_OPTION_PADDING,
      Self::Ede(_) => EDNS_OPTION_EDE,
      Self::Unknown(u) => u.code(),
    }
  }
}

/// Zero-allocation EDNS0 option input for [`OptWrite`].
pub type EdnsOptionWrite<'a> = EdnsOption<'a>;

/// Zero-allocation EDNS0 `OPT` pseudo-RR builder input for
/// [`crate::MessageBuilder::push_opt_additional`].
#[derive(Copy, Clone)]
pub struct OptWrite<'a> {
  udp_payload_size: u16,
  extended_rcode_upper: u8,
  version: u8,
  dnssec_ok: bool,
  z_flags: u16,
  options: &'a [EdnsOptionWrite<'a>],
}

impl fmt::Debug for OptWrite<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("OptWrite")
      .field("udp_payload_size", &self.udp_payload_size)
      .field("extended_rcode_upper", &self.extended_rcode_upper)
      .field("version", &self.version)
      .field("dnssec_ok", &self.dnssec_ok)
      .field("z_flags", &self.z_flags)
      .field("options_count", &self.options.len())
      .finish()
  }
}

impl<'a> OptWrite<'a> {
  /// Creates an EDNS0 `OPT` record descriptor with `version = 0`, `DO = false`,
  /// `extended_rcode_upper = 0`, and no options.
  #[inline]
  pub const fn new(udp_payload_size: u16) -> Self {
    Self {
      udp_payload_size,
      extended_rcode_upper: 0,
      version: 0,
      dnssec_ok: false,
      z_flags: 0,
      options: &[],
    }
  }

  /// Sets the upper 8 bits of the 12-bit extended RCODE.
  #[inline]
  #[must_use]
  pub const fn with_extended_rcode_upper(mut self, upper8: u8) -> Self {
    self.extended_rcode_upper = upper8;
    self
  }

  /// Sets the upper 8 bits from a full [`ResponseCode`].
  #[inline]
  #[must_use]
  pub const fn with_extended_rcode(mut self, rcode: ResponseCode) -> Self {
    self.extended_rcode_upper = rcode.edns_upper8();
    self
  }

  /// Sets the EDNS version (`0` for EDNS0).
  #[inline]
  #[must_use]
  pub const fn with_version(mut self, version: u8) -> Self {
    self.version = version;
    self
  }

  /// Sets the `DO` (DNSSEC OK) flag.
  #[inline]
  #[must_use]
  pub const fn with_dnssec_ok(mut self, dnssec_ok: bool) -> Self {
    self.dnssec_ok = dnssec_ok;
    self
  }

  /// Sets the 15-bit reserved `Z` flags (masked to `0x7FFF`).
  #[inline]
  #[must_use]
  pub const fn with_z_flags(mut self, z_flags: u16) -> Self {
    self.z_flags = z_flags & 0x7FFF;
    self
  }

  /// Attaches a slice of EDNS0 options to encode inside `OPT` `RDATA`.
  #[inline]
  #[must_use]
  pub const fn with_options(mut self, options: &'a [EdnsOptionWrite<'a>]) -> Self {
    self.options = options;
    self
  }

  /// Configured UDP payload size.
  #[inline]
  pub const fn udp_payload_size(&self) -> u16 {
    self.udp_payload_size
  }

  /// Configured upper 8 bits of extended RCODE.
  #[inline]
  pub const fn extended_rcode_upper(&self) -> u8 {
    self.extended_rcode_upper
  }

  /// Configured EDNS version.
  #[inline]
  pub const fn version(&self) -> u8 {
    self.version
  }

  /// Configured `DO` bit.
  #[inline]
  pub const fn dnssec_ok(&self) -> bool {
    self.dnssec_ok
  }

  /// Configured 15-bit `Z` flags.
  #[inline]
  pub const fn z_flags(&self) -> u16 {
    self.z_flags
  }

  /// Configured slice of options.
  #[inline]
  pub const fn options(&self) -> &'a [EdnsOptionWrite<'a>] {
    self.options
  }

  /// Packs `(extended_rcode_upper, version, dnssec_ok, z_flags)` into the
  /// 32-bit `OPT` `TTL` wire field.
  #[inline]
  pub const fn raw_ttl(&self) -> u32 {
    let ext = (self.extended_rcode_upper as u32) << 24;
    let ver = (self.version as u32) << 16;
    let do_bit = if self.dnssec_ok { 0x8000u32 } else { 0u32 };
    let z = (self.z_flags & 0x7FFF) as u32;
    ext | ver | do_bit | z
  }
}

/// Encodes one [`EdnsOptionWrite`] TLV through `write_slice`, validating
/// option payload constraints before emitting.
pub(crate) fn encode_edns_option<F>(
  opt: &EdnsOptionWrite<'_>,
  mut write: F,
) -> Result<(), EncodeError>
where
  F: FnMut(&[u8]) -> Result<(), EncodeError>,
{
  let code = opt.code();
  match opt {
    EdnsOption::Nsid(data)
    | EdnsOption::Dau(data)
    | EdnsOption::Dhu(data)
    | EdnsOption::N3u(data)
    | EdnsOption::Padding(data) => {
      let len = u16::try_from(data.len()).map_err(|_| {
        EncodeError::InvalidEdnsOption(EdnsOptionErrorDetail::new(
          code,
          EdnsErrorReason::InvalidLength,
        ))
      })?;
      let [c0, c1] = code.to_be_bytes();
      let [l0, l1] = len.to_be_bytes();
      write(&[c0, c1, l0, l1])?;
      write(data)
    }
    EdnsOption::Unknown(u) => {
      let data = u.data();
      let len = u16::try_from(data.len()).map_err(|_| {
        EncodeError::InvalidEdnsOption(EdnsOptionErrorDetail::new(
          code,
          EdnsErrorReason::InvalidLength,
        ))
      })?;
      // If `Unknown` carries a recognized EDNS0 option code, enforce the same
      // wire validation rules as the corresponding typed variant.
      match EdnsOption::try_parse(code, data) {
        Ok(EdnsOption::Ede(ede)) => {
          if core::str::from_utf8(ede.extra_text_bytes()).is_err() {
            return Err(EncodeError::InvalidEdnsOption(EdnsOptionErrorDetail::new(
              code,
              EdnsErrorReason::InvalidUtf8,
            )));
          }
        }
        Ok(_) => {}
        Err(ParseError::MalformedEdnsOption(detail)) => {
          return Err(EncodeError::InvalidEdnsOption(detail));
        }
        Err(_) => {
          return Err(EncodeError::InvalidEdnsOption(EdnsOptionErrorDetail::new(
            code,
            EdnsErrorReason::InvalidLength,
          )));
        }
      }
      let [c0, c1] = code.to_be_bytes();
      let [l0, l1] = len.to_be_bytes();
      write(&[c0, c1, l0, l1])?;
      write(data)
    }
    EdnsOption::Ecs(ecs) => {
      validate_ecs_fields(
        ecs.family(),
        ecs.source_prefix_len(),
        ecs.scope_prefix_len(),
        ecs.address_bytes(),
      )
      .map_err(|reason| EncodeError::InvalidEdnsOption(EdnsOptionErrorDetail::new(code, reason)))?;
      let total = 4usize
        .checked_add(ecs.address_bytes().len())
        .and_then(|n| u16::try_from(n).ok())
        .ok_or_else(|| {
          EncodeError::InvalidEdnsOption(EdnsOptionErrorDetail::new(
            code,
            EdnsErrorReason::InvalidLength,
          ))
        })?;
      let [c0, c1] = code.to_be_bytes();
      let [l0, l1] = total.to_be_bytes();
      let [f0, f1] = ecs.family().to_be_bytes();
      write(&[
        c0,
        c1,
        l0,
        l1,
        f0,
        f1,
        ecs.source_prefix_len(),
        ecs.scope_prefix_len(),
      ])?;
      write(ecs.address_bytes())
    }
    EdnsOption::Cookie(cookie) => {
      let srv = cookie.server().unwrap_or(&[]);
      if !srv.is_empty() && !(8..=32).contains(&srv.len()) {
        return Err(EncodeError::InvalidEdnsOption(EdnsOptionErrorDetail::new(
          code,
          EdnsErrorReason::InvalidLength,
        )));
      }
      #[allow(clippy::cast_possible_truncation)]
      let len = 8u16.wrapping_add(srv.len() as u16);
      let [c0, c1] = code.to_be_bytes();
      let [l0, l1] = len.to_be_bytes();
      write(&[c0, c1, l0, l1])?;
      write(&cookie.client())?;
      write(srv)
    }
    EdnsOption::Keepalive(ka) => {
      let [c0, c1] = code.to_be_bytes();
      match ka.timeout_100ms() {
        None => write(&[c0, c1, 0, 0]),
        Some(v) => {
          let [v0, v1] = v.to_be_bytes();
          write(&[c0, c1, 0, 2, v0, v1])
        }
      }
    }
    EdnsOption::Ede(ede) => {
      if core::str::from_utf8(ede.extra_text_bytes()).is_err() {
        return Err(EncodeError::InvalidEdnsOption(EdnsOptionErrorDetail::new(
          code,
          EdnsErrorReason::InvalidUtf8,
        )));
      }
      let total = 2usize
        .checked_add(ede.extra_text_bytes().len())
        .and_then(|n| u16::try_from(n).ok())
        .ok_or_else(|| {
          EncodeError::InvalidEdnsOption(EdnsOptionErrorDetail::new(
            code,
            EdnsErrorReason::InvalidLength,
          ))
        })?;
      let [c0, c1] = code.to_be_bytes();
      let [l0, l1] = total.to_be_bytes();
      let [i0, i1] = ede.info_code().to_u16().to_be_bytes();
      write(&[c0, c1, l0, l1, i0, i1])?;
      write(ede.extra_text_bytes())
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::{debug_probe, error::ParseError, message::MessageView, record::RecordRef};
  use core::net::{Ipv4Addr, Ipv6Addr};

  // Appendix B §B.5 V-E1: BADCOOKIE (23) response (header low4=7, OPT upper8=1).
  #[test]
  fn vector_e1_extended_rcode_badcookie() {
    let wire = [
      0xab, 0xcd, 0x80, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x29,
      0x04, 0xd0, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    let view = MessageView::try_parse(&wire).unwrap();
    assert_eq!(view.header().flags().response_code(), ResponseCode::YxRrset);
    assert_eq!(view.extended_rcode(), Ok(ResponseCode::BadCookie));
    assert_eq!(view.extended_rcode().unwrap().to_u16(), 23);
  }

  // Appendix B §B.5 V-E2: combined OPT RR (UDP=1232, ext_upper=1, ver=0, DO=1, ECS + COOKIE + EDE).
  #[test]
  fn vector_e2_combined_opt_options() {
    let rr_wire: [u8; 57] = [
      0x00, 0x00, 0x29, 0x04, 0xd0, 0x01, 0x00, 0x80, 0x00, 0x00, 0x2e, 0x00, 0x08, 0x00, 0x07,
      0x00, 0x01, 0x18, 0x00, 0xc0, 0x00, 0x02, 0x00, 0x0a, 0x00, 0x08, 0x01, 0x02, 0x03, 0x04,
      0x05, 0x06, 0x07, 0x08, 0x00, 0x0f, 0x00, 0x13, 0x00, 0x0f, 0x42, 0x6c, 0x6f, 0x63, 0x6b,
      0x65, 0x64, 0x20, 0x62, 0x79, 0x20, 0x70, 0x6f, 0x6c, 0x69, 0x63, 0x79,
    ];
    let (rr, consumed) = RecordRef::try_parse(&rr_wire, 0).unwrap();
    assert_eq!(consumed, rr_wire.len());

    let opt = OptRef::from_record(rr).unwrap();
    assert_eq!(opt.udp_payload_size(), 1232);
    assert_eq!(opt.extended_rcode_upper(), 1);
    assert_eq!(opt.version(), 0);
    assert!(opt.dnssec_ok());
    assert_eq!(opt.z_flags(), 0);

    let mut opts = opt.options();
    let EdnsOption::Ecs(ecs) = opts.next().unwrap().unwrap() else {
      panic!("expected ECS");
    };
    assert_eq!(ecs.family(), ECS_FAMILY_IPV4);
    assert_eq!(ecs.source_prefix_len(), 24);
    assert_eq!(ecs.scope_prefix_len(), 0);
    assert_eq!(ecs.as_ipv4(), Some(Ipv4Addr::new(192, 0, 2, 0)));

    let EdnsOption::Cookie(cookie) = opts.next().unwrap().unwrap() else {
      panic!("expected COOKIE");
    };
    assert_eq!(cookie.client(), [1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(cookie.server(), None);

    let EdnsOption::Ede(ede) = opts.next().unwrap().unwrap() else {
      panic!("expected EDE");
    };
    assert_eq!(ede.info_code(), EdeCode::Blocked);
    assert_eq!(ede.extra_text(), Ok("Blocked by policy"));
    assert!(opts.next().is_none());

    // Redacted Debug checks (test extra_text markers distinct from `EdeCode::Blocked`).
    debug_probe::assert_withholds_all(&opt, &rr_wire, &["by policy", "policy"]);
    debug_probe::assert_withholds_all(&ede, b"Blocked by policy", &["by policy", "policy"]);
    debug_probe::assert_withholds_all(&EdnsOption::Ede(ede), b"Blocked by policy", &["by policy"]);
    debug_probe::assert_withholds_all(&cookie, &[1, 2, 3, 4, 5, 6, 7, 8], &["\x01\x02\x03\x04"]);
    debug_probe::assert_withholds_all(
      &EdnsOption::Nsid(b"ns-secret-1"),
      b"ns-secret-1",
      &["ns-secret-1"],
    );
  }

  // Appendix B §B.5 V-E3, V-E4, V-E5, V-E6.
  #[test]
  fn vectors_e3_through_e6_ecs_cookie_ede_validation() {
    // V-E3: ECS IPv6 2001:db8:abcd:ef00::/56 scope 48.
    let v_e3 = [
      0x00, 0x02, 0x38, 0x30, 0x20, 0x01, 0x0d, 0xb8, 0xab, 0xcd, 0xef,
    ];
    let ecs6 = ClientSubnet::try_parse(&v_e3).unwrap();
    assert_eq!(ecs6.family(), ECS_FAMILY_IPV6);
    assert_eq!(ecs6.source_prefix_len(), 56);
    assert_eq!(ecs6.scope_prefix_len(), 48);
    assert_eq!(
      ecs6.as_ipv6(),
      Some(Ipv6Addr::new(0x2001, 0x0db8, 0xabcd, 0xef00, 0, 0, 0, 0))
    );

    // V-E4: non-zero trailing bits in /20 & truncated addr for /24.
    assert!(matches!(
      ClientSubnet::try_parse(&[0x00, 0x01, 0x14, 0x00, 0xc0, 0x00, 0x0f]),
      Err(ParseError::MalformedEdnsOption(d))
        if d.code() == EDNS_OPTION_ECS && d.reason() == EdnsErrorReason::NonZeroHostBits
    ));
    assert!(matches!(
      ClientSubnet::try_parse(&[0x00, 0x01, 0x18, 0x00, 0xc0, 0x00]),
      Err(ParseError::MalformedEdnsOption(d))
        if d.code() == EDNS_OPTION_ECS && d.reason() == EdnsErrorReason::InvalidLength
    ));

    // V-E5: malformed COOKIE lengths (12 B and 41 B).
    assert!(matches!(
      DnsCookie::try_parse(&[0u8; 12]),
      Err(ParseError::MalformedEdnsOption(d))
        if d.code() == EDNS_OPTION_COOKIE && d.reason() == EdnsErrorReason::InvalidLength
    ));
    assert!(matches!(
      DnsCookie::try_parse(&[0u8; 41]),
      Err(ParseError::MalformedEdnsOption(d))
        if d.code() == EDNS_OPTION_COOKIE && d.reason() == EdnsErrorReason::InvalidLength
    ));
    // Valid 8B client + 16B server cookie.
    let c24 = DnsCookie::try_parse(&[0x55u8; 24]).unwrap();
    assert_eq!(c24.server().unwrap().len(), 16);

    // V-E6: malformed EDE (1 byte).
    assert!(matches!(
      ExtendedDnsError::try_parse(&[0x00]),
      Err(ParseError::MalformedEdnsOption(d))
        if d.code() == EDNS_OPTION_EDE && d.reason() == EdnsErrorReason::InvalidLength
    ));

    // Keepalive 0 B, 2 B, and invalid 1 B.
    assert_eq!(
      KeepaliveTimeout::try_parse(&[]).unwrap().timeout_100ms(),
      None
    );
    assert_eq!(
      KeepaliveTimeout::try_parse(&[0x01, 0x2c])
        .unwrap()
        .timeout_100ms(),
      Some(300)
    );
    assert!(matches!(
      KeepaliveTimeout::try_parse(&[0x01]),
      Err(ParseError::MalformedEdnsOption(_))
    ));
  }

  #[test]
  fn encode_rejects_malformed_unknown_known_codes_and_invalid_ede_utf8() {
    let mut noop = |_chunk: &[u8]| Ok::<(), EncodeError>(());

    // Unknown carrying known option codes must pass the same wire validators.
    assert!(matches!(
      encode_edns_option(
        &EdnsOption::Unknown(UnknownEdnsOption::new(EDNS_OPTION_COOKIE, &[])),
        &mut noop
      ),
      Err(EncodeError::InvalidEdnsOption(d))
        if d.code() == EDNS_OPTION_COOKIE && d.reason() == EdnsErrorReason::InvalidLength
    ));
    assert!(matches!(
      encode_edns_option(
        &EdnsOption::Unknown(UnknownEdnsOption::new(
          EDNS_OPTION_ECS,
          &[0x00, 0x01, 0x14, 0x00, 0xc0, 0x00, 0x0f]
        )),
        &mut noop
      ),
      Err(EncodeError::InvalidEdnsOption(d))
        if d.code() == EDNS_OPTION_ECS && d.reason() == EdnsErrorReason::NonZeroHostBits
    ));
    assert!(matches!(
      encode_edns_option(
        &EdnsOption::Unknown(UnknownEdnsOption::new(EDNS_OPTION_KEEPALIVE, &[0x01])),
        &mut noop
      ),
      Err(EncodeError::InvalidEdnsOption(d))
        if d.code() == EDNS_OPTION_KEEPALIVE && d.reason() == EdnsErrorReason::InvalidLength
    ));
    assert!(matches!(
      encode_edns_option(
        &EdnsOption::Unknown(UnknownEdnsOption::new(EDNS_OPTION_EDE, &[0x00])),
        &mut noop
      ),
      Err(EncodeError::InvalidEdnsOption(d))
        if d.code() == EDNS_OPTION_EDE && d.reason() == EdnsErrorReason::InvalidLength
    ));

    // Typed EDE and Unknown(15) reject invalid UTF-8 while allowing embedded NUL.
    assert!(matches!(
      encode_edns_option(
        &EdnsOption::Ede(ExtendedDnsError::new(EdeCode::Blocked, &[0xFF])),
        &mut noop
      ),
      Err(EncodeError::InvalidEdnsOption(d))
        if d.code() == EDNS_OPTION_EDE && d.reason() == EdnsErrorReason::InvalidUtf8
    ));
    assert!(matches!(
      encode_edns_option(
        &EdnsOption::Unknown(UnknownEdnsOption::new(
          EDNS_OPTION_EDE,
          &[0x00, 0x0F, 0xFF]
        )),
        &mut noop
      ),
      Err(EncodeError::InvalidEdnsOption(d))
        if d.code() == EDNS_OPTION_EDE && d.reason() == EdnsErrorReason::InvalidUtf8
    ));
    assert!(
      encode_edns_option(
        &EdnsOption::Ede(ExtendedDnsError::new(EdeCode::Blocked, b"ok\0")),
        &mut noop
      )
      .is_ok()
    );
    // Receive-side try_parse retains lossless access to raw non-UTF-8 bytes.
    let raw_ede = ExtendedDnsError::try_parse(&[0x00, 0x0F, 0xFF]).unwrap();
    assert_eq!(raw_ede.extra_text_bytes(), &[0xFF]);
    assert!(raw_ede.extra_text().is_err());

    // Genuinely unknown option codes remain lossless.
    assert!(
      encode_edns_option(
        &EdnsOption::Unknown(UnknownEdnsOption::new(65001, &[0xFF, 0x00])),
        &mut noop
      )
      .is_ok()
    );
  }
}
