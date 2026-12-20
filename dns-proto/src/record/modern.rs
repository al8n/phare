//! Modern web and security resource record views and bare `no_alloc` encoders:
//! `CAA` (RFC 8659), `NAPTR` (RFC 3403), `TLSA` (RFC 6698), and `SSHFP`
//! (RFC 4255).

use crate::{
  builder::MessageBuilder,
  error::{BufferTooShortDetail, CaaErrorReason, EncodeError, ParseError, TrailingRdataDetail},
  name::NameRef,
  record::{
    NameInput,
    core::{checked_rdata_bounds, parse_character_string},
  },
  rtype::ResourceType,
};
use core::fmt;

/// `CAA` resource record view (Certification Authority Authorization,
/// RFC 8659 §4.1).
///
/// RFC 8659 §4.1: "To ensure compatibility with future extensions to CAA, DNS
/// records compliant with this version of the CAA specification MUST clear (set
/// to `0`) all reserved flag bits. Applications that interpret CAA records MUST
/// ignore the value of all reserved flag bits."
///
/// [`fmt::Debug`] is redacted and never prints raw `value` octets.
#[derive(Copy, Clone, Eq, PartialEq, Hash)]
pub struct Caa<'a> {
  flags: u8,
  tag: &'a str,
  value: &'a [u8],
}

impl fmt::Debug for Caa<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Caa")
      .field("flags", &self.flags)
      .field("is_critical", &self.is_critical())
      .field("tag_len", &self.tag.len())
      .field("value_len", &self.value.len())
      .finish()
  }
}

impl<'a> Caa<'a> {
  /// Parses and validates a `CAA` RDATA slice per RFC 8659 §4.1.
  pub fn try_parse(rdata: &'a [u8]) -> Result<Self, ParseError> {
    let Some((&[flags, tag_len], rest)) = rdata.split_first_chunk::<2>() else {
      return Err(ParseError::MalformedCaa(CaaErrorReason::Truncated));
    };
    if tag_len == 0 {
      return Err(ParseError::MalformedCaa(CaaErrorReason::EmptyTag));
    }
    let Some((tag_bytes, value)) = rest.split_at_checked(usize::from(tag_len)) else {
      return Err(ParseError::MalformedCaa(CaaErrorReason::Truncated));
    };
    if !tag_bytes.iter().all(u8::is_ascii_alphanumeric) {
      return Err(ParseError::MalformedCaa(CaaErrorReason::InvalidTagByte));
    }
    let Ok(tag) = core::str::from_utf8(tag_bytes) else {
      return Err(ParseError::MalformedCaa(CaaErrorReason::InvalidTagByte));
    };
    Ok(Self { flags, tag, value })
  }

  /// Raw 8-bit `Flags` wire octet (bit 7 MSB is the issuer-critical flag).
  #[inline]
  pub const fn flags(&self) -> u8 {
    self.flags
  }

  /// Returns `true` when the issuer-critical flag (bit 7, `0x80`) is set.
  #[inline]
  pub const fn is_critical(&self) -> bool {
    (self.flags & 0x80) != 0
  }

  /// Validated non-empty ASCII alphanumeric property tag (for example `"issue"`).
  #[inline]
  pub const fn tag(&self) -> &'a str {
    self.tag
  }

  /// Raw property value octets.
  #[inline]
  pub const fn value(&self) -> &'a [u8] {
    self.value
  }
}

/// Zero-allocation builder input for a `CAA` resource record.
#[derive(Copy, Clone)]
pub struct CaaWrite<'a> {
  critical: bool,
  tag: &'a str,
  value: &'a [u8],
}

impl fmt::Debug for CaaWrite<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("CaaWrite")
      .field("critical", &self.critical)
      .field("tag_len", &self.tag.len())
      .field("value_len", &self.value.len())
      .finish()
  }
}

impl<'a> CaaWrite<'a> {
  /// Constructs a [`CaaWrite`] descriptor (clears all reserved flag bits per
  /// RFC 8659 §4.1).
  #[inline]
  pub const fn new(critical: bool, tag: &'a str, value: &'a [u8]) -> Self {
    Self {
      critical,
      tag,
      value,
    }
  }
}

/// Validates and encodes a [`CaaWrite`] into `builder`.
pub(crate) fn encode_caa_write<const COMP_N: usize>(
  builder: &mut MessageBuilder<'_, COMP_N>,
  caa: &CaaWrite<'_>,
) -> Result<(), EncodeError> {
  let tag_bytes = caa.tag.as_bytes();
  if tag_bytes.is_empty() {
    return Err(EncodeError::InvalidCaa(CaaErrorReason::EmptyTag));
  }
  let Ok(tag_len) = u8::try_from(tag_bytes.len()) else {
    return Err(EncodeError::InvalidCaa(CaaErrorReason::TagTooLong));
  };
  if !tag_bytes.iter().all(u8::is_ascii_alphanumeric) {
    return Err(EncodeError::InvalidCaa(CaaErrorReason::InvalidTagByte));
  }
  let flags = if caa.critical { 0x80u8 } else { 0x00u8 };
  builder.write_slice(&[flags, tag_len])?;
  builder.write_slice(tag_bytes)?;
  builder.write_slice(caa.value)
}

/// `NAPTR` resource record view (Naming Authority Pointer, RFC 3403 §4.1).
///
/// [`fmt::Debug`] is redacted and never prints raw `flags`, `services`,
/// `regexp`, or `replacement` name bytes.
#[derive(Copy, Clone)]
pub struct Naptr<'a> {
  order: u16,
  preference: u16,
  flags: &'a [u8],
  services: &'a [u8],
  regexp: &'a [u8],
  replacement: NameRef<'a>,
}

impl fmt::Debug for Naptr<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Naptr")
      .field("order", &self.order)
      .field("preference", &self.preference)
      .field("flags_len", &self.flags.len())
      .field("services_len", &self.services.len())
      .field("regexp_len", &self.regexp.len())
      .field("replacement", &self.replacement)
      .finish()
  }
}

impl<'a> Naptr<'a> {
  /// Parses a `NAPTR` record's `RDATA` at `rdata_start..rdata_start+rdata_len`
  /// inside `message`, supporting decompression of `replacement` per RFC 3597 §4.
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
    let rdata_prefix = message.get(..rdata_end).unwrap_or(message);
    let rdata = message.get(rdata_start..rdata_end).unwrap_or(&[]);
    let Some((&[o0, o1, p0, p1], rest)) = rdata.split_first_chunk::<4>() else {
      return Err(ParseError::BufferTooShort(BufferTooShortDetail::new(
        4,
        rdata_start,
        rdata_len,
      )));
    };
    let flags_offset = rdata_start.saturating_add(4);
    let (flags, rest) = parse_character_string(rest, flags_offset)?;
    let services_offset = flags_offset.saturating_add(1).saturating_add(flags.len());
    let (services, rest) = parse_character_string(rest, services_offset)?;
    let regexp_offset = services_offset
      .saturating_add(1)
      .saturating_add(services.len());
    let (regexp, rest) = parse_character_string(rest, regexp_offset)?;

    let name_start = rdata_end.saturating_sub(rest.len());
    let (replacement, name_len) =
      NameRef::try_parse_with_min_target(rdata_prefix, name_start, min_pointer_target)?;
    if name_len > rest.len() {
      return Err(ParseError::BufferTooShort(BufferTooShortDetail::new(
        name_len,
        name_start,
        rest.len(),
      )));
    }
    if name_len < rest.len() {
      return Err(ParseError::TrailingRdata(TrailingRdataDetail::new(
        rdata_len
          .saturating_sub(rest.len())
          .saturating_add(name_len),
        rdata_len,
      )));
    }

    Ok(Self {
      order: u16::from_be_bytes([o0, o1]),
      preference: u16::from_be_bytes([p0, p1]),
      flags,
      services,
      regexp,
      replacement,
    })
  }

  /// Processing order (`ORDER`, lower values first).
  #[inline]
  pub const fn order(&self) -> u16 {
    self.order
  }

  /// Preference among records with equal `order`.
  #[inline]
  pub const fn preference(&self) -> u16 {
    self.preference
  }

  /// Raw `FLAGS` `<character-string>` octets.
  #[inline]
  pub const fn flags(&self) -> &'a [u8] {
    self.flags
  }

  /// Raw `SERVICES` `<character-string>` octets.
  #[inline]
  pub const fn services(&self) -> &'a [u8] {
    self.services
  }

  /// Raw `REGEXP` `<character-string>` octets.
  #[inline]
  pub const fn regexp(&self) -> &'a [u8] {
    self.regexp
  }

  /// Replacement domain name (`REPLACEMENT`).
  #[inline]
  pub const fn replacement(&self) -> NameRef<'a> {
    self.replacement
  }
}

/// Zero-allocation builder input for a `NAPTR` resource record.
#[derive(Copy, Clone)]
pub struct NaptrWrite<'a> {
  order: u16,
  preference: u16,
  flags: &'a [u8],
  services: &'a [u8],
  regexp: &'a [u8],
  replacement: NameInput<'a>,
}

impl fmt::Debug for NaptrWrite<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("NaptrWrite")
      .field("order", &self.order)
      .field("preference", &self.preference)
      .field("flags_len", &self.flags.len())
      .field("services_len", &self.services.len())
      .field("regexp_len", &self.regexp.len())
      .field("replacement", &self.replacement)
      .finish()
  }
}

impl<'a> NaptrWrite<'a> {
  /// Constructs a [`NaptrWrite`] descriptor (`flags`, `services`, and `regexp`
  /// must each be `<= 255` octets).
  #[inline]
  pub const fn new(
    order: u16,
    preference: u16,
    flags: &'a [u8],
    services: &'a [u8],
    regexp: &'a [u8],
    replacement: NameInput<'a>,
  ) -> Self {
    Self {
      order,
      preference,
      flags,
      services,
      regexp,
      replacement,
    }
  }
}

/// Encodes a [`NaptrWrite`] into `builder`, emitting `replacement` uncompressed
/// per RFC 3597 §4.
pub(crate) fn encode_naptr_write<const COMP_N: usize>(
  builder: &mut MessageBuilder<'_, COMP_N>,
  naptr: &NaptrWrite<'_>,
) -> Result<(), EncodeError> {
  let Ok(flags_len) = u8::try_from(naptr.flags.len()) else {
    return Err(EncodeError::InvalidRdata(ResourceType::Naptr));
  };
  let Ok(services_len) = u8::try_from(naptr.services.len()) else {
    return Err(EncodeError::InvalidRdata(ResourceType::Naptr));
  };
  let Ok(regexp_len) = u8::try_from(naptr.regexp.len()) else {
    return Err(EncodeError::InvalidRdata(ResourceType::Naptr));
  };
  let [o0, o1] = naptr.order.to_be_bytes();
  let [p0, p1] = naptr.preference.to_be_bytes();
  builder.write_slice(&[o0, o1, p0, p1])?;
  builder.write_u8(flags_len)?;
  builder.write_slice(naptr.flags)?;
  builder.write_u8(services_len)?;
  builder.write_slice(naptr.services)?;
  builder.write_u8(regexp_len)?;
  builder.write_slice(naptr.regexp)?;
  builder.write_name(&naptr.replacement, false)
}

/// `TLSA` resource record view (DANE TLS Authentication, RFC 6698 §2.1).
///
/// [`fmt::Debug`] is redacted and never prints certificate association bytes.
#[derive(Copy, Clone, Eq, PartialEq, Hash)]
pub struct Tlsa<'a> {
  cert_usage: u8,
  selector: u8,
  matching_type: u8,
  cert_assoc_data: &'a [u8],
}

impl fmt::Debug for Tlsa<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Tlsa")
      .field("cert_usage", &self.cert_usage)
      .field("selector", &self.selector)
      .field("matching_type", &self.matching_type)
      .field("cert_assoc_data_len", &self.cert_assoc_data.len())
      .finish()
  }
}

impl<'a> Tlsa<'a> {
  /// Constructs a [`Tlsa`] value (also usable as builder input).
  #[inline]
  pub const fn new(
    cert_usage: u8,
    selector: u8,
    matching_type: u8,
    cert_assoc_data: &'a [u8],
  ) -> Self {
    Self {
      cert_usage,
      selector,
      matching_type,
      cert_assoc_data,
    }
  }

  /// Parses a `TLSA` RDATA slice (`len >= 3`).
  pub fn try_parse(rdata: &'a [u8]) -> Result<Self, ParseError> {
    let Some((&[cert_usage, selector, matching_type], cert_assoc_data)) =
      rdata.split_first_chunk::<3>()
    else {
      return Err(ParseError::MalformedRdata(ResourceType::Tlsa));
    };
    Ok(Self {
      cert_usage,
      selector,
      matching_type,
      cert_assoc_data,
    })
  }

  /// Certificate Usage field (`0..=3` defined by RFC 6698 / RFC 7218).
  #[inline]
  pub const fn cert_usage(&self) -> u8 {
    self.cert_usage
  }

  /// Selector field (`0` = full certificate, `1` = SubjectPublicKeyInfo).
  #[inline]
  pub const fn selector(&self) -> u8 {
    self.selector
  }

  /// Matching Type field (`0` = exact, `1` = SHA-256, `2` = SHA-512).
  #[inline]
  pub const fn matching_type(&self) -> u8 {
    self.matching_type
  }

  /// Raw Certificate Association Data octets.
  #[inline]
  pub const fn cert_assoc_data(&self) -> &'a [u8] {
    self.cert_assoc_data
  }
}

/// Zero-allocation builder input for a `TLSA` resource record.
pub type TlsaWrite<'a> = Tlsa<'a>;

/// `SSHFP` resource record view (SSH Public Key Fingerprint, RFC 4255 §3.1).
///
/// [`fmt::Debug`] is redacted and never prints raw fingerprint octets.
#[derive(Copy, Clone, Eq, PartialEq, Hash)]
pub struct Sshfp<'a> {
  algorithm: u8,
  fp_type: u8,
  fingerprint: &'a [u8],
}

impl fmt::Debug for Sshfp<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Sshfp")
      .field("algorithm", &self.algorithm)
      .field("fp_type", &self.fp_type)
      .field("fingerprint_len", &self.fingerprint.len())
      .finish()
  }
}

impl<'a> Sshfp<'a> {
  /// Constructs an [`Sshfp`] value (also usable as builder input).
  #[inline]
  pub const fn new(algorithm: u8, fp_type: u8, fingerprint: &'a [u8]) -> Self {
    Self {
      algorithm,
      fp_type,
      fingerprint,
    }
  }

  /// Parses an `SSHFP` RDATA slice (`len >= 2`).
  pub fn try_parse(rdata: &'a [u8]) -> Result<Self, ParseError> {
    let Some((&[algorithm, fp_type], fingerprint)) = rdata.split_first_chunk::<2>() else {
      return Err(ParseError::MalformedRdata(ResourceType::Sshfp));
    };
    Ok(Self {
      algorithm,
      fp_type,
      fingerprint,
    })
  }

  /// Public key algorithm number (`1` = RSA, `2` = DSA, `3` = ECDSA, `4` = Ed25519).
  #[inline]
  pub const fn algorithm(&self) -> u8 {
    self.algorithm
  }

  /// Fingerprint hash type (`1` = SHA-1, `2` = SHA-256).
  #[inline]
  pub const fn fp_type(&self) -> u8 {
    self.fp_type
  }

  /// Raw fingerprint digest octets.
  #[inline]
  pub const fn fingerprint(&self) -> &'a [u8] {
    self.fingerprint
  }
}

/// Zero-allocation builder input for an `SSHFP` resource record.
pub type SshfpWrite<'a> = Sshfp<'a>;

#[cfg(test)]
mod tests {
  use super::*;
  use crate::{
    CanonicalRdataForm, DnsClass, Header, MessageBuilder, MessageView, Rdata, RdataWrite,
    RecordSection, debug_probe,
  };

  // Appendix B §B.7 V-C1 & V-C2: CAA valid critical issue + malformed empty/hyphen tag.
  #[test]
  fn vectors_c1_and_c2_caa_parse_and_encode() {
    let v_c1: [u8; 22] = [
      0x80, 0x05, 0x69, 0x73, 0x73, 0x75, 0x65, 0x6c, 0x65, 0x74, 0x73, 0x65, 0x6e, 0x63, 0x72,
      0x79, 0x70, 0x74, 0x2e, 0x6f, 0x72, 0x67,
    ];
    let caa = Caa::try_parse(&v_c1).unwrap();
    assert_eq!(caa.flags(), 0x80);
    assert!(caa.is_critical());
    assert_eq!(caa.tag(), "issue");
    assert_eq!(caa.value(), b"letsencrypt.org");
    debug_probe::assert_withholds_all(&caa, &v_c1, &["issue", "letsencrypt"]);
    let secret_tag = b"\x00\x06SECRET";
    let secret_caa = Caa::try_parse(secret_tag).unwrap();
    debug_probe::assert_withholds_all(&secret_caa, secret_tag, &["SECRET"]);

    // Reserved flag bits ignored on read.
    let mut with_reserved = v_c1;
    with_reserved[0] = 0x7F;
    let caa_res = Caa::try_parse(&with_reserved).unwrap();
    assert!(!caa_res.is_critical());
    assert_eq!(caa_res.flags(), 0x7F);

    // V-C2: empty tag & '-' in tag rejected.
    assert_eq!(
      Caa::try_parse(&[0x00, 0x00, 0x61, 0x62, 0x63]),
      Err(ParseError::MalformedCaa(CaaErrorReason::EmptyTag))
    );
    assert_eq!(
      Caa::try_parse(&[0x00, 0x03, 0x61, 0x2d, 0x62]),
      Err(ParseError::MalformedCaa(CaaErrorReason::InvalidTagByte))
    );

    // Round-trip encode matches V-C1 byte-for-byte.
    let mut out = [0u8; 128];
    let mut b = MessageBuilder::<8>::try_new(&mut out, Header::query(1)).unwrap();
    b.push_record(
      RecordSection::Answer,
      "example.com.",
      ResourceType::Caa,
      DnsClass::In,
      3600,
      &RdataWrite::Caa(CaaWrite::new(true, "issue", b"letsencrypt.org")),
    )
    .unwrap();
    let n = b.finish().unwrap();
    let view = MessageView::try_parse(&out[..n]).unwrap();
    assert_eq!(view.answers().next().unwrap().rdata(), &v_c1);
  }

  #[test]
  fn naptr_tlsa_sshfp_roundtrip_and_redaction() {
    let mut out = [0u8; 256];
    let mut b = MessageBuilder::<16>::try_new(&mut out, Header::query(42)).unwrap();
    b.push_record(
      RecordSection::Answer,
      "example.com.",
      ResourceType::Naptr,
      DnsClass::In,
      60,
      &RdataWrite::Naptr(NaptrWrite::new(
        100,
        10,
        b"S",
        b"SIP+D2U",
        b"",
        "_sip._udp.example.com.".into(),
      )),
    )
    .unwrap();
    b.push_record(
      RecordSection::Answer,
      "_443._tcp.example.com.",
      ResourceType::Tlsa,
      DnsClass::In,
      60,
      &RdataWrite::Tlsa(TlsaWrite::new(3, 1, 1, b"cert-hash-secret")),
    )
    .unwrap();
    b.push_record(
      RecordSection::Answer,
      "host.example.com.",
      ResourceType::Sshfp,
      DnsClass::In,
      60,
      &RdataWrite::Sshfp(SshfpWrite::new(4, 2, b"ssh-fp-secret")),
    )
    .unwrap();
    let n = b.finish().unwrap();

    let view = MessageView::try_parse(&out[..n]).unwrap();
    let mut ans = view.answers();
    let rr_naptr = ans.next().unwrap();
    let Rdata::Naptr(naptr) = rr_naptr.rdata_view().unwrap() else {
      panic!("expected NAPTR");
    };
    assert_eq!(naptr.order(), 100);
    assert_eq!(naptr.preference(), 10);
    assert_eq!(naptr.flags(), b"S");
    assert_eq!(naptr.services(), b"SIP+D2U");
    assert_eq!(naptr.regexp(), b"");
    assert!(naptr.replacement().as_uncompressed_wire().is_some());
    debug_probe::assert_withholds_all(&naptr, rr_naptr.rdata(), &["SIP+D2U"]);

    // Canonical NAPTR decompression path succeeds on NAPTR.
    let mut canon = [0u8; 128];
    let cn = rr_naptr
      .write_canonical_rdata_into(CanonicalRdataForm::UNICAST_CANONICAL, &mut canon)
      .unwrap();
    assert_eq!(&canon[..cn], rr_naptr.rdata());

    let rr_tlsa = ans.next().unwrap();
    let Rdata::Tlsa(tlsa) = rr_tlsa.rdata_view().unwrap() else {
      panic!("expected TLSA");
    };
    assert_eq!(
      (tlsa.cert_usage(), tlsa.selector(), tlsa.matching_type()),
      (3, 1, 1)
    );
    assert_eq!(tlsa.cert_assoc_data(), b"cert-hash-secret");
    debug_probe::assert_withholds_all(&tlsa, b"cert-hash-secret", &["cert-hash-secret"]);

    let rr_sshfp = ans.next().unwrap();
    let Rdata::Sshfp(sshfp) = rr_sshfp.rdata_view().unwrap() else {
      panic!("expected SSHFP");
    };
    assert_eq!((sshfp.algorithm(), sshfp.fp_type()), (4, 2));
    assert_eq!(sshfp.fingerprint(), b"ssh-fp-secret");
    debug_probe::assert_withholds_all(&sshfp, b"ssh-fp-secret", &["ssh-fp-secret"]);

    // Truncated TLSA/SSHFP rejected.
    assert_eq!(
      Tlsa::try_parse(&[3, 1]),
      Err(ParseError::MalformedRdata(ResourceType::Tlsa))
    );
    assert_eq!(
      Sshfp::try_parse(&[4]),
      Err(ParseError::MalformedRdata(ResourceType::Sshfp))
    );
  }
}
