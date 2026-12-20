//! Zero-copy DNS resource record framing ([`RecordRef`]), typed RDATA views
//! ([`Rdata`]), bare `no_alloc` RDATA encoders ([`RdataWrite`]), and unified
//! RFC 3597 §4 / RFC 6762 §18.14 canonical RDATA decompression
//! ([`CanonicalRdataForm`]).

mod core;
mod dnssec;
mod modern;
mod nsec;
mod svcb;

pub use self::core::{
  A, Aaaa, Cname, Dname, Hinfo, Mx, Ns, Ptr, Serial, Soa, Srv, Txt, TxtSegments,
};
pub use dnssec::{
  Dnskey, DnskeyWrite, Ds, DsWrite, Nsec3, Nsec3Param, Nsec3ParamWrite, Nsec3Write, Rrsig,
  RrsigWrite, Tsig, TsigWrite,
};
pub use modern::{Caa, CaaWrite, Naptr, NaptrWrite, Sshfp, SshfpWrite, Tlsa, TlsaWrite};
pub use nsec::{Nsec, NsecTypes, TypeBitmap};
pub use svcb::{
  AlpnList, Ipv4Hints, Ipv6Hints, MandatoryKeys, SVC_PARAM_ALPN, SVC_PARAM_DOHPATH, SVC_PARAM_ECH,
  SVC_PARAM_INVALID, SVC_PARAM_IPV4HINT, SVC_PARAM_IPV6HINT, SVC_PARAM_MANDATORY,
  SVC_PARAM_NO_DEFAULT_ALPN, SVC_PARAM_PORT, SvcParam, SvcParamWrite, SvcParams, Svcb, SvcbWrite,
  UnknownSvcParam,
};

use crate::{
  builder::{MessageBuilder, WireName},
  class::{DnsClass, MdnsClass},
  constants::{HEADER_SIZE, MAX_LABELS, MAX_NAME_BYTES},
  edns::OptRef,
  error::{
    BufferTooShortDetail, BufferTooSmallDetail, CanonicalRdataError, EncodeError, ParseError,
    RdlengthOverrunDetail, TrailingRdataDetail,
  },
  name::{NameCase, NameRef},
  rtype::{CompressionProfile, LeadNamesLayout, RdataCompression, ResourceType},
};
use ::core::{
  fmt,
  net::{Ipv4Addr, Ipv6Addr},
};

/// Zero-copy domain-name input for [`RdataWrite`] variants that embed names.
///
/// [`fmt::Debug`] is redacted and never prints raw name bytes.
#[derive(Copy, Clone)]
pub enum NameInput<'a> {
  /// RFC 1035 §5.1 presentation string (`"example.com."`).
  Str(&'a str),
  /// Zero-copy wire reference from another parsed message or owned `Name`.
  Ref(NameRef<'a>),
  /// Arbitrary raw 8-bit label slices.
  Labels(&'a [&'a [u8]]),
}

impl fmt::Debug for NameInput<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Str(s) => f.debug_struct("Str").field("len", &s.len()).finish(),
      Self::Ref(r) => fmt::Debug::fmt(r, f),
      Self::Labels(l) => f.debug_struct("Labels").field("count", &l.len()).finish(),
    }
  }
}

impl<'a> From<&'a str> for NameInput<'a> {
  #[inline]
  fn from(s: &'a str) -> Self {
    Self::Str(s)
  }
}

impl<'a> From<NameRef<'a>> for NameInput<'a> {
  #[inline]
  fn from(r: NameRef<'a>) -> Self {
    Self::Ref(r)
  }
}

impl<'a> From<&'a [&'a [u8]]> for NameInput<'a> {
  #[inline]
  fn from(labels: &'a [&'a [u8]]) -> Self {
    Self::Labels(labels)
  }
}

cfg_heap! {
  impl<'a> From<&'a crate::name::Name> for NameInput<'a> {
    #[inline]
    fn from(name: &'a crate::name::Name) -> Self {
      Self::Ref(name.as_name_ref())
    }
  }
}

impl WireName for NameInput<'_> {
  fn collect_labels<'b>(
    &'b self,
    scratch: &'b mut [u8; MAX_NAME_BYTES],
    out_labels: &mut [&'b [u8]; MAX_LABELS],
  ) -> Result<usize, EncodeError> {
    match self {
      Self::Str(s) => s.collect_labels(scratch, out_labels),
      Self::Ref(r) => r.collect_labels(scratch, out_labels),
      Self::Labels(labels) => labels.collect_labels(scratch, out_labels),
    }
  }
}

/// Enclosing-message placement and direction context for `TSIG` validation on a
/// [`RecordRef`].
#[derive(Copy, Clone, Eq, PartialEq)]
pub(crate) enum TsigContext {
  /// Standalone `RecordRef::try_parse` with no enclosing message header/sections.
  Standalone,
  /// Message-backed record that is not the unique final Additional `TSIG`.
  MessageInvalidPlacement,
  /// Unique final Additional `TSIG` inside a DNS request (`QR` clear).
  MessageValidRequest,
  /// Unique final Additional `TSIG` inside a DNS response (`QR` set).
  MessageValidResponse,
}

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
  tsig_context: TsigContext,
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
    Self::try_parse_with_min_target(message, offset, 0, TsigContext::Standalone)
  }

  /// Parses one resource record inside a full DNS message where compression
  /// pointers must target offsets at or after [`HEADER_SIZE`].
  pub(crate) fn try_parse_in_message(
    message: &'a [u8],
    offset: usize,
  ) -> Result<(Self, usize), ParseError> {
    Self::try_parse_in_message_with_tsig_context(
      message,
      offset,
      TsigContext::MessageInvalidPlacement,
    )
  }

  /// Parses one resource record inside a full DNS message with explicit `TSIG`
  /// placement and direction context.
  pub(crate) fn try_parse_in_message_with_tsig_context(
    message: &'a [u8],
    offset: usize,
    tsig_context: TsigContext,
  ) -> Result<(Self, usize), ParseError> {
    #[allow(clippy::cast_possible_truncation)]
    Self::try_parse_with_min_target(message, offset, HEADER_SIZE as u16, tsig_context)
  }

  fn try_parse_with_min_target(
    message: &'a [u8],
    offset: usize,
    min_pointer_target: u16,
    tsig_context: TsigContext,
  ) -> Result<(Self, usize), ParseError> {
    let (name, name_len) = NameRef::try_parse_with_min_target(message, offset, min_pointer_target)?;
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
        tsig_context,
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

  /// Returns `true` when the base 15-bit class (ignoring mDNS bit 15) is `IN`.
  #[inline]
  const fn is_in_class(&self) -> bool {
    matches!(self.mdns_class().class(), DnsClass::In)
  }

  /// Parses and validates a `TSIG` record's wire fields (`CLASS` `ANY`, zero
  /// `TTL`, valid owner key name, unique final Additional placement when
  /// message-backed, uncompressed `Algorithm Name`, `BADTIME` 6-byte
  /// `Other Data`, and `QR`-dependent `Error` and `Other Data` constraints per
  /// RFC 8945 §4.2 and §5.1).
  pub(crate) fn parse_tsig(&self) -> Result<Tsig<'a>, ParseError> {
    if self.raw_rclass != DnsClass::Any.to_u16() || self.ttl != 0 {
      return Err(ParseError::MalformedRdata(ResourceType::Tsig));
    }
    let start = usize::from(self.rdata_start);
    let len = usize::from(self.rdlength);
    match self.tsig_context {
      TsigContext::MessageInvalidPlacement => Err(ParseError::MalformedRdata(ResourceType::Tsig)),
      TsigContext::Standalone => {
        let _ = self.name.validate()?;
        Tsig::try_parse(self.message, start, len)
      }
      TsigContext::MessageValidRequest => {
        let _ = self.name.validate()?;
        let tsig = Tsig::try_parse(self.message, start, len)?;
        tsig.validate_message_direction(false)?;
        Ok(tsig)
      }
      TsigContext::MessageValidResponse => {
        let _ = self.name.validate()?;
        let tsig = Tsig::try_parse(self.message, start, len)?;
        tsig.validate_message_direction(true)?;
        Ok(tsig)
      }
    }
  }

  /// Parses and validates this record's `RDATA` according to [`Self::rtype`]
  /// and [`Self::rclass`].
  ///
  /// Internet-only address records (`A`, `AAAA`) are parsed as typed views only
  /// when the base class is `IN` (including mDNS bit-15 Cache-Flush `IN`);
  /// other classes (such as Chaos `CH A`) are preserved transparently as
  /// [`Rdata::Other`] per RFC 3597 §§2–3.
  pub fn rdata_view(&self) -> Result<Rdata<'a>, ParseError> {
    let start = usize::from(self.rdata_start);
    let len = usize::from(self.rdlength);
    let raw = self.rdata();
    let min_ptr = self.name.min_pointer_target();
    let is_in = self.is_in_class();
    match self.rtype {
      ResourceType::A if is_in => Ok(Rdata::A(A::try_parse(raw)?)),
      ResourceType::Aaaa if is_in => Ok(Rdata::Aaaa(Aaaa::try_parse(raw)?)),
      ResourceType::Ns => Ok(Rdata::Ns(Ns::try_parse_with_min_target(
        self.message,
        start,
        len,
        min_ptr,
      )?)),
      ResourceType::Cname => Ok(Rdata::Cname(Cname::try_parse_with_min_target(
        self.message,
        start,
        len,
        min_ptr,
      )?)),
      ResourceType::Soa => Ok(Rdata::Soa(Soa::try_parse_with_min_target(
        self.message,
        start,
        len,
        min_ptr,
      )?)),
      ResourceType::Ptr => Ok(Rdata::Ptr(Ptr::try_parse_with_min_target(
        self.message,
        start,
        len,
        min_ptr,
      )?)),
      ResourceType::Hinfo => Ok(Rdata::Hinfo(Hinfo::try_parse(raw)?)),
      ResourceType::Mx => Ok(Rdata::Mx(Mx::try_parse_with_min_target(
        self.message,
        start,
        len,
        min_ptr,
      )?)),
      ResourceType::Txt => Ok(Rdata::Txt(Txt::try_parse(raw)?)),
      ResourceType::Srv => Ok(Rdata::Srv(Srv::try_parse_with_min_target(
        self.message,
        start,
        len,
        min_ptr,
      )?)),
      ResourceType::Dname => Ok(Rdata::Dname(Dname::try_parse_with_min_target(
        self.message,
        start,
        len,
        min_ptr,
      )?)),
      ResourceType::Nsec => Ok(Rdata::Nsec(Nsec::try_parse_with_min_target(
        self.message,
        start,
        len,
        min_ptr,
      )?)),
      ResourceType::Svcb if is_in => Ok(Rdata::Svcb(Svcb::try_parse(self.message, start, len)?)),
      ResourceType::Https if is_in => Ok(Rdata::Https(Svcb::try_parse(self.message, start, len)?)),
      ResourceType::Caa => Ok(Rdata::Caa(Caa::try_parse(raw)?)),
      ResourceType::Naptr => Ok(Rdata::Naptr(Naptr::try_parse_with_min_target(
        self.message,
        start,
        len,
        min_ptr,
      )?)),
      ResourceType::Tlsa => Ok(Rdata::Tlsa(Tlsa::try_parse(raw)?)),
      ResourceType::Sshfp => Ok(Rdata::Sshfp(Sshfp::try_parse(raw)?)),
      ResourceType::Ds => Ok(Rdata::Ds(Ds::try_parse(raw)?)),
      ResourceType::Rrsig => Ok(Rdata::Rrsig(Rrsig::try_parse(self.message, start, len)?)),
      ResourceType::Dnskey => Ok(Rdata::Dnskey(Dnskey::try_parse(raw)?)),
      ResourceType::Nsec3 => Ok(Rdata::Nsec3(Nsec3::try_parse(raw)?)),
      ResourceType::Nsec3Param => Ok(Rdata::Nsec3Param(Nsec3Param::try_parse(raw)?)),
      ResourceType::Tsig => Ok(Rdata::Tsig(self.parse_tsig()?)),
      ResourceType::Opt => Ok(Rdata::Opt(OptRef::from_record(*self)?)),
      _ => Ok(Rdata::Other(raw)),
    }
  }

  /// Expands this record's `RDATA` into self-contained canonical wire form
  /// inside `out` on bare `no_std`, returning total bytes written.
  ///
  /// Applies the exact compression table for `form.profile()`
  /// (`CompressionProfile::UnicastReceive` per RFC 3597 §4 or
  /// `CompressionProfile::Mdns` per RFC 6762 §18.14), expands eligible embedded
  /// domain names under `form.case()`, validates known core RDATA framing,
  /// and leaves opaque types verbatim without sniffing `0xC0`.
  pub fn write_canonical_rdata_into(
    &self,
    form: CanonicalRdataForm,
    out: &mut [u8],
  ) -> Result<usize, CanonicalRdataError> {
    let mut sink = SliceSink {
      buf: out,
      len: 0,
      overflow: false,
    };
    self.write_canonical_rdata_sink(form, &mut sink)?;
    if sink.overflow {
      return Err(CanonicalRdataError::BufferTooSmall(
        BufferTooSmallDetail::new(sink.len, out.len()),
      ));
    }
    Ok(sink.len)
  }

  cfg_heap! {
    /// Expands this record's `RDATA` into self-contained canonical wire form,
    /// appending to `out`.
    ///
    /// Leaves `out` unchanged on parse error.
    pub fn write_canonical_rdata_vec(
      &self,
      form: CanonicalRdataForm,
      out: &mut std::vec::Vec<u8>,
    ) -> Result<(), ParseError> {
      let start_len = out.len();
      let mut sink = VecSink { out };
      match self.write_canonical_rdata_sink(form, &mut sink) {
        Ok(()) => Ok(()),
        Err(CanonicalRdataError::Parse(err)) => {
          out.truncate(start_len);
          Err(err)
        }
        Err(CanonicalRdataError::BufferTooSmall(_)) => Ok(()),
      }
    }
  }

  cfg_cower_heap! {
    /// Returns this record's `RDATA` in self-contained canonical wire form as a
    /// [`cower::Cow<'a, [u8], P>`](cower::Cow).
    ///
    /// Borrows `self.rdata()` directly with zero heap allocation whenever
    /// canonical encoding produces the exact input wire bytes (and borrows
    /// static `&[0x00]` when normalizing empty `TXT`). Runs the exact same
    /// validation, class-awareness, and case-folding rules as
    /// [`Self::write_canonical_rdata_into`].
    pub fn canonical_rdata_to_cower<P>(
      &self,
      form: CanonicalRdataForm,
    ) -> Result<cower::Cow<'a, [u8], P>, ParseError>
    where
      P: ?Sized,
      [u8]: cower::ToOwned<P>,
      <[u8] as cower::ToOwned<P>>::Owned: From<std::vec::Vec<u8>>,
    {
      let raw = self.rdata();
      if self.rtype == ResourceType::Txt && raw.is_empty() && form.normalise_empty_txt() {
        return Ok(cower::Cow::borrowed(&[0u8]));
      }

      let mut probe = MatchesRawSink {
        raw,
        pos: 0,
        total_len: 0,
        matches: true,
      };
      match self.write_canonical_rdata_sink(form, &mut probe) {
        Ok(()) => {}
        Err(CanonicalRdataError::Parse(err)) => return Err(err),
        Err(CanonicalRdataError::BufferTooSmall(_)) => {}
      }
      if probe.matches && probe.pos == raw.len() {
        return Ok(cower::Cow::borrowed(raw));
      }

      let mut out = std::vec::Vec::with_capacity(probe.total_len);
      self.write_canonical_rdata_vec(form, &mut out)?;
      Ok(cower::Cow::owned(out.into()))
    }
  }

  fn write_canonical_rdata_sink<S: CanonicalSink>(
    &self,
    form: CanonicalRdataForm,
    sink: &mut S,
  ) -> Result<(), CanonicalRdataError> {
    let raw = self.rdata();
    let is_in = self.is_in_class();
    match self.rtype {
      ResourceType::Txt => {
        let _ = Txt::try_parse(raw)?;
        if raw.is_empty() && form.normalise_empty_txt() {
          sink.write_slice(&[0u8])
        } else {
          sink.write_slice(raw)
        }
      }
      ResourceType::A if is_in => {
        let _ = A::try_parse(raw)?;
        sink.write_slice(raw)
      }
      ResourceType::Aaaa if is_in => {
        let _ = Aaaa::try_parse(raw)?;
        sink.write_slice(raw)
      }
      ResourceType::Hinfo => {
        let _ = Hinfo::try_parse(raw)?;
        sink.write_slice(raw)
      }
      ResourceType::Svcb | ResourceType::Https if is_in => {
        let start = usize::from(self.rdata_start);
        let len = usize::from(self.rdlength);
        let _ = Svcb::try_parse(self.message, start, len)?;
        sink.write_slice(raw)
      }
      ResourceType::Caa => {
        let _ = Caa::try_parse(raw)?;
        sink.write_slice(raw)
      }
      ResourceType::Tlsa => {
        let _ = Tlsa::try_parse(raw)?;
        sink.write_slice(raw)
      }
      ResourceType::Sshfp => {
        let _ = Sshfp::try_parse(raw)?;
        sink.write_slice(raw)
      }
      ResourceType::Ds => {
        let _ = Ds::try_parse(raw)?;
        sink.write_slice(raw)
      }
      ResourceType::Dnskey => {
        let _ = Dnskey::try_parse(raw)?;
        sink.write_slice(raw)
      }
      ResourceType::Nsec3 => {
        let _ = Nsec3::try_parse(raw)?;
        sink.write_slice(raw)
      }
      ResourceType::Nsec3Param => {
        let _ = Nsec3Param::try_parse(raw)?;
        sink.write_slice(raw)
      }
      ResourceType::Tsig => {
        let _ = self.parse_tsig()?;
        sink.write_slice(raw)
      }
      _ => {
        let layout = Self::known_canonical_layout(self.rtype);
        let allow_compression = !matches!(
          self.rtype.rdata_compression(form.profile()),
          RdataCompression::Opaque
        );
        let name_case = self.canonical_name_case(form, allow_compression);
        match layout {
          RdataCompression::Opaque => sink.write_slice(raw),
          RdataCompression::LeadNames(lead_layout) => {
            let rdata_start = usize::from(self.rdata_start);
            let rdlen = usize::from(self.rdlength);
            let rdata_end = rdata_start.saturating_add(rdlen);
            let rdata_prefix = self.message.get(..rdata_end).unwrap_or(self.message);
            let lead = lead_layout.lead();
            if lead > rdlen {
              return Err(CanonicalRdataError::Parse(ParseError::BufferTooShort(
                BufferTooShortDetail::new(lead, rdata_start, rdlen),
              )));
            }
            let mut cursor = rdata_start.saturating_add(lead);
            sink.write_slice(self.message.get(rdata_start..cursor).unwrap_or(&[]))?;

            let mut name_buf = [0u8; MAX_NAME_BYTES];
            let min_ptr = self.name.min_pointer_target();
            for _ in 0..lead_layout.names() {
              let (name, consumed) = if allow_compression {
                NameRef::try_parse_with_min_target(rdata_prefix, cursor, min_ptr)?
              } else {
                NameRef::try_parse_uncompressed(rdata_prefix, cursor)?
              };
              let next_cursor = cursor.saturating_add(consumed);
              if next_cursor > rdata_end {
                return Err(CanonicalRdataError::Parse(ParseError::BufferTooShort(
                  BufferTooShortDetail::new(consumed, cursor, rdata_end.saturating_sub(cursor)),
                )));
              }
              if let Some(wire) = name.as_uncompressed_wire()
                && (name_case == NameCase::Preserve || !wire.iter().any(u8::is_ascii_uppercase))
              {
                sink.write_slice(wire)?;
              } else {
                let expanded_len = name.write_wire_into(&mut name_buf, name_case)?;
                sink.write_slice(name_buf.get(..expanded_len).unwrap_or(&[]))?;
              }
              cursor = next_cursor;
            }

            let rem = self.message.get(cursor..rdata_end).unwrap_or(&[]);
            self.validate_lead_names_tail(rdata_start, rdlen, cursor, rem)?;
            sink.write_slice(rem)
          }
          RdataCompression::Naptr => {
            let rdata_start = usize::from(self.rdata_start);
            let rdlen = usize::from(self.rdlength);
            let rdata_end = rdata_start.saturating_add(rdlen);
            let rdata_prefix = self.message.get(..rdata_end).unwrap_or(self.message);
            if rdlen < 4 {
              return Err(CanonicalRdataError::Parse(ParseError::BufferTooShort(
                BufferTooShortDetail::new(4, rdata_start, rdlen),
              )));
            }
            let mut cursor = rdata_start.saturating_add(4);
            sink.write_slice(self.message.get(rdata_start..cursor).unwrap_or(&[]))?;

            // Three `<character-string>` fields: flags, services, regexp.
            for _ in 0..3 {
              let rem = self.message.get(cursor..rdata_end).unwrap_or(&[]);
              let (val, _) = self::core::parse_character_string(rem, cursor)?;
              let step = 1usize.saturating_add(val.len());
              let next_cursor = cursor.saturating_add(step);
              sink.write_slice(self.message.get(cursor..next_cursor).unwrap_or(&[]))?;
              cursor = next_cursor;
            }

            let min_ptr = self.name.min_pointer_target();
            let (replacement, consumed) = if allow_compression {
              NameRef::try_parse_with_min_target(rdata_prefix, cursor, min_ptr)?
            } else {
              NameRef::try_parse_uncompressed(rdata_prefix, cursor)?
            };
            let next_cursor = cursor.saturating_add(consumed);
            if next_cursor > rdata_end {
              return Err(CanonicalRdataError::Parse(ParseError::BufferTooShort(
                BufferTooShortDetail::new(consumed, cursor, rdata_end.saturating_sub(cursor)),
              )));
            }
            if next_cursor < rdata_end {
              return Err(CanonicalRdataError::Parse(ParseError::TrailingRdata(
                TrailingRdataDetail::new(next_cursor.saturating_sub(rdata_start), rdlen),
              )));
            }
            if let Some(wire) = replacement.as_uncompressed_wire()
              && (name_case == NameCase::Preserve || !wire.iter().any(u8::is_ascii_uppercase))
            {
              sink.write_slice(wire)
            } else {
              let mut name_buf = [0u8; MAX_NAME_BYTES];
              let expanded_len = replacement.write_wire_into(&mut name_buf, name_case)?;
              sink.write_slice(name_buf.get(..expanded_len).unwrap_or(&[]))
            }
          }
        }
      }
    }
  }

  /// Returns the known embedded-name layout for canonical validation and case
  /// normalization, independent of whether the active profile allows pointers.
  #[inline]
  const fn known_canonical_layout(rtype: ResourceType) -> RdataCompression {
    match rtype {
      ResourceType::Rrsig => RdataCompression::LeadNames(LeadNamesLayout::new(18, 1)),
      _ => match rtype.rdata_compression(CompressionProfile::UnicastReceive) {
        RdataCompression::Opaque => rtype.rdata_compression(CompressionProfile::Mdns),
        known => known,
      },
    }
  }

  /// Selects embedded-name case conversion for `self.rtype` under `form`.
  ///
  /// Separates canonical case folding (RFC 4034 §6.2 as updated by RFC 6840
  /// §5.1, where `DNAME`, `KX`, and `RRSIG` are lowercased while `NSEC`
  /// preserves case) from wire compression eligibility.
  #[inline]
  const fn canonical_name_case(
    &self,
    form: CanonicalRdataForm,
    allow_compression: bool,
  ) -> NameCase {
    match form.case() {
      NameCase::Preserve => NameCase::Preserve,
      NameCase::Lowercase => match form.profile() {
        CompressionProfile::Mdns => {
          if allow_compression {
            NameCase::Lowercase
          } else {
            NameCase::Preserve
          }
        }
        CompressionProfile::UnicastEmit | CompressionProfile::UnicastReceive => {
          if matches!(self.rtype, ResourceType::Nsec) {
            NameCase::Preserve
          } else {
            NameCase::Lowercase
          }
        }
      },
    }
  }

  /// Validates tail octets following embedded names for a `LeadNames` layout.
  fn validate_lead_names_tail(
    &self,
    rdata_start: usize,
    rdlen: usize,
    cursor: usize,
    rem: &[u8],
  ) -> Result<(), ParseError> {
    match self.rtype {
      ResourceType::Nsec => {
        let _ = TypeBitmap::try_parse(rem)?;
      }
      ResourceType::Soa => {
        if rem.len() < 20 {
          return Err(ParseError::BufferTooShort(BufferTooShortDetail::new(
            20,
            cursor,
            rem.len(),
          )));
        }
        if rem.len() > 20 {
          return Err(ParseError::TrailingRdata(TrailingRdataDetail::new(
            rdlen.saturating_sub(rem.len()).saturating_add(20),
            rdlen,
          )));
        }
      }
      // SIG/RRSIG (signature tail) and NXT (legacy bitmap tail) carry variable trailing fields.
      ResourceType::Sig | ResourceType::Rrsig | ResourceType::Nxt => {}
      // All other recognized LeadNames layouts end immediately after their names.
      _ if !rem.is_empty() => {
        return Err(ParseError::TrailingRdata(TrailingRdataDetail::new(
          cursor.saturating_sub(rdata_start),
          rdlen,
        )));
      }
      _ => {}
    }
    Ok(())
  }
}

trait CanonicalSink {
  fn write_slice(&mut self, bytes: &[u8]) -> Result<(), CanonicalRdataError>;
}

struct SliceSink<'a> {
  buf: &'a mut [u8],
  len: usize,
  overflow: bool,
}

impl CanonicalSink for SliceSink<'_> {
  #[inline]
  fn write_slice(&mut self, bytes: &[u8]) -> Result<(), CanonicalRdataError> {
    let Some(end) = self.len.checked_add(bytes.len()) else {
      self.len = usize::MAX;
      self.overflow = true;
      return Ok(());
    };
    if !self.overflow {
      if let Some(dst) = self.buf.get_mut(self.len..end) {
        if dst.len() == bytes.len() {
          dst.copy_from_slice(bytes);
        }
      } else {
        self.overflow = true;
      }
    }
    self.len = end;
    Ok(())
  }
}

cfg_heap! {
  struct VecSink<'a> {
    out: &'a mut std::vec::Vec<u8>,
  }

  impl CanonicalSink for VecSink<'_> {
    #[inline]
    fn write_slice(&mut self, bytes: &[u8]) -> Result<(), CanonicalRdataError> {
      self.out.extend_from_slice(bytes);
      Ok(())
    }
  }
}

cfg_cower_heap! {
  struct MatchesRawSink<'a> {
    raw: &'a [u8],
    pos: usize,
    total_len: usize,
    matches: bool,
  }

  impl CanonicalSink for MatchesRawSink<'_> {
    #[inline]
    fn write_slice(&mut self, bytes: &[u8]) -> Result<(), CanonicalRdataError> {
      self.total_len = self.total_len.saturating_add(bytes.len());
      if self.matches {
        let Some(end) = self.pos.checked_add(bytes.len()) else {
          self.matches = false;
          return Ok(());
        };
        if let Some(expected) = self.raw.get(self.pos..end)
          && (::core::ptr::eq(expected, bytes) || expected == bytes)
        {
          self.pos = end;
        } else {
          self.matches = false;
        }
      }
      Ok(())
    }
  }
}

/// Configuration for [`RecordRef::write_canonical_rdata_into`].
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct CanonicalRdataForm {
  profile: CompressionProfile,
  case: NameCase,
  normalise_empty_txt: bool,
}

impl CanonicalRdataForm {
  /// Unicast DNS canonical form (RFC 3597 §4 receive decompression, RFC 4034
  /// §6.2 lowercase embedded names, raw empty TXT preserved).
  pub const UNICAST_CANONICAL: Self = Self {
    profile: CompressionProfile::UnicastReceive,
    case: NameCase::Lowercase,
    normalise_empty_txt: false,
  };

  /// Multicast DNS tiebreak form (RFC 6762 §8.2 / §18.14 decompression,
  /// original name case preserved, empty TXT unnormalized).
  pub const MDNS_AS_SENT: Self = Self {
    profile: CompressionProfile::Mdns,
    case: NameCase::Preserve,
    normalise_empty_txt: false,
  };

  /// Multicast DNS display form (RFC 6762 §16 / RFC 6763 §6.1 decompression,
  /// original name case preserved, empty TXT normalized to `[0x00]`).
  pub const MDNS_PRESERVING_CASE: Self = Self {
    profile: CompressionProfile::Mdns,
    case: NameCase::Preserve,
    normalise_empty_txt: true,
  };

  /// Multicast DNS cache identity form (RFC 6762 §16 / RFC 6763 §6.1
  /// decompression, ASCII-lowercased embedded names, empty TXT normalized to
  /// `[0x00]`).
  pub const MDNS_FOLDED: Self = Self {
    profile: CompressionProfile::Mdns,
    case: NameCase::Lowercase,
    normalise_empty_txt: true,
  };

  /// Constructs a custom [`CanonicalRdataForm`].
  #[inline]
  pub const fn new(profile: CompressionProfile, case: NameCase, normalise_empty_txt: bool) -> Self {
    Self {
      profile,
      case,
      normalise_empty_txt,
    }
  }

  /// Compression profile governing which RR types expand embedded names.
  #[inline]
  pub const fn profile(self) -> CompressionProfile {
    self.profile
  }

  /// Case policy applied to expanded embedded domain names.
  #[inline]
  pub const fn case(self) -> NameCase {
    self.case
  }

  /// Whether a 0-byte `TXT` RDATA is normalized to a single `[0x00]` empty
  /// `<character-string>` (RFC 6763 §6.1).
  #[inline]
  pub const fn normalise_empty_txt(self) -> bool {
    self.normalise_empty_txt
  }
}

/// Dispatched zero-copy view over a resource record's `RDATA`.
///
/// [`fmt::Debug`] is redacted and never prints raw opaque or payload bytes.
#[derive(Copy, Clone)]
#[non_exhaustive]
pub enum Rdata<'a> {
  /// IPv4 address (`A`, code `1`).
  A(A),
  /// IPv6 address (`AAAA`, code `28`).
  Aaaa(Aaaa),
  /// Authoritative name server (`NS`, code `2`).
  Ns(Ns<'a>),
  /// Canonical name alias (`CNAME`, code `5`).
  Cname(Cname<'a>),
  /// Start of authority (`SOA`, code `6`).
  Soa(Soa<'a>),
  /// Domain name pointer (`PTR`, code `12`).
  Ptr(Ptr<'a>),
  /// Host information (`HINFO`, code `13`).
  Hinfo(Hinfo<'a>),
  /// Mail exchange (`MX`, code `15`).
  Mx(Mx<'a>),
  /// Text strings (`TXT`, code `16`).
  Txt(Txt<'a>),
  /// Service locator (`SRV`, code `33`).
  Srv(Srv<'a>),
  /// Delegation name (`DNAME`, code `39`).
  Dname(Dname<'a>),
  /// Next secure record (`NSEC`, code `47`).
  Nsec(Nsec<'a>),
  /// Service binding (`SVCB`, code `64`).
  Svcb(Svcb<'a>),
  /// HTTPS service binding (`HTTPS`, code `65`).
  Https(Svcb<'a>),
  /// Certification Authority Authorization (`CAA`, code `257`).
  Caa(Caa<'a>),
  /// Naming Authority Pointer (`NAPTR`, code `35`).
  Naptr(Naptr<'a>),
  /// DANE TLS Authentication (`TLSA`, code `52`).
  Tlsa(Tlsa<'a>),
  /// SSH Public Key Fingerprint (`SSHFP`, code `44`).
  Sshfp(Sshfp<'a>),
  /// Delegation Signer (`DS`, code `43`).
  Ds(Ds<'a>),
  /// DNSSEC Signature (`RRSIG`, code `46`).
  Rrsig(Rrsig<'a>),
  /// DNSSEC Public Key (`DNSKEY`, code `48`).
  Dnskey(Dnskey<'a>),
  /// Hashed Next Secure (`NSEC3`, code `50`).
  Nsec3(Nsec3<'a>),
  /// NSEC3 Parameters (`NSEC3PARAM`, code `51`).
  Nsec3Param(Nsec3Param<'a>),
  /// Transaction Signature (`TSIG`, code `250`).
  Tsig(Tsig<'a>),
  /// EDNS0 option pseudo-RR (`OPT`, code `41`).
  Opt(OptRef<'a>),
  /// Uninterpreted or unknown resource record `RDATA` preserved verbatim.
  Other(&'a [u8]),
}

impl fmt::Debug for Rdata<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::A(v) => fmt::Debug::fmt(v, f),
      Self::Aaaa(v) => fmt::Debug::fmt(v, f),
      Self::Ns(v) => fmt::Debug::fmt(v, f),
      Self::Cname(v) => fmt::Debug::fmt(v, f),
      Self::Soa(v) => fmt::Debug::fmt(v, f),
      Self::Ptr(v) => fmt::Debug::fmt(v, f),
      Self::Hinfo(v) => fmt::Debug::fmt(v, f),
      Self::Mx(v) => fmt::Debug::fmt(v, f),
      Self::Txt(v) => fmt::Debug::fmt(v, f),
      Self::Srv(v) => fmt::Debug::fmt(v, f),
      Self::Dname(v) => fmt::Debug::fmt(v, f),
      Self::Nsec(v) => fmt::Debug::fmt(v, f),
      Self::Svcb(v) => fmt::Debug::fmt(v, f),
      Self::Https(v) => fmt::Debug::fmt(v, f),
      Self::Caa(v) => fmt::Debug::fmt(v, f),
      Self::Naptr(v) => fmt::Debug::fmt(v, f),
      Self::Tlsa(v) => fmt::Debug::fmt(v, f),
      Self::Sshfp(v) => fmt::Debug::fmt(v, f),
      Self::Ds(v) => fmt::Debug::fmt(v, f),
      Self::Rrsig(v) => fmt::Debug::fmt(v, f),
      Self::Dnskey(v) => fmt::Debug::fmt(v, f),
      Self::Nsec3(v) => fmt::Debug::fmt(v, f),
      Self::Nsec3Param(v) => fmt::Debug::fmt(v, f),
      Self::Tsig(v) => fmt::Debug::fmt(v, f),
      Self::Opt(v) => fmt::Debug::fmt(v, f),
      Self::Other(b) => f.debug_struct("Other").field("len", &b.len()).finish(),
    }
  }
}

/// Builder input for an `SOA` resource record.
#[derive(Debug, Copy, Clone)]
pub struct SoaWrite<'a> {
  mname: NameInput<'a>,
  rname: NameInput<'a>,
  serial: Serial,
  refresh: u32,
  retry: u32,
  expire: u32,
  minimum: u32,
}

impl<'a> SoaWrite<'a> {
  /// Constructs an [`SoaWrite`] descriptor.
  #[inline]
  pub const fn new(
    mname: NameInput<'a>,
    rname: NameInput<'a>,
    serial: Serial,
    refresh: u32,
    retry: u32,
    expire: u32,
    minimum: u32,
  ) -> Self {
    Self {
      mname,
      rname,
      serial,
      refresh,
      retry,
      expire,
      minimum,
    }
  }
}

/// Builder input for an `HINFO` resource record.
#[derive(Copy, Clone)]
pub struct HinfoWrite<'a> {
  cpu: &'a [u8],
  os: &'a [u8],
}

impl fmt::Debug for HinfoWrite<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("HinfoWrite")
      .field("cpu_len", &self.cpu.len())
      .field("os_len", &self.os.len())
      .finish()
  }
}

impl<'a> HinfoWrite<'a> {
  /// Constructs an [`HinfoWrite`] descriptor (`cpu` and `os` must each be
  /// `<= 255` octets).
  #[inline]
  pub const fn new(cpu: &'a [u8], os: &'a [u8]) -> Self {
    Self { cpu, os }
  }
}

/// Builder input for an `MX` resource record.
#[derive(Debug, Copy, Clone)]
pub struct MxWrite<'a> {
  preference: u16,
  exchange: NameInput<'a>,
}

impl<'a> MxWrite<'a> {
  /// Constructs an [`MxWrite`] descriptor.
  #[inline]
  pub const fn new(preference: u16, exchange: NameInput<'a>) -> Self {
    Self {
      preference,
      exchange,
    }
  }
}

/// Builder input for a `TXT` resource record.
#[derive(Copy, Clone)]
pub struct TxtWrite<'a> {
  segments: &'a [&'a [u8]],
  normalise_empty: bool,
}

impl fmt::Debug for TxtWrite<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("TxtWrite")
      .field("segment_count", &self.segments.len())
      .field("normalise_empty", &self.normalise_empty)
      .finish()
  }
}

impl<'a> TxtWrite<'a> {
  /// Constructs a [`TxtWrite`] descriptor over `segments` (each must be
  /// `<= 255` octets).
  #[inline]
  pub const fn new(segments: &'a [&'a [u8]]) -> Self {
    Self {
      segments,
      normalise_empty: false,
    }
  }

  /// When `true`, an empty `segments` slice encodes as a single `[0x00]`
  /// zero-length `<character-string>` per RFC 6763 §6.1.
  #[inline]
  #[must_use]
  pub const fn with_normalise_empty(mut self, normalise: bool) -> Self {
    self.normalise_empty = normalise;
    self
  }
}

/// Builder input for an `SRV` resource record.
#[derive(Debug, Copy, Clone)]
pub struct SrvWrite<'a> {
  priority: u16,
  weight: u16,
  port: u16,
  target: NameInput<'a>,
}

impl<'a> SrvWrite<'a> {
  /// Constructs an [`SrvWrite`] descriptor.
  #[inline]
  pub const fn new(priority: u16, weight: u16, port: u16, target: NameInput<'a>) -> Self {
    Self {
      priority,
      weight,
      port,
      target,
    }
  }
}

/// Builder input for an `NSEC` resource record.
///
/// [`fmt::Debug`] is bounded and redacted, reporting only `next_domain`
/// metadata and `types_len`.
#[derive(Copy, Clone)]
pub struct NsecWrite<'a> {
  next_domain: NameInput<'a>,
  types: &'a [ResourceType],
}

impl fmt::Debug for NsecWrite<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("NsecWrite")
      .field("next_domain", &self.next_domain)
      .field("types_len", &self.types.len())
      .finish()
  }
}

impl<'a> NsecWrite<'a> {
  /// Constructs an [`NsecWrite`] descriptor; `types` may be unsorted or
  /// contain duplicates and spans all 256 windows (`0..=65535`).
  #[inline]
  pub const fn new(next_domain: NameInput<'a>, types: &'a [ResourceType]) -> Self {
    Self { next_domain, types }
  }
}

/// Zero-allocation typed `RDATA` input for [`MessageBuilder::push_record`] and
/// [`MessageBuilder::push_record_raw`].
///
/// [`fmt::Debug`] is redacted and never prints raw payload octets.
#[derive(Copy, Clone)]
#[non_exhaustive]
pub enum RdataWrite<'a> {
  /// IPv4 address (`A`).
  A(Ipv4Addr),
  /// IPv6 address (`AAAA`).
  Aaaa(Ipv6Addr),
  /// Authoritative name server (`NS`).
  Ns(NameInput<'a>),
  /// Canonical name alias (`CNAME`).
  Cname(NameInput<'a>),
  /// Start of authority (`SOA`).
  Soa(SoaWrite<'a>),
  /// Domain name pointer (`PTR`).
  Ptr(NameInput<'a>),
  /// Host information (`HINFO`).
  Hinfo(HinfoWrite<'a>),
  /// Mail exchange (`MX`).
  Mx(MxWrite<'a>),
  /// Text strings (`TXT`).
  Txt(TxtWrite<'a>),
  /// Service locator (`SRV`).
  Srv(SrvWrite<'a>),
  /// Delegation name (`DNAME`).
  Dname(NameInput<'a>),
  /// Next secure record (`NSEC`).
  Nsec(NsecWrite<'a>),
  /// Service binding (`SVCB`).
  Svcb(SvcbWrite<'a>),
  /// HTTPS service binding (`HTTPS`).
  Https(SvcbWrite<'a>),
  /// Certification Authority Authorization (`CAA`).
  Caa(CaaWrite<'a>),
  /// Naming Authority Pointer (`NAPTR`).
  Naptr(NaptrWrite<'a>),
  /// DANE TLS Authentication (`TLSA`).
  Tlsa(TlsaWrite<'a>),
  /// SSH Public Key Fingerprint (`SSHFP`).
  Sshfp(SshfpWrite<'a>),
  /// Delegation Signer (`DS`).
  Ds(DsWrite<'a>),
  /// DNSSEC Signature (`RRSIG`).
  Rrsig(RrsigWrite<'a>),
  /// DNSSEC Public Key (`DNSKEY`).
  Dnskey(DnskeyWrite<'a>),
  /// Hashed Next Secure (`NSEC3`).
  Nsec3(Nsec3Write<'a>),
  /// NSEC3 Parameters (`NSEC3PARAM`).
  Nsec3Param(Nsec3ParamWrite<'a>),
  /// Transaction Signature (`TSIG`).
  Tsig(TsigWrite<'a>),
  /// Pre-encoded opaque `RDATA` bytes verbatim.
  Raw(&'a [u8]),
}

impl RdataWrite<'_> {
  /// Returns the normalized [`ResourceType`] required for this typed variant,
  /// or `None` for [`Self::Raw`].
  #[inline]
  pub(crate) const fn expected_rtype(&self) -> Option<ResourceType> {
    match self {
      Self::A(_) => Some(ResourceType::A),
      Self::Aaaa(_) => Some(ResourceType::Aaaa),
      Self::Ns(_) => Some(ResourceType::Ns),
      Self::Cname(_) => Some(ResourceType::Cname),
      Self::Soa(_) => Some(ResourceType::Soa),
      Self::Ptr(_) => Some(ResourceType::Ptr),
      Self::Hinfo(_) => Some(ResourceType::Hinfo),
      Self::Mx(_) => Some(ResourceType::Mx),
      Self::Txt(_) => Some(ResourceType::Txt),
      Self::Srv(_) => Some(ResourceType::Srv),
      Self::Dname(_) => Some(ResourceType::Dname),
      Self::Nsec(_) => Some(ResourceType::Nsec),
      Self::Svcb(_) => Some(ResourceType::Svcb),
      Self::Https(_) => Some(ResourceType::Https),
      Self::Caa(_) => Some(ResourceType::Caa),
      Self::Naptr(_) => Some(ResourceType::Naptr),
      Self::Tlsa(_) => Some(ResourceType::Tlsa),
      Self::Sshfp(_) => Some(ResourceType::Sshfp),
      Self::Ds(_) => Some(ResourceType::Ds),
      Self::Rrsig(_) => Some(ResourceType::Rrsig),
      Self::Dnskey(_) => Some(ResourceType::Dnskey),
      Self::Nsec3(_) => Some(ResourceType::Nsec3),
      Self::Nsec3Param(_) => Some(ResourceType::Nsec3Param),
      Self::Tsig(_) => Some(ResourceType::Tsig),
      Self::Raw(_) => None,
    }
  }

  /// Returns `true` when this typed variant is defined only for the Internet
  /// (`IN`) class (allowing mDNS bit-15 Cache-Flush on `IN`).
  #[inline]
  pub(crate) const fn requires_in_class(&self) -> bool {
    matches!(
      self,
      Self::A(_) | Self::Aaaa(_) | Self::Svcb(_) | Self::Https(_)
    )
  }
}

impl fmt::Debug for RdataWrite<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::A(v) => f.debug_tuple("A").field(v).finish(),
      Self::Aaaa(v) => f.debug_tuple("Aaaa").field(v).finish(),
      Self::Ns(v) => f.debug_tuple("Ns").field(v).finish(),
      Self::Cname(v) => f.debug_tuple("Cname").field(v).finish(),
      Self::Soa(v) => fmt::Debug::fmt(v, f),
      Self::Ptr(v) => f.debug_tuple("Ptr").field(v).finish(),
      Self::Hinfo(v) => fmt::Debug::fmt(v, f),
      Self::Mx(v) => fmt::Debug::fmt(v, f),
      Self::Txt(v) => fmt::Debug::fmt(v, f),
      Self::Srv(v) => fmt::Debug::fmt(v, f),
      Self::Dname(v) => f.debug_tuple("Dname").field(v).finish(),
      Self::Nsec(v) => fmt::Debug::fmt(v, f),
      Self::Svcb(v) => fmt::Debug::fmt(v, f),
      Self::Https(v) => fmt::Debug::fmt(v, f),
      Self::Caa(v) => fmt::Debug::fmt(v, f),
      Self::Naptr(v) => fmt::Debug::fmt(v, f),
      Self::Tlsa(v) => fmt::Debug::fmt(v, f),
      Self::Sshfp(v) => fmt::Debug::fmt(v, f),
      Self::Ds(v) => fmt::Debug::fmt(v, f),
      Self::Rrsig(v) => fmt::Debug::fmt(v, f),
      Self::Dnskey(v) => fmt::Debug::fmt(v, f),
      Self::Nsec3(v) => fmt::Debug::fmt(v, f),
      Self::Nsec3Param(v) => fmt::Debug::fmt(v, f),
      Self::Tsig(v) => fmt::Debug::fmt(v, f),
      Self::Raw(b) => f.debug_struct("Raw").field("len", &b.len()).finish(),
    }
  }
}

/// Writes `rdata` into `builder`, consulting `builder`'s active
/// [`crate::CompressionMode`] for every embedded domain name.
pub(crate) fn encode_rdata_write<const COMP_N: usize>(
  builder: &mut MessageBuilder<'_, COMP_N>,
  rtype: ResourceType,
  rdata: &RdataWrite<'_>,
) -> Result<(), EncodeError> {
  let allow_rdata_name_compress = builder
    .compression_mode()
    .rdata_profile()
    .is_some_and(|profile| rtype.rdata_compression(profile) != RdataCompression::Opaque);

  match rdata {
    RdataWrite::A(addr) => builder.write_slice(&addr.octets()),
    RdataWrite::Aaaa(addr) => builder.write_slice(&addr.octets()),
    RdataWrite::Ns(name)
    | RdataWrite::Cname(name)
    | RdataWrite::Ptr(name)
    | RdataWrite::Dname(name) => builder.write_name(name, allow_rdata_name_compress),
    RdataWrite::Soa(soa) => {
      builder.write_name(&soa.mname, allow_rdata_name_compress)?;
      builder.write_name(&soa.rname, allow_rdata_name_compress)?;
      let [s0, s1, s2, s3] = soa.serial.to_u32().to_be_bytes();
      let [rf0, rf1, rf2, rf3] = soa.refresh.to_be_bytes();
      let [rt0, rt1, rt2, rt3] = soa.retry.to_be_bytes();
      let [ex0, ex1, ex2, ex3] = soa.expire.to_be_bytes();
      let [mn0, mn1, mn2, mn3] = soa.minimum.to_be_bytes();
      builder.write_slice(&[
        s0, s1, s2, s3, rf0, rf1, rf2, rf3, rt0, rt1, rt2, rt3, ex0, ex1, ex2, ex3, mn0, mn1, mn2,
        mn3,
      ])
    }
    RdataWrite::Hinfo(h) => {
      let Ok(cpu_len) = u8::try_from(h.cpu.len()) else {
        return Err(EncodeError::InvalidRdata(ResourceType::Hinfo));
      };
      let Ok(os_len) = u8::try_from(h.os.len()) else {
        return Err(EncodeError::InvalidRdata(ResourceType::Hinfo));
      };
      builder.write_u8(cpu_len)?;
      builder.write_slice(h.cpu)?;
      builder.write_u8(os_len)?;
      builder.write_slice(h.os)
    }
    RdataWrite::Mx(mx) => {
      builder.write_u16(mx.preference)?;
      builder.write_name(&mx.exchange, allow_rdata_name_compress)
    }
    RdataWrite::Txt(txt) => {
      if txt.segments.is_empty() {
        if txt.normalise_empty {
          return builder.write_u8(0);
        }
        return Ok(());
      }
      for &seg in txt.segments {
        let Ok(len) = u8::try_from(seg.len()) else {
          return Err(EncodeError::InvalidTxtSegmentLen(seg.len()));
        };
        builder.write_u8(len)?;
        builder.write_slice(seg)?;
      }
      Ok(())
    }
    RdataWrite::Srv(srv) => {
      let [p0, p1] = srv.priority.to_be_bytes();
      let [w0, w1] = srv.weight.to_be_bytes();
      let [pt0, pt1] = srv.port.to_be_bytes();
      builder.write_slice(&[p0, p1, w0, w1, pt0, pt1])?;
      builder.write_name(&srv.target, allow_rdata_name_compress)
    }
    RdataWrite::Nsec(nsec) => {
      builder.write_name(&nsec.next_domain, allow_rdata_name_compress)?;
      nsec::encode_type_bitmap(nsec.types, |chunk| builder.write_slice(chunk))
    }
    RdataWrite::Svcb(svcb) | RdataWrite::Https(svcb) => svcb::encode_svcb_write(builder, svcb),
    RdataWrite::Caa(caa) => modern::encode_caa_write(builder, caa),
    RdataWrite::Naptr(naptr) => modern::encode_naptr_write(builder, naptr),
    RdataWrite::Tlsa(tlsa) => {
      builder.write_slice(&[tlsa.cert_usage(), tlsa.selector(), tlsa.matching_type()])?;
      builder.write_slice(tlsa.cert_assoc_data())
    }
    RdataWrite::Sshfp(sshfp) => {
      builder.write_slice(&[sshfp.algorithm(), sshfp.fp_type()])?;
      builder.write_slice(sshfp.fingerprint())
    }
    RdataWrite::Ds(ds) => {
      let [k0, k1] = ds.key_tag().to_be_bytes();
      builder.write_slice(&[k0, k1, ds.algorithm(), ds.digest_type()])?;
      builder.write_slice(ds.digest())
    }
    RdataWrite::Rrsig(rrsig) => dnssec::encode_rrsig_write(builder, rrsig),
    RdataWrite::Dnskey(key) => {
      let [f0, f1] = key.flags().to_be_bytes();
      builder.write_slice(&[f0, f1, key.protocol(), key.algorithm()])?;
      builder.write_slice(key.public_key())
    }
    RdataWrite::Nsec3(n3) => dnssec::encode_nsec3_write(builder, n3),
    RdataWrite::Nsec3Param(p) => {
      let Ok(salt_len) = u8::try_from(p.salt().len()) else {
        return Err(EncodeError::InvalidRdata(ResourceType::Nsec3Param));
      };
      let [i0, i1] = p.iterations().to_be_bytes();
      builder.write_slice(&[p.hash_algorithm(), p.flags(), i0, i1, salt_len])?;
      builder.write_slice(p.salt())
    }
    RdataWrite::Tsig(tsig) => dnssec::encode_tsig_write(builder, tsig),
    RdataWrite::Raw(bytes) => builder.write_slice(bytes),
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::{
    builder::{CompressionMode, MessageBuilder, RecordSection},
    class::{DnsClass, MdnsClass},
    debug_probe,
    error::ParseError,
    header::Header,
    message::MessageView,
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

    let Rdata::A(a) = rr.rdata_view().unwrap() else {
      panic!("expected A");
    };
    assert_eq!(a.addr(), Ipv4Addr::new(192, 0, 2, 1));

    debug_probe::assert_withholds_all(&rr, wire, &["host", "local"]);
    debug_probe::assert_withholds_all(
      &Rdata::Other(b"secret-blob"),
      b"secret-blob",
      &["secret-blob"],
    );
    debug_probe::assert_withholds_all(&NameInput::Str("secret.example."), b"secret", &["secret"]);

    assert!(matches!(
      RecordRef::try_parse(&wire[..wire.len() - 1], 0),
      Err(ParseError::RdlengthOverrun(d)) if d.rdlen() == 4 && d.rem() == 3
    ));
  }

  // Appendix B §B.8 V-R1: compressed SRV target ptr(12) -> Example.Local.
  #[test]
  fn vector_r1_canonical_srv_decompression() {
    let mut msg = [0u8; 64];
    // 12-byte header (ancount=1)
    let hdr = Header::query(1).with_answer_count(1).to_bytes();
    msg[..12].copy_from_slice(&hdr);
    // off 12: owner = Example.Local. (15 B)
    let owner = b"\x07Example\x05Local\x00";
    msg[12..27].copy_from_slice(owner);
    // SRV type=33, class=1, ttl=120, rdlen=8
    msg[27..37].copy_from_slice(&[0x00, 0x21, 0x00, 0x01, 0x00, 0x00, 0x00, 0x78, 0x00, 0x08]);
    // compressed SRV rdata: 0000 0000 1f90 c00c
    msg[37..45].copy_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x1f, 0x90, 0xc0, 0x0c]);

    let view = MessageView::try_parse(&msg[..45]).unwrap();
    let rr = view.answers().next().unwrap();

    let mut out = [0u8; 64];
    let n_sent = rr
      .write_canonical_rdata_into(CanonicalRdataForm::MDNS_AS_SENT, &mut out)
      .unwrap();
    assert_eq!(
      &out[..n_sent],
      &[
        0x00, 0x00, 0x00, 0x00, 0x1f, 0x90, 0x07, 0x45, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x05,
        0x4c, 0x6f, 0x63, 0x61, 0x6c, 0x00
      ]
    );
    let n_pres = rr
      .write_canonical_rdata_into(CanonicalRdataForm::MDNS_PRESERVING_CASE, &mut out)
      .unwrap();
    assert_eq!(&out[..n_pres], &out[..n_sent]);

    let n_fold = rr
      .write_canonical_rdata_into(CanonicalRdataForm::MDNS_FOLDED, &mut out)
      .unwrap();
    assert_eq!(
      &out[..n_fold],
      &[
        0x00, 0x00, 0x00, 0x00, 0x1f, 0x90, 0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x05,
        0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x00
      ]
    );
  }

  // Appendix B §B.8 V-R2: compressed SOA decompression.
  #[test]
  fn vector_r2_canonical_soa_decompression() {
    let mut msg = [0u8; 128];
    let hdr = Header::query(2).with_answer_count(1).to_bytes();
    msg[..12].copy_from_slice(&hdr);
    // off 12: example.com. (13 B)
    let owner = b"\x07example\x03com\x00";
    msg[12..25].copy_from_slice(owner);
    // SOA compressed rdata (39 B)
    let comp_rdata: [u8; 39] = [
      0x03, 0x6e, 0x73, 0x31, 0xc0, 0x0c, 0x0a, 0x68, 0x6f, 0x73, 0x74, 0x6d, 0x61, 0x73, 0x74,
      0x65, 0x72, 0xc0, 0x0c, 0x78, 0xc4, 0x2a, 0xad, 0x00, 0x00, 0x1c, 0x20, 0x00, 0x00, 0x03,
      0x84, 0x00, 0x12, 0x75, 0x00, 0x00, 0x00, 0x01, 0x2c,
    ];
    msg[25..35].copy_from_slice(&[0x00, 0x06, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 39]);
    msg[35..74].copy_from_slice(&comp_rdata);

    let view = MessageView::try_parse(&msg[..74]).unwrap();
    let rr = view.answers().next().unwrap();
    let Rdata::Soa(soa) = rr.rdata_view().unwrap() else {
      panic!("expected SOA");
    };
    assert_eq!(soa.serial(), Serial::new(2_026_121_901));
    assert_eq!(soa.refresh(), 7200);
    assert_eq!(soa.retry(), 900);
    assert_eq!(soa.expire(), 1_209_600);
    assert_eq!(soa.minimum(), 300);

    let expected: [u8; 61] = [
      0x03, 0x6e, 0x73, 0x31, 0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f,
      0x6d, 0x00, 0x0a, 0x68, 0x6f, 0x73, 0x74, 0x6d, 0x61, 0x73, 0x74, 0x65, 0x72, 0x07, 0x65,
      0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, 0x00, 0x78, 0xc4, 0x2a, 0xad,
      0x00, 0x00, 0x1c, 0x20, 0x00, 0x00, 0x03, 0x84, 0x00, 0x12, 0x75, 0x00, 0x00, 0x00, 0x01,
      0x2c,
    ];
    let mut out = [0u8; 96];
    let n = rr
      .write_canonical_rdata_into(CanonicalRdataForm::UNICAST_CANONICAL, &mut out)
      .unwrap();
    assert_eq!(&out[..n], &expected);
  }

  // Appendix B §B.8 V-R3: opaque private type 65280 containing 0xC00C verbatim under all profiles.
  #[test]
  fn vector_r3_opaque_type_65280_never_decompressed() {
    let mut buf = [0u8; 64];
    let mut b = MessageBuilder::<16>::try_new(&mut buf, Header::query(3)).unwrap();
    b.push_record(
      RecordSection::Answer,
      "example.com.",
      ResourceType::Unknown(65280),
      DnsClass::In,
      60,
      &RdataWrite::Raw(&[0xc0, 0x0c, 0xff, 0x00]),
    )
    .unwrap();
    let n = b.finish().unwrap();

    let view = MessageView::try_parse(&buf[..n]).unwrap();
    let rr = view.answers().next().unwrap();
    for profile in [
      CompressionProfile::UnicastEmit,
      CompressionProfile::UnicastReceive,
      CompressionProfile::Mdns,
    ] {
      let form = CanonicalRdataForm::new(profile, NameCase::Lowercase, true);
      let mut out = [0u8; 16];
      let written = rr.write_canonical_rdata_into(form, &mut out).unwrap();
      assert_eq!(&out[..written], &[0xc0, 0x0c, 0xff, 0x00]);
    }
  }

  #[test]
  fn core_rdata_roundtrip_and_unicast_vs_mdns_compression() {
    // Unicast mode: SRV, DNAME, NSEC embedded names MUST NOT compress; MX/NS/CNAME/PTR/SOA DO compress.
    let mut u_buf = [0u8; 512];
    let mut ub = MessageBuilder::<32>::try_new(&mut u_buf, Header::query(10))
      .unwrap()
      .with_compression_mode(CompressionMode::Unicast);
    ub.push_question("service.example.com.", ResourceType::Any, DnsClass::In)
      .unwrap();
    ub.push_record(
      RecordSection::Answer,
      "service.example.com.",
      ResourceType::A,
      DnsClass::In,
      60,
      &RdataWrite::A(Ipv4Addr::new(192, 0, 2, 10)),
    )
    .unwrap();
    ub.push_record(
      RecordSection::Answer,
      "service.example.com.",
      ResourceType::Aaaa,
      DnsClass::In,
      60,
      &RdataWrite::Aaaa(Ipv6Addr::LOCALHOST),
    )
    .unwrap();
    ub.push_record(
      RecordSection::Answer,
      "service.example.com.",
      ResourceType::Srv,
      DnsClass::In,
      60,
      &RdataWrite::Srv(SrvWrite::new(10, 20, 443, "host.example.com.".into())),
    )
    .unwrap();
    ub.push_record(
      RecordSection::Answer,
      "service.example.com.",
      ResourceType::Dname,
      DnsClass::In,
      60,
      &RdataWrite::Dname("alias.example.com.".into()),
    )
    .unwrap();
    ub.push_record(
      RecordSection::Answer,
      "service.example.com.",
      ResourceType::Nsec,
      DnsClass::In,
      60,
      &RdataWrite::Nsec(NsecWrite::new(
        "next.example.com.".into(),
        &[
          ResourceType::A,
          ResourceType::Aaaa,
          ResourceType::Unknown(1234),
        ],
      )),
    )
    .unwrap();
    ub.push_record(
      RecordSection::Answer,
      "service.example.com.",
      ResourceType::Mx,
      DnsClass::In,
      60,
      &RdataWrite::Mx(MxWrite::new(10, "mail.example.com.".into())),
    )
    .unwrap();
    ub.push_record(
      RecordSection::Answer,
      "service.example.com.",
      ResourceType::Txt,
      DnsClass::In,
      60,
      &RdataWrite::Txt(TxtWrite::new(&[]).with_normalise_empty(true)),
    )
    .unwrap();
    let u_len = ub.finish().unwrap();

    let u_view = MessageView::try_parse(&u_buf[..u_len]).unwrap();
    let mut ans = u_view.answers();
    assert!(matches!(
      ans.next().unwrap().rdata_view().unwrap(),
      Rdata::A(_)
    ));
    assert!(matches!(
      ans.next().unwrap().rdata_view().unwrap(),
      Rdata::Aaaa(_)
    ));
    let Rdata::Srv(u_srv) = ans.next().unwrap().rdata_view().unwrap() else {
      panic!("expected SRV");
    };
    assert!(u_srv.target().as_uncompressed_wire().is_some());
    let Rdata::Dname(u_dname) = ans.next().unwrap().rdata_view().unwrap() else {
      panic!("expected DNAME");
    };
    assert!(u_dname.target().as_uncompressed_wire().is_some());
    let Rdata::Nsec(u_nsec) = ans.next().unwrap().rdata_view().unwrap() else {
      panic!("expected NSEC");
    };
    assert!(u_nsec.next_domain().as_uncompressed_wire().is_some());
    assert!(u_nsec.type_bitmap().contains(ResourceType::Unknown(1234)));
    let Rdata::Mx(u_mx) = ans.next().unwrap().rdata_view().unwrap() else {
      panic!("expected MX");
    };
    // MX IS RFC 1035 well-known -> suffix "example.com." compressed!
    assert!(u_mx.exchange().as_uncompressed_wire().is_none());
    let Rdata::Txt(u_txt) = ans.next().unwrap().rdata_view().unwrap() else {
      panic!("expected TXT");
    };
    assert_eq!(u_txt.as_bytes(), &[0x00]);

    // Mdns mode: SRV, DNAME, NSEC embedded names DO compress per RFC 6762 §18.14!
    let mut m_buf = [0u8; 256];
    let mut mb = MessageBuilder::<32>::try_new(&mut m_buf, Header::query(11))
      .unwrap()
      .with_compression_mode(CompressionMode::Mdns);
    mb.push_question("svc.local.", ResourceType::Ptr, DnsClass::In)
      .unwrap();
    mb.push_record(
      RecordSection::Answer,
      "svc.local.",
      ResourceType::Srv,
      DnsClass::In,
      120,
      &RdataWrite::Srv(SrvWrite::new(0, 0, 8080, "host.local.".into())),
    )
    .unwrap();
    let m_len = mb.finish().unwrap();
    let m_view = MessageView::try_parse(&m_buf[..m_len]).unwrap();
    let Rdata::Srv(m_srv) = m_view.answers().next().unwrap().rdata_view().unwrap() else {
      panic!("expected SRV");
    };
    assert!(m_srv.target().as_uncompressed_wire().is_none());
  }

  #[test]
  fn typed_builder_rejects_mismatched_rdata_and_canonical_reports_exact_size_and_trailing() {
    // Mismatched ResourceType vs typed RdataWrite variant must fail before writing.
    let mut out = [0u8; 128];
    let mut b = MessageBuilder::<8>::try_new(&mut out, Header::query(42)).unwrap();
    assert_eq!(
      b.push_record(
        RecordSection::Answer,
        "a.example.",
        ResourceType::A,
        DnsClass::In,
        60,
        &RdataWrite::Aaaa(Ipv6Addr::LOCALHOST),
      ),
      Err(EncodeError::InvalidRdata(ResourceType::A))
    );
    assert_eq!(b.len(), 12);
    assert_eq!(b.header().answer_count(), 0);

    // Explicit Raw remains allowed for any non-OPT type, and Unknown(1) normalizes to A.
    b.push_record(
      RecordSection::Answer,
      "a.example.",
      ResourceType::Unknown(1),
      DnsClass::In,
      60,
      &RdataWrite::A(Ipv4Addr::LOCALHOST),
    )
    .unwrap();
    assert_eq!(b.header().answer_count(), 1);

    // NsecWrite Debug must stay bounded regardless of slice length.
    let many = [ResourceType::A; 1024];
    let nw = NsecWrite::new("secret.example.".into(), &many);
    let dbg_str = crate::debug_probe::Rendered::new(format_args!("{nw:?}"));
    assert!(dbg_str.as_str().contains("types_len: 1024"));
    assert!(!dbg_str.as_str().contains("secret"));

    // Fixed-layout LeadNames (e.g. RP = 17, MINFO = 14, AFSDB = 18, RT = 21, KX = 36, PX = 26)
    // must reject trailing bytes under canonicalization.
    let mut rp_msg = [0u8; 64];
    let mut rb = MessageBuilder::<8>::try_new(&mut rp_msg, Header::query(1)).unwrap();
    rb.push_record_raw_bytes(
      RecordSection::Answer,
      "rp.example.",
      ResourceType::Rp,
      DnsClass::In.to_u16(),
      60,
      &[0x00, 0x00, 0xFF],
    )
    .unwrap();
    let rn = rb.finish().unwrap();
    let rview = MessageView::try_parse(&rp_msg[..rn]).unwrap();
    let rp_rr = rview.answers().next().unwrap();
    let mut canon_buf = [0u8; 32];
    assert!(matches!(
      rp_rr.write_canonical_rdata_into(CanonicalRdataForm::UNICAST_CANONICAL, &mut canon_buf),
      Err(CanonicalRdataError::Parse(ParseError::TrailingRdata(_)))
    ));
    assert!(matches!(
      rp_rr.write_canonical_rdata_into(CanonicalRdataForm::MDNS_AS_SENT, &mut canon_buf),
      Err(CanonicalRdataError::Parse(ParseError::TrailingRdata(_)))
    ));

    // Exact capacity reporting on too-small buffer: 22-byte SOA into 0-byte slice reports 22.
    let mut soa_msg = [0u8; 96];
    let mut sb = MessageBuilder::<8>::try_new(&mut soa_msg, Header::query(2)).unwrap();
    sb.push_record(
      RecordSection::Answer,
      "soa.example.",
      ResourceType::Soa,
      DnsClass::In,
      60,
      &RdataWrite::Soa(SoaWrite::new(
        ".".into(),
        ".".into(),
        Serial::new(1),
        2,
        3,
        4,
        5,
      )),
    )
    .unwrap();
    let sn = sb.finish().unwrap();
    let sview = MessageView::try_parse(&soa_msg[..sn]).unwrap();
    let soa_rr = sview.answers().next().unwrap();
    let mut empty = [0u8; 0];
    assert_eq!(
      soa_rr.write_canonical_rdata_into(CanonicalRdataForm::UNICAST_CANONICAL, &mut empty),
      Err(CanonicalRdataError::BufferTooSmall(
        BufferTooSmallDetail::new(22, 0)
      ))
    );
    let mut exact = [0u8; 22];
    assert_eq!(
      soa_rr.write_canonical_rdata_into(CanonicalRdataForm::UNICAST_CANONICAL, &mut exact),
      Ok(22)
    );
  }

  #[test]
  fn unicast_canonical_validates_dname_nsec_hinfo_and_diagnostics() {
    // Unicast canonical DNAME must reject packet-relative pointers and trailing bytes.
    let mut msg = [0u8; 256];
    let mut b = MessageBuilder::<8>::try_new(&mut msg, Header::query(1)).unwrap();
    b.push_question("target.example.", ResourceType::A, DnsClass::In)
      .unwrap();
    b.push_record_raw_bytes(
      RecordSection::Answer,
      "d.example.",
      ResourceType::Dname,
      DnsClass::In.to_u16(),
      60,
      &[0xC0, 0x0C],
    )
    .unwrap();
    b.push_record_raw_bytes(
      RecordSection::Answer,
      "n.example.",
      ResourceType::Nsec,
      DnsClass::In.to_u16(),
      60,
      &[0x00, 0x00, 0x01, 0x00],
    )
    .unwrap();
    b.push_record_raw_bytes(
      RecordSection::Answer,
      "h.example.",
      ResourceType::Hinfo,
      DnsClass::In.to_u16(),
      60,
      &[0x00, 0x00, 0xFF],
    )
    .unwrap();
    b.push_record_raw_bytes(
      RecordSection::Answer,
      "mx.example.",
      ResourceType::Mx,
      DnsClass::In.to_u16(),
      60,
      &[0x00, 0x0A, 0x00, 0xFF],
    )
    .unwrap();
    b.push_record_raw_bytes(
      RecordSection::Answer,
      "srv.example.",
      ResourceType::Srv,
      DnsClass::In.to_u16(),
      60,
      &[0x00, 0x00, 0x00, 0x00, 0x00, 0x50, 0x00, 0xFF],
    )
    .unwrap();
    let valid_dname = b"\x03FOO\x00";
    b.push_record_raw_bytes(
      RecordSection::Answer,
      "d2.example.",
      ResourceType::Dname,
      DnsClass::In.to_u16(),
      60,
      valid_dname,
    )
    .unwrap();
    let valid_nsec = b"\x03BAR\x00\x00\x01\x40";
    b.push_record_raw_bytes(
      RecordSection::Answer,
      "n2.example.",
      ResourceType::Nsec,
      DnsClass::In.to_u16(),
      60,
      valid_nsec,
    )
    .unwrap();
    let n = b.finish().unwrap();
    let view = MessageView::try_parse(&msg[..n]).unwrap();
    let mut ans = view.answers();
    let dname_rr = ans.next().unwrap();
    let nsec_rr = ans.next().unwrap();
    let hinfo_rr = ans.next().unwrap();
    let mx_rr = ans.next().unwrap();
    let srv_rr = ans.next().unwrap();
    let valid_dname_rr = ans.next().unwrap();
    let valid_nsec_rr = ans.next().unwrap();

    let mut out = [0u8; 64];
    assert!(matches!(
      dname_rr.write_canonical_rdata_into(CanonicalRdataForm::UNICAST_CANONICAL, &mut out),
      Err(CanonicalRdataError::Parse(
        ParseError::UnexpectedCompression(_)
      ))
    ));
    assert!(matches!(
      nsec_rr.write_canonical_rdata_into(CanonicalRdataForm::UNICAST_CANONICAL, &mut out),
      Err(CanonicalRdataError::Parse(ParseError::MalformedTypeBitmap(
        _
      )))
    ));
    assert!(matches!(
      hinfo_rr.write_canonical_rdata_into(CanonicalRdataForm::UNICAST_CANONICAL, &mut out),
      Err(CanonicalRdataError::Parse(ParseError::TrailingRdata(d)))
        if d.expected() == 2 && d.actual() == 3
    ));
    assert_eq!(
      valid_dname_rr
        .write_canonical_rdata_into(CanonicalRdataForm::UNICAST_CANONICAL, &mut out)
        .unwrap(),
      valid_dname.len()
    );
    assert_eq!(&out[..valid_dname.len()], b"\x03foo\x00");
    assert_eq!(
      valid_nsec_rr
        .write_canonical_rdata_into(CanonicalRdataForm::UNICAST_CANONICAL, &mut out)
        .unwrap(),
      valid_nsec.len()
    );
    assert_eq!(&out[..valid_nsec.len()], valid_nsec);
    assert_eq!(
      valid_nsec_rr
        .write_canonical_rdata_into(CanonicalRdataForm::MDNS_FOLDED, &mut out)
        .unwrap(),
      valid_nsec.len()
    );
    assert_eq!(&out[..valid_nsec.len()], b"\x03bar\x00\x00\x01\x40");
    assert!(matches!(
      mx_rr.rdata_view(),
      Err(ParseError::TrailingRdata(d)) if d.expected() == 3 && d.actual() == 4
    ));
    assert!(matches!(
      srv_rr.rdata_view(),
      Err(ParseError::TrailingRdata(d)) if d.expected() == 7 && d.actual() == 8
    ));

    // Truncated second character-string reports exact offset 3 (not 1).
    assert!(matches!(
      Txt::try_parse(&[1, b'X', 2, b'Y']),
      Err(ParseError::BufferTooShort(d)) if d.needed() == 2 && d.at() == 3 && d.have() == 1
    ));

    // CompressionTable Debug is bounded regardless of COMP_N.
    let big_tbl = crate::builder::CompressionTable::<1024>::new();
    let dbg_str = crate::debug_probe::Rendered::new(format_args!("{big_tbl:?}"));
    assert_eq!(
      dbg_str.as_str(),
      "CompressionTable { used: 0, capacity: 1024 }"
    );
  }

  #[test]
  fn opaque_canonical_validates_all_known_name_layouts_across_profiles() {
    let mut msg = [0u8; 256];
    let mut b = MessageBuilder::<8>::try_new(&mut msg, Header::query(2)).unwrap();
    b.push_question("target.example.", ResourceType::A, DnsClass::In)
      .unwrap();
    b.push_record_raw_bytes(
      RecordSection::Answer,
      "m1.example.",
      ResourceType::Minfo,
      DnsClass::In.to_u16(),
      60,
      &[0xC0, 0x0C, 0x00],
    )
    .unwrap();
    let valid_minfo = b"\x01A\x00\x01B\x00";
    b.push_record_raw_bytes(
      RecordSection::Answer,
      "m2.example.",
      ResourceType::Minfo,
      DnsClass::In.to_u16(),
      60,
      valid_minfo,
    )
    .unwrap();
    b.push_record_raw_bytes(
      RecordSection::Answer,
      "rp.example.",
      ResourceType::Rp,
      DnsClass::In.to_u16(),
      60,
      &[0xC0, 0x0C, 0x00],
    )
    .unwrap();
    b.push_record_raw_bytes(
      RecordSection::Answer,
      "naptr.example.",
      ResourceType::Naptr,
      DnsClass::In.to_u16(),
      60,
      &[0x00, 0x0A, 0x00, 0x14, 0x00, 0x00, 0x00, 0xC0, 0x0C],
    )
    .unwrap();
    let private_raw = &[0xC0, 0x0C];
    b.push_record_raw_bytes(
      RecordSection::Answer,
      "priv.example.",
      ResourceType::Unknown(65280),
      DnsClass::In.to_u16(),
      60,
      private_raw,
    )
    .unwrap();
    let n = b.finish().unwrap();
    let view = MessageView::try_parse(&msg[..n]).unwrap();
    let mut ans = view.answers();
    let minfo_bad = ans.next().unwrap();
    let minfo_ok = ans.next().unwrap();
    let rp_bad = ans.next().unwrap();
    let naptr_bad = ans.next().unwrap();
    let priv_rr = ans.next().unwrap();

    let emit_form =
      CanonicalRdataForm::new(CompressionProfile::UnicastEmit, NameCase::Lowercase, false);
    let mut out = [0u8; 64];
    assert!(matches!(
      minfo_bad.write_canonical_rdata_into(CanonicalRdataForm::MDNS_FOLDED, &mut out),
      Err(CanonicalRdataError::Parse(
        ParseError::UnexpectedCompression(_)
      ))
    ));
    assert_eq!(
      minfo_ok
        .write_canonical_rdata_into(CanonicalRdataForm::MDNS_FOLDED, &mut out)
        .unwrap(),
      valid_minfo.len()
    );
    assert_eq!(&out[..valid_minfo.len()], valid_minfo);
    assert!(matches!(
      rp_bad.write_canonical_rdata_into(emit_form, &mut out),
      Err(CanonicalRdataError::Parse(
        ParseError::UnexpectedCompression(_)
      ))
    ));
    assert!(matches!(
      naptr_bad.write_canonical_rdata_into(CanonicalRdataForm::MDNS_FOLDED, &mut out),
      Err(CanonicalRdataError::Parse(
        ParseError::UnexpectedCompression(_)
      ))
    ));
    for form in [
      CanonicalRdataForm::UNICAST_CANONICAL,
      CanonicalRdataForm::MDNS_FOLDED,
      emit_form,
    ] {
      let written = priv_rr.write_canonical_rdata_into(form, &mut out).unwrap();
      assert_eq!(&out[..written], private_raw);
    }
  }

  #[test]
  fn message_derived_names_reject_pointers_into_dns_header() {
    // Direct CNAME pointer into transaction ID at offset 0.
    let direct_msg: [u8; 27] = [
      0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01, 0x61, 0x00,
      0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x02, 0xC0, 0x00,
    ];
    let view = MessageView::try_parse(&direct_msg).unwrap();
    let rr = view.answers().next().unwrap();
    let Rdata::Cname(cname) = rr.rdata_view().unwrap() else {
      panic!("expected CNAME");
    };
    assert_eq!(
      cname.target().validate(),
      Err(ParseError::PointerIntoHeader(0))
    );

    let mut out = [0u8; 64];
    assert_eq!(
      rr.write_canonical_rdata_into(CanonicalRdataForm::UNICAST_CANONICAL, &mut out),
      Err(CanonicalRdataError::Parse(ParseError::PointerIntoHeader(0)))
    );
    #[cfg(any(feature = "std", feature = "alloc"))]
    {
      let mut vec_out = std::vec::Vec::new();
      assert_eq!(
        rr.write_canonical_rdata_vec(CanonicalRdataForm::UNICAST_CANONICAL, &mut vec_out),
        Err(ParseError::PointerIntoHeader(0))
      );
      assert!(vec_out.is_empty());
    }

    // Chained pointer: second answer CNAME -> first answer RDATA (offset 25) -> header offset 5.
    let chained_msg: [u8; 42] = [
      0x02, 0x41, 0x80, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
      // Answer 1 at 12: owner `a.` (12..15), CNAME, RDATA at 25: `0xC0 0x05`
      0x01, 0x61, 0x00, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x02, 0xC0, 0x05,
      // Answer 2 at 27: owner `b.` (27..30), CNAME, RDATA at 40: `0xC0 0x19` (offset 25)
      0x01, 0x62, 0x00, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x02, 0xC0, 0x19,
    ];
    let cview = MessageView::try_parse(&chained_msg).unwrap();
    let rr2 = cview.answers().nth(1).unwrap();
    let Rdata::Cname(cname2) = rr2.rdata_view().unwrap() else {
      panic!("expected CNAME");
    };
    assert_eq!(
      cname2.target().validate(),
      Err(ParseError::PointerIntoHeader(5))
    );
    assert_eq!(
      rr2.write_canonical_rdata_into(CanonicalRdataForm::UNICAST_CANONICAL, &mut out),
      Err(CanonicalRdataError::Parse(ParseError::PointerIntoHeader(5)))
    );

    // Valid offset-12 pointer continues to work cleanly.
    let valid_msg: [u8; 27] = [
      0x12, 0x34, 0x80, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01, 0x61, 0x00,
      0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x02, 0xC0, 0x0C,
    ];
    let vview = MessageView::try_parse(&valid_msg).unwrap();
    let vrr = vview.answers().next().unwrap();
    let n = vrr
      .write_canonical_rdata_into(CanonicalRdataForm::UNICAST_CANONICAL, &mut out)
      .unwrap();
    assert_eq!(&out[..n], b"\x01a\x00");
  }

  #[test]
  fn unicast_canonical_lowercases_dname_kx_rrsig_and_preserves_nsec_case() {
    let mut msg = [0u8; 256];
    let mut b = MessageBuilder::<8>::try_new(&mut msg, Header::query(7)).unwrap();
    b.push_question("target.example.", ResourceType::A, DnsClass::In)
      .unwrap();
    // Mixed-case DNAME.
    b.push_record_raw_bytes(
      RecordSection::Answer,
      "d.example.",
      ResourceType::Dname,
      DnsClass::In.to_u16(),
      60,
      b"\x01A\x00",
    )
    .unwrap();
    // Mixed-case KX (pref 0x000A + KX1.).
    b.push_record_raw_bytes(
      RecordSection::Answer,
      "k.example.",
      ResourceType::Kx,
      DnsClass::In.to_u16(),
      60,
      b"\x00\x0A\x03KX1\x00",
    )
    .unwrap();
    // Compressed KX must still be rejected under UNICAST_CANONICAL.
    b.push_record_raw_bytes(
      RecordSection::Answer,
      "kb.example.",
      ResourceType::Kx,
      DnsClass::In.to_u16(),
      60,
      &[0x00, 0x0A, 0xC0, 0x0C],
    )
    .unwrap();
    // Mixed-case RRSIG (18B fixed + EXAMPLE. + 2B sig tail).
    let mut rrsig_raw = [0u8; 29];
    rrsig_raw[0] = 0x00;
    rrsig_raw[1] = 0x01;
    rrsig_raw[18..27].copy_from_slice(b"\x07EXAMPLE\x00");
    rrsig_raw[27..29].copy_from_slice(&[0xDE, 0xAD]);
    b.push_record_raw_bytes(
      RecordSection::Answer,
      "s.example.",
      ResourceType::Rrsig,
      DnsClass::In.to_u16(),
      60,
      &rrsig_raw,
    )
    .unwrap();
    let n = b.finish().unwrap();
    let view = MessageView::try_parse(&msg[..n]).unwrap();
    let mut ans = view.answers();
    let dname_rr = ans.next().unwrap();
    let kx_rr = ans.next().unwrap();
    let kx_bad_rr = ans.next().unwrap();
    let rrsig_rr = ans.next().unwrap();

    let mut out = [0u8; 64];
    let dn = dname_rr
      .write_canonical_rdata_into(CanonicalRdataForm::UNICAST_CANONICAL, &mut out)
      .unwrap();
    assert_eq!(&out[..dn], b"\x01a\x00");

    let kn = kx_rr
      .write_canonical_rdata_into(CanonicalRdataForm::UNICAST_CANONICAL, &mut out)
      .unwrap();
    assert_eq!(&out[..kn], b"\x00\x0A\x03kx1\x00");

    assert!(matches!(
      kx_bad_rr.write_canonical_rdata_into(CanonicalRdataForm::UNICAST_CANONICAL, &mut out),
      Err(CanonicalRdataError::Parse(
        ParseError::UnexpectedCompression(_)
      ))
    ));

    let mut expected_rrsig = rrsig_raw;
    expected_rrsig[18..27].copy_from_slice(b"\x07example\x00");
    let sn = rrsig_rr
      .write_canonical_rdata_into(CanonicalRdataForm::UNICAST_CANONICAL, &mut out)
      .unwrap();
    assert_eq!(&out[..sn], &expected_rrsig);

    #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
    {
      let mut v = std::vec::Vec::new();
      dname_rr
        .write_canonical_rdata_vec(CanonicalRdataForm::UNICAST_CANONICAL, &mut v)
        .unwrap();
      assert_eq!(v.as_slice(), b"\x01a\x00");
      v.clear();
      kx_rr
        .write_canonical_rdata_vec(CanonicalRdataForm::UNICAST_CANONICAL, &mut v)
        .unwrap();
      assert_eq!(v.as_slice(), b"\x00\x0A\x03kx1\x00");
      v.clear();
      rrsig_rr
        .write_canonical_rdata_vec(CanonicalRdataForm::UNICAST_CANONICAL, &mut v)
        .unwrap();
      assert_eq!(v.as_slice(), &expected_rrsig);
    }
  }

  #[test]
  fn address_records_are_class_aware_across_parse_canonical_and_encode() {
    let mut msg = [0u8; 256];
    let mut b = MessageBuilder::<8>::try_new(&mut msg, Header::query(9)).unwrap();

    // Typed A/AAAA under non-IN classes must be rejected.
    assert_eq!(
      b.push_record(
        RecordSection::Answer,
        "x.example.",
        ResourceType::A,
        DnsClass::Ch,
        60,
        &RdataWrite::A(Ipv4Addr::new(192, 0, 2, 1)),
      ),
      Err(EncodeError::InvalidRdata(ResourceType::A))
    );
    assert_eq!(
      b.push_record(
        RecordSection::Answer,
        "x.example.",
        ResourceType::Aaaa,
        DnsClass::Ch,
        60,
        &RdataWrite::Aaaa(Ipv6Addr::LOCALHOST),
      ),
      Err(EncodeError::InvalidRdata(ResourceType::Aaaa))
    );

    // Raw CH A (`x.` + 16-bit Chaos address 0x1234) and raw CH AAAA are allowed.
    let ch_a = b"\x01x\x00\x12\x34";
    b.push_record(
      RecordSection::Answer,
      "x.example.",
      ResourceType::A,
      DnsClass::Ch,
      60,
      &RdataWrite::Raw(ch_a),
    )
    .unwrap();
    let ch_aaaa = b"\xAA\xBB";
    b.push_record(
      RecordSection::Answer,
      "x6.example.",
      ResourceType::Aaaa,
      DnsClass::Ch,
      60,
      &RdataWrite::Raw(ch_aaaa),
    )
    .unwrap();
    // Ordinary IN A and mDNS cache-flush IN A/AAAA still work cleanly.
    b.push_record(
      RecordSection::Answer,
      "v4.example.",
      ResourceType::A,
      DnsClass::In,
      60,
      &RdataWrite::A(Ipv4Addr::new(192, 0, 2, 1)),
    )
    .unwrap();
    b.push_record_raw(
      RecordSection::Answer,
      "mdns.local.",
      ResourceType::A,
      DnsClass::In.with_mdns_bit(true),
      120,
      &RdataWrite::A(Ipv4Addr::new(192, 0, 2, 2)),
    )
    .unwrap();
    b.push_record_raw(
      RecordSection::Answer,
      "mdns6.local.",
      ResourceType::Aaaa,
      DnsClass::In.with_mdns_bit(true),
      120,
      &RdataWrite::Aaaa(Ipv6Addr::LOCALHOST),
    )
    .unwrap();
    let n = b.finish().unwrap();

    let view = MessageView::try_parse(&msg[..n]).unwrap();
    let mut ans = view.answers();
    let rr_ch_a = ans.next().unwrap();
    let rr_ch_aaaa = ans.next().unwrap();
    let rr_in_a = ans.next().unwrap();
    let rr_mdns_a = ans.next().unwrap();
    let rr_mdns_aaaa = ans.next().unwrap();

    assert!(matches!(
      rr_ch_a.rdata_view().unwrap(),
      Rdata::Other(raw) if raw == ch_a
    ));
    assert!(matches!(
      rr_ch_aaaa.rdata_view().unwrap(),
      Rdata::Other(raw) if raw == ch_aaaa
    ));

    let mut out = [0u8; 32];
    let wn = rr_ch_a
      .write_canonical_rdata_into(CanonicalRdataForm::UNICAST_CANONICAL, &mut out)
      .unwrap();
    assert_eq!(&out[..wn], ch_a);
    let wn6 = rr_ch_aaaa
      .write_canonical_rdata_into(CanonicalRdataForm::UNICAST_CANONICAL, &mut out)
      .unwrap();
    assert_eq!(&out[..wn6], ch_aaaa);

    assert!(matches!(
      rr_in_a.rdata_view().unwrap(),
      Rdata::A(a) if a.addr() == Ipv4Addr::new(192, 0, 2, 1)
    ));
    assert!(matches!(
      rr_mdns_a.rdata_view().unwrap(),
      Rdata::A(a) if a.addr() == Ipv4Addr::new(192, 0, 2, 2)
    ));
    assert!(matches!(
      rr_mdns_aaaa.rdata_view().unwrap(),
      Rdata::Aaaa(a) if a.addr() == Ipv6Addr::LOCALHOST
    ));
  }

  #[test]
  fn modern_and_dnssec_class_canonical_and_builder_guards() {
    let mut msg = [0u8; 256];
    let mut b = MessageBuilder::<8>::try_new(&mut msg, Header::query(11)).unwrap();

    // Non-IN typed SVCB/HTTPS rejected; AliasMode with non-empty params rejected.
    assert_eq!(
      b.push_record(
        RecordSection::Answer,
        "svc.example.",
        ResourceType::Svcb,
        DnsClass::Ch,
        60,
        &RdataWrite::Svcb(SvcbWrite::alias("target.example.".into())),
      ),
      Err(EncodeError::InvalidRdata(ResourceType::Svcb))
    );
    assert!(matches!(
      b.push_record(
        RecordSection::Answer,
        "svc.example.",
        ResourceType::Https,
        DnsClass::In,
        60,
        &RdataWrite::Https(SvcbWrite::new(
          0,
          "target.example.".into(),
          &[SvcParamWrite::Port(443)],
        )),
      ),
      Err(EncodeError::InvalidSvcParam(d))
        if d.reason() == crate::error::SvcParamErrorReason::InvalidValue
    ));
    // Over-long CAA tag reports TagTooLong, and CaaWrite Debug is bounded/redacted.
    let long_tag_bytes = [b'a'; 256];
    let long_tag = ::core::str::from_utf8(&long_tag_bytes).unwrap();
    let cw = CaaWrite::new(true, long_tag, b"ca");
    let dbg = debug_probe::Rendered::new(format_args!("{cw:?}"));
    assert_eq!(
      dbg.as_str(),
      "CaaWrite { critical: true, tag_len: 256, value_len: 2 }"
    );
    assert_eq!(
      b.push_record(
        RecordSection::Answer,
        "caa.example.",
        ResourceType::Caa,
        DnsClass::In,
        60,
        &RdataWrite::Caa(cw),
      ),
      Err(EncodeError::InvalidCaa(
        crate::error::CaaErrorReason::TagTooLong
      ))
    );

    // Non-IN raw SVCB is preserved as Other and verbatim in canonical output;
    // malformed IN HTTPS (compressed target) is rejected in canonical output.
    let ch_svcb = b"\x00\x01\xC0\x00";
    b.push_record(
      RecordSection::Answer,
      "ch.example.",
      ResourceType::Svcb,
      DnsClass::Ch,
      60,
      &RdataWrite::Raw(ch_svcb),
    )
    .unwrap();
    b.push_record(
      RecordSection::Answer,
      "bad-https.example.",
      ResourceType::Https,
      DnsClass::In,
      60,
      &RdataWrite::Raw(&[0x00, 0x01, 0xC0, 0x0C]),
    )
    .unwrap();
    b.push_record(
      RecordSection::Answer,
      "bad-naptr.example.",
      ResourceType::Naptr,
      DnsClass::In,
      60,
      &RdataWrite::Raw(&[0x00, 0x0A, 0x00, 0x14, 0x00, 0x00, 0x00, 0xC0, 0x00]),
    )
    .unwrap();
    let n = b.finish().unwrap();

    let view = MessageView::try_parse(&msg[..n]).unwrap();
    let mut ans = view.answers();
    let rr_ch_svcb = ans.next().unwrap();
    let rr_bad_https = ans.next().unwrap();
    let rr_bad_naptr = ans.next().unwrap();

    assert!(matches!(
      rr_ch_svcb.rdata_view().unwrap(),
      Rdata::Other(raw) if raw == ch_svcb
    ));
    let mut out = [0u8; 64];
    let wn = rr_ch_svcb
      .write_canonical_rdata_into(CanonicalRdataForm::UNICAST_CANONICAL, &mut out)
      .unwrap();
    assert_eq!(&out[..wn], ch_svcb);

    assert!(matches!(
      rr_bad_https.write_canonical_rdata_into(CanonicalRdataForm::UNICAST_CANONICAL, &mut out),
      Err(CanonicalRdataError::Parse(
        ParseError::UnexpectedCompression(_)
      ))
    ));
    let Rdata::Naptr(naptr) = rr_bad_naptr.rdata_view().unwrap() else {
      panic!("expected NAPTR");
    };
    assert_eq!(
      naptr.replacement().validate(),
      Err(ParseError::PointerIntoHeader(0))
    );
    assert_eq!(
      rr_bad_naptr.write_canonical_rdata_into(CanonicalRdataForm::UNICAST_CANONICAL, &mut out),
      Err(CanonicalRdataError::Parse(ParseError::PointerIntoHeader(0)))
    );
  }

  #[cfg(all(
    feature = "cower",
    any(feature = "std", feature = "alloc", feature = "no-atomic")
  ))]
  #[test]
  fn canonical_rdata_to_cower_borrows_when_already_canonical() {
    let mut buf = [0u8; 512];
    let mut b = MessageBuilder::<16>::try_new(&mut buf, Header::query(90))
      .unwrap()
      .with_compression_mode(CompressionMode::Unicast);
    b.push_record(
      RecordSection::Answer,
      "example.com.",
      ResourceType::A,
      DnsClass::In,
      60,
      &RdataWrite::A(Ipv4Addr::new(192, 0, 2, 1)),
    )
    .unwrap();
    b.push_record(
      RecordSection::Answer,
      "example.com.",
      ResourceType::Txt,
      DnsClass::In,
      60,
      &RdataWrite::Txt(TxtWrite::new(&[])),
    )
    .unwrap();
    b.push_record(
      RecordSection::Answer,
      "example.com.",
      ResourceType::Srv,
      DnsClass::In,
      60,
      &RdataWrite::Srv(SrvWrite::new(0, 0, 443, "host.example.com.".into())),
    )
    .unwrap();
    b.push_record(
      RecordSection::Answer,
      "example.com.",
      ResourceType::Mx,
      DnsClass::In,
      60,
      &RdataWrite::Mx(MxWrite::new(10, "mail.example.com.".into())),
    )
    .unwrap();
    let ch_a = b"\x01x\x00\x12\x34";
    b.push_record(
      RecordSection::Answer,
      "ch.example.",
      ResourceType::A,
      DnsClass::Ch,
      60,
      &RdataWrite::Raw(ch_a),
    )
    .unwrap();
    b.push_record(
      RecordSection::Answer,
      "dname.example.",
      ResourceType::Dname,
      DnsClass::In,
      60,
      &RdataWrite::Dname("Target.EXAMPLE.com.".into()),
    )
    .unwrap();
    b.push_record(
      RecordSection::Answer,
      "nsec.example.",
      ResourceType::Nsec,
      DnsClass::In,
      60,
      &RdataWrite::Nsec(NsecWrite::new(
        "Next.EXAMPLE.com.".into(),
        &[ResourceType::A],
      )),
    )
    .unwrap();
    b.push_record(
      RecordSection::Answer,
      "bad-https.example.",
      ResourceType::Https,
      DnsClass::In,
      60,
      &RdataWrite::Raw(&[0x00, 0x01, 0xC0, 0x0C]),
    )
    .unwrap();
    let n = b.finish().unwrap();

    let view = MessageView::try_parse(&buf[..n]).unwrap();
    let mut ans = view.answers();

    let a_rr = ans.next().unwrap();
    let a_cow = a_rr
      .canonical_rdata_to_cower::<cower::DefaultPolicy>(CanonicalRdataForm::UNICAST_CANONICAL)
      .unwrap();
    assert!(a_cow.is_borrowed());
    assert_eq!(a_cow.as_ref(), &[192, 0, 2, 1][..]);

    let txt_rr = ans.next().unwrap();
    let txt_norm = txt_rr
      .canonical_rdata_to_cower::<cower::DefaultPolicy>(CanonicalRdataForm::MDNS_FOLDED)
      .unwrap();
    assert!(txt_norm.is_borrowed());
    assert_eq!(txt_norm.as_ref(), &[0x00][..]);

    // Uncompressed lowercase SRV -> borrowed zero-alloc!
    let srv_rr = ans.next().unwrap();
    let srv_cow = srv_rr
      .canonical_rdata_to_cower::<cower::DefaultPolicy>(CanonicalRdataForm::MDNS_FOLDED)
      .unwrap();
    assert!(srv_cow.is_borrowed());

    // Compressed MX -> owned expanded!
    let mx_rr = ans.next().unwrap();
    let mx_cow = mx_rr
      .canonical_rdata_to_cower::<cower::DefaultPolicy>(CanonicalRdataForm::UNICAST_CANONICAL)
      .unwrap();
    assert!(mx_cow.is_owned());
    let mut vec = std::vec::Vec::new();
    mx_rr
      .write_canonical_rdata_vec(CanonicalRdataForm::UNICAST_CANONICAL, &mut vec)
      .unwrap();
    assert_eq!(mx_cow.as_ref(), vec.as_slice());

    // Non-IN CH A borrows verbatim without applying IN 4-byte validation.
    let ch_a_rr = ans.next().unwrap();
    let ch_a_cow = ch_a_rr
      .canonical_rdata_to_cower::<cower::DefaultPolicy>(CanonicalRdataForm::UNICAST_CANONICAL)
      .unwrap();
    assert!(ch_a_cow.is_borrowed());
    assert_eq!(ch_a_cow.as_ref(), ch_a);

    // Mixed-case DNAME under UNICAST_CANONICAL lowercases (owned, RFC 4034 §6.2).
    let dname_rr = ans.next().unwrap();
    let dname_cow = dname_rr
      .canonical_rdata_to_cower::<cower::DefaultPolicy>(CanonicalRdataForm::UNICAST_CANONICAL)
      .unwrap();
    assert!(dname_cow.is_owned());
    let mut dname_vec = std::vec::Vec::new();
    dname_rr
      .write_canonical_rdata_vec(CanonicalRdataForm::UNICAST_CANONICAL, &mut dname_vec)
      .unwrap();
    assert_eq!(dname_cow.as_ref(), dname_vec.as_slice());

    // Mixed-case uncompressed NSEC preserves case under UNICAST_CANONICAL (borrowed,
    // RFC 6840 §5.1) and lowercases under MDNS_FOLDED (owned).
    let nsec_rr = ans.next().unwrap();
    let nsec_uni = nsec_rr
      .canonical_rdata_to_cower::<cower::DefaultPolicy>(CanonicalRdataForm::UNICAST_CANONICAL)
      .unwrap();
    assert!(nsec_uni.is_borrowed());
    let nsec_mdns = nsec_rr
      .canonical_rdata_to_cower::<cower::DefaultPolicy>(CanonicalRdataForm::MDNS_FOLDED)
      .unwrap();
    assert!(nsec_mdns.is_owned());
    let mut nsec_vec = std::vec::Vec::new();
    nsec_rr
      .write_canonical_rdata_vec(CanonicalRdataForm::MDNS_FOLDED, &mut nsec_vec)
      .unwrap();
    assert_eq!(nsec_mdns.as_ref(), nsec_vec.as_slice());

    // Malformed IN HTTPS (compressed target) is rejected instead of borrowed.
    let bad_https_rr = ans.next().unwrap();
    assert!(matches!(
      bad_https_rr
        .canonical_rdata_to_cower::<cower::DefaultPolicy>(CanonicalRdataForm::UNICAST_CANONICAL),
      Err(ParseError::UnexpectedCompression(_))
    ));
  }
}
