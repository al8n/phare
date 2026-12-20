//! Single-pass zero-copy DNS wire message view ([`MessageView`], [`Questions`],
//! [`Records`]).

use crate::{
  constants::{HEADER_SIZE, MAX_MESSAGE_BYTES},
  edns::OptRef,
  error::{ParseError, Section},
  header::Header,
  question::QuestionRef,
  rcode::ResponseCode,
  record::{RecordRef, Tsig, TsigContext},
  rtype::ResourceType,
};
use core::{fmt, iter::FusedIterator};

/// Cached location and placement status of the EDNS0 `OPT` pseudo-RR discovered
/// during [`MessageView::try_parse`].
#[derive(Copy, Clone, Eq, PartialEq)]
enum OptLocation {
  None,
  At(usize),
  Duplicate,
  WrongSection(Section),
}

/// Cached location and placement status of a `TSIG` record discovered during
/// [`MessageView::try_parse`] (RFC 8945 §5.1).
#[derive(Copy, Clone, Eq, PartialEq)]
enum TsigLocation {
  None,
  ValidAt(u16),
  Invalid,
}

/// Single-pass, zero-copy view over a framed DNS wire message (RFC 1035 §4.1).
///
/// [`MessageView::try_parse`] walks all four sections once, caching section
/// start offsets, exact message length (`message_end`), trailing byte slice,
/// and EDNS0 `OPT` pseudo-RR placement so every subsequent section iterator
/// and `OPT` lookup runs in O(1) without rescanning.
///
/// [`fmt::Debug`] is redacted and never prints raw packet bytes.
#[derive(Copy, Clone)]
pub struct MessageView<'a> {
  message: &'a [u8],
  header: Header,
  answers_start: usize,
  authority_start: usize,
  additional_start: usize,
  message_end: usize,
  opt: OptLocation,
  tsig: TsigLocation,
}

impl fmt::Debug for MessageView<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("MessageView")
      .field("header", &self.header)
      .field("message_len", &self.message_end)
      .field("trailing_len", &self.trailing_bytes().len())
      .finish()
  }
}

impl<'a> MessageView<'a> {
  /// Parses a DNS wire message in a single linear pass over all four sections.
  ///
  /// Rejects buffers larger than [`MAX_MESSAGE_BYTES`] (`65_535`), truncated
  /// headers/questions/records, invalid label kinds, and `RDLENGTH` overruns.
  /// Trailing octets after the Additional section are preserved and exposed
  /// via [`Self::trailing_bytes`].
  ///
  /// RFC 6891 §6.1.1 `OPT` placement errors (`DuplicateOpt`,
  /// `OptInWrongSection`, `OptNonRootName`) are cached during the single pass
  /// and surfaced in O(1) by [`Self::opt_record`], allowing callers to inspect
  /// [`Self::header`] and [`Self::questions`] when constructing a `FORMERR`
  /// response.
  pub fn try_parse(buf: &'a [u8]) -> Result<Self, ParseError> {
    if buf.len() > MAX_MESSAGE_BYTES {
      return Err(ParseError::MessageTooLarge(buf.len()));
    }

    let header = Header::try_parse(buf)?;
    let mut cursor = HEADER_SIZE;

    for _ in 0..header.question_count() {
      let (_, consumed) = QuestionRef::try_parse_in_message(buf, cursor)?;
      cursor = cursor.saturating_add(consumed);
    }
    let answers_start = cursor;

    let mut opt = OptLocation::None;
    let mut tsig = TsigLocation::None;

    for _ in 0..header.answer_count() {
      let (rr, consumed) = RecordRef::try_parse_in_message(buf, cursor)?;
      if rr.rtype() == ResourceType::Opt && opt == OptLocation::None {
        opt = OptLocation::WrongSection(Section::Answer);
      } else if rr.rtype() == ResourceType::Tsig {
        tsig = TsigLocation::Invalid;
      }
      cursor = cursor.saturating_add(consumed);
    }
    let authority_start = cursor;

    for _ in 0..header.authority_count() {
      let (rr, consumed) = RecordRef::try_parse_in_message(buf, cursor)?;
      if rr.rtype() == ResourceType::Opt && opt == OptLocation::None {
        opt = OptLocation::WrongSection(Section::Authority);
      } else if rr.rtype() == ResourceType::Tsig {
        tsig = TsigLocation::Invalid;
      }
      cursor = cursor.saturating_add(consumed);
    }
    let additional_start = cursor;

    let arcount = header.additional_count();
    for i in 0..arcount {
      let rr_start = cursor;
      let (rr, consumed) = RecordRef::try_parse_in_message(buf, cursor)?;
      if rr.rtype() == ResourceType::Opt {
        opt = match opt {
          OptLocation::None => OptLocation::At(rr_start),
          OptLocation::At(_) => OptLocation::Duplicate,
          other => other,
        };
      } else if rr.rtype() == ResourceType::Tsig {
        let is_last = i.wrapping_add(1) == arcount;
        #[allow(clippy::cast_possible_truncation)]
        let rr_start_u16 = rr_start as u16;
        tsig = match tsig {
          TsigLocation::None if is_last => TsigLocation::ValidAt(rr_start_u16),
          _ => TsigLocation::Invalid,
        };
      }
      cursor = cursor.saturating_add(consumed);
    }
    let message_end = cursor;

    Ok(Self {
      message: buf,
      header,
      answers_start,
      authority_start,
      additional_start,
      message_end,
      opt,
      tsig,
    })
  }

  /// Parsed 12-byte DNS message header.
  #[inline]
  pub const fn header(&self) -> &Header {
    &self.header
  }

  /// Zero-copy iterator over the Question section (`QDCOUNT` entries).
  #[inline]
  pub const fn questions(&self) -> Questions<'a> {
    Questions {
      message: self.message,
      cursor: HEADER_SIZE,
      remaining: self.header.question_count(),
    }
  }

  /// Zero-copy iterator over the Answer section (`ANCOUNT` entries).
  #[inline]
  pub const fn answers(&self) -> Records<'a> {
    Records {
      message: self.message,
      cursor: self.answers_start,
      remaining: self.header.answer_count(),
      tsig_valid_offset: 0,
      tsig_valid_context: TsigContext::MessageInvalidPlacement,
    }
  }

  /// Zero-copy iterator over the Authority section (`NSCOUNT` entries).
  #[inline]
  pub const fn authority(&self) -> Records<'a> {
    Records {
      message: self.message,
      cursor: self.authority_start,
      remaining: self.header.authority_count(),
      tsig_valid_offset: 0,
      tsig_valid_context: TsigContext::MessageInvalidPlacement,
    }
  }

  /// Zero-copy iterator over the Additional section (`ARCOUNT` entries).
  #[inline]
  pub const fn additional(&self) -> Records<'a> {
    let (tsig_valid_offset, tsig_valid_context) = match self.tsig {
      TsigLocation::ValidAt(off) => {
        let ctx = if self.header.flags().is_response() {
          TsigContext::MessageValidResponse
        } else {
          TsigContext::MessageValidRequest
        };
        (off, ctx)
      }
      TsigLocation::None | TsigLocation::Invalid => (0, TsigContext::MessageInvalidPlacement),
    };
    Records {
      message: self.message,
      cursor: self.additional_start,
      remaining: self.header.additional_count(),
      tsig_valid_offset,
      tsig_valid_context,
    }
  }

  /// Exact slice of the parsed DNS message excluding any trailing octets.
  #[inline]
  pub fn as_bytes(&self) -> &'a [u8] {
    self.message.get(..self.message_end).unwrap_or(&[])
  }

  /// Any trailing octets present in the input buffer past the end of the
  /// Additional section.
  #[inline]
  pub fn trailing_bytes(&self) -> &'a [u8] {
    self.message.get(self.message_end..).unwrap_or(&[])
  }

  /// Returns the single validated `OPT` pseudo-RR in the Additional section in
  /// O(1), enforcing RFC 6891 §6.1.1 and §6.1.2 placement rules.
  ///
  /// RFC 6891 §6.1.1: "The OPT RR MAY be placed anywhere within the additional
  /// data section. When an OPT RR is included within any DNS message, it MUST
  /// be the only OPT RR in that message. If a query message with more than one
  /// OPT RR is received, a FORMERR (RCODE=1) MUST be returned."
  pub fn opt_record(&self) -> Result<Option<RecordRef<'a>>, ParseError> {
    match self.opt {
      OptLocation::None => Ok(None),
      OptLocation::Duplicate => Err(ParseError::DuplicateOpt),
      OptLocation::WrongSection(sec) => Err(ParseError::OptInWrongSection(sec)),
      OptLocation::At(offset) => {
        let (rr, _) = RecordRef::try_parse_in_message(self.message, offset)?;
        if !rr.name().is_root() {
          return Err(ParseError::OptNonRootName);
        }
        Ok(Some(rr))
      }
    }
  }

  /// Returns the parsed EDNS0 [`OptRef`] from the Additional section in O(1),
  /// enforcing RFC 6891 §6.1.1 and §6.1.2 placement rules.
  #[inline]
  pub fn edns(&self) -> Result<Option<OptRef<'a>>, ParseError> {
    let Some(rr) = self.opt_record()? else {
      return Ok(None);
    };
    Ok(Some(OptRef::from_validated_record(
      rr.raw_rclass(),
      rr.ttl(),
      rr.rdata(),
    )))
  }

  /// Combines the 4-bit header `RCODE` with the upper 8 bits from the EDNS0
  /// `OPT` pseudo-RR (if present) into the full 12-bit [`ResponseCode`].
  pub fn extended_rcode(&self) -> Result<ResponseCode, ParseError> {
    let low4 = self.header.flags().response_code().header_low4();
    let upper8 = match self.edns()? {
      Some(opt) => opt.extended_rcode_upper(),
      None => 0,
    };
    Ok(ResponseCode::from_parts(low4, upper8))
  }

  fn tsig_record_and_view(&self) -> Result<Option<(RecordRef<'a>, Tsig<'a>)>, ParseError> {
    match self.tsig {
      TsigLocation::None => Ok(None),
      TsigLocation::Invalid => Err(ParseError::MalformedRdata(ResourceType::Tsig)),
      TsigLocation::ValidAt(offset) => {
        let ctx = if self.header.flags().is_response() {
          TsigContext::MessageValidResponse
        } else {
          TsigContext::MessageValidRequest
        };
        let (rr, _) = RecordRef::try_parse_in_message_with_tsig_context(
          self.message,
          usize::from(offset),
          ctx,
        )?;
        let tsig = rr.parse_tsig()?;
        Ok(Some((rr, tsig)))
      }
    }
  }

  /// Returns the single validated `TSIG` resource record at the end of the
  /// Additional section in O(1), enforcing RFC 8945 §4.2 and §5.1 wire rules
  /// (unique final Additional placement, `ANY` class, zero `TTL`, uncompressed
  /// `Algorithm Name`, 6-byte `BADTIME` `Other Data`, and `QR`-dependent
  /// `Error` and `Other Data` constraints).
  #[inline]
  pub fn tsig_record(&self) -> Result<Option<RecordRef<'a>>, ParseError> {
    Ok(self.tsig_record_and_view()?.map(|(rr, _)| rr))
  }

  /// Returns the parsed [`Tsig`] view from the final Additional record in O(1),
  /// enforcing RFC 8945 §4.2 and §5.1 wire rules.
  #[inline]
  pub fn tsig(&self) -> Result<Option<Tsig<'a>>, ParseError> {
    Ok(self.tsig_record_and_view()?.map(|(_, tsig)| tsig))
  }
}

/// Zero-copy iterator over the Question section of a [`MessageView`].
#[derive(Copy, Clone)]
pub struct Questions<'a> {
  message: &'a [u8],
  cursor: usize,
  remaining: u16,
}

impl fmt::Debug for Questions<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Questions")
      .field("cursor", &self.cursor)
      .field("remaining", &self.remaining)
      .finish()
  }
}

impl<'a> Iterator for Questions<'a> {
  type Item = QuestionRef<'a>;

  fn next(&mut self) -> Option<Self::Item> {
    if self.remaining == 0 {
      return None;
    }
    let Ok((q, consumed)) = QuestionRef::try_parse_in_message(self.message, self.cursor) else {
      self.remaining = 0;
      return None;
    };
    self.cursor = self.cursor.saturating_add(consumed);
    self.remaining = self.remaining.wrapping_sub(1);
    Some(q)
  }

  #[inline]
  fn size_hint(&self) -> (usize, Option<usize>) {
    let rem = usize::from(self.remaining);
    (rem, Some(rem))
  }
}

impl ExactSizeIterator for Questions<'_> {
  #[inline]
  fn len(&self) -> usize {
    usize::from(self.remaining)
  }
}

impl FusedIterator for Questions<'_> {}

/// Zero-copy iterator over a Resource Record section (Answer, Authority, or
/// Additional) of a [`MessageView`].
#[derive(Copy, Clone)]
pub struct Records<'a> {
  message: &'a [u8],
  cursor: usize,
  remaining: u16,
  tsig_valid_offset: u16,
  tsig_valid_context: TsigContext,
}

impl fmt::Debug for Records<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Records")
      .field("cursor", &self.cursor)
      .field("remaining", &self.remaining)
      .finish()
  }
}

impl<'a> Iterator for Records<'a> {
  type Item = RecordRef<'a>;

  fn next(&mut self) -> Option<Self::Item> {
    if self.remaining == 0 {
      return None;
    }
    let tsig_ctx = if !matches!(
      self.tsig_valid_context,
      TsigContext::MessageInvalidPlacement
    ) && usize::from(self.tsig_valid_offset) == self.cursor
    {
      self.tsig_valid_context
    } else {
      TsigContext::MessageInvalidPlacement
    };
    let Ok((rr, consumed)) =
      RecordRef::try_parse_in_message_with_tsig_context(self.message, self.cursor, tsig_ctx)
    else {
      self.remaining = 0;
      return None;
    };
    self.cursor = self.cursor.saturating_add(consumed);
    self.remaining = self.remaining.wrapping_sub(1);
    Some(rr)
  }

  #[inline]
  fn size_hint(&self) -> (usize, Option<usize>) {
    let rem = usize::from(self.remaining);
    (rem, Some(rem))
  }
}

impl ExactSizeIterator for Records<'_> {
  #[inline]
  fn len(&self) -> usize {
    usize::from(self.remaining)
  }
}

impl FusedIterator for Records<'_> {}

#[cfg(test)]
mod tests {
  use super::MessageView;
  use crate::{
    class::DnsClass,
    debug_probe::{self, Rendered},
    error::{ParseError, Section},
    frame::{FrameStatus, TcpFrame},
    rtype::ResourceType,
  };

  // Appendix B §B.3 V-M1: 52-byte query for Example.COM. HTTPS IN + EDNS0 COOKIE.
  const V_M1: [u8; 52] = [
    0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x07, 0x45, 0x78, 0x61,
    0x6d, 0x70, 0x6c, 0x65, 0x03, 0x43, 0x4f, 0x4d, 0x00, 0x00, 0x41, 0x00, 0x01, 0x00, 0x00, 0x29,
    0x04, 0xd0, 0x00, 0x00, 0x80, 0x00, 0x00, 0x0c, 0x00, 0x0a, 0x00, 0x08, 0x01, 0x02, 0x03, 0x04,
    0x05, 0x06, 0x07, 0x08,
  ];

  #[test]
  fn vector_m1_tcp_frame_and_message_view() {
    let mut framed = [0u8; 54];
    framed[0] = 0x00;
    framed[1] = 0x34;
    framed[2..].copy_from_slice(&V_M1);

    let FrameStatus::Complete(frame) = TcpFrame::try_parse(&framed) else {
      panic!("expected complete TCP frame");
    };
    assert_eq!(frame.consumed(), 54);
    assert_eq!(frame.payload(), &V_M1);

    let view = MessageView::try_parse(frame.payload()).unwrap();
    assert_eq!(view.header().id(), 0x1234);
    assert!(view.header().flags().is_recursion_desired());
    assert_eq!(view.questions().len(), 1);
    assert_eq!(view.answers().len(), 0);
    assert_eq!(view.authority().len(), 0);
    assert_eq!(view.additional().len(), 1);
    assert_eq!(view.as_bytes(), &V_M1);
    assert!(view.trailing_bytes().is_empty());

    let q = view.questions().next().unwrap();
    assert_eq!(q.qtype(), ResourceType::Https);
    assert_eq!(q.qclass(), DnsClass::In);
    let mut pres = Rendered::empty();
    q.qname().write_presentation(&mut pres).unwrap();
    assert_eq!(pres.as_str(), "Example.COM.");

    let opt = view.edns().unwrap().unwrap();
    assert_eq!(opt.udp_payload_size(), 1232);
    assert!(opt.dnssec_ok());
    assert_eq!(view.extended_rcode(), Ok(crate::ResponseCode::NoError));
    let mut opts = opt.options();
    assert!(matches!(
      opts.next(),
      Some(Ok(crate::EdnsOption::Cookie(c)))
        if c.client() == [1, 2, 3, 4, 5, 6, 7, 8] && c.server().is_none()
    ));
    assert!(opts.next().is_none());

    debug_probe::assert_withholds_all(&view, &V_M1, &["Example", "COM"]);
    debug_probe::assert_withholds_all(&view.questions(), &V_M1, &["Example", "COM"]);
    debug_probe::assert_withholds_all(&view.additional(), &V_M1, &["Example", "COM"]);
  }

  #[test]
  fn trailing_bytes_and_opt_placement_errors() {
    // Trailing bytes after ARCOUNT are preserved verbatim.
    let mut with_tail = [0u8; 56];
    with_tail[..52].copy_from_slice(&V_M1);
    with_tail[52..].copy_from_slice(b"TAIL");
    let view = MessageView::try_parse(&with_tail).unwrap();
    assert_eq!(view.as_bytes().len(), 52);
    assert_eq!(view.trailing_bytes(), b"TAIL");

    // Duplicate OPT in Additional -> header/questions still inspectable, opt_record() -> DuplicateOpt.
    let dup_opt = [
      0x12, 0x34, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, // arcount=2
      0x00, 0x00, 0x29, 0x04, 0xD0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // opt 1
      0x00, 0x00, 0x29, 0x04, 0xD0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // opt 2
    ];
    let v_dup = MessageView::try_parse(&dup_opt).unwrap();
    assert_eq!(v_dup.header().id(), 0x1234);
    assert_eq!(v_dup.opt_record().unwrap_err(), ParseError::DuplicateOpt);

    // OPT in Answer section -> OptInWrongSection(Answer).
    let wrong_sec = [
      0x12, 0x34, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, // ancount=1
      0x00, 0x00, 0x29, 0x04, 0xD0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    let v_ans = MessageView::try_parse(&wrong_sec).unwrap();
    assert_eq!(
      v_ans.opt_record().unwrap_err(),
      ParseError::OptInWrongSection(Section::Answer)
    );

    // OPT with non-root owner name -> OptNonRootName.
    let non_root = [
      0x12, 0x34, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, // arcount=1
      0x01, b'a', 0x00, 0x00, 0x29, 0x04, 0xD0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    let v_nr = MessageView::try_parse(&non_root).unwrap();
    assert_eq!(v_nr.opt_record().unwrap_err(), ParseError::OptNonRootName);
  }
}
