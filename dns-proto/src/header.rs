//! Fixed 12-byte DNS message header (RFC 1035 §4.1.1).

use crate::{
  BufferTooShortDetail, BufferTooSmallDetail, EncodeError, Flags, HEADER_SIZE, ParseError,
};

/// Fixed 12-byte DNS message header (RFC 1035 §4.1.1).
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash, Default)]
pub struct Header {
  id: u16,
  flags: Flags,
  question_count: u16,
  answer_count: u16,
  authority_count: u16,
  additional_count: u16,
}

impl Header {
  /// Constructs a zeroed DNS header.
  #[inline]
  pub const fn new() -> Self {
    Self {
      id: 0,
      flags: Flags::new(),
      question_count: 0,
      answer_count: 0,
      authority_count: 0,
      additional_count: 0,
    }
  }

  /// Constructs a standard recursive query header with transaction `id` and
  /// `RD = true`.
  #[inline]
  pub const fn query(id: u16) -> Self {
    Self::new()
      .with_id(id)
      .with_flags(Flags::new().with_recursion_desired(true))
  }

  /// Constructs a response header derived from `query`: copies `id`, `RD`, and
  /// `Opcode`, sets `QR = true`, and zeroes all four section counts.
  #[inline]
  pub const fn response_for(query: &Self) -> Self {
    let flags = Flags::new()
      .with_response(true)
      .with_opcode(query.flags.opcode())
      .with_recursion_desired(query.flags.is_recursion_desired());
    Self::new().with_id(query.id).with_flags(flags)
  }

  /// Parses the 12-byte DNS header from the start of `buf` in a single chunk
  /// check.
  #[inline]
  pub fn try_parse(buf: &[u8]) -> Result<Self, ParseError> {
    let Some((head, _)) = buf.split_first_chunk::<HEADER_SIZE>() else {
      return Err(ParseError::BufferTooShort(BufferTooShortDetail::new(
        HEADER_SIZE,
        0,
        buf.len(),
      )));
    };
    let [b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11] = *head;
    Ok(Self {
      id: u16::from_be_bytes([b0, b1]),
      flags: Flags::from_u16(u16::from_be_bytes([b2, b3])),
      question_count: u16::from_be_bytes([b4, b5]),
      answer_count: u16::from_be_bytes([b6, b7]),
      authority_count: u16::from_be_bytes([b8, b9]),
      additional_count: u16::from_be_bytes([b10, b11]),
    })
  }

  /// Encodes this header into a fixed 12-byte big-endian array.
  #[inline]
  pub const fn to_bytes(&self) -> [u8; HEADER_SIZE] {
    let [id0, id1] = self.id.to_be_bytes();
    let [fl0, fl1] = self.flags.to_u16().to_be_bytes();
    let [qd0, qd1] = self.question_count.to_be_bytes();
    let [an0, an1] = self.answer_count.to_be_bytes();
    let [ns0, ns1] = self.authority_count.to_be_bytes();
    let [ar0, ar1] = self.additional_count.to_be_bytes();
    [id0, id1, fl0, fl1, qd0, qd1, an0, an1, ns0, ns1, ar0, ar1]
  }

  /// Writes this 12-byte header into the start of `out` in a single chunk
  /// check, returning [`HEADER_SIZE`] (`12`).
  #[inline]
  pub fn write_into(&self, out: &mut [u8]) -> Result<usize, EncodeError> {
    let Some((head, _)) = out.split_first_chunk_mut::<HEADER_SIZE>() else {
      return Err(EncodeError::BufferTooSmall(BufferTooSmallDetail::new(
        HEADER_SIZE,
        out.len(),
      )));
    };
    *head = self.to_bytes();
    Ok(HEADER_SIZE)
  }

  /// Returns the 16-bit transaction identifier (`ID`).
  #[inline]
  pub const fn id(&self) -> u16 {
    self.id
  }

  /// Returns the packed 16-bit [`Flags`].
  #[inline]
  pub const fn flags(&self) -> Flags {
    self.flags
  }

  /// Returns a mutable reference to the packed 16-bit [`Flags`].
  #[inline]
  pub const fn flags_mut(&mut self) -> &mut Flags {
    &mut self.flags
  }

  /// Returns `QDCOUNT` (entries in the Question section).
  #[inline]
  pub const fn question_count(&self) -> u16 {
    self.question_count
  }

  /// Returns `ANCOUNT` (resource records in the Answer section).
  #[inline]
  pub const fn answer_count(&self) -> u16 {
    self.answer_count
  }

  /// Returns `NSCOUNT` (name server resource records in the Authority section).
  #[inline]
  pub const fn authority_count(&self) -> u16 {
    self.authority_count
  }

  /// Returns `ARCOUNT` (resource records in the Additional section).
  #[inline]
  pub const fn additional_count(&self) -> u16 {
    self.additional_count
  }

  /// Sets the transaction identifier in place.
  #[inline]
  pub const fn set_id(&mut self, id: u16) -> &mut Self {
    self.id = id;
    self
  }

  /// Sets the header flags in place.
  #[inline]
  pub const fn set_flags(&mut self, flags: Flags) -> &mut Self {
    self.flags = flags;
    self
  }

  /// Sets `QDCOUNT` in place.
  #[inline]
  pub const fn set_question_count(&mut self, count: u16) -> &mut Self {
    self.question_count = count;
    self
  }

  /// Sets `ANCOUNT` in place.
  #[inline]
  pub const fn set_answer_count(&mut self, count: u16) -> &mut Self {
    self.answer_count = count;
    self
  }

  /// Sets `NSCOUNT` in place.
  #[inline]
  pub const fn set_authority_count(&mut self, count: u16) -> &mut Self {
    self.authority_count = count;
    self
  }

  /// Sets `ARCOUNT` in place.
  #[inline]
  pub const fn set_additional_count(&mut self, count: u16) -> &mut Self {
    self.additional_count = count;
    self
  }

  /// Consuming builder setting the transaction identifier.
  #[must_use]
  #[inline]
  pub const fn with_id(mut self, id: u16) -> Self {
    self.id = id;
    self
  }

  /// Consuming builder setting the header flags.
  #[must_use]
  #[inline]
  pub const fn with_flags(mut self, flags: Flags) -> Self {
    self.flags = flags;
    self
  }

  /// Consuming builder setting `QDCOUNT`.
  #[must_use]
  #[inline]
  pub const fn with_question_count(mut self, count: u16) -> Self {
    self.question_count = count;
    self
  }

  /// Consuming builder setting `ANCOUNT`.
  #[must_use]
  #[inline]
  pub const fn with_answer_count(mut self, count: u16) -> Self {
    self.answer_count = count;
    self
  }

  /// Consuming builder setting `NSCOUNT`.
  #[must_use]
  #[inline]
  pub const fn with_authority_count(mut self, count: u16) -> Self {
    self.authority_count = count;
    self
  }

  /// Consuming builder setting `ARCOUNT`.
  #[must_use]
  #[inline]
  pub const fn with_additional_count(mut self, count: u16) -> Self {
    self.additional_count = count;
    self
  }
}

#[cfg(test)]
mod tests {
  use super::Header;
  use crate::{
    BufferTooShortDetail, BufferTooSmallDetail, EncodeError, Flags, HEADER_SIZE, Opcode, ParseError,
  };

  #[test]
  fn parse_and_encode_query_header_vector_m1() {
    // First 12 bytes of binding vector V-M1.
    let wire = [
      0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
    ];
    let hdr = Header::try_parse(&wire).expect("valid 12-byte header");
    assert_eq!(hdr.id(), 0x1234);
    assert!(hdr.flags().is_recursion_desired());
    assert!(!hdr.flags().is_response());
    assert_eq!(hdr.question_count(), 1);
    assert_eq!(hdr.answer_count(), 0);
    assert_eq!(hdr.authority_count(), 0);
    assert_eq!(hdr.additional_count(), 1);

    let mut out = [0u8; HEADER_SIZE];
    assert_eq!(hdr.write_into(&mut out), Ok(HEADER_SIZE));
    assert_eq!(out, wire);
  }

  #[test]
  fn query_and_response_for_helpers() {
    let q = Header::query(0xBEEF)
      .with_question_count(1)
      .with_additional_count(1);
    assert_eq!(q.id(), 0xBEEF);
    assert!(q.flags().is_recursion_desired());
    assert!(!q.flags().is_response());

    let mut q_update = q;
    q_update.flags_mut().set_opcode(Opcode::Update);
    let resp = Header::response_for(&q_update);
    assert_eq!(resp.id(), 0xBEEF);
    assert!(resp.flags().is_response());
    assert!(resp.flags().is_recursion_desired());
    assert_eq!(resp.flags().opcode(), Opcode::Update);
    assert_eq!(resp.question_count(), 0);
    assert_eq!(resp.answer_count(), 0);
    assert_eq!(resp.authority_count(), 0);
    assert_eq!(resp.additional_count(), 0);
  }

  #[test]
  fn short_buffers_fail_with_exact_details() {
    let short = [0u8; 11];
    assert_eq!(
      Header::try_parse(&short),
      Err(ParseError::BufferTooShort(BufferTooShortDetail::new(
        12, 0, 11
      )))
    );

    let mut small = [0u8; 11];
    assert_eq!(
      Header::new()
        .with_flags(Flags::new())
        .write_into(&mut small),
      Err(EncodeError::BufferTooSmall(BufferTooSmallDetail::new(
        12, 11
      )))
    );
  }
}
