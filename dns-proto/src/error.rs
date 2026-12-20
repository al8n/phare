//! Error taxonomy and detail payloads for wire parsing, encoding, naming,
//! framing, and canonical RDATA expansion.

use crate::ResourceType;
use core::fmt;

/// DNS message section identifier in wire order (`Question < Answer < Authority < Additional`).
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum Section {
  /// Question section (`QDCOUNT`).
  Question = 0,
  /// Answer section (`ANCOUNT`).
  Answer = 1,
  /// Authority section (`NSCOUNT`).
  Authority = 2,
  /// Additional section (`ARCOUNT`).
  Additional = 3,
}

impl Section {
  /// Returns the lowercase section name.
  pub const fn as_str(&self) -> &'static str {
    match self {
      Self::Question => "question",
      Self::Answer => "answer",
      Self::Authority => "authority",
      Self::Additional => "additional",
    }
  }
}

impl fmt::Display for Section {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(self.as_str())
  }
}

/// Detail payload for [`ParseError::BufferTooShort`].
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct BufferTooShortDetail {
  needed: usize,
  at: usize,
  have: usize,
}

impl BufferTooShortDetail {
  /// Constructs a [`BufferTooShortDetail`].
  #[inline]
  pub const fn new(needed: usize, at: usize, have: usize) -> Self {
    Self { needed, at, have }
  }

  /// Minimum octets required at `at`.
  #[inline]
  pub const fn needed(self) -> usize {
    self.needed
  }

  /// Byte offset within the input slice where the read failed.
  #[inline]
  pub const fn at(self) -> usize {
    self.at
  }

  /// Total octets available in the input slice.
  #[inline]
  pub const fn have(self) -> usize {
    self.have
  }
}

/// Detail payload for [`EncodeError::BufferTooSmall`] and
/// [`CanonicalRdataError::BufferTooSmall`].
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct BufferTooSmallDetail {
  needed: usize,
  have: usize,
}

impl BufferTooSmallDetail {
  /// Constructs a [`BufferTooSmallDetail`].
  #[inline]
  pub const fn new(needed: usize, have: usize) -> Self {
    Self { needed, have }
  }

  /// Required output capacity in octets.
  #[inline]
  pub const fn needed(self) -> usize {
    self.needed
  }

  /// Available output capacity in octets.
  #[inline]
  pub const fn have(self) -> usize {
    self.have
  }
}

/// Detail payload for [`ParseError::LabelTooLong`] and [`NameError::LabelTooLong`].
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct LabelTooLongDetail {
  len: usize,
}

impl LabelTooLongDetail {
  /// Constructs a [`LabelTooLongDetail`].
  #[inline]
  pub const fn new(len: usize) -> Self {
    Self { len }
  }

  /// Observed label length in octets (exceeds [`crate::MAX_LABEL_BYTES`]).
  #[inline]
  pub const fn len(self) -> usize {
    self.len
  }

  /// Returns `true` when `len == 0` (always `false` for valid error instances).
  #[inline]
  pub const fn is_empty(self) -> bool {
    self.len == 0
  }
}

/// Detail payload for [`ParseError::NameTooLong`] and [`NameError::NameTooLong`].
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct NameTooLongDetail {
  len: usize,
}

impl NameTooLongDetail {
  /// Constructs a [`NameTooLongDetail`].
  #[inline]
  pub const fn new(len: usize) -> Self {
    Self { len }
  }

  /// Observed expanded wire name length in octets (exceeds [`crate::MAX_NAME_BYTES`]).
  #[inline]
  pub const fn len(self) -> usize {
    self.len
  }

  /// Returns `true` when `len == 0` (always `false` for valid error instances).
  #[inline]
  pub const fn is_empty(self) -> bool {
    self.len == 0
  }
}

/// Detail payload for [`ParseError::PointerForward`].
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct PointerForwardDetail {
  target: u16,
  at: u16,
}

impl PointerForwardDetail {
  /// Constructs a [`PointerForwardDetail`].
  #[inline]
  pub const fn new(target: u16, at: u16) -> Self {
    Self { target, at }
  }

  /// 14-bit target offset decoded from the pointer (`target >= at`).
  #[inline]
  pub const fn target(self) -> u16 {
    self.target
  }

  /// Message offset of the compression pointer itself.
  #[inline]
  pub const fn at(self) -> u16 {
    self.at
  }
}

/// Detail payload for [`ParseError::PointerCycle`].
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct PointerCycleDetail {
  target: u16,
  min_target: u16,
}

impl PointerCycleDetail {
  /// Constructs a [`PointerCycleDetail`].
  #[inline]
  pub const fn new(target: u16, min_target: u16) -> Self {
    Self { target, min_target }
  }

  /// 14-bit target offset decoded from the pointer.
  #[inline]
  pub const fn target(self) -> u16 {
    self.target
  }

  /// Lowest already-visited segment start offset (`target >= min_target`).
  #[inline]
  pub const fn min_target(self) -> u16 {
    self.min_target
  }
}

/// Detail payload for [`ParseError::RdlengthOverrun`].
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct RdlengthOverrunDetail {
  rdlen: u16,
  at: usize,
  rem: usize,
}

impl RdlengthOverrunDetail {
  /// Constructs an [`RdlengthOverrunDetail`].
  #[inline]
  pub const fn new(rdlen: u16, at: usize, rem: usize) -> Self {
    Self { rdlen, at, rem }
  }

  /// Declared `RDLENGTH` in octets.
  #[inline]
  pub const fn rdlen(self) -> u16 {
    self.rdlen
  }

  /// Offset in the message where the RDATA payload starts.
  #[inline]
  pub const fn at(self) -> usize {
    self.at
  }

  /// Remaining octets available from `at` to the end of the buffer.
  #[inline]
  pub const fn rem(self) -> usize {
    self.rem
  }
}

/// Detail payload for [`ParseError::TrailingRdata`].
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct TrailingRdataDetail {
  expected: usize,
  actual: usize,
}

impl TrailingRdataDetail {
  /// Constructs a [`TrailingRdataDetail`].
  #[inline]
  pub const fn new(expected: usize, actual: usize) -> Self {
    Self { expected, actual }
  }

  /// Octets consumed by the typed RDATA layout.
  #[inline]
  pub const fn expected(self) -> usize {
    self.expected
  }

  /// Actual `RDLENGTH` in octets.
  #[inline]
  pub const fn actual(self) -> usize {
    self.actual
  }
}

/// Detail payload for [`EncodeError::SectionOrder`].
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct SectionOrderDetail {
  current: Section,
  attempted: Section,
}

impl SectionOrderDetail {
  /// Constructs a [`SectionOrderDetail`].
  #[inline]
  pub const fn new(current: Section, attempted: Section) -> Self {
    Self { current, attempted }
  }

  /// Current active section of the message builder.
  #[inline]
  pub const fn current(self) -> Section {
    self.current
  }

  /// Earlier section the caller attempted to append to.
  #[inline]
  pub const fn attempted(self) -> Section {
    self.attempted
  }
}

/// Reason an EDNS0 option failed wire validation or encoding constraints.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum EdnsErrorReason {
  /// Option header or payload was truncated before the end of `OPT` RDATA.
  Truncated,
  /// Option payload length violates the option's specification.
  InvalidLength,
  /// Client Subnet address family or length does not match the family maximum.
  InvalidAddressFamily,
  /// Client Subnet source or scope prefix length exceeds the address family bit width.
  InvalidPrefixLength,
  /// Client Subnet carries non-zero address bits beyond `SOURCE PREFIX-LENGTH` (RFC 7871 §6).
  NonZeroHostBits,
  /// Extended DNS Error `EXTRA-TEXT` failed UTF-8 validation (RFC 8914 §2).
  InvalidUtf8,
}

impl fmt::Display for EdnsErrorReason {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Truncated => f.write_str("truncated option"),
      Self::InvalidLength => f.write_str("invalid option length"),
      Self::InvalidAddressFamily => f.write_str("invalid address family"),
      Self::InvalidPrefixLength => f.write_str("invalid prefix length"),
      Self::NonZeroHostBits => f.write_str("non-zero host bits beyond source prefix length"),
      Self::InvalidUtf8 => f.write_str("invalid UTF-8 in EDNS option text"),
    }
  }
}

/// Detail payload for [`ParseError::MalformedEdnsOption`] and
/// [`EncodeError::InvalidEdnsOption`].
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct EdnsOptionErrorDetail {
  code: u16,
  reason: EdnsErrorReason,
}

impl EdnsOptionErrorDetail {
  /// Constructs an [`EdnsOptionErrorDetail`].
  #[inline]
  pub const fn new(code: u16, reason: EdnsErrorReason) -> Self {
    Self { code, reason }
  }

  /// 16-bit EDNS0 option code (`0` when the option header itself was truncated).
  #[inline]
  pub const fn code(self) -> u16 {
    self.code
  }

  /// Validation failure reason.
  #[inline]
  pub const fn reason(self) -> EdnsErrorReason {
    self.reason
  }
}

/// Reason an NSEC/NSEC3 type bit map failed RFC 4034 §4.1.2 validation.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum TypeBitmapErrorReason {
  /// Window block header or bitmap octets were truncated.
  Truncated,
  /// Window block numbers were not strictly ascending.
  WindowOrder,
  /// Window bitmap length was `0` or exceeded `32`.
  InvalidLength,
  /// Window bitmap contained a trailing `0x00` octet.
  TrailingZero,
}

impl fmt::Display for TypeBitmapErrorReason {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Truncated => f.write_str("truncated type bitmap window"),
      Self::WindowOrder => f.write_str("type bitmap windows not strictly ascending"),
      Self::InvalidLength => f.write_str("type bitmap window length outside 1..=32"),
      Self::TrailingZero => f.write_str("type bitmap window has trailing zero octet"),
    }
  }
}

/// Reason an `SVCB`/`HTTPS` `SvcParam` failed RFC 9460 / RFC 9461 validation.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum SvcParamErrorReason {
  /// `SvcParam` header or value was truncated.
  Truncated,
  /// `SvcParamKey`s were not in strictly ascending numeric order.
  KeyOrder,
  /// Reserved invalid `SvcParamKey` (`65535`) appeared on the wire.
  ReservedKey,
  /// Key-specific wire value violated RFC 9460 / RFC 9461 constraints.
  InvalidValue,
  /// `no-default-alpn` (key `2`) appeared without `alpn` (key `1`).
  MissingAlpn,
  /// `mandatory` (key `0`) listed itself (`0`).
  MandatorySelf,
  /// Keys inside `mandatory` (key `0`) were not strictly ascending or empty.
  MandatoryOrder,
  /// `mandatory` (key `0`) referenced a key absent from the record's `SvcParams`.
  MandatoryMissingKey,
  /// `dohpath` (key `7`) value was not valid UTF-8.
  InvalidUtf8,
}

impl fmt::Display for SvcParamErrorReason {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Truncated => f.write_str("truncated SvcParam"),
      Self::KeyOrder => f.write_str("SvcParamKeys not strictly ascending"),
      Self::ReservedKey => f.write_str("reserved invalid SvcParamKey 65535"),
      Self::InvalidValue => f.write_str("invalid SvcParamValue wire format"),
      Self::MissingAlpn => f.write_str("no-default-alpn present without alpn"),
      Self::MandatorySelf => f.write_str("mandatory lists key 0"),
      Self::MandatoryOrder => f.write_str("mandatory key list empty or not strictly ascending"),
      Self::MandatoryMissingKey => f.write_str("mandatory references missing SvcParamKey"),
      Self::InvalidUtf8 => f.write_str("dohpath value is not valid UTF-8"),
    }
  }
}

/// Detail payload for [`ParseError::MalformedSvcParam`] and
/// [`EncodeError::InvalidSvcParam`].
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct SvcParamErrorDetail {
  key: u16,
  reason: SvcParamErrorReason,
}

impl SvcParamErrorDetail {
  /// Constructs an [`SvcParamErrorDetail`].
  #[inline]
  pub const fn new(key: u16, reason: SvcParamErrorReason) -> Self {
    Self { key, reason }
  }

  /// 16-bit `SvcParamKey` associated with the failure.
  #[inline]
  pub const fn key(self) -> u16 {
    self.key
  }

  /// Validation failure reason.
  #[inline]
  pub const fn reason(self) -> SvcParamErrorReason {
    self.reason
  }
}

/// Reason a `CAA` record failed RFC 8659 §4.1 validation.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum CaaErrorReason {
  /// Fixed header or tag bytes were truncated.
  Truncated,
  /// Tag length was `0`.
  EmptyTag,
  /// Tag length exceeded 255 octets.
  TagTooLong,
  /// Tag contained a byte outside ASCII alphanumeric `a-zA-Z0-9`.
  InvalidTagByte,
}

impl fmt::Display for CaaErrorReason {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Truncated => f.write_str("truncated CAA RDATA"),
      Self::EmptyTag => f.write_str("empty CAA tag"),
      Self::TagTooLong => f.write_str("CAA tag length exceeds 255 bytes"),
      Self::InvalidTagByte => f.write_str("non-alphanumeric ASCII byte in CAA tag"),
    }
  }
}

/// Wire parsing error.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum ParseError {
  /// Input buffer ended before the required octets could be read.
  BufferTooShort(BufferTooShortDetail),
  /// Message length or wire offset exceeded [`crate::MAX_MESSAGE_BYTES`] (`65_535`).
  MessageTooLarge(usize),
  /// Single domain label exceeded [`crate::MAX_LABEL_BYTES`] (`63`).
  LabelTooLong(LabelTooLongDetail),
  /// Expanded wire domain name exceeded [`crate::MAX_NAME_BYTES`] (`255`).
  NameTooLong(NameTooLongDetail),
  /// Label length prefix carried reserved top two bits (`01` or `10`, RFC 1035 §4.1.4).
  InvalidLabelKind(u8),
  /// Compression pointer targeted an offset at or ahead of the pointer itself.
  PointerForward(PointerForwardDetail),
  /// Compression pointer targeted an offset inside an already-emitted label segment.
  PointerCycle(PointerCycleDetail),
  /// Compression pointer chain exceeded [`crate::MAX_POINTER_HOPS`] (`32`).
  PointerChainTooLong(u8),
  /// Compression pointer targeted an offset inside the fixed 12-byte DNS header (`0..12`).
  PointerIntoHeader(u16),
  /// Compression pointer appeared in a field where compression is forbidden.
  UnexpectedCompression(usize),
  /// Resource record `RDLENGTH` extended past the end of the message buffer.
  RdlengthOverrun(RdlengthOverrunDetail),
  /// Fixed-layout RDATA contained unexpected trailing octets inside `RDLENGTH`.
  TrailingRdata(TrailingRdataDetail),
  /// Message contained more than one `OPT` pseudo-RR (RFC 6891 §6.1.1).
  DuplicateOpt,
  /// `OPT` pseudo-RR appeared outside the Additional section (RFC 6891 §6.1.1).
  OptInWrongSection(Section),
  /// `OPT` pseudo-RR owner name was not the root `.` (RFC 6891 §6.1.2).
  OptNonRootName,
  /// An EDNS0 option inside `OPT` RDATA was malformed.
  MalformedEdnsOption(EdnsOptionErrorDetail),
  /// An NSEC or NSEC3 type bit map was malformed (RFC 4034 §4.1.2).
  MalformedTypeBitmap(TypeBitmapErrorReason),
  /// An `SVCB`/`HTTPS` `SvcParam` list was malformed (RFC 9460 / RFC 9461).
  MalformedSvcParam(SvcParamErrorDetail),
  /// A `CAA` record was malformed (RFC 8659 §4.1).
  MalformedCaa(CaaErrorReason),
  /// Typed RDATA violated fixed-field or structural constraints.
  MalformedRdata(ResourceType),
}

impl fmt::Display for ParseError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::BufferTooShort(d) => write!(
        f,
        "buffer too short at offset {}: needed {} bytes, have {}",
        d.at(),
        d.needed(),
        d.have()
      ),
      Self::MessageTooLarge(len) => write!(f, "DNS message length {len} exceeds 65535 bytes"),
      Self::LabelTooLong(d) => write!(f, "DNS label length {} exceeds 63 bytes", d.len()),
      Self::NameTooLong(d) => write!(f, "DNS wire name length {} exceeds 255 bytes", d.len()),
      Self::InvalidLabelKind(b) => write!(f, "reserved DNS label prefix byte 0x{b:02x}"),
      Self::PointerForward(d) => write!(
        f,
        "forward or self compression pointer at {} targeting {}",
        d.at(),
        d.target()
      ),
      Self::PointerCycle(d) => write!(
        f,
        "compression pointer cycle targeting {} (min prior segment {})",
        d.target(),
        d.min_target()
      ),
      Self::PointerChainTooLong(hops) => {
        write!(f, "compression pointer chain exceeded {hops} hops")
      }
      Self::PointerIntoHeader(target) => {
        write!(
          f,
          "compression pointer targets fixed DNS header at offset {target}"
        )
      }
      Self::UnexpectedCompression(at) => {
        write!(f, "disallowed compression pointer at offset {at}")
      }
      Self::RdlengthOverrun(d) => write!(
        f,
        "RDLENGTH {} at offset {} exceeds {} remaining bytes",
        d.rdlen(),
        d.at(),
        d.rem()
      ),
      Self::TrailingRdata(d) => write!(
        f,
        "trailing RDATA bytes: consumed {}, RDLENGTH {}",
        d.expected(),
        d.actual()
      ),
      Self::DuplicateOpt => f.write_str("message contains more than one OPT pseudo-RR"),
      Self::OptInWrongSection(sec) => {
        write!(
          f,
          "OPT pseudo-RR appeared in {sec} section instead of additional"
        )
      }
      Self::OptNonRootName => f.write_str("OPT pseudo-RR owner name must be root '.'"),
      Self::MalformedEdnsOption(d) => {
        write!(f, "malformed EDNS0 option {}: {}", d.code(), d.reason())
      }
      Self::MalformedTypeBitmap(reason) => write!(f, "malformed NSEC type bitmap: {reason}"),
      Self::MalformedSvcParam(d) => {
        write!(f, "malformed SVCB SvcParam key {}: {}", d.key(), d.reason())
      }
      Self::MalformedCaa(reason) => write!(f, "malformed CAA RDATA: {reason}"),
      Self::MalformedRdata(rt) => write!(f, "malformed {rt} RDATA"),
    }
  }
}

impl core::error::Error for ParseError {}

/// Domain-name presentation parsing error.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum NameError {
  /// Single label exceeded [`crate::MAX_LABEL_BYTES`] (`63`).
  LabelTooLong(LabelTooLongDetail),
  /// Total wire name exceeded [`crate::MAX_NAME_BYTES`] (`255`).
  NameTooLong(NameTooLongDetail),
  /// Encountered a leading dot or consecutive dots (outside lone `"."`).
  EmptyLabel,
  /// Trailing backslash or invalid `\DDD` decimal escape at the given byte offset.
  InvalidEscape(usize),
}

impl fmt::Display for NameError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::LabelTooLong(d) => write!(f, "DNS label length {} exceeds 63 bytes", d.len()),
      Self::NameTooLong(d) => write!(f, "DNS wire name length {} exceeds 255 bytes", d.len()),
      Self::EmptyLabel => f.write_str("empty label in DNS name"),
      Self::InvalidEscape(at) => write!(f, "invalid DNS presentation escape at byte {at}"),
    }
  }
}

impl core::error::Error for NameError {}

/// Wire encoding error.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum EncodeError {
  /// Caller-supplied output buffer lacked space for the encoded bytes.
  BufferTooSmall(BufferTooSmallDetail),
  /// Encoded message exceeded [`crate::MAX_MESSAGE_BYTES`] (`65_535`).
  MessageTooLarge(usize),
  /// Attempted to append to a DNS section earlier than the builder's current section.
  SectionOrder(SectionOrderDetail),
  /// Section entry count reached `u16::MAX`.
  SectionCountOverflow(Section),
  /// Encoded RDATA length exceeded `u16::MAX` (`65_535`).
  RdataTooLong(usize),
  /// Caller supplied an invalid presentation or label-slice name.
  InvalidName(NameError),
  /// Caller supplied a malformed wire name reference.
  InvalidWireName(ParseError),
  /// Attempted to append more than one `OPT` pseudo-RR.
  DuplicateOpt,
  /// A `TXT` character-string segment exceeded `255` octets.
  InvalidTxtSegmentLen(usize),
  /// Invalid or unsorted `SvcParam` passed to `SVCB`/`HTTPS` encoder.
  InvalidSvcParam(SvcParamErrorDetail),
  /// Invalid EDNS0 option parameters passed to `OPT` encoder.
  InvalidEdnsOption(EdnsOptionErrorDetail),
  /// Invalid `CAA` tag passed to `CAA` encoder.
  InvalidCaa(CaaErrorReason),
  /// Invalid typed RDATA parameters (such as >255B character-string or >48-bit TSIG time).
  InvalidRdata(ResourceType),
}

impl From<NameError> for EncodeError {
  #[inline]
  fn from(err: NameError) -> Self {
    Self::InvalidName(err)
  }
}

impl From<BufferTooSmallDetail> for EncodeError {
  #[inline]
  fn from(detail: BufferTooSmallDetail) -> Self {
    Self::BufferTooSmall(detail)
  }
}

impl fmt::Display for EncodeError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::BufferTooSmall(d) => write!(
        f,
        "output buffer too small: needed {} bytes, have {}",
        d.needed(),
        d.have()
      ),
      Self::MessageTooLarge(len) => write!(f, "encoded DNS message length {len} exceeds 65535"),
      Self::SectionOrder(d) => write!(
        f,
        "cannot write {} entry after {} section",
        d.attempted(),
        d.current()
      ),
      Self::SectionCountOverflow(sec) => write!(f, "{sec} section count overflowed u16::MAX"),
      Self::RdataTooLong(len) => write!(f, "encoded RDATA length {len} exceeds 65535"),
      Self::InvalidName(err) => write!(f, "invalid DNS name: {err}"),
      Self::InvalidWireName(err) => write!(f, "invalid wire DNS name: {err}"),
      Self::DuplicateOpt => f.write_str("cannot encode more than one OPT pseudo-RR"),
      Self::InvalidTxtSegmentLen(len) => write!(f, "TXT segment length {len} exceeds 255"),
      Self::InvalidSvcParam(d) => {
        write!(f, "invalid SVCB SvcParam key {}: {}", d.key(), d.reason())
      }
      Self::InvalidEdnsOption(d) => {
        write!(f, "invalid EDNS0 option {}: {}", d.code(), d.reason())
      }
      Self::InvalidCaa(reason) => write!(f, "invalid CAA RDATA: {reason}"),
      Self::InvalidRdata(rt) => write!(f, "invalid {rt} RDATA"),
    }
  }
}

impl core::error::Error for EncodeError {
  fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
    match self {
      Self::InvalidName(err) => Some(err),
      Self::InvalidWireName(err) => Some(err),
      _ => None,
    }
  }
}

/// TCP/DoT/DoQ 2-byte length framing error.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum FrameError {
  /// Frame payload length exceeded [`crate::MAX_MESSAGE_BYTES`] (`65_535`).
  MessageTooLarge(usize),
}

impl fmt::Display for FrameError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::MessageTooLarge(len) => write!(f, "TCP DNS frame length {len} exceeds 65535 bytes"),
    }
  }
}

impl core::error::Error for FrameError {}

/// Canonical RDATA decompression error.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum CanonicalRdataError {
  /// Underlying wire parsing or compression-pointer validation error.
  Parse(ParseError),
  /// Caller output buffer was too small for the expanded canonical RDATA.
  BufferTooSmall(BufferTooSmallDetail),
}

impl From<ParseError> for CanonicalRdataError {
  #[inline]
  fn from(err: ParseError) -> Self {
    Self::Parse(err)
  }
}

impl From<BufferTooSmallDetail> for CanonicalRdataError {
  #[inline]
  fn from(detail: BufferTooSmallDetail) -> Self {
    Self::BufferTooSmall(detail)
  }
}

impl fmt::Display for CanonicalRdataError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Parse(err) => write!(f, "canonical RDATA parse error: {err}"),
      Self::BufferTooSmall(d) => write!(
        f,
        "canonical RDATA output buffer too small: needed {} bytes, have {}",
        d.needed(),
        d.have()
      ),
    }
  }
}

impl core::error::Error for CanonicalRdataError {
  fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
    match self {
      Self::Parse(err) => Some(err),
      Self::BufferTooSmall(_) => None,
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::debug_probe::Rendered;
  use core::error::Error;

  #[test]
  fn section_ordering_and_error_display_smoke() {
    assert!(Section::Question < Section::Answer);
    assert!(Section::Answer < Section::Authority);
    assert!(Section::Authority < Section::Additional);
    assert_eq!(Section::Additional.as_str(), "additional");

    let parse_err = ParseError::BufferTooShort(BufferTooShortDetail::new(12, 0, 4));
    assert!(
      Rendered::new(format_args!("{parse_err}"))
        .as_str()
        .contains("needed 12 bytes")
    );
    assert!(parse_err.source().is_none());

    let name_err = NameError::LabelTooLong(LabelTooLongDetail::new(64));
    let enc_err = EncodeError::from(name_err);
    assert!(enc_err.source().is_some());

    let canon_err = CanonicalRdataError::from(parse_err);
    assert!(canon_err.source().is_some());

    let frame_err = FrameError::MessageTooLarge(70_000);
    assert!(
      Rendered::new(format_args!("{frame_err}"))
        .as_str()
        .contains("70000")
    );
  }
}
