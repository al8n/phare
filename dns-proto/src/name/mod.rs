//! Zero-copy wire domain names ([`NameRef`], [`NameLabels`]), RFC 1035 §5.1
//! presentation formatting, and heap-tier owned [`Name`].
//!
//! RFC 1035 §3.1: "Domain names in messages are expressed in terms of a
//! sequence of labels. Each label is represented as a one octet length field
//! followed by that number of octets. Since every domain name ends with the
//! null label of the root, a domain name is terminated by a length byte of
//! zero."

mod presentation;
cfg_heap! {
  mod owned;
  pub use owned::Name;
}

pub use presentation::PresentationError;
pub(crate) use presentation::collect_presentation_labels;

use crate::{
  constants::{MAX_LABEL_BYTES, MAX_MESSAGE_BYTES, MAX_NAME_BYTES, MAX_POINTER_HOPS},
  error::{
    BufferTooShortDetail, BufferTooSmallDetail, CanonicalRdataError, LabelTooLongDetail,
    NameTooLongDetail, ParseError, PointerCycleDetail, PointerForwardDetail,
  },
  swar,
};
use core::{cmp::Ordering, fmt, iter::FusedIterator};

const POINTER_MASK: u8 = 0b1100_0000;
const POINTER_TAG: u8 = 0b1100_0000;
const POINTER_HI_MASK: u8 = 0b0011_1111;

/// Case handling policy when emitting or expanding DNS domain names.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash, Default)]
pub enum NameCase {
  /// Preserve the original ASCII case of every label byte (default; required
  /// for DNS 0x20 case randomization and exact QNAME echoing).
  #[default]
  Preserve,
  /// Fold ASCII uppercase letters (`0x41..=0x5A`) to lowercase (`0x61..=0x7A`)
  /// per RFC 4343 and RFC 4034 §6.2.
  Lowercase,
}

/// Zero-copy reference to a DNS domain name inside a wire message buffer.
///
/// Supports arbitrary 8-bit label octets (`0x00..=0xFF`, RFC 1035 §3.1,
/// RFC 4343) and follows RFC 1035 §4.1.4 compression pointers with O(1) stack
/// cycle detection (`min_target` monotonic bound), a 32-hop ceiling, and the
/// 255-octet expanded wire-length limit.
///
/// [`fmt::Debug`] is redacted and never prints raw wire or label bytes.
#[derive(Copy, Clone)]
pub struct NameRef<'a> {
  message: &'a [u8],
  start: u16,
  min_pointer_target: u16,
}

impl fmt::Debug for NameRef<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("NameRef")
      .field("start", &self.start)
      .field("is_root", &self.is_root())
      .finish()
  }
}

impl<'a> NameRef<'a> {
  /// Parses the inline wire representation of a domain name starting at
  /// `offset` in `message`, returning `(NameRef, inline_consumed_bytes)`.
  ///
  /// Advances past inline labels up to and including either the terminating
  /// root octet (`0x00`) or the 2-byte compression pointer. Call
  /// [`Self::validate`] or iterate [`Self::labels`] to resolve and validate
  /// compression pointer chains.
  ///
  /// RFC 1035 §4.1.4: "In this scheme, an entire domain name or a list of
  /// labels at the end of a domain name is replaced with a pointer to a prior
  /// occurance of the same name."
  pub fn try_parse(message: &'a [u8], offset: usize) -> Result<(Self, usize), ParseError> {
    Self::try_parse_inner(message, offset, true, 0)
  }

  /// Parses the inline wire representation of a domain name inside a full DNS
  /// message where compression pointer targets must be at or after
  /// `min_pointer_target` (typically [`crate::HEADER_SIZE`]).
  pub(crate) fn try_parse_with_min_target(
    message: &'a [u8],
    offset: usize,
    min_pointer_target: u16,
  ) -> Result<(Self, usize), ParseError> {
    Self::try_parse_inner(message, offset, true, min_pointer_target)
  }

  /// Parses an uncompressed wire domain name starting at `offset` in `message`,
  /// rejecting any compression pointer immediately with
  /// [`ParseError::UnexpectedCompression`].
  ///
  /// Used by RR types whose specifications forbid embedded name compression
  /// (`SVCB`/`HTTPS`, `RRSIG`, `TSIG`, and standalone wire names).
  pub fn try_parse_uncompressed(
    message: &'a [u8],
    offset: usize,
  ) -> Result<(Self, usize), ParseError> {
    Self::try_parse_inner(message, offset, false, 0)
  }

  fn try_parse_inner(
    message: &'a [u8],
    offset: usize,
    allow_compression: bool,
    min_pointer_target: u16,
  ) -> Result<(Self, usize), ParseError> {
    if message.len() > MAX_MESSAGE_BYTES {
      return Err(ParseError::MessageTooLarge(message.len()));
    }
    if offset > MAX_MESSAGE_BYTES {
      return Err(ParseError::MessageTooLarge(offset));
    }

    let mut cursor = offset;
    let mut wire_octets = 1usize; // eventual terminating root 0x00

    loop {
      let Some(&kind) = message.get(cursor) else {
        return Err(ParseError::BufferTooShort(BufferTooShortDetail::new(
          1, cursor, 0,
        )));
      };

      if kind == 0 {
        let consumed = cursor.saturating_sub(offset).saturating_add(1);
        #[allow(clippy::cast_possible_truncation)]
        return Ok((
          Self {
            message,
            start: offset as u16,
            min_pointer_target,
          },
          consumed,
        ));
      }

      match kind & POINTER_MASK {
        0 => {
          let len = usize::from(kind);
          if kind > MAX_LABEL_BYTES {
            return Err(ParseError::LabelTooLong(LabelTooLongDetail::new(len)));
          }
          wire_octets = wire_octets.saturating_add(1usize.saturating_add(len));
          if wire_octets > MAX_NAME_BYTES {
            return Err(ParseError::NameTooLong(NameTooLongDetail::new(wire_octets)));
          }
          let after_len = cursor.saturating_add(1);
          let label_end = after_len.saturating_add(len);
          if label_end > message.len() {
            return Err(ParseError::BufferTooShort(BufferTooShortDetail::new(
              len,
              after_len,
              message.len().saturating_sub(after_len),
            )));
          }
          cursor = label_end;
        }
        POINTER_TAG => {
          if !allow_compression {
            return Err(ParseError::UnexpectedCompression(cursor));
          }
          let after_first = cursor.saturating_add(1);
          if message.get(after_first).is_none() {
            return Err(ParseError::BufferTooShort(BufferTooShortDetail::new(
              1,
              after_first,
              0,
            )));
          }
          let consumed = after_first.saturating_add(1).saturating_sub(offset);
          #[allow(clippy::cast_possible_truncation)]
          return Ok((
            Self {
              message,
              start: offset as u16,
              min_pointer_target,
            },
            consumed,
          ));
        }
        _ => return Err(ParseError::InvalidLabelKind(kind)),
      }
    }
  }

  /// Constructs a [`NameRef`] directly from an already-validated uncompressed
  /// wire buffer at offset `0`.
  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  #[inline]
  pub(crate) const fn from_validated_wire(wire: &'a [u8]) -> Self {
    Self {
      message: wire,
      start: 0,
      min_pointer_target: 0,
    }
  }

  /// Minimum permitted compression pointer target offset (`0` for standalone
  /// names, [`crate::HEADER_SIZE`] for message-derived names).
  #[inline]
  pub(crate) const fn min_pointer_target(&self) -> u16 {
    self.min_pointer_target
  }

  /// Byte offset within the backing message where this name begins.
  #[inline]
  pub const fn start(&self) -> u16 {
    self.start
  }

  /// Returns `true` when the byte at [`Self::start`] is the root label `0x00`.
  #[inline]
  pub fn is_root(&self) -> bool {
    self.message.get(usize::from(self.start)) == Some(&0)
  }

  /// Returns the raw uncompressed wire slice (`1..=255` bytes including the
  /// trailing `0x00`) when this name uses zero compression pointers and fits
  /// within [`MAX_NAME_BYTES`].
  pub fn as_uncompressed_wire(&self) -> Option<&'a [u8]> {
    let start = usize::from(self.start);
    let mut cursor = start;
    let mut wire_octets = 1usize;
    loop {
      let &kind = self.message.get(cursor)?;
      if kind == 0 {
        let end = cursor.checked_add(1)?;
        return self.message.get(start..end);
      }
      if (kind & POINTER_MASK) != 0 {
        return None;
      }
      let len = usize::from(kind);
      wire_octets = wire_octets.saturating_add(1usize.saturating_add(len));
      if wire_octets > MAX_NAME_BYTES {
        return None;
      }
      let end = cursor.checked_add(1)?.checked_add(len)?;
      if end > self.message.len() {
        return None;
      }
      cursor = end;
    }
  }

  /// Returns a fused zero-copy iterator over the non-root labels of this name,
  /// following compression pointers safely.
  #[inline]
  pub const fn labels(&self) -> NameLabels<'a> {
    self.labels_with_max_hops(MAX_POINTER_HOPS)
  }

  /// Returns a fused zero-copy iterator over the non-root labels of this name
  /// with an explicit compression-pointer hop budget.
  #[inline]
  pub(crate) const fn labels_with_max_hops(&self, max_hops: u8) -> NameLabels<'a> {
    NameLabels {
      message: self.message,
      cursor: self.start,
      min_target: self.start,
      min_pointer_target: self.min_pointer_target,
      segment_limit: None,
      hops_remaining: max_hops,
      wire_octets: 1,
      done: false,
    }
  }

  /// Walks every label and compression hop of this name, returning the
  /// expanded uncompressed wire length in octets (`1..=255`).
  pub fn validate(&self) -> Result<usize, ParseError> {
    let mut labels = self.labels();
    let mut wire_len = 1usize;
    for label in &mut labels {
      let label = label?;
      wire_len = wire_len.saturating_add(1usize.saturating_add(label.len()));
    }
    Ok(wire_len)
  }

  /// Streaming RFC 4343 ASCII case-insensitive equality against `other`.
  ///
  /// Returns `Err` if either name has a malformed compression pointer chain or
  /// exceeds 255 expanded wire octets.
  pub fn eq_ignore_ascii_case(&self, other: &NameRef<'_>) -> Result<bool, ParseError> {
    let mut a = self.labels();
    let mut b = other.labels();
    let mut equal = true;
    loop {
      match (a.next(), b.next()) {
        (None, None) => return Ok(equal),
        (Some(Err(err)), _) | (_, Some(Err(err))) => return Err(err),
        (Some(Ok(la)), Some(Ok(lb))) => {
          if equal && !swar::eq_ignore_ascii_case(la, lb) {
            equal = false;
          }
        }
        (Some(Ok(_)), None) | (None, Some(Ok(_))) => {
          // Validate remaining labels so malformed pointers are not masked as `Ok(false)`.
          for item in a {
            let _ = item?;
          }
          for item in b {
            let _ = item?;
          }
          return Ok(false);
        }
      }
    }
  }

  /// Collects the message offset of each non-root label's length byte into a
  /// 256-byte stack array (`[u16; 128]`), returning the label count (`0..=127`).
  fn collect_label_offsets(&self, out: &mut [u16; 128]) -> Result<usize, ParseError> {
    let mut labels = self.labels();
    let mut count = 0usize;
    while let Some(res) = labels.next_with_offset() {
      let (off, _) = res?;
      if let Some(slot) = out.get_mut(count) {
        *slot = off;
        count = count.wrapping_add(1);
      } else {
        return Err(ParseError::NameTooLong(NameTooLongDetail::new(
          MAX_NAME_BYTES.wrapping_add(1),
        )));
      }
    }
    Ok(count)
  }

  /// Returns the label payload slice whose length byte sits at `len_offset`.
  #[inline]
  fn label_at(&self, len_offset: u16) -> &'a [u8] {
    let idx = usize::from(len_offset);
    let len = usize::from(self.message.get(idx).copied().unwrap_or(0));
    let start = idx.wrapping_add(1);
    let end = start.wrapping_add(len);
    self.message.get(start..end).unwrap_or(&[])
  }

  /// Compares `self` and `other` in RFC 4034 §6.1 canonical DNS name order
  /// using O(1) stack (`[u16; 128]` per name, zero heap allocation).
  ///
  /// RFC 4034 §6.1: "For the purposes of DNS security, owner names are ordered
  /// by treating individual labels as unsigned left-justified octet strings.
  /// The absence of a octet sorts before a zero value octet, and uppercase
  /// US-ASCII letters are treated as if they were lowercase US-ASCII letters."
  ///
  /// RFC 4034 §6.1: "To compute the canonical ordering of a set of DNS names,
  /// start by sorting the names according to their most significant
  /// (rightmost) labels."
  pub fn cmp_canonical(&self, other: &NameRef<'_>) -> Result<Ordering, ParseError> {
    let mut a_offs = [0u16; 128];
    let mut b_offs = [0u16; 128];
    let a_count = self.collect_label_offsets(&mut a_offs)?;
    let b_count = other.collect_label_offsets(&mut b_offs)?;

    let mut ai = a_count;
    let mut bi = b_count;
    while ai > 0 && bi > 0 {
      ai = ai.wrapping_sub(1);
      bi = bi.wrapping_sub(1);
      let la = self.label_at(a_offs.get(ai).copied().unwrap_or(0));
      let lb = other.label_at(b_offs.get(bi).copied().unwrap_or(0));
      match cmp_label_canonical(la, lb) {
        Ordering::Equal => {}
        ord => return Ok(ord),
      }
    }
    Ok(a_count.cmp(&b_count))
  }

  /// Returns `true` when `self` is a subdomain of `parent` (inclusive: equal
  /// names return `Ok(true)`, and every valid name is a subdomain of root `.`).
  pub fn is_subdomain_of(&self, parent: &NameRef<'_>) -> Result<bool, ParseError> {
    let mut a_offs = [0u16; 128];
    let mut b_offs = [0u16; 128];
    let a_count = self.collect_label_offsets(&mut a_offs)?;
    let b_count = parent.collect_label_offsets(&mut b_offs)?;
    if a_count < b_count {
      return Ok(false);
    }
    Ok(self.rightmost_labels_match(&a_offs, a_count, other_ref(parent, &b_offs, b_count)))
  }

  /// Returns `true` when `self` is a strict subdomain of `parent` (has strictly
  /// more labels than `parent` and matches all rightmost labels of `parent`).
  pub fn is_strict_subdomain_of(&self, parent: &NameRef<'_>) -> Result<bool, ParseError> {
    let mut a_offs = [0u16; 128];
    let mut b_offs = [0u16; 128];
    let a_count = self.collect_label_offsets(&mut a_offs)?;
    let b_count = parent.collect_label_offsets(&mut b_offs)?;
    if a_count <= b_count {
      return Ok(false);
    }
    Ok(self.rightmost_labels_match(&a_offs, a_count, other_ref(parent, &b_offs, b_count)))
  }

  /// Returns `true` when `self` is the immediate parent of `child` (`child` has
  /// exactly one more leading label than `self` and matches all rightmost
  /// labels of `self`).
  pub fn is_immediate_parent_of(&self, child: &NameRef<'_>) -> Result<bool, ParseError> {
    let mut a_offs = [0u16; 128];
    let mut b_offs = [0u16; 128];
    let a_count = self.collect_label_offsets(&mut a_offs)?;
    let b_count = child.collect_label_offsets(&mut b_offs)?;
    if a_count.wrapping_add(1) != b_count {
      return Ok(false);
    }
    Ok(child.rightmost_labels_match(&b_offs, b_count, other_ref(self, &a_offs, a_count)))
  }

  fn rightmost_labels_match(
    &self,
    self_offs: &[u16; 128],
    self_count: usize,
    other: (&NameRef<'_>, &[u16; 128], usize),
  ) -> bool {
    let (other_name, other_offs, other_count) = other;
    let mut ai = self_count;
    let mut bi = other_count;
    while bi > 0 {
      ai = ai.wrapping_sub(1);
      bi = bi.wrapping_sub(1);
      let la = self.label_at(self_offs.get(ai).copied().unwrap_or(0));
      let lb = other_name.label_at(other_offs.get(bi).copied().unwrap_or(0));
      if !swar::eq_ignore_ascii_case(la, lb) {
        return false;
      }
    }
    true
  }

  /// Expands this domain name into uncompressed wire format inside `out`,
  /// applying `case` and returning total bytes written (`1..=255`).
  ///
  /// When `out` is too small, continues counting the full expanded length so
  /// [`CanonicalRdataError::BufferTooSmall`] reports the exact required
  /// capacity in one attempt.
  pub fn write_wire_into(
    &self,
    out: &mut [u8],
    case: NameCase,
  ) -> Result<usize, CanonicalRdataError> {
    let mut cursor = 0usize;
    let mut overflow = false;
    for label in self.labels() {
      let label = label?;
      let len = label.len();
      let Some(body_start) = cursor.checked_add(1) else {
        overflow = true;
        cursor = usize::MAX;
        continue;
      };
      let Some(end) = body_start.checked_add(len) else {
        overflow = true;
        cursor = usize::MAX;
        continue;
      };
      if !overflow {
        if end > out.len() {
          overflow = true;
        } else {
          if let Some(len_slot) = out.get_mut(cursor) {
            #[allow(clippy::cast_possible_truncation)]
            {
              *len_slot = len as u8;
            }
          }
          if let Some(dst) = out.get_mut(body_start..end)
            && dst.len() == label.len()
          {
            dst.copy_from_slice(label);
            if case == NameCase::Lowercase {
              swar::make_ascii_lowercase(dst);
            }
          }
        }
      }
      cursor = end;
    }
    let final_len = cursor.saturating_add(1);
    if overflow {
      return Err(CanonicalRdataError::BufferTooSmall(
        BufferTooSmallDetail::new(final_len, out.len()),
      ));
    }
    let Some(root_slot) = out.get_mut(cursor) else {
      return Err(CanonicalRdataError::BufferTooSmall(
        BufferTooSmallDetail::new(final_len, out.len()),
      ));
    };
    *root_slot = 0;
    Ok(final_len)
  }

  /// Writes this domain name in canonical RFC 1035 §5.1 presentation format
  /// with a trailing dot (the root name emits `"."`).
  pub fn write_presentation(&self, out: &mut impl fmt::Write) -> Result<(), PresentationError> {
    presentation::write_presentation(self, out)
  }

  cfg_cower! {
    /// Returns `Ok(true)` when this name resolves cleanly to the root domain
    /// (inline `0x00` or via valid compression pointers), `Ok(false)` when it
    /// contains at least one label, or `Err` on a malformed pointer chain.
    #[inline]
    fn resolves_to_root(&self) -> Result<bool, ParseError> {
      if self.is_root() {
        return Ok(true);
      }
      match self.labels().next() {
        None => Ok(true),
        Some(Ok(_)) => Ok(false),
        Some(Err(err)) => Err(err),
      }
    }

    /// Formats this domain name in canonical RFC 1035 §5.1 presentation form
    /// into a [`cower::Cow<'a, str, P>`](cower::Cow) without requiring a heap
    /// allocator.
    ///
    /// Borrows `"."` directly with zero allocation for any valid root domain
    /// name (literal or compressed); otherwise formats directly into `P`'s
    /// owned string storage via [`fmt::Write`].
    pub fn try_presentation_to_cower<P>(&self) -> Result<cower::Cow<'a, str, P>, fmt::Error>
    where
      P: ?Sized,
      str: cower::ToOwned<P>,
      <str as cower::ToOwned<P>>::Owned: Default + fmt::Write,
    {
      if self.resolves_to_root().map_err(|_| fmt::Error)? {
        return Ok(cower::Cow::borrowed("."));
      }
      let mut owned = <str as cower::ToOwned<P>>::Owned::default();
      match self.write_presentation(&mut owned) {
        Ok(()) => Ok(cower::Cow::owned(owned)),
        Err(PresentationError::Fmt(err)) => Err(err),
        Err(PresentationError::Parse(_)) => Err(fmt::Error),
      }
    }
  }

  cfg_cower_heap! {
    /// Formats this domain name in canonical RFC 1035 §5.1 presentation form
    /// into a [`cower::Cow<'a, str, P>`](cower::Cow).
    ///
    /// Borrows `"."` directly with zero allocation for any valid root domain
    /// name (literal or compressed); otherwise writes into a heap `String` and
    /// converts it into `P`'s owned storage.
    pub fn presentation_to_cower<P>(&self) -> Result<cower::Cow<'a, str, P>, ParseError>
    where
      P: ?Sized,
      str: cower::ToOwned<P>,
      <str as cower::ToOwned<P>>::Owned: From<std::string::String>,
    {
      if self.resolves_to_root()? {
        return Ok(cower::Cow::borrowed("."));
      }
      let mut out = std::string::String::new();
      match self.write_presentation(&mut out) {
        Ok(()) | Err(PresentationError::Fmt(_)) => Ok(cower::Cow::owned(out.into())),
        Err(PresentationError::Parse(err)) => Err(err),
      }
    }

    /// Returns uncompressed wire-format octets for this domain name under
    /// `case` as a [`cower::Cow<'a, [u8], P>`](cower::Cow).
    ///
    /// Borrows directly from the backing message (or static `&[0x00]` for a
    /// compressed root) with zero heap allocation whenever the name is already
    /// uncompressed and already satisfies `case`.
    pub fn to_wire_cower<P>(&self, case: NameCase) -> Result<cower::Cow<'a, [u8], P>, ParseError>
    where
      P: ?Sized,
      [u8]: cower::ToOwned<P>,
      <[u8] as cower::ToOwned<P>>::Owned: From<std::vec::Vec<u8>>,
    {
      if let Some(wire) = self.as_uncompressed_wire()
        && (case == NameCase::Preserve || !wire.iter().any(u8::is_ascii_uppercase))
      {
        return Ok(cower::Cow::borrowed(wire));
      }
      if self.resolves_to_root()? {
        return Ok(cower::Cow::borrowed(&[0u8]));
      }
      let mut stack = [0u8; MAX_NAME_BYTES];
      let len = match self.write_wire_into(&mut stack, case) {
        Ok(n) => n,
        Err(CanonicalRdataError::Parse(err)) => return Err(err),
        Err(CanonicalRdataError::BufferTooSmall(d)) => {
          return Err(ParseError::NameTooLong(NameTooLongDetail::new(d.needed())));
        }
      };
      let slice = stack.get(..len).unwrap_or(&[0u8]);
      Ok(cower::Cow::owned(std::vec::Vec::from(slice).into()))
    }
  }
}

#[inline]
const fn other_ref<'a, 'b>(
  name: &'a NameRef<'b>,
  offs: &'a [u16; 128],
  count: usize,
) -> (&'a NameRef<'b>, &'a [u16; 128], usize) {
  (name, offs, count)
}

/// Compares two single DNS labels per RFC 4034 §6.1: unsigned octets after
/// folding ASCII `A..=Z` to `a..=z`, with shorter prefixes sorting first.
#[inline]
fn cmp_label_canonical(a: &[u8], b: &[u8]) -> Ordering {
  for (&ba, &bb) in a.iter().zip(b.iter()) {
    let ca = ba.to_ascii_lowercase();
    let cb = bb.to_ascii_lowercase();
    if ca != cb {
      return ca.cmp(&cb);
    }
  }
  a.len().cmp(&b.len())
}

/// Fused zero-copy iterator over the non-root labels of a [`NameRef`].
#[derive(Clone)]
pub struct NameLabels<'a> {
  message: &'a [u8],
  cursor: u16,
  min_target: u16,
  min_pointer_target: u16,
  segment_limit: Option<u16>,
  hops_remaining: u8,
  wire_octets: u16,
  done: bool,
}

impl fmt::Debug for NameLabels<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("NameLabels")
      .field("cursor", &self.cursor)
      .field("hops_remaining", &self.hops_remaining)
      .field("done", &self.done)
      .finish()
  }
}

impl<'a> NameLabels<'a> {
  /// Advances one label, returning `(length_byte_offset, label_payload)`.
  pub(crate) fn next_with_offset(&mut self) -> Option<Result<(u16, &'a [u8]), ParseError>> {
    if self.done {
      return None;
    }

    loop {
      let cur_usize = usize::from(self.cursor);
      if let Some(limit) = self.segment_limit
        && cur_usize >= usize::from(limit)
      {
        self.done = true;
        return Some(Err(ParseError::PointerCycle(PointerCycleDetail::new(
          self.cursor,
          limit,
        ))));
      }
      let Some(&kind) = self.message.get(cur_usize) else {
        self.done = true;
        return Some(Err(ParseError::BufferTooShort(BufferTooShortDetail::new(
          1, cur_usize, 0,
        ))));
      };

      if kind == 0 {
        self.done = true;
        return None;
      }

      match kind & POINTER_MASK {
        0 => {
          let len = usize::from(kind);
          if kind > MAX_LABEL_BYTES {
            self.done = true;
            return Some(Err(ParseError::LabelTooLong(LabelTooLongDetail::new(len))));
          }
          let after_len = cur_usize.saturating_add(1);
          let label_end = after_len.saturating_add(len);
          if let Some(limit) = self.segment_limit
            && label_end > usize::from(limit)
          {
            self.done = true;
            return Some(Err(ParseError::PointerCycle(PointerCycleDetail::new(
              self.cursor,
              limit,
            ))));
          }
          let Some(label) = self.message.get(after_len..label_end) else {
            self.done = true;
            return Some(Err(ParseError::BufferTooShort(BufferTooShortDetail::new(
              len,
              after_len,
              self.message.len().saturating_sub(after_len),
            ))));
          };

          let next_octets = usize::from(self.wire_octets)
            .saturating_add(1)
            .saturating_add(len);
          if next_octets > MAX_NAME_BYTES {
            self.done = true;
            return Some(Err(ParseError::NameTooLong(NameTooLongDetail::new(
              next_octets,
            ))));
          }
          #[allow(clippy::cast_possible_truncation)]
          {
            self.wire_octets = next_octets as u16;
          }

          let len_offset = self.cursor;
          let Ok(next_cursor) = u16::try_from(label_end) else {
            self.done = true;
            return Some(Err(ParseError::MessageTooLarge(label_end)));
          };
          self.cursor = next_cursor;
          return Some(Ok((len_offset, label)));
        }
        POINTER_TAG => {
          let after_first = cur_usize.saturating_add(1);
          if let Some(limit) = self.segment_limit
            && after_first >= usize::from(limit)
          {
            self.done = true;
            return Some(Err(ParseError::PointerCycle(PointerCycleDetail::new(
              self.cursor,
              limit,
            ))));
          }
          if self.hops_remaining == 0 {
            self.done = true;
            return Some(Err(ParseError::PointerChainTooLong(MAX_POINTER_HOPS)));
          }
          let Some(&lo) = self.message.get(after_first) else {
            self.done = true;
            return Some(Err(ParseError::BufferTooShort(BufferTooShortDetail::new(
              1,
              after_first,
              0,
            ))));
          };
          let hi = u16::from(kind & POINTER_HI_MASK);
          let target = (hi << 8) | u16::from(lo);
          if target >= self.cursor {
            self.done = true;
            return Some(Err(ParseError::PointerForward(PointerForwardDetail::new(
              target,
              self.cursor,
            ))));
          }
          if target >= self.min_target {
            self.done = true;
            return Some(Err(ParseError::PointerCycle(PointerCycleDetail::new(
              target,
              self.min_target,
            ))));
          }
          if target < self.min_pointer_target {
            self.done = true;
            return Some(Err(ParseError::PointerIntoHeader(target)));
          }
          self.hops_remaining = self.hops_remaining.wrapping_sub(1);
          self.segment_limit = Some(self.min_target);
          self.min_target = target;
          self.cursor = target;
        }
        _ => {
          self.done = true;
          return Some(Err(ParseError::InvalidLabelKind(kind)));
        }
      }
    }
  }
}

impl<'a> Iterator for NameLabels<'a> {
  type Item = Result<&'a [u8], ParseError>;

  #[inline]
  fn next(&mut self) -> Option<Self::Item> {
    self.next_with_offset().map(|r| r.map(|(_, label)| label))
  }
}

impl FusedIterator for NameLabels<'_> {}

#[cfg(test)]
mod tests {
  use super::{NameCase, NameRef};
  use crate::{
    constants::{MAX_COMPRESSION_OFFSET, MAX_NAME_BYTES, MAX_POINTER_HOPS},
    debug_probe::{self, Rendered},
    error::{CanonicalRdataError, ParseError},
    name::presentation::parse_presentation_into_wire,
  };
  use core::cmp::Ordering;

  fn parse_pres_wire(s: &str) -> ([u8; MAX_NAME_BYTES], usize) {
    let mut buf = [0u8; MAX_NAME_BYTES];
    let n = parse_presentation_into_wire(s, &mut buf).unwrap();
    (buf, n)
  }

  // V-N1: 14-bit compression max 0x3FFF.
  #[test]
  fn vector_n1_compression_max_0x3fff() {
    let mut msg = [0u8; MAX_COMPRESSION_OFFSET + 5];
    msg[MAX_COMPRESSION_OFFSET] = 1;
    msg[MAX_COMPRESSION_OFFSET + 1] = b'a';
    msg[MAX_COMPRESSION_OFFSET + 2] = 0;
    let ptr_off = MAX_COMPRESSION_OFFSET + 3;
    msg[ptr_off] = 0xFF;
    msg[ptr_off + 1] = 0xFF;

    let (name, consumed) = NameRef::try_parse(&msg, ptr_off).unwrap();
    assert_eq!(consumed, 2);
    let mut labels = name.labels();
    assert_eq!(labels.next(), Some(Ok(b"a".as_slice())));
    assert_eq!(labels.next(), None);
    assert_eq!(name.validate(), Ok(3));
    assert_eq!(name.as_uncompressed_wire(), None);
  }

  // V-N3 & V-N4: exact 255-octet name OK vs 257-octet name rejected.
  #[test]
  fn vectors_n3_n4_expanded_wire_length_boundaries() {
    let mut ok_wire = [0u8; 255];
    for i in 0..127usize {
      ok_wire[i * 2] = 1;
      ok_wire[i * 2 + 1] = b'a';
    }
    ok_wire[254] = 0;

    let (name, consumed) = NameRef::try_parse(&ok_wire, 0).unwrap();
    assert_eq!(consumed, 255);
    assert_eq!(name.validate(), Ok(255));
    assert_eq!(name.labels().count(), 127);
    assert_eq!(name.as_uncompressed_wire(), Some(ok_wire.as_slice()));

    let mut bad_wire = [0u8; 257];
    for i in 0..128usize {
      bad_wire[i * 2] = 1;
      bad_wire[i * 2 + 1] = b'a';
    }
    bad_wire[256] = 0;
    assert!(matches!(
      NameRef::try_parse(&bad_wire, 0),
      Err(ParseError::NameTooLong(_))
    ));
  }

  // V-N5: compressed 255 B OK vs 256 B rejected.
  #[test]
  fn vector_n5_compressed_255_vs_256() {
    let mut msg = [0u8; 300];
    // off 0: 63*'a' + 0x00 (65 B)
    msg[0] = 63;
    msg[1..64].fill(b'a');
    msg[64] = 0;
    // off 65: 63*'b' + ptr(0) (66 B)
    msg[65] = 63;
    msg[66..129].fill(b'b');
    msg[129] = 0xC0;
    msg[130] = 0x00;
    // off 131: 63*'c' + ptr(65) (66 B)
    msg[131] = 63;
    msg[132..195].fill(b'c');
    msg[195] = 0xC0;
    msg[196] = 65;
    // off 197: 61*'d' + ptr(131) -> 62 + 64 + 64 + 64 + 1 = 255 B
    msg[197] = 61;
    msg[198..259].fill(b'd');
    msg[259] = 0xC0;
    msg[260] = 131;

    let (ok_name, consumed) = NameRef::try_parse(&msg, 197).unwrap();
    assert_eq!(consumed, 64);
    assert_eq!(ok_name.validate(), Ok(255));

    // Change 61*'d' to 62*'d' -> 256 B
    msg[197] = 62;
    msg[198..260].fill(b'd');
    msg[260] = 0xC0;
    msg[261] = 131;
    let (bad_name, consumed) = NameRef::try_parse(&msg, 197).unwrap();
    assert_eq!(consumed, 65);
    assert!(matches!(
      bad_name.validate(),
      Err(ParseError::NameTooLong(d)) if d.len() == 256
    ));
  }

  // V-N6, V-N7, V-N8: self/forward pointers, intra-name cycle, reserved label kinds.
  #[test]
  fn vectors_n6_n7_n8_pointer_and_label_kind_rejections() {
    // V-N6 self pointer
    let (self_ptr, _) = NameRef::try_parse(&[0xC0, 0x00], 0).unwrap();
    assert!(matches!(
      self_ptr.validate(),
      Err(ParseError::PointerForward(d)) if d.target() == 0 && d.at() == 0
    ));
    // V-N6 forward pointer
    let (fwd_ptr, _) = NameRef::try_parse(&[0xC0, 0x02, 0x01, b'a', 0x00], 0).unwrap();
    assert!(matches!(
      fwd_ptr.validate(),
      Err(ParseError::PointerForward(d)) if d.target() == 2 && d.at() == 0
    ));
    // V-N7 intra-name backward cycle
    let (cycle, _) = NameRef::try_parse(&[0x01, b'a', 0xC0, 0x00], 0).unwrap();
    assert!(matches!(
      cycle.validate(),
      Err(ParseError::PointerCycle(d)) if d.target() == 0 && d.min_target() == 0
    ));
    // V-N8 reserved label kinds 01 and 10
    assert_eq!(
      NameRef::try_parse(&[0x40, 0x00], 0).unwrap_err(),
      ParseError::InvalidLabelKind(0x40)
    );
    assert_eq!(
      NameRef::try_parse(&[0x80, 0x00], 0).unwrap_err(),
      ParseError::InvalidLabelKind(0x80)
    );
    // Uncompressed mode rejects compression immediately
    assert_eq!(
      NameRef::try_parse_uncompressed(&[0xC0, 0x00], 0).unwrap_err(),
      ParseError::UnexpectedCompression(0)
    );
  }

  // V-N9: hop budget 32 OK vs 33 rejected.
  #[test]
  fn vector_n9_hop_budget_32_vs_33() {
    let mut msg = [0u8; 3 + 33 * 2];
    msg[0] = 1;
    msg[1] = b'x';
    msg[2] = 0;
    let mut prev: u16 = 0;
    for hop in 0..33usize {
      let off = 3 + hop * 2;
      let ptr = 0xC000u16 | prev;
      let [hi, lo] = ptr.to_be_bytes();
      msg[off] = hi;
      msg[off + 1] = lo;
      prev = off as u16;
    }

    let off_32 = 3 + 31 * 2;
    let (ok32, _) = NameRef::try_parse(&msg, off_32).unwrap();
    assert_eq!(ok32.validate(), Ok(3));
    let mut it = ok32.labels();
    assert_eq!(it.next(), Some(Ok(b"x".as_slice())));
    assert_eq!(it.next(), None);

    let off_33 = 3 + 32 * 2;
    let (bad33, _) = NameRef::try_parse(&msg, off_33).unwrap();
    assert_eq!(
      bad33.validate(),
      Err(ParseError::PointerChainTooLong(MAX_POINTER_HOPS))
    );
  }

  // V-N10: arbitrary 8-bit labels & RFC 1035 §5.1 presentation escaping.
  #[test]
  fn vector_n10_arbitrary_8bit_presentation() {
    let mut wire = [0u8; 64];
    let mut pos = 0usize;
    for label in [
      b"Action.domains".as_slice(),
      b"a\\b".as_slice(),
      &[0x01, 0x80, 0xFF],
      b"example".as_slice(),
    ] {
      wire[pos] = label.len() as u8;
      pos += 1;
      wire[pos..pos + label.len()].copy_from_slice(label);
      pos += label.len();
    }
    wire[pos] = 0;
    pos += 1;

    let (name, consumed) = NameRef::try_parse(&wire[..pos], 0).unwrap();
    assert_eq!(consumed, pos);

    let mut out = Rendered::empty();
    name.write_presentation(&mut out).unwrap();
    assert_eq!(out.as_str(), r"Action\.domains.a\\b.\001\128\255.example.");

    // Round-trip presentation back to wire identically.
    let (reparsed, n) = parse_pres_wire(out.as_str());
    assert_eq!(&reparsed[..n], &wire[..pos]);

    // Root name emits "."
    let (root, _) = NameRef::try_parse(&[0x00], 0).unwrap();
    assert!(root.is_root());
    let mut root_out = Rendered::empty();
    root.write_presentation(&mut root_out).unwrap();
    assert_eq!(root_out.as_str(), ".");
  }

  // Appendix B §B.2: RFC 4034 §6.1 canonical DNS name order (10 names + ties).
  #[test]
  fn appendix_b2_rfc4034_canonical_order() {
    let names = [
      ".",
      "example.",
      "a.example.",
      "yljkjljk.a.example.",
      "Z.a.example.",
      "zABC.a.EXAMPLE.",
      "z.example.",
      "\\001.z.example.",
      "*.z.example.",
      "\\200.z.example.",
    ];
    let wires: [([u8; MAX_NAME_BYTES], usize); 10] = names.map(parse_pres_wire);

    for i in 0..names.len() {
      let (ni, _) = NameRef::try_parse(&wires[i].0[..wires[i].1], 0).unwrap();
      assert_eq!(ni.cmp_canonical(&ni), Ok(Ordering::Equal));
      for j in (i + 1)..names.len() {
        let (nj, _) = NameRef::try_parse(&wires[j].0[..wires[j].1], 0).unwrap();
        assert_eq!(
          ni.cmp_canonical(&nj),
          Ok(Ordering::Less),
          "{} should sort before {}",
          names[i],
          names[j]
        );
        assert_eq!(
          nj.cmp_canonical(&ni),
          Ok(Ordering::Greater),
          "{} should sort after {}",
          names[j],
          names[i]
        );
      }
    }

    // Case-insensitive tie.
    let (a, an) = parse_pres_wire("Z.a.example.");
    let (b, bn) = parse_pres_wire("z.A.EXAMPLE.");
    let (na, _) = NameRef::try_parse(&a[..an], 0).unwrap();
    let (nb, _) = NameRef::try_parse(&b[..bn], 0).unwrap();
    assert_eq!(na.cmp_canonical(&nb), Ok(Ordering::Equal));
    assert_eq!(na.eq_ignore_ascii_case(&nb), Ok(true));

    // Absence-before-zero tie.
    let (c, cn) = parse_pres_wire("a.example.");
    let (d, dn) = parse_pres_wire("a\\000.example.");
    let (nc, _) = NameRef::try_parse(&c[..cn], 0).unwrap();
    let (nd, _) = NameRef::try_parse(&d[..dn], 0).unwrap();
    assert_eq!(nc.cmp_canonical(&nd), Ok(Ordering::Less));
  }

  #[test]
  fn subdomain_hierarchy_and_write_wire_into() {
    let (root_w, rn) = parse_pres_wire(".");
    let (com_w, cn) = parse_pres_wire("com.");
    let (ex_w, en) = parse_pres_wire("Example.COM.");
    let (www_w, wn) = parse_pres_wire("www.example.com.");

    let (root, _) = NameRef::try_parse(&root_w[..rn], 0).unwrap();
    let (com, _) = NameRef::try_parse(&com_w[..cn], 0).unwrap();
    let (ex, _) = NameRef::try_parse(&ex_w[..en], 0).unwrap();
    let (www, _) = NameRef::try_parse(&www_w[..wn], 0).unwrap();

    assert_eq!(www.is_subdomain_of(&ex), Ok(true));
    assert_eq!(ex.is_subdomain_of(&ex), Ok(true));
    assert_eq!(www.is_subdomain_of(&root), Ok(true));
    assert_eq!(ex.is_subdomain_of(&www), Ok(false));

    assert_eq!(www.is_strict_subdomain_of(&ex), Ok(true));
    assert_eq!(ex.is_strict_subdomain_of(&ex), Ok(false));

    assert_eq!(ex.is_immediate_parent_of(&www), Ok(true));
    assert_eq!(com.is_immediate_parent_of(&www), Ok(false));
    assert_eq!(root.is_immediate_parent_of(&com), Ok(true));
    assert_eq!(ex.is_immediate_parent_of(&ex), Ok(false));

    let mut out = [0u8; 32];
    let n = ex.write_wire_into(&mut out, NameCase::Lowercase).unwrap();
    assert_eq!(&out[..n], b"\x07example\x03com\x00");

    let mut small = [0u8; 5];
    assert!(matches!(
      ex.write_wire_into(&mut small, NameCase::Preserve),
      Err(CanonicalRdataError::BufferTooSmall(d)) if d.needed() == 13 && d.have() == 5
    ));
  }

  #[test]
  fn debug_withholds_name_bytes() {
    let wire = b"\x06secret\x07example\x03com\x00";
    let (name, _) = NameRef::try_parse(wire, 0).unwrap();
    debug_probe::assert_withholds_all(&name, wire, &["secret", "example", "com"]);
    debug_probe::assert_withholds_all(&name.labels(), wire, &["secret", "example"]);
  }

  #[cfg(feature = "cower")]
  #[test]
  fn cower_bare_try_presentation_borrows_root_and_writes_inline() {
    use core::fmt;

    struct InlinePolicy<const N: usize>;
    struct FixedStr<const N: usize> {
      buf: [u8; N],
      len: usize,
    }
    impl<const N: usize> Default for FixedStr<N> {
      fn default() -> Self {
        Self {
          buf: [0u8; N],
          len: 0,
        }
      }
    }
    impl<const N: usize> core::borrow::Borrow<str> for FixedStr<N> {
      fn borrow(&self) -> &str {
        core::str::from_utf8(self.buf.get(..self.len).unwrap_or(&[])).unwrap_or("")
      }
    }
    impl<const N: usize> fmt::Write for FixedStr<N> {
      fn write_str(&mut self, s: &str) -> fmt::Result {
        let Some(end) = self.len.checked_add(s.len()) else {
          return Err(fmt::Error);
        };
        let Some(dst) = self.buf.get_mut(self.len..end) else {
          return Err(fmt::Error);
        };
        if dst.len() == s.len() {
          dst.copy_from_slice(s.as_bytes());
        }
        self.len = end;
        Ok(())
      }
    }
    impl<const N: usize> cower::ToOwned<InlinePolicy<N>> for str {
      type Owned = FixedStr<N>;
      type Storage<'a> = cower::CowRepr<'a, Self, InlinePolicy<N>>;
    }

    // Literal and compressed roots both borrow "." even under a zero-capacity policy.
    let (root, _) = NameRef::try_parse(b"\x00", 0).unwrap();
    let root_cow = root.try_presentation_to_cower::<InlinePolicy<0>>().unwrap();
    assert!(root_cow.is_borrowed());
    assert_eq!(root_cow.as_ref(), ".");

    let (comp_root, _) = NameRef::try_parse(&[0x00, 0xC0, 0x00], 1).unwrap();
    let comp_root_cow = comp_root
      .try_presentation_to_cower::<InlinePolicy<0>>()
      .unwrap();
    assert!(comp_root_cow.is_borrowed());
    assert_eq!(comp_root_cow.as_ref(), ".");

    // Malformed pointer chain returns fmt::Error cleanly.
    let (bad_ptr, _) = NameRef::try_parse(&[0xC0, 0x00], 0).unwrap();
    assert!(matches!(
      bad_ptr.try_presentation_to_cower::<InlinePolicy<0>>(),
      Err(fmt::Error)
    ));

    let (ex, _) = NameRef::try_parse(b"\x07Example\x03COM\x00", 0).unwrap();
    let ex_cow = ex.try_presentation_to_cower::<InlinePolicy<32>>().unwrap();
    assert!(ex_cow.is_owned());
    assert_eq!(ex_cow.as_ref(), "Example.COM.");

    // Too-small fixed inline storage reports fmt::Error cleanly.
    assert!(matches!(
      ex.try_presentation_to_cower::<InlinePolicy<4>>(),
      Err(fmt::Error)
    ));
  }

  #[cfg(all(
    feature = "cower",
    any(feature = "std", feature = "alloc", feature = "no-atomic")
  ))]
  #[test]
  fn cower_heap_presentation_and_zero_copy_wire() {
    let (root, _) = NameRef::try_parse(b"\x00", 0).unwrap();
    let root_p = root
      .presentation_to_cower::<cower::DefaultPolicy>()
      .unwrap();
    assert!(root_p.is_borrowed());
    assert_eq!(root_p.as_ref(), ".");

    let (comp_root, _) = NameRef::try_parse(&[0x00, 0xC0, 0x00], 1).unwrap();
    let comp_root_p = comp_root
      .presentation_to_cower::<cower::DefaultPolicy>()
      .unwrap();
    assert!(comp_root_p.is_borrowed());
    assert_eq!(comp_root_p.as_ref(), ".");
    let comp_root_w = comp_root
      .to_wire_cower::<cower::DefaultPolicy>(NameCase::Preserve)
      .unwrap();
    assert!(comp_root_w.is_borrowed());
    assert_eq!(comp_root_w.as_ref(), b"\x00".as_slice());

    let (bad_ptr, _) = NameRef::try_parse(&[0xC0, 0x00], 0).unwrap();
    assert!(matches!(
      bad_ptr.presentation_to_cower::<cower::DefaultPolicy>(),
      Err(ParseError::PointerForward(_))
    ));

    let plain = b"\x07example\x03com\x00";
    let (lower, _) = NameRef::try_parse(plain, 0).unwrap();
    let w_preserve = lower
      .to_wire_cower::<cower::DefaultPolicy>(NameCase::Preserve)
      .unwrap();
    assert!(w_preserve.is_borrowed());
    assert_eq!(w_preserve.as_ref(), plain.as_slice());
    let w_lower = lower
      .to_wire_cower::<cower::DefaultPolicy>(NameCase::Lowercase)
      .unwrap();
    assert!(w_lower.is_borrowed());
    assert_eq!(w_lower.as_ref(), plain.as_slice());

    let mixed = b"\x07Example\x03COM\x00";
    let (mref, _) = NameRef::try_parse(mixed, 0).unwrap();
    let m_preserve = mref
      .to_wire_cower::<cower::DefaultPolicy>(NameCase::Preserve)
      .unwrap();
    assert!(m_preserve.is_borrowed());
    let m_lower = mref
      .to_wire_cower::<cower::DefaultPolicy>(NameCase::Lowercase)
      .unwrap();
    assert!(m_lower.is_owned());
    assert_eq!(m_lower.as_ref(), plain.as_slice());
    let m_pres = mref
      .presentation_to_cower::<cower::DefaultPolicy>()
      .unwrap();
    assert!(m_pres.is_owned());
    assert_eq!(m_pres.as_ref(), "Example.COM.");

    let comp = b"\x03com\x00\x07example\xC0\x00";
    let (cref, _) = NameRef::try_parse(comp, 5).unwrap();
    let c_wire = cref
      .to_wire_cower::<cower::DefaultPolicy>(NameCase::Preserve)
      .unwrap();
    assert!(c_wire.is_owned());
    assert_eq!(c_wire.as_ref(), plain.as_slice());
  }

  #[test]
  fn backward_pointer_overlap_and_eq_error_propagation() {
    // Label starting at 0 with len 2 consumes [b'a', 0xC0] overlapping the pointer at offset 2.
    let overlap_payload = [0x02, b'a', 0xC0, 0x00];
    let (nr, consumed) = NameRef::try_parse(&overlap_payload, 2).unwrap();
    assert_eq!(consumed, 2);
    assert!(matches!(nr.validate(), Err(ParseError::PointerCycle(_))));

    // Label at 0..2 ends at 2, where cursor hits the referring segment boundary at offset 2.
    let overlap_root = [0x01, b'a', 0xC0, 0x00];
    let (nr2, _) = NameRef::try_parse(&overlap_root, 2).unwrap();
    assert!(matches!(nr2.validate(), Err(ParseError::PointerCycle(_))));

    // Referenced pointer at offset 2 whose second byte overlaps the referring pointer at offset 3.
    let overlap_ptr = [0x01, b'a', 0xC0, 0xC0, 0x02];
    let (nr3, _) = NameRef::try_parse(&overlap_ptr, 3).unwrap();
    assert!(matches!(nr3.validate(), Err(ParseError::PointerCycle(_))));

    // Valid multi-hop non-overlapping compression continues to succeed.
    let valid_chain = b"\x01a\x00\x01b\xC0\x00\x01c\xC0\x03";
    let (good, _) = NameRef::try_parse(valid_chain, 7).unwrap();
    assert_eq!(good.validate(), Ok(7));

    // Early label mismatch must still drain both names and report malformed pointers.
    let cyclic = [0x01, b'a', 0xC0, 0x00];
    let clean = [0x01, b'b', 0x00];
    let (n_cyc, _) = NameRef::try_parse(&cyclic, 0).unwrap();
    let (n_ok, _) = NameRef::try_parse(&clean, 0).unwrap();
    assert!(matches!(
      n_cyc.eq_ignore_ascii_case(&n_ok),
      Err(ParseError::PointerCycle(_))
    ));
    assert!(matches!(
      n_ok.eq_ignore_ascii_case(&n_cyc),
      Err(ParseError::PointerCycle(_))
    ));
  }
}
