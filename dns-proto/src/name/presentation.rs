//! RFC 1035 §5.1 DNS domain-name presentation formatting and parsing.

use crate::{
  constants::{MAX_LABEL_BYTES, MAX_LABELS, MAX_NAME_BYTES},
  error::{LabelTooLongDetail, NameError, NameTooLongDetail, ParseError},
  name::NameRef,
  swar,
};
use core::fmt;

/// Error returned by [`NameRef::write_presentation`].
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum PresentationError {
  /// The wire domain name was malformed (for example, a pointer cycle or
  /// over-long expanded name).
  Parse(ParseError),
  /// The output formatter returned an error.
  Fmt(fmt::Error),
}

impl From<ParseError> for PresentationError {
  #[inline]
  fn from(err: ParseError) -> Self {
    Self::Parse(err)
  }
}

impl From<fmt::Error> for PresentationError {
  #[inline]
  fn from(err: fmt::Error) -> Self {
    Self::Fmt(err)
  }
}

impl fmt::Display for PresentationError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Parse(err) => write!(f, "presentation wire parse error: {err}"),
      Self::Fmt(err) => fmt::Display::fmt(err, f),
    }
  }
}

impl core::error::Error for PresentationError {
  fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
    match self {
      Self::Parse(err) => Some(err),
      Self::Fmt(err) => Some(err),
    }
  }
}

/// Formats `b` as a 3-digit zero-padded RFC 1035 §5.1 decimal escape (`\DDD`)
/// without division or unchecked arithmetic.
#[inline]
fn write_decimal_escape(out: &mut impl fmt::Write, mut b: u8) -> fmt::Result {
  let mut hundreds = b'0';
  if b >= 200 {
    hundreds = b'2';
    b = b.wrapping_sub(200);
  } else if b >= 100 {
    hundreds = b'1';
    b = b.wrapping_sub(100);
  }
  let mut tens = b'0';
  while b >= 10 {
    tens = tens.wrapping_add(1);
    b = b.wrapping_sub(10);
  }
  let ones = b'0'.wrapping_add(b);
  let buf = [b'\\', hundreds, tens, ones];
  match core::str::from_utf8(&buf) {
    Ok(s) => out.write_str(s),
    Err(_) => Ok(()),
  }
}

/// Writes `name` in canonical RFC 1035 §5.1 presentation format with a trailing
/// dot (the root name emits `"."`).
///
/// Escapes `.` (`0x2E`) as `\.`, `\` (`0x5C`) as `\\`, leaves printable
/// non-space ASCII `0x21..=0x7E` literal, and escapes all other octets
/// (`0x00..=0x20`, `0x7F..=0xFF`) as `\DDD` (3-digit zero-padded decimal).
///
/// RFC 1035 §5.1: "where each D is a digit is the octet corresponding to the
/// decimal number described by DDD. The resulting octet is assumed to be text
/// and is not checked for special meaning."
pub(crate) fn write_presentation(
  name: &NameRef<'_>,
  out: &mut impl fmt::Write,
) -> Result<(), PresentationError> {
  let mut any_label = false;
  for label in name.labels() {
    let label = label?;
    any_label = true;
    for &b in label {
      match b {
        b'.' => out.write_str("\\.")?,
        b'\\' => out.write_str("\\\\")?,
        0x21..=0x7E => {
          let buf = [b];
          if let Ok(s) = core::str::from_utf8(&buf) {
            out.write_str(s)?;
          }
        }
        other => write_decimal_escape(out, other)?,
      }
    }
    out.write_str(".")?;
  }
  if !any_label {
    out.write_str(".")?;
  }
  Ok(())
}

/// Parses one RFC 1035 §5.1 escape sequence starting at `bslash_idx` (where
/// `bytes[bslash_idx] == b'\\'`), returning `(decoded_octet, next_index)`.
#[inline]
fn decode_escape(bytes: &[u8], bslash_idx: usize) -> Result<(u8, usize), NameError> {
  let after = bslash_idx.wrapping_add(1);
  let Some(&first) = bytes.get(after) else {
    return Err(NameError::InvalidEscape(bslash_idx));
  };
  if first.is_ascii_digit() {
    let Some(&d1) = bytes.get(after.wrapping_add(1)) else {
      return Err(NameError::InvalidEscape(bslash_idx));
    };
    let Some(&d2) = bytes.get(after.wrapping_add(2)) else {
      return Err(NameError::InvalidEscape(bslash_idx));
    };
    if !d1.is_ascii_digit() || !d2.is_ascii_digit() {
      return Err(NameError::InvalidEscape(bslash_idx));
    }
    let v0 = u16::from(first.wrapping_sub(b'0')).wrapping_mul(100);
    let v1 = u16::from(d1.wrapping_sub(b'0')).wrapping_mul(10);
    let v2 = u16::from(d2.wrapping_sub(b'0'));
    let val = v0.wrapping_add(v1).wrapping_add(v2);
    if val > 255 {
      return Err(NameError::InvalidEscape(bslash_idx));
    }
    #[allow(clippy::cast_possible_truncation)]
    Ok((val as u8, after.wrapping_add(3)))
  } else {
    Ok((first, after.wrapping_add(1)))
  }
}

/// Splits a presentation-format DNS name into raw label byte slices without
/// heap allocation.
///
/// Unescaped labels borrow directly from `s` via 8-byte SWAR boundary scanning;
/// labels containing RFC 1035 §5.1 escapes are unescaped into disjoint slices
/// of `scratch`.
pub(crate) fn collect_presentation_labels<'b>(
  s: &'b str,
  scratch: &'b mut [u8; MAX_NAME_BYTES],
  out_labels: &mut [&'b [u8]; MAX_LABELS],
) -> Result<usize, NameError> {
  let bytes = s.as_bytes();
  if bytes.is_empty() || bytes == b"." {
    return Ok(0);
  }

  let mut scratch_rest: &'b mut [u8] = scratch.as_mut_slice();
  let mut pos = 0usize;
  let mut nlabels = 0usize;
  let mut wire_octets = 1usize; // terminating root 0x00

  while pos < bytes.len() {
    let rem = bytes.get(pos..).unwrap_or(&[]);
    match swar::find_dot_or_backslash(rem) {
      None => {
        // Fast path: final label has neither '.' nor '\'.
        let label = rem;
        let len = label.len();
        if len > usize::from(MAX_LABEL_BYTES) {
          return Err(NameError::LabelTooLong(LabelTooLongDetail::new(len)));
        }
        wire_octets = wire_octets.saturating_add(1usize.saturating_add(len));
        if wire_octets > MAX_NAME_BYTES {
          return Err(NameError::NameTooLong(NameTooLongDetail::new(wire_octets)));
        }
        let Some(slot) = out_labels.get_mut(nlabels) else {
          return Err(NameError::NameTooLong(NameTooLongDetail::new(wire_octets)));
        };
        *slot = label;
        nlabels = nlabels.wrapping_add(1);
        break;
      }
      Some(rel) => {
        let hit = pos.wrapping_add(rel);
        let hit_byte = bytes.get(hit).copied().unwrap_or(0);
        if hit_byte == b'.' {
          // Fast path: escape-free label ended by '.'.
          if rel == 0 {
            return Err(NameError::EmptyLabel);
          }
          if rel > usize::from(MAX_LABEL_BYTES) {
            return Err(NameError::LabelTooLong(LabelTooLongDetail::new(rel)));
          }
          wire_octets = wire_octets.saturating_add(1usize.saturating_add(rel));
          if wire_octets > MAX_NAME_BYTES {
            return Err(NameError::NameTooLong(NameTooLongDetail::new(wire_octets)));
          }
          let label = bytes.get(pos..hit).unwrap_or(&[]);
          let Some(slot) = out_labels.get_mut(nlabels) else {
            return Err(NameError::NameTooLong(NameTooLongDetail::new(wire_octets)));
          };
          *slot = label;
          nlabels = nlabels.wrapping_add(1);
          pos = hit.wrapping_add(1);
          // Trailing dot finishes the name cleanly; a second dot next will
          // trigger `rel == 0` -> `NameError::EmptyLabel`.
        } else {
          // Escape path: decode the entire current label into `scratch_rest`.
          let mut written = 0usize;
          let mut cur = pos;
          let mut saw_dot = false;
          while cur < bytes.len() {
            let b = bytes.get(cur).copied().unwrap_or(0);
            if b == b'.' {
              saw_dot = true;
              cur = cur.wrapping_add(1);
              break;
            }
            let (octet, next_cur) = if b == b'\\' {
              decode_escape(bytes, cur)?
            } else {
              (b, cur.wrapping_add(1))
            };
            if written >= usize::from(MAX_LABEL_BYTES) {
              return Err(NameError::LabelTooLong(LabelTooLongDetail::new(
                written.wrapping_add(1),
              )));
            }
            if let Some(dst) = scratch_rest.get_mut(written) {
              *dst = octet;
            } else {
              return Err(NameError::NameTooLong(NameTooLongDetail::new(
                wire_octets.saturating_add(written.saturating_add(2)),
              )));
            }
            written = written.wrapping_add(1);
            cur = next_cur;
          }
          if written == 0 {
            return Err(NameError::EmptyLabel);
          }
          wire_octets = wire_octets.saturating_add(1usize.saturating_add(written));
          if wire_octets > MAX_NAME_BYTES {
            return Err(NameError::NameTooLong(NameTooLongDetail::new(wire_octets)));
          }
          let Some((label_slice, next_scratch)) = scratch_rest.split_at_mut_checked(written) else {
            return Err(NameError::NameTooLong(NameTooLongDetail::new(wire_octets)));
          };
          scratch_rest = next_scratch;
          let Some(slot) = out_labels.get_mut(nlabels) else {
            return Err(NameError::NameTooLong(NameTooLongDetail::new(wire_octets)));
          };
          *slot = label_slice;
          nlabels = nlabels.wrapping_add(1);
          pos = cur;
          if !saw_dot {
            break;
          }
        }
      }
    }
  }

  Ok(nlabels)
}

/// Parses a presentation-format DNS name directly into uncompressed wire format
/// inside `wire` (`[len, bytes..., 0x00]`), returning total wire octets
/// (`1..=255`).
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic", test))]
pub(crate) fn parse_presentation_into_wire(
  s: &str,
  wire: &mut [u8; MAX_NAME_BYTES],
) -> Result<usize, NameError> {
  let bytes = s.as_bytes();
  if bytes.is_empty() || bytes == b"." {
    if let Some(slot) = wire.first_mut() {
      *slot = 0;
    }
    return Ok(1);
  }

  let mut pos = 0usize;
  let mut out_pos = 0usize;

  while pos < bytes.len() {
    let rem = bytes.get(pos..).unwrap_or(&[]);
    match swar::find_dot_or_backslash(rem) {
      None => {
        let len = rem.len();
        if len > usize::from(MAX_LABEL_BYTES) {
          return Err(NameError::LabelTooLong(LabelTooLongDetail::new(len)));
        }
        let needed = out_pos.saturating_add(len).saturating_add(2);
        if needed > MAX_NAME_BYTES {
          return Err(NameError::NameTooLong(NameTooLongDetail::new(needed)));
        }
        if let Some(len_slot) = wire.get_mut(out_pos) {
          #[allow(clippy::cast_possible_truncation)]
          {
            *len_slot = len as u8;
          }
        }
        let body_start = out_pos.wrapping_add(1);
        let body_end = body_start.wrapping_add(len);
        if let Some(dst) = wire.get_mut(body_start..body_end)
          && dst.len() == rem.len()
        {
          dst.copy_from_slice(rem);
        }
        out_pos = body_end;
        break;
      }
      Some(rel) => {
        let hit = pos.wrapping_add(rel);
        let hit_byte = bytes.get(hit).copied().unwrap_or(0);
        if hit_byte == b'.' {
          if rel == 0 {
            return Err(NameError::EmptyLabel);
          }
          if rel > usize::from(MAX_LABEL_BYTES) {
            return Err(NameError::LabelTooLong(LabelTooLongDetail::new(rel)));
          }
          let needed = out_pos.saturating_add(rel).saturating_add(2);
          if needed > MAX_NAME_BYTES {
            return Err(NameError::NameTooLong(NameTooLongDetail::new(needed)));
          }
          if let Some(len_slot) = wire.get_mut(out_pos) {
            #[allow(clippy::cast_possible_truncation)]
            {
              *len_slot = rel as u8;
            }
          }
          let body_start = out_pos.wrapping_add(1);
          let body_end = body_start.wrapping_add(rel);
          if let (Some(src), Some(dst)) = (bytes.get(pos..hit), wire.get_mut(body_start..body_end))
            && dst.len() == src.len()
          {
            dst.copy_from_slice(src);
          }
          out_pos = body_end;
          pos = hit.wrapping_add(1);
        } else {
          let len_offset = out_pos;
          let mut body_pos = out_pos.saturating_add(1);
          let mut label_len = 0usize;
          let mut cur = pos;
          let mut saw_dot = false;
          while cur < bytes.len() {
            let b = bytes.get(cur).copied().unwrap_or(0);
            if b == b'.' {
              saw_dot = true;
              cur = cur.wrapping_add(1);
              break;
            }
            let (octet, next_cur) = if b == b'\\' {
              decode_escape(bytes, cur)?
            } else {
              (b, cur.wrapping_add(1))
            };
            if label_len >= usize::from(MAX_LABEL_BYTES) {
              return Err(NameError::LabelTooLong(LabelTooLongDetail::new(
                label_len.wrapping_add(1),
              )));
            }
            // Reserve 1 octet for the final root terminator after this byte.
            let needed = body_pos.saturating_add(2);
            if needed > MAX_NAME_BYTES {
              return Err(NameError::NameTooLong(NameTooLongDetail::new(needed)));
            }
            if let Some(dst) = wire.get_mut(body_pos) {
              *dst = octet;
            }
            body_pos = body_pos.wrapping_add(1);
            label_len = label_len.wrapping_add(1);
            cur = next_cur;
          }
          if label_len == 0 {
            return Err(NameError::EmptyLabel);
          }
          if let Some(len_slot) = wire.get_mut(len_offset) {
            #[allow(clippy::cast_possible_truncation)]
            {
              *len_slot = label_len as u8;
            }
          }
          out_pos = body_pos;
          pos = cur;
          if !saw_dot {
            break;
          }
        }
      }
    }
  }

  if let Some(root_slot) = wire.get_mut(out_pos) {
    *root_slot = 0;
  } else {
    return Err(NameError::NameTooLong(NameTooLongDetail::new(
      out_pos.saturating_add(1),
    )));
  }
  Ok(out_pos.wrapping_add(1))
}
