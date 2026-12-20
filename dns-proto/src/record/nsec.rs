//! Multi-window `NSEC` / `NSEC3` type bit map ([`TypeBitmap`], [`NsecTypes`])
//! and `NSEC` resource record view ([`Nsec`], RFC 4034 §4).

use crate::{
  error::{
    BufferTooShortDetail, BufferTooSmallDetail, EncodeError, ParseError, TypeBitmapErrorReason,
  },
  name::NameRef,
  record::core::checked_rdata_bounds,
  rtype::ResourceType,
};
use core::{fmt, iter::FusedIterator};

/// Validated multi-window RFC 4034 §4.1.2 / RFC 5155 §3.2.1 type bit map
/// covering all 256 windows (`0..=65535`).
///
/// RFC 4034 §4.1.2: "Blocks are present in the NSEC RR RDATA in increasing
/// numerical order."
///
/// RFC 4034 §4.1.2: "Blocks with no types present MUST NOT be included.
/// Trailing zero octets in the bitmap MUST be omitted."
#[derive(Copy, Clone, Eq, PartialEq, Hash)]
pub struct TypeBitmap<'a> {
  raw: &'a [u8],
}

impl fmt::Debug for TypeBitmap<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("TypeBitmap")
      .field("raw_len", &self.raw.len())
      .finish()
  }
}

impl<'a> TypeBitmap<'a> {
  /// Validates a raw RFC 4034 §4.1.2 type bit map slice.
  ///
  /// Accepts an empty slice `b""` (zero types present, valid for RFC 5155 §7.1
  /// NSEC3 empty non-terminals and mDNS negative responses). Rejects truncated
  /// blocks, non-ascending or duplicate window numbers, bitmap lengths outside
  /// `1..=32`, and trailing zero octets.
  pub fn try_parse(raw: &'a [u8]) -> Result<Self, ParseError> {
    let mut rest = raw;
    let mut prev_win: Option<u8> = None;

    while !rest.is_empty() {
      let Some((&[win, blen], after_hdr)) = rest.split_first_chunk::<2>() else {
        return Err(ParseError::MalformedTypeBitmap(
          TypeBitmapErrorReason::Truncated,
        ));
      };
      if blen == 0 || blen > 32 {
        return Err(ParseError::MalformedTypeBitmap(
          TypeBitmapErrorReason::InvalidLength,
        ));
      }
      if let Some(prev) = prev_win
        && win <= prev
      {
        return Err(ParseError::MalformedTypeBitmap(
          TypeBitmapErrorReason::WindowOrder,
        ));
      }
      let Some((bm, next_rest)) = after_hdr.split_at_checked(usize::from(blen)) else {
        return Err(ParseError::MalformedTypeBitmap(
          TypeBitmapErrorReason::Truncated,
        ));
      };
      if bm.last() == Some(&0) {
        return Err(ParseError::MalformedTypeBitmap(
          TypeBitmapErrorReason::TrailingZero,
        ));
      }
      prev_win = Some(win);
      rest = next_rest;
    }

    Ok(Self { raw })
  }

  /// Raw validated type bit map octets.
  #[inline]
  pub const fn as_bytes(&self) -> &'a [u8] {
    self.raw
  }

  /// Returns `true` when no resource record types are present.
  #[inline]
  pub const fn is_empty(&self) -> bool {
    self.raw.is_empty()
  }

  /// Returns `true` when `rtype` is set in this type bit map (O(windows) with
  /// early exit as soon as `window > target_window`).
  pub fn contains(&self, rtype: ResourceType) -> bool {
    let code = rtype.to_u16();
    #[allow(clippy::cast_possible_truncation)]
    let target_win = (code >> 8) as u8;
    let byte_idx = usize::from((code & 0xFF) >> 3);
    let mask = 0x80u8 >> (code & 7);

    let mut rest = self.raw;
    while let Some((&[win, blen], after_hdr)) = rest.split_first_chunk::<2>() {
      let Some((bm, next_rest)) = after_hdr.split_at_checked(usize::from(blen)) else {
        return false;
      };
      if win == target_win {
        return (bm.get(byte_idx).copied().unwrap_or(0) & mask) != 0;
      }
      if win > target_win {
        return false;
      }
      rest = next_rest;
    }
    false
  }

  /// Returns a fused zero-copy iterator yielding every present [`ResourceType`]
  /// in strictly ascending numeric order across all 256 windows.
  #[inline]
  pub const fn types(&self) -> NsecTypes<'a> {
    NsecTypes {
      rest: self.raw,
      current_win: 0,
      current_bm: &[],
      byte_idx: 0,
      bit_idx: 0,
    }
  }

  /// Encodes an arbitrary (possibly unsorted or duplicated) slice of
  /// [`ResourceType`]s across all 256 windows (`0..=65535`) into `out` using
  /// 32 bytes of stack and zero heap allocation, returning total bytes written.
  ///
  /// Guarantees strictly ascending window blocks, non-empty blocks, and zero
  /// trailing zero octets per RFC 4034 §4.1.2. When `out` is too small,
  /// continues counting the full encoded length so
  /// [`EncodeError::BufferTooSmall`] reports the exact required capacity in
  /// one attempt.
  pub fn encode_into(types: &[ResourceType], out: &mut [u8]) -> Result<usize, EncodeError> {
    let mut pos = 0usize;
    let mut overflow = false;
    encode_type_bitmap(types, |chunk| {
      let Some(end) = pos.checked_add(chunk.len()) else {
        overflow = true;
        pos = usize::MAX;
        return Ok(());
      };
      if !overflow {
        if let Some(dst) = out.get_mut(pos..end) {
          if dst.len() == chunk.len() {
            dst.copy_from_slice(chunk);
          }
        } else {
          overflow = true;
        }
      }
      pos = end;
      Ok(())
    })?;
    if overflow {
      return Err(EncodeError::BufferTooSmall(BufferTooSmallDetail::new(
        pos,
        out.len(),
      )));
    }
    Ok(pos)
  }
}

/// Fused zero-copy iterator over all [`ResourceType`]s set in a [`TypeBitmap`].
#[derive(Copy, Clone)]
pub struct NsecTypes<'a> {
  rest: &'a [u8],
  current_win: u8,
  current_bm: &'a [u8],
  byte_idx: u8,
  bit_idx: u8,
}

impl fmt::Debug for NsecTypes<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("NsecTypes")
      .field("current_win", &self.current_win)
      .field("remaining_len", &self.rest.len())
      .finish()
  }
}

impl Iterator for NsecTypes<'_> {
  type Item = ResourceType;

  fn next(&mut self) -> Option<Self::Item> {
    loop {
      while usize::from(self.byte_idx) < self.current_bm.len() {
        let octet = self
          .current_bm
          .get(usize::from(self.byte_idx))
          .copied()
          .unwrap_or(0);
        while self.bit_idx < 8 {
          let bit = self.bit_idx;
          self.bit_idx = self.bit_idx.wrapping_add(1);
          if (octet & (0x80u8 >> bit)) != 0 {
            let low = (u16::from(self.byte_idx) << 3) | u16::from(bit);
            let code = (u16::from(self.current_win) << 8) | low;
            return Some(ResourceType::from_u16(code));
          }
        }
        self.byte_idx = self.byte_idx.wrapping_add(1);
        self.bit_idx = 0;
      }

      let Some((&[win, blen], after_hdr)) = self.rest.split_first_chunk::<2>() else {
        self.rest = &[];
        self.current_bm = &[];
        return None;
      };
      let Some((bm, next_rest)) = after_hdr.split_at_checked(usize::from(blen)) else {
        self.rest = &[];
        self.current_bm = &[];
        return None;
      };
      self.current_win = win;
      self.current_bm = bm;
      self.byte_idx = 0;
      self.bit_idx = 0;
      self.rest = next_rest;
    }
  }
}

impl FusedIterator for NsecTypes<'_> {}

/// Encodes an arbitrary (possibly unsorted or duplicated) slice of
/// [`ResourceType`]s across all 256 windows (`0..=65535`) using only 32 bytes
/// of stack and zero heap allocation.
///
/// Guarantees strictly ascending window blocks, non-empty blocks, and zero
/// trailing zero octets per RFC 4034 §4.1.2.
pub(crate) fn encode_type_bitmap<F>(types: &[ResourceType], mut write: F) -> Result<(), EncodeError>
where
  F: FnMut(&[u8]) -> Result<(), EncodeError>,
{
  let mut min_win = 0u16;
  loop {
    let mut next_win: Option<u16> = None;
    for &rt in types {
      let w = rt.to_u16() >> 8;
      if w >= min_win {
        next_win = Some(match next_win {
          Some(cur) if cur <= w => cur,
          _ => w,
        });
      }
    }
    let Some(w) = next_win else {
      break;
    };

    let mut bm = [0u8; 32];
    let mut max_byte = 0usize;
    for &rt in types {
      let code = rt.to_u16();
      if (code >> 8) == w {
        let byte_idx = usize::from((code & 0xFF) >> 3);
        let mask = 0x80u8 >> (code & 7);
        if let Some(slot) = bm.get_mut(byte_idx) {
          *slot |= mask;
          if byte_idx > max_byte {
            max_byte = byte_idx;
          }
        }
      }
    }

    let blen = max_byte.wrapping_add(1);
    #[allow(clippy::cast_possible_truncation)]
    write(&[w as u8, blen as u8])?;
    if let Some(slice) = bm.get(..blen) {
      write(slice)?;
    }

    if w == 255 {
      break;
    }
    min_win = w.wrapping_add(1);
  }
  Ok(())
}

/// Zero-copy `NSEC` resource record view (RFC 4034 §4).
///
/// RFC 4034 §4.1.1: "A sender MUST NOT use DNS name compression on the Next
/// Domain Name field when transmitting an NSEC RR."
///
/// [`fmt::Debug`] is redacted through [`NameRef`] and [`TypeBitmap`].
#[derive(Copy, Clone)]
pub struct Nsec<'a> {
  next_domain: NameRef<'a>,
  type_bitmap: TypeBitmap<'a>,
}

impl fmt::Debug for Nsec<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Nsec")
      .field("next_domain", &self.next_domain)
      .field("type_bitmap", &self.type_bitmap)
      .finish()
  }
}

impl<'a> Nsec<'a> {
  /// Parses an `NSEC` record's `RDATA` at `rdata_start..rdata_start+rdata_len`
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
    let bm_end = checked_rdata_bounds(message, rdata_start, rdata_len)?;
    let rdata_prefix = message.get(..bm_end).unwrap_or(message);
    let (next_domain, name_len) =
      NameRef::try_parse_with_min_target(rdata_prefix, rdata_start, min_pointer_target)?;
    if name_len > rdata_len {
      return Err(ParseError::BufferTooShort(BufferTooShortDetail::new(
        name_len,
        rdata_start,
        rdata_len,
      )));
    }
    let bm_start = rdata_start.saturating_add(name_len);
    let bm_raw = message.get(bm_start..bm_end).unwrap_or(&[]);
    let type_bitmap = TypeBitmap::try_parse(bm_raw)?;
    Ok(Self {
      next_domain,
      type_bitmap,
    })
  }

  /// Next owner name in the canonical zone ordering (`Next Domain Name`).
  #[inline]
  pub const fn next_domain(&self) -> NameRef<'a> {
    self.next_domain
  }

  /// Validated multi-window type bit map.
  #[inline]
  pub const fn type_bitmap(&self) -> TypeBitmap<'a> {
    self.type_bitmap
  }
}

#[cfg(test)]
mod tests {
  use super::{TypeBitmap, encode_type_bitmap};
  use crate::{
    error::{BufferTooSmallDetail, EncodeError, ParseError, TypeBitmapErrorReason},
    rtype::ResourceType,
  };

  fn encode_to_buf(types: &[ResourceType], out: &mut [u8]) -> usize {
    let mut pos = 0usize;
    encode_type_bitmap(types, |chunk| {
      out[pos..pos + chunk.len()].copy_from_slice(chunk);
      pos += chunk.len();
      Ok::<(), EncodeError>(())
    })
    .unwrap();
    pos
  }

  // Appendix B §B.4 V-BM1: RFC 4034 §4.3 example (A=1, MX=15, RRSIG=46, NSEC=47, TYPE1234).
  #[test]
  fn vector_bm1_rfc4034_multi_window() {
    let wire: [u8; 37] = [
      0x00, 0x06, 0x40, 0x01, 0x00, 0x00, 0x00, 0x03, 0x04, 0x1b, 0x00, 0x00, 0x00, 0x00, 0x00,
      0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
      0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20,
    ];
    let bm = TypeBitmap::try_parse(&wire).unwrap();
    let expected = [
      ResourceType::A,
      ResourceType::Mx,
      ResourceType::Rrsig,
      ResourceType::Nsec,
      ResourceType::Unknown(1234),
    ];
    let mut got = [ResourceType::A; 5];
    let mut count = 0usize;
    for rt in bm.types() {
      got[count] = rt;
      count += 1;
    }
    assert_eq!(count, 5);
    assert_eq!(got, expected);
    for rt in expected {
      assert!(bm.contains(rt));
    }
    assert!(!bm.contains(ResourceType::Aaaa));
    assert!(!bm.contains(ResourceType::Unknown(1235)));

    // Re-encode byte-for-byte identically (even from unsorted duplicated input).
    let mut out = [0u8; 64];
    let n = encode_to_buf(
      &[
        ResourceType::Unknown(1234),
        ResourceType::Nsec,
        ResourceType::A,
        ResourceType::Rrsig,
        ResourceType::Mx,
        ResourceType::A,
      ],
      &mut out,
    );
    assert_eq!(&out[..n], &wire);
  }

  // Appendix B §B.4 V-BM2: windows 0 + 1 + 255 (1, 28, 65, 257, 65280, 65534).
  #[test]
  fn vector_bm2_windows_0_1_and_255() {
    let wire: [u8; 48] = [
      0x00, 0x09, 0x40, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x40, 0x01, 0x01, 0x40, 0xff,
      0x20, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
      0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
      0x00, 0x00, 0x02,
    ];
    let bm = TypeBitmap::try_parse(&wire).unwrap();
    let expected = [
      ResourceType::A,
      ResourceType::Aaaa,
      ResourceType::Https,
      ResourceType::Caa,
      ResourceType::Unknown(65280),
      ResourceType::Unknown(65534),
    ];
    let mut count = 0usize;
    for (got, want) in bm.types().zip(expected) {
      assert_eq!(got, want);
      assert!(bm.contains(want));
      count += 1;
    }
    assert_eq!(count, expected.len());
    assert!(!bm.contains(ResourceType::Unknown(65535)));

    let mut out = [0u8; 64];
    let n = encode_to_buf(
      &[
        ResourceType::Unknown(65534),
        ResourceType::Caa,
        ResourceType::Aaaa,
        ResourceType::Unknown(65280),
        ResourceType::Https,
        ResourceType::A,
      ],
      &mut out,
    );
    assert_eq!(&out[..n], &wire);
  }

  // Appendix B §B.4 V-BM3 through V-BM8.
  #[test]
  fn vectors_bm3_through_bm8_empty_and_malformed() {
    // V-BM3: empty bitmap (NSEC3 ENT).
    let empty = TypeBitmap::try_parse(&[]).unwrap();
    assert!(empty.is_empty());
    assert_eq!(empty.types().next(), None);
    assert!(!empty.contains(ResourceType::A));

    // V-BM4: blen == 0.
    assert_eq!(
      TypeBitmap::try_parse(&[0x00, 0x00]),
      Err(ParseError::MalformedTypeBitmap(
        TypeBitmapErrorReason::InvalidLength
      ))
    );

    // V-BM5: blen == 33.
    let mut bm5 = [0x01u8; 35];
    bm5[0] = 0x00;
    bm5[1] = 0x21;
    assert_eq!(
      TypeBitmap::try_parse(&bm5),
      Err(ParseError::MalformedTypeBitmap(
        TypeBitmapErrorReason::InvalidLength
      ))
    );

    // V-BM6: trailing zero octet.
    assert_eq!(
      TypeBitmap::try_parse(&[0x00, 0x02, 0x40, 0x00]),
      Err(ParseError::MalformedTypeBitmap(
        TypeBitmapErrorReason::TrailingZero
      ))
    );

    // V-BM7: descending & duplicate windows.
    assert_eq!(
      TypeBitmap::try_parse(&[0x01, 0x01, 0x40, 0x00, 0x01, 0x40]),
      Err(ParseError::MalformedTypeBitmap(
        TypeBitmapErrorReason::WindowOrder
      ))
    );
    assert_eq!(
      TypeBitmap::try_parse(&[0x00, 0x01, 0x40, 0x00, 0x01, 0x40]),
      Err(ParseError::MalformedTypeBitmap(
        TypeBitmapErrorReason::WindowOrder
      ))
    );

    // V-BM8: truncated window bitmap.
    assert_eq!(
      TypeBitmap::try_parse(&[0x00, 0x04, 0x40, 0x01]),
      Err(ParseError::MalformedTypeBitmap(
        TypeBitmapErrorReason::Truncated
      ))
    );
  }

  #[test]
  fn type_bitmap_encode_into_and_standalone_nsec_try_parse() {
    use super::Nsec;

    // Empty type slice encodes to zero bytes.
    let mut out = [0xFFu8; 64];
    assert_eq!(TypeBitmap::encode_into(&[], &mut out), Ok(0));

    // Multi-window unsorted input matches V-BM1 byte-for-byte.
    let expected: [u8; 37] = [
      0x00, 0x06, 0x40, 0x01, 0x00, 0x00, 0x00, 0x03, 0x04, 0x1b, 0x00, 0x00, 0x00, 0x00, 0x00,
      0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
      0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20,
    ];
    let types = [
      ResourceType::Unknown(1234),
      ResourceType::Nsec,
      ResourceType::A,
      ResourceType::Rrsig,
      ResourceType::Mx,
      ResourceType::A,
    ];
    let n = TypeBitmap::encode_into(&types, &mut out).unwrap();
    assert_eq!(&out[..n], &expected);

    // Too-small output buffer reports the exact required total length in one attempt.
    let mut tiny = [0u8; 10];
    assert_eq!(
      TypeBitmap::encode_into(&types, &mut tiny),
      Err(EncodeError::BufferTooSmall(BufferTooSmallDetail::new(
        expected.len(),
        tiny.len()
      )))
    );

    // Standalone Nsec::try_parse on detached uncompressed RDATA + out-of-bounds check.
    let mut nsec_wire = [0u8; 12 + 37];
    nsec_wire[..12].copy_from_slice(b"\x04host\x05local\x00");
    nsec_wire[12..].copy_from_slice(&expected);
    let nsec = Nsec::try_parse(&nsec_wire, 0, nsec_wire.len()).unwrap();
    assert!(nsec.type_bitmap().contains(ResourceType::A));
    assert!(nsec.type_bitmap().contains(ResourceType::Unknown(1234)));
    assert!(!nsec.type_bitmap().contains(ResourceType::Aaaa));
    assert!(matches!(
      Nsec::try_parse(&nsec_wire, 0, nsec_wire.len() + 1),
      Err(ParseError::BufferTooShort(_))
    ));
  }
}
