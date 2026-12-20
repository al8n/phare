//! Safe 64-bit SWAR (SIMD Within A Register) helpers for ASCII case folding,
//! case-insensitive label equality, and presentation-name boundary scanning.
//!
//! Uses `slice::as_chunks::<8>()` and `slice::as_chunks_mut::<8>()` with zero
//! `unsafe` code.
//!
//! RFC 4343 §3: "That is to say, a lookup string octet with a value in the
//! inclusive range from 0x41 to 0x5A, the uppercase ASCII letters, MUST match
//! the identical value and also match the corresponding value in the inclusive
//! range from 0x61 to 0x7A, the lowercase ASCII letters."

const LO7: u64 = 0x7F7F_7F7F_7F7F_7F7F;
const HI1: u64 = 0x8080_8080_8080_8080;
/// `0x80 - b'A'` (`0x80 - 0x41 = 0x3F`) replicated across all 8 lanes.
const ADD_A: u64 = 0x3F3F_3F3F_3F3F_3F3F;
/// `0x80 - (b'Z' + 1)` (`0x80 - 0x5B = 0x25`) replicated across all 8 lanes.
const ADD_Z: u64 = 0x2525_2525_2525_2525;
/// Bit 5 (`0x20`) across all 8 lanes: the sole bit distinguishing ASCII case.
const CASE_BIT: u64 = 0x2020_2020_2020_2020;
const ONES: u64 = 0x0101_0101_0101_0101;
const DOT_SPLAT: u64 = 0x2E2E_2E2E_2E2E_2E2E;
const BSLASH_SPLAT: u64 = 0x5C5C_5C5C_5C5C_5C5C;

/// Branchlessly folds uppercase ASCII letters (`0x41..=0x5A`) to lowercase
/// (`0x61..=0x7A`) across all 8 bytes of `w` in parallel.
///
/// Every non-uppercase byte (including high-bit `0x80..=0xFF` octets) is
/// preserved unchanged with zero cross-lane carry.
#[inline]
pub(crate) const fn ascii_lower_word(w: u64) -> u64 {
  let lo7 = w & LO7;
  // Every lane has bit 7 == 0, so lo7 + 0x3F <= 0xBE and lo7 + 0x25 <= 0xA4:
  // neither addition can ever overflow bit 7 into the adjacent lane.
  let ge_a = lo7.wrapping_add(ADD_A);
  let gt_z = lo7.wrapping_add(ADD_Z);
  let is_upper_b7 = ge_a & !gt_z & !w & HI1;
  w | (is_upper_b7 >> 2)
}

/// Folds ASCII uppercase letters (`b'A'..=b'Z'`) to lowercase in place, 8 bytes
/// at a time.
#[inline]
pub(crate) fn make_ascii_lowercase(bytes: &mut [u8]) {
  let (chunks, tail) = bytes.as_chunks_mut::<8>();
  for chunk in chunks {
    let w = u64::from_ne_bytes(*chunk);
    *chunk = ascii_lower_word(w).to_ne_bytes();
  }
  for b in tail {
    b.make_ascii_lowercase();
  }
}

/// Compares `a` and `b` for RFC 4343 ASCII case-insensitive equality, 8 bytes
/// at a time.
#[inline]
pub(crate) fn eq_ignore_ascii_case(a: &[u8], b: &[u8]) -> bool {
  if a.len() != b.len() {
    return false;
  }
  let (a_chunks, a_tail) = a.as_chunks::<8>();
  let (b_chunks, b_tail) = b.as_chunks::<8>();
  for (ca, cb) in a_chunks.iter().zip(b_chunks.iter()) {
    let wa = u64::from_ne_bytes(*ca);
    let wb = u64::from_ne_bytes(*cb);
    let diff = wa ^ wb;
    if diff == 0 {
      continue;
    }
    if (diff & !CASE_BIT) != 0 {
      return false;
    }
    if ascii_lower_word(wa) != ascii_lower_word(wb) {
      return false;
    }
  }
  for (ba, bb) in a_tail.iter().zip(b_tail.iter()) {
    if !ba.eq_ignore_ascii_case(bb) {
      return false;
    }
  }
  true
}

/// Returns `true` when `actual` equals `expected` after folding ASCII
/// uppercase letters (`0x41..=0x5A`) in `expected` to lowercase, 8 bytes at a
/// time.
#[inline]
pub(crate) fn eq_ascii_lowercase(actual: &[u8], expected: &[u8]) -> bool {
  if actual.len() != expected.len() {
    return false;
  }
  let (a_chunks, a_tail) = actual.as_chunks::<8>();
  let (e_chunks, e_tail) = expected.as_chunks::<8>();
  for (ca, ce) in a_chunks.iter().zip(e_chunks.iter()) {
    let wa = u64::from_ne_bytes(*ca);
    let we = ascii_lower_word(u64::from_ne_bytes(*ce));
    if wa != we {
      return false;
    }
  }
  for (&ba, &be) in a_tail.iter().zip(e_tail.iter()) {
    if ba != be.to_ascii_lowercase() {
      return false;
    }
  }
  true
}

/// Mycroft's SWAR zero-byte predicate: sets bit 7 (`0x80`) in every lane whose
/// value is `0x00`, and clears bit 7 in every non-zero lane.
#[inline]
const fn has_zero_byte(x: u64) -> u64 {
  x.wrapping_sub(ONES) & !x & HI1
}

/// Returns the index of the first `b'.'` or `b'\\'` byte in `bytes`, scanning
/// 8 bytes per iteration.
#[inline]
pub(crate) fn find_dot_or_backslash(bytes: &[u8]) -> Option<usize> {
  let (chunks, tail) = bytes.as_chunks::<8>();
  let mut offset = 0usize;
  for chunk in chunks {
    // Little-endian load puts chunk[0] in bits 0..8 on every target so
    // `trailing_zeros() >> 3` always yields the first matching lane index.
    let w = u64::from_le_bytes(*chunk);
    let mask = has_zero_byte(w ^ DOT_SPLAT) | has_zero_byte(w ^ BSLASH_SPLAT);
    if mask != 0 {
      let lane = (mask.trailing_zeros() >> 3) as usize;
      return Some(offset.wrapping_add(lane));
    }
    offset = offset.wrapping_add(8);
  }
  for (i, &b) in tail.iter().enumerate() {
    if b == b'.' || b == b'\\' {
      return Some(offset.wrapping_add(i));
    }
  }
  None
}

#[cfg(test)]
mod tests {
  use super::{
    ascii_lower_word, eq_ascii_lowercase, eq_ignore_ascii_case, find_dot_or_backslash,
    make_ascii_lowercase,
  };

  #[test]
  fn ascii_lower_word_exhaustive_all_256_bytes_and_8_lanes_and_neighbors() {
    // All 256 byte values x 8 lanes x 6 boundary fill neighbors = 12,288 cases.
    let neighbors = [0x00u8, 0x40, 0x41, 0x5A, 0x7F, 0xFF];
    for fill in neighbors {
      for lane in 0..8usize {
        for val in 0u8..=255 {
          let mut input = [fill; 8];
          input[lane] = val;
          let expected = input.map(|b| b.to_ascii_lowercase());
          let got = ascii_lower_word(u64::from_ne_bytes(input)).to_ne_bytes();
          assert_eq!(got, expected, "fill={fill:#04x} lane={lane} val={val:#04x}");
        }
      }
    }
  }

  #[test]
  fn make_ascii_lowercase_covers_chunks_and_tail() {
    for len in 0..=25usize {
      let mut buf = [0u8; 25];
      let mut expected = [0u8; 25];
      for i in 0..len {
        let b =
          (0x3Au8.wrapping_add((i as u8).wrapping_mul(7))) ^ if i % 5 == 0 { 0x80 } else { 0 };
        buf[i] = b;
        expected[i] = b.to_ascii_lowercase();
      }
      make_ascii_lowercase(&mut buf[..len]);
      assert_eq!(&buf[..len], &expected[..len]);
    }
  }

  #[test]
  fn eq_ignore_ascii_case_rejects_non_alpha_0x20_bit_flips() {
    // 0x40 ('@') vs 0x60 ('`') differ only by 0x20, MUST NOT match!
    assert!(!eq_ignore_ascii_case(b"@@@@@@@@", b"````````"));
    assert!(!eq_ignore_ascii_case(b"[[[[[[[[", b"{{{{{{{{"));
    assert!(!eq_ignore_ascii_case(b"01234567", b"PQRSTUVW"));
    assert!(!eq_ignore_ascii_case(
      &[0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8],
      &[0xE1, 0xE2, 0xE3, 0xE4, 0xE5, 0xE6, 0xE7, 0xE8]
    ));

    // Genuine ASCII letters match across chunks and tail.
    assert!(eq_ignore_ascii_case(
      b"Example-SubDomain.123",
      b"eXAMPLE-sUBdOMAIN.123"
    ));
    assert!(eq_ignore_ascii_case(b"", b""));
    assert!(!eq_ignore_ascii_case(b"abc", b"abcd"));

    // Exact lowercase matching accepts already-lowercase actual bytes only.
    assert!(eq_ascii_lowercase(
      b"example-subdomain.123",
      b"Example-SubDomain.123"
    ));
    assert!(!eq_ascii_lowercase(
      b"Example-SubDomain.123",
      b"Example-SubDomain.123"
    ));
    assert!(!eq_ascii_lowercase(
      b"Example-SubDomain.123",
      b"example-subdomain.123"
    ));
    assert!(!eq_ascii_lowercase(b"@@@@@@@@", b"````````"));
    assert!(eq_ascii_lowercase(
      &[0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8, b'z'],
      &[0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8, b'Z']
    ));
  }

  #[test]
  fn find_dot_or_backslash_matches_linear_scan_at_every_offset() {
    for len in 0..=24usize {
      let base = [b'a'; 24];
      assert_eq!(find_dot_or_backslash(&base[..len]), None);
      for pos in 0..len {
        for needle in *b".\\" {
          let mut buf = [b'a'; 24];
          buf[pos] = needle;
          assert_eq!(find_dot_or_backslash(&buf[..len]), Some(pos));
          if pos + 1 < len {
            buf[pos + 1] = if needle == b'.' { b'\\' } else { b'.' };
            assert_eq!(find_dot_or_backslash(&buf[..len]), Some(pos));
          }
        }
      }
    }
    // Check bytes adjacent to '.' (0x2D, 0x2F) and '\' (0x5B, 0x5D) plus high bytes.
    let near = [0x2Du8, 0x2F, 0x5B, 0x5D, 0x00, 0xAE, 0xDC, 0xFF];
    assert_eq!(find_dot_or_backslash(&near), None);
  }
}
