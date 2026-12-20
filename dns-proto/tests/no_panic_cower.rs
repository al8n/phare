//! Link-time panic-freedom verification for `dns-proto`'s optional bare
//! `no_std` `cower` helpers.
//!
//! Kept in a dedicated integration test binary so `xtask shim-check` over
//! `tests/no_panic.rs` runs independently without requiring the optional
//! `cower` feature. Built in `--release` with `CARGO_PROFILE_RELEASE_LTO=fat`
//! and `--features test-no-panic,cower`.

#![cfg(all(feature = "test-no-panic", feature = "cower"))]

macro_rules! no_panic_shim {
  ($(#[$meta:meta])* fn $name:ident ($($arg:tt)*) $(-> $ret:ty)? $body:block) => {
    $(#[$meta])*
    #[cfg_attr(not(debug_assertions), no_panic::no_panic)]
    #[inline(never)]
    fn $name($($arg)*) $(-> $ret)? {
      ::core::hint::black_box($body)
    }
  };
}

use core::{borrow::Borrow, fmt, hint::black_box};
use dns_proto::NameRef;

struct InlineStrPolicy<const N: usize>;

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

impl<const N: usize> Borrow<str> for FixedStr<N> {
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

impl<const N: usize> cower::ToOwned<InlineStrPolicy<N>> for str {
  type Owned = FixedStr<N>;
  type Storage<'a> = cower::CowRepr<'a, Self, InlineStrPolicy<N>>;
}

no_panic_shim! {
  /// Shim over bare `no_std` `NameRef::try_presentation_to_cower` with a
  /// zero-allocation inline fixed-capacity `cower` policy.
  fn shim_name_try_presentation_to_cower(wire: &[u8], offset: usize) -> usize {
    let Ok((name, _)) = NameRef::try_parse(wire, offset) else {
      return 0;
    };
    match name.try_presentation_to_cower::<InlineStrPolicy<256>>() {
      Ok(cow) => cow.len().wrapping_add(usize::from(cow.is_borrowed())),
      Err(_) => 0,
    }
  }
}

#[test]
fn cower_bare_presentation_helper_is_panic_free() {
  let root = b"\x00";
  assert_eq!(
    shim_name_try_presentation_to_cower(black_box(root.as_slice()), black_box(0)),
    2
  );
  let comp_root = [0x00u8, 0xC0, 0x00];
  assert_eq!(
    shim_name_try_presentation_to_cower(black_box(comp_root.as_slice()), black_box(1)),
    2
  );
  let comp = b"\x03com\x00\x07Example\xC0\x00";
  assert_eq!(
    shim_name_try_presentation_to_cower(black_box(comp.as_slice()), black_box(5)),
    "Example.com.".len()
  );
  let bad = b"\xC0\x00";
  assert_eq!(
    shim_name_try_presentation_to_cower(black_box(bad.as_slice()), black_box(0)),
    0
  );
}
