//! Internal forwarders for `tests/no_panic.rs` link-time panic-freedom proofs.
//!
//! Never part of the public API contract (`#[doc(hidden)]`, compiled only
//! under the internal `test-no-panic` feature).

use crate::swar;

/// Forwarder to `swar::make_ascii_lowercase` for link-time panic verification.
#[inline]
pub fn swar_make_ascii_lowercase(bytes: &mut [u8]) {
  swar::make_ascii_lowercase(bytes);
}

/// Forwarder to `swar::eq_ignore_ascii_case` for link-time panic verification.
#[inline]
pub fn swar_eq_ignore_ascii_case(a: &[u8], b: &[u8]) -> bool {
  swar::eq_ignore_ascii_case(a, b)
}

/// Forwarder to `swar::find_dot_or_backslash` for link-time panic verification.
#[inline]
pub fn swar_find_dot_or_backslash(bytes: &[u8]) -> Option<usize> {
  swar::find_dot_or_backslash(bytes)
}
