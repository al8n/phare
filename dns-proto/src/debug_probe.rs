//! Test-only: formats a value into a fixed buffer, and says whether a marker
//! shows in what it printed.
//!
//! Shared by `Debug` redaction and `Display` tests. It allocates nothing, so
//! those tests run on the bare `no_std` tier as well.

use core::fmt::{Debug, Write};

/// Fixed buffer capacity for one formatted rendering.
const CAPACITY: usize = 8192;

/// A value's rendering, written into a fixed stack buffer.
pub(crate) struct Rendered {
  bytes: [u8; CAPACITY],
  len: usize,
}

impl Rendered {
  /// Creates an empty fixed-capacity rendering buffer.
  pub(crate) const fn empty() -> Self {
    Self {
      bytes: [0; CAPACITY],
      len: 0,
    }
  }

  /// Formats `args` into a fixed buffer, panicking if the fixture outgrows
  /// [`CAPACITY`].
  pub(crate) fn new(args: core::fmt::Arguments<'_>) -> Self {
    let mut out = Self::empty();
    core::fmt::write(&mut out, args).expect("the rendering fits the fixed buffer");
    out
  }

  /// Renders `value`'s compact `Debug` form.
  pub(crate) fn debug<T: Debug + ?Sized>(value: &T) -> Self {
    Self::new(format_args!("{value:?}"))
  }

  /// Returns the rendered UTF-8 text.
  pub(crate) fn as_str(&self) -> &str {
    core::str::from_utf8(&self.bytes[..self.len]).expect("a rendering is UTF-8")
  }

  /// Returns this rendering with all whitespace removed so decimal byte lists
  /// match regardless of `{:?}` vs `{:#?}` layout.
  fn squeezed(&self) -> Self {
    let mut out = Self {
      bytes: [0; CAPACITY],
      len: 0,
    };
    for ch in self.as_str().chars().filter(|ch| !ch.is_whitespace()) {
      out
        .write_char(ch)
        .expect("a rendering without its whitespace fits the buffer it fit in");
    }
    out
  }
}

impl Write for Rendered {
  fn write_str(&mut self, s: &str) -> core::fmt::Result {
    let end = self.len + s.len();
    self
      .bytes
      .get_mut(self.len..end)
      .ok_or(core::fmt::Error)?
      .copy_from_slice(s.as_bytes());
    self.len = end;
    Ok(())
  }
}

/// Returns `true` when `value`'s compact or pretty `Debug` contains `marker`,
/// either as text or as the decimal byte list printed by derived slice `Debug`.
pub(crate) fn shows<T: Debug + ?Sized>(value: &T, marker: &str) -> bool {
  let list = Rendered::debug(marker.as_bytes()).squeezed();
  let list = list.as_str().trim_start_matches('[').trim_end_matches(']');
  let renderings = [
    Rendered::debug(value),
    Rendered::new(format_args!("{value:#?}")),
  ];
  renderings
    .iter()
    .any(|shown| shown.as_str().contains(marker) || shown.squeezed().as_str().contains(list))
}

/// Returns `true` when non-empty `needle` occurs in `haystack`.
pub(crate) fn contains(haystack: &[u8], needle: &[u8]) -> bool {
  haystack
    .windows(needle.len())
    .any(|window| window == needle)
}

/// Asserts that `input` carries every marker in `markers`, that raw slice
/// `Debug` would expose each marker, and that `value`'s `Debug` (both `{:?}`
/// and `{:#?}`) withholds all of them.
#[track_caller]
pub(crate) fn assert_withholds_all<T: Debug + ?Sized>(value: &T, input: &[u8], markers: &[&str]) {
  for &marker in markers {
    assert!(
      contains(input, marker.as_bytes()),
      "{marker} is not in the input"
    );
    assert!(
      shows(input, marker),
      "{marker} is in the input and the check cannot see it"
    );
    assert!(
      !shows(value, marker),
      "{marker} is in the Debug output: {value:?}"
    );
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn the_probe_sees_a_marker_in_either_spelling_and_in_either_mode() {
    struct PrettyText;

    impl Debug for PrettyText {
      fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(if f.alternate() { "MARKER-1" } else { "fine" })
      }
    }

    struct PrettyList;

    impl Debug for PrettyList {
      fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if f.alternate() {
          Debug::fmt(b"MARKER-1".as_slice(), f)
        } else {
          f.write_str("fine")
        }
      }
    }

    assert!(shows("xx MARKER-1 xx", "MARKER-1"));
    assert!(shows(b"xx MARKER-1 xx".as_slice(), "MARKER-1"));
    assert!(shows(&PrettyText, "MARKER-1"));
    assert!(shows(&PrettyList, "MARKER-1"));
    assert!(!shows("something else", "MARKER-1"));
    assert!(!shows(&[1u8, 2, 3], "MARKER-1"));
  }

  #[test]
  fn assert_withholds_all_checks_the_input_and_passes_a_redacted_value() {
    struct Redacted;

    impl Debug for Redacted {
      fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Redacted").finish_non_exhaustive()
      }
    }

    assert!(contains(b"xx MARKER-1 xx", b"MARKER-1"));
    assert!(!contains(b"short", b"longer-needle"));
    assert_withholds_all(&Redacted, b"xx MARKER-1 xx", &["MARKER-1"]);
  }
}
