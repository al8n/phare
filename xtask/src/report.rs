//! What one check run examined, could not examine, and found.
//!
//! Shared by [`doc_check`](crate::doc_check), [`shim_check`](crate::shim_check),
//! and [`unsafe_check`](crate::unsafe_check) so every verification gate reports
//! its denominator alongside any skips or failures.
//!
//! [`site`] normalizes repo-relative source locations to `/` separators on
//! every platform.

use crate::Error;
use std::path::{MAIN_SEPARATOR, Path};

/// A repo-relative source location, spelled with `/` on every platform.
pub fn site(path: &Path) -> String {
  spelled(&path.to_string_lossy(), MAIN_SEPARATOR)
}

/// [`site`]'s rule with the platform separator passed explicitly so tests can
/// exercise Windows paths on Unix hosts.
fn spelled(shown: &str, separator: char) -> String {
  shown.replace(separator, "/")
}

/// What one check run examined, could not examine, and found.
#[derive(Clone)]
pub struct Report {
  command: &'static str,
  pub(crate) lines: Vec<String>,
  pub(crate) skipped: Vec<String>,
  pub(crate) failures: Vec<String>,
}

impl Report {
  /// An empty report for `command`.
  pub fn new(command: &'static str) -> Self {
    Self {
      command,
      lines: Vec::new(),
      skipped: Vec::new(),
      failures: Vec::new(),
    }
  }

  /// Records what one check examined — its denominator.
  pub fn checked(&mut self, line: impl Into<String>) {
    self.lines.push(line.into());
  }

  /// Records a check that did not run, and why.
  pub fn skip(&mut self, check: &str, why: &str) {
    self.skipped.push(format!("{check}: SKIPPED ({why})"));
  }

  /// Records a violation found by the check that is running.
  pub fn fail(&mut self, what: impl Into<String>) {
    self.failures.push(what.into());
  }

  /// Prints the run and returns an error on any failure (or skip under `require_all`).
  pub fn finish(self, require_all: bool) -> Result<(), Error> {
    for line in &self.lines {
      println!("{}: {line}", self.command);
    }
    for line in &self.skipped {
      println!("{}: {line}", self.command);
    }
    for failure in &self.failures {
      println!("{failure}");
    }
    if !self.failures.is_empty() {
      return Err(format!("{}: {} failures", self.command, self.failures.len()).into());
    }
    if require_all && !self.skipped.is_empty() {
      return Err(
        format!(
          "{}: {} check(s) skipped under --require-all",
          self.command,
          self.skipped.len()
        )
        .into(),
      );
    }
    Ok(())
  }
}

#[cfg(test)]
mod tests {
  use super::{site, spelled};
  use std::path::Path;

  #[test]
  fn a_location_spelled_with_the_windows_separator_is_reported_with_slashes() {
    assert_eq!(
      spelled("dns-proto\\src\\header.rs", '\\'),
      "dns-proto/src/header.rs"
    );
  }

  #[test]
  fn a_location_spelled_with_both_separators_is_reported_with_slashes() {
    assert_eq!(
      spelled("dns-proto\\src/header.rs", '\\'),
      "dns-proto/src/header.rs"
    );
  }

  #[test]
  fn a_location_already_spelled_with_slashes_is_left_alone() {
    assert_eq!(
      spelled("dns-proto/src/header.rs", '/'),
      "dns-proto/src/header.rs"
    );
  }

  #[test]
  fn a_backslash_that_is_not_the_separator_is_a_character_and_survives() {
    assert_eq!(
      spelled("dns-proto/src/od\\d.rs", '/'),
      "dns-proto/src/od\\d.rs"
    );
  }

  #[test]
  fn the_same_components_name_the_same_site_on_every_platform() {
    let path = Path::new("dns-proto").join("src").join("header.rs");
    assert_eq!(site(&path), "dns-proto/src/header.rs");
  }
}
