//! DNS header opcode (RFC 1035 §4.1.1, RFC 1996, RFC 2136, RFC 8490).

use core::fmt;

/// 4-bit DNS message operation code (`OPCODE`, RFC 1035 §4.1.1).
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash, Ord, PartialOrd)]
#[non_exhaustive]
pub enum Opcode {
  /// Standard query (`0`, RFC 1035 §4.1.1).
  Query,
  /// Inverse query (`1`, RFC 1035 §4.1.1; obsoleted).
  InverseQuery,
  /// Server status request (`2`, RFC 1035 §4.1.1).
  Status,
  /// Zone change notification (`4`, RFC 1996).
  Notify,
  /// Dynamic DNS update (`5`, RFC 2136).
  Update,
  /// DNS Stateful Operations (`6`, RFC 8490).
  Dso,
  /// Unrecognized or unassigned 4-bit opcode value.
  Unknown(u8),
}

impl Opcode {
  /// Decodes a 4-bit opcode from its raw numeric value.
  ///
  /// Values outside `0..=15` are preserved losslessly in [`Self::Unknown`].
  #[inline]
  pub const fn from_u8(raw: u8) -> Self {
    match raw {
      0 => Self::Query,
      1 => Self::InverseQuery,
      2 => Self::Status,
      4 => Self::Notify,
      5 => Self::Update,
      6 => Self::Dso,
      other => Self::Unknown(other),
    }
  }

  /// Returns the wire-format numeric value of this opcode.
  #[inline]
  pub const fn to_u8(self) -> u8 {
    match self {
      Self::Query => 0,
      Self::InverseQuery => 1,
      Self::Status => 2,
      Self::Notify => 4,
      Self::Update => 5,
      Self::Dso => 6,
      Self::Unknown(v) => v,
    }
  }

  /// Returns the canonical uppercase mnemonic for known opcodes, or `"UNKNOWN"`.
  pub const fn as_str(&self) -> &'static str {
    match self {
      Self::Query => "QUERY",
      Self::InverseQuery => "IQUERY",
      Self::Status => "STATUS",
      Self::Notify => "NOTIFY",
      Self::Update => "UPDATE",
      Self::Dso => "DSO",
      Self::Unknown(_) => "UNKNOWN",
    }
  }
}

impl fmt::Display for Opcode {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Unknown(v) => write!(f, "OPCODE{v}"),
      _ => f.write_str(self.as_str()),
    }
  }
}

#[cfg(test)]
mod tests {
  use super::Opcode;
  use crate::debug_probe::Rendered;

  #[test]
  fn roundtrip_all_4bit_opcodes() {
    for raw in 0u8..16 {
      let op = Opcode::from_u8(raw);
      assert_eq!(op.to_u8(), raw);
    }
    assert_eq!(Opcode::from_u8(0), Opcode::Query);
    assert_eq!(Opcode::from_u8(1), Opcode::InverseQuery);
    assert_eq!(Opcode::from_u8(2), Opcode::Status);
    assert_eq!(Opcode::from_u8(3), Opcode::Unknown(3));
    assert_eq!(Opcode::from_u8(4), Opcode::Notify);
    assert_eq!(Opcode::from_u8(5), Opcode::Update);
    assert_eq!(Opcode::from_u8(6), Opcode::Dso);
    assert_eq!(Opcode::Query.as_str(), "QUERY");
    assert_eq!(Opcode::Dso.as_str(), "DSO");
    assert_eq!(Opcode::Unknown(9).as_str(), "UNKNOWN");
    assert_eq!(
      Rendered::new(format_args!("{}", Opcode::Notify)).as_str(),
      "NOTIFY"
    );
    assert_eq!(
      Rendered::new(format_args!("{}", Opcode::Unknown(9))).as_str(),
      "OPCODE9"
    );
  }
}
