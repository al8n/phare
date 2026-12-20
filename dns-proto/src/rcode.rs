//! DNS response codes covering 4-bit header, 12-bit EDNS0 extended, and
//! 16-bit TSIG error values (RFC 1035, RFC 2136, RFC 6891, RFC 7873, RFC 8490,
//! RFC 8945).

use core::fmt;

/// Unified DNS response code (`RCODE`).
///
/// Covers base 4-bit header codes (`0..=15`), 12-bit EDNS0 extended codes
/// (`16..=4095`), and 16-bit TSIG `Error` codes (`0..=65535`).
///
/// RFC 6891 §6.1.3: "Forms the upper 8 bits of extended 12-bit RCODE (together
/// with the 4 bits defined in \[RFC1035\]. Note that EXTENDED-RCODE value 0
/// indicates that an unextended RCODE is in use (values 0 through 15)."
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash, Ord, PartialOrd)]
#[non_exhaustive]
pub enum ResponseCode {
  /// No error condition (`0`, RFC 1035 §4.1.1).
  NoError,
  /// Format error — the name server was unable to interpret the query (`1`).
  FormErr,
  /// Server failure (`2`).
  ServFail,
  /// Non-existent domain (`3`).
  NxDomain,
  /// Not implemented (`4`).
  NotImp,
  /// Query refused (`5`).
  Refused,
  /// Name exists when it should not (`6`, RFC 2136 §2.2).
  YxDomain,
  /// RR set exists when it should not (`7`, RFC 2136 §2.2).
  YxRrset,
  /// RR set that should exist does not (`8`, RFC 2136 §2.2).
  NxRrset,
  /// Server not authoritative for zone or not authorized (`9`, RFC 2136 §2.2).
  NotAuth,
  /// Name not contained in zone (`10`, RFC 2136 §2.2).
  NotZone,
  /// DSO-TYPE not implemented (`11`, RFC 8490 §4.2).
  DsoTypeNi,
  /// Bad OPT version (`16`, RFC 6891 §9) — shares wire codepoint `16` with
  /// TSIG `BADSIG` (RFC 8945 §3; see [`Self::BAD_SIG`]).
  BadVers,
  /// Key not recognized (`17`, RFC 8945).
  BadKey,
  /// Signature out of time window (`18`, RFC 8945).
  BadTime,
  /// Bad TKEY mode (`19`, RFC 2930).
  BadMode,
  /// Duplicate key name (`20`, RFC 2930).
  BadName,
  /// Algorithm not supported (`21`, RFC 2930).
  BadAlg,
  /// Bad truncation (`22`, RFC 8945).
  BadTrunc,
  /// Bad or missing server cookie (`23`, RFC 7873 §8).
  BadCookie,
  /// Any unassigned or unrecognized 16-bit response code.
  Unknown(u16),
}

impl ResponseCode {
  /// Alias for wire codepoint `16` when interpreted in a TSIG record
  /// (`BADSIG`, RFC 8945 §3).
  pub const BAD_SIG: Self = Self::BadVers;

  /// Decodes a 16-bit response code (4-bit header, 12-bit EDNS0, or 16-bit TSIG).
  #[inline]
  pub const fn from_u16(raw: u16) -> Self {
    match raw {
      0 => Self::NoError,
      1 => Self::FormErr,
      2 => Self::ServFail,
      3 => Self::NxDomain,
      4 => Self::NotImp,
      5 => Self::Refused,
      6 => Self::YxDomain,
      7 => Self::YxRrset,
      8 => Self::NxRrset,
      9 => Self::NotAuth,
      10 => Self::NotZone,
      11 => Self::DsoTypeNi,
      16 => Self::BadVers,
      17 => Self::BadKey,
      18 => Self::BadTime,
      19 => Self::BadMode,
      20 => Self::BadName,
      21 => Self::BadAlg,
      22 => Self::BadTrunc,
      23 => Self::BadCookie,
      other => Self::Unknown(other),
    }
  }

  /// Decodes a 4-bit header response code from a `u8`.
  #[inline]
  pub const fn from_u8(raw: u8) -> Self {
    Self::from_u16(raw as u16)
  }

  /// Returns the numeric wire value of this response code.
  #[inline]
  pub const fn to_u16(self) -> u16 {
    match self {
      Self::NoError => 0,
      Self::FormErr => 1,
      Self::ServFail => 2,
      Self::NxDomain => 3,
      Self::NotImp => 4,
      Self::Refused => 5,
      Self::YxDomain => 6,
      Self::YxRrset => 7,
      Self::NxRrset => 8,
      Self::NotAuth => 9,
      Self::NotZone => 10,
      Self::DsoTypeNi => 11,
      Self::BadVers => 16,
      Self::BadKey => 17,
      Self::BadTime => 18,
      Self::BadMode => 19,
      Self::BadName => 20,
      Self::BadAlg => 21,
      Self::BadTrunc => 22,
      Self::BadCookie => 23,
      Self::Unknown(v) => v,
    }
  }

  /// Combines the 4-bit header RCODE and 8-bit EDNS0 `EXTENDED-RCODE` into
  /// the full 12-bit response code (RFC 6891 §6.1.3).
  #[inline]
  pub const fn from_parts(header_low4: u8, edns_upper8: u8) -> Self {
    Self::from_u16(((edns_upper8 as u16) << 4) | ((header_low4 & 0x0F) as u16))
  }

  /// Returns the low 4 bits written into the fixed DNS header `RCODE` field.
  #[inline]
  pub const fn header_low4(self) -> u8 {
    (self.to_u16() & 0x0F) as u8
  }

  /// Returns the upper 8 bits written into the EDNS0 `OPT` `EXTENDED-RCODE`
  /// field.
  #[inline]
  pub const fn edns_upper8(self) -> u8 {
    ((self.to_u16() >> 4) & 0xFF) as u8
  }

  /// Returns `true` when this code exceeds the 4-bit header range (`> 15`) and
  /// requires EDNS0 `OPT` (or TSIG) to carry its upper bits.
  #[inline]
  pub const fn is_extended(self) -> bool {
    self.to_u16() > 15
  }

  /// Returns the canonical uppercase DNS mnemonic for known response codes, or
  /// `"UNKNOWN"`.
  pub const fn as_str(&self) -> &'static str {
    match self {
      Self::NoError => "NOERROR",
      Self::FormErr => "FORMERR",
      Self::ServFail => "SERVFAIL",
      Self::NxDomain => "NXDOMAIN",
      Self::NotImp => "NOTIMP",
      Self::Refused => "REFUSED",
      Self::YxDomain => "YXDOMAIN",
      Self::YxRrset => "YXRRSET",
      Self::NxRrset => "NXRRSET",
      Self::NotAuth => "NOTAUTH",
      Self::NotZone => "NOTZONE",
      Self::DsoTypeNi => "DSOTYPENI",
      Self::BadVers => "BADVERS",
      Self::BadKey => "BADKEY",
      Self::BadTime => "BADTIME",
      Self::BadMode => "BADMODE",
      Self::BadName => "BADNAME",
      Self::BadAlg => "BADALG",
      Self::BadTrunc => "BADTRUNC",
      Self::BadCookie => "BADCOOKIE",
      Self::Unknown(_) => "UNKNOWN",
    }
  }
}

impl fmt::Display for ResponseCode {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Unknown(v) => write!(f, "RCODE{v}"),
      _ => f.write_str(self.as_str()),
    }
  }
}

#[cfg(test)]
mod tests {
  use super::ResponseCode;
  use crate::debug_probe::Rendered;

  #[test]
  fn extended_rcode_parts_roundtrip() {
    assert_eq!(ResponseCode::from_parts(7, 1), ResponseCode::BadCookie);
    assert_eq!(ResponseCode::BadCookie.to_u16(), 23);
    assert_eq!(ResponseCode::BadCookie.header_low4(), 7);
    assert_eq!(ResponseCode::BadCookie.edns_upper8(), 1);
    assert!(ResponseCode::BadCookie.is_extended());

    assert_eq!(ResponseCode::BAD_SIG, ResponseCode::BadVers);
    assert_eq!(ResponseCode::BAD_SIG.to_u16(), 16);
    assert_eq!(ResponseCode::BAD_SIG.header_low4(), 0);
    assert_eq!(ResponseCode::BAD_SIG.edns_upper8(), 1);

    assert!(!ResponseCode::NoError.is_extended());
    assert!(!ResponseCode::Unknown(15).is_extended());
    assert!(ResponseCode::Unknown(16).is_extended());

    // High bits of header_low4 are masked off cleanly.
    assert_eq!(ResponseCode::from_parts(0xF3, 0), ResponseCode::NxDomain);

    for raw in 0u16..32 {
      let rc = ResponseCode::from_u16(raw);
      assert_eq!(rc.to_u16(), raw);
      assert_eq!(
        ResponseCode::from_parts(rc.header_low4(), rc.edns_upper8()),
        rc
      );
    }

    assert_eq!(
      Rendered::new(format_args!("{}", ResponseCode::BadCookie)).as_str(),
      "BADCOOKIE"
    );
    assert_eq!(
      Rendered::new(format_args!("{}", ResponseCode::Unknown(4095))).as_str(),
      "RCODE4095"
    );
  }
}
