//! Heap-tier owned DNS domain name ([`Name`]), compiled under `std`, `alloc`,
//! or `no-atomic` with zero atomic instructions (`Box<[u8]>`).

use crate::{
  constants::MAX_NAME_BYTES,
  error::{
    CanonicalRdataError, NameError, NameTooLongDetail, ParseError, TrailingRdataDetail,
  },
  name::{NameCase, NameRef, presentation::parse_presentation_into_wire},
  swar,
};
use core::{
  cmp::Ordering,
  fmt,
  hash::{Hash, Hasher},
  str::FromStr,
};

/// Owned, validated, uncompressed wire-format DNS domain name (`1..=255` bytes,
/// always ending in the root `0x00` octet).
///
/// Preserves arbitrary 8-bit label octets and original ASCII capitalization
/// (supporting DNS 0x20 case randomization and RFC 6762 §16 display names),
/// while [`PartialEq`], [`Eq`], and [`Hash`] are ASCII case-insensitive per
/// RFC 4343 and [`Ord`] implements RFC 4034 §6.1 canonical DNS name order.
///
/// [`fmt::Debug`] is redacted and never prints raw label bytes.
#[derive(Clone)]
pub struct Name {
  wire: std::boxed::Box<[u8]>,
}

impl Name {
  /// Returns the root domain name `.` (`[0x00]`).
  #[must_use]
  pub fn root() -> Self {
    Self {
      wire: std::boxed::Box::from([0u8].as_slice()),
    }
  }

  /// Parses an RFC 1035 §5.1 presentation domain name while preserving ASCII
  /// case.
  ///
  /// Both `"example.com"` and `"example.com."` parse into identical canonical
  /// root-terminated wire octets; `""` and `"."` parse to [`Self::root`].
  pub fn parse(s: &str) -> Result<Self, NameError> {
    let mut stack = [0u8; MAX_NAME_BYTES];
    let len = parse_presentation_into_wire(s, &mut stack)?;
    let slice = stack.get(..len).unwrap_or(&[0u8]);
    Ok(Self {
      wire: std::boxed::Box::from(slice),
    })
  }

  /// Parses an RFC 1035 §5.1 presentation domain name and folds ASCII uppercase
  /// label octets (`0x41..=0x5A`) to lowercase via SWAR.
  pub fn parse_lowercase(s: &str) -> Result<Self, NameError> {
    let mut stack = [0u8; MAX_NAME_BYTES];
    let len = parse_presentation_into_wire(s, &mut stack)?;
    if let Some(slice) = stack.get_mut(..len) {
      // Uncompressed wire length octets are 0x00..=0x3F (disjoint from A..=Z),
      // so lowercasing the whole wire slice folds only label octets.
      swar::make_ascii_lowercase(slice);
      Ok(Self {
        wire: std::boxed::Box::from(&*slice),
      })
    } else {
      Ok(Self::root())
    }
  }

  /// Materializes an owned [`Name`] from a possibly compressed [`NameRef`],
  /// applying `case`.
  pub fn from_ref(name: NameRef<'_>, case: NameCase) -> Result<Self, ParseError> {
    let mut stack = [0u8; MAX_NAME_BYTES];
    let len = match name.write_wire_into(&mut stack, case) {
      Ok(n) => n,
      Err(CanonicalRdataError::Parse(err)) => return Err(err),
      Err(CanonicalRdataError::BufferTooSmall(d)) => {
        return Err(ParseError::NameTooLong(NameTooLongDetail::new(d.needed())));
      }
    };
    let slice = stack.get(..len).unwrap_or(&[0u8]);
    Ok(Self {
      wire: std::boxed::Box::from(slice),
    })
  }

  /// Validates and copies a standalone, uncompressed wire-format DNS name
  /// (`1..=255` octets ending in `0x00`, with no trailing octets).
  pub fn from_wire(wire: &[u8]) -> Result<Self, ParseError> {
    let (_, consumed) = NameRef::try_parse_uncompressed(wire, 0)?;
    if consumed != wire.len() {
      return Err(ParseError::TrailingRdata(TrailingRdataDetail::new(
        consumed,
        wire.len(),
      )));
    }
    Ok(Self {
      wire: std::boxed::Box::from(wire),
    })
  }

  /// Returns a new [`Name`] with all ASCII uppercase label octets folded to
  /// lowercase.
  #[must_use]
  pub fn to_lowercase(&self) -> Self {
    let mut stack = [0u8; MAX_NAME_BYTES];
    let len = self.wire.len().min(MAX_NAME_BYTES);
    if let (Some(src), Some(dst)) = (self.wire.get(..len), stack.get_mut(..len))
      && dst.len() == src.len()
    {
      dst.copy_from_slice(src);
      swar::make_ascii_lowercase(dst);
      Self {
        wire: std::boxed::Box::from(&*dst),
      }
    } else {
      Self::root()
    }
  }

  /// Returns the validated, uncompressed wire octets (`1..=255` bytes,
  /// terminated by `0x00`).
  #[inline]
  pub fn as_wire(&self) -> &[u8] {
    &self.wire
  }

  /// Borrows this owned name as a zero-copy [`NameRef`] at offset `0`.
  #[inline]
  pub fn as_name_ref(&self) -> NameRef<'_> {
    NameRef::from_validated_wire(&self.wire)
  }

  /// Returns `true` when this name is the root domain `.`.
  #[inline]
  pub fn is_root(&self) -> bool {
    self.wire.len() == 1 && self.wire.first() == Some(&0)
  }

  /// Returns `true` when `self` is a subdomain of `parent` (inclusive).
  #[inline]
  pub fn is_subdomain_of(&self, parent: &Self) -> bool {
    self
      .as_name_ref()
      .is_subdomain_of(&parent.as_name_ref())
      .unwrap_or(false)
  }

  /// Returns `true` when `self` is a strict subdomain of `parent`.
  #[inline]
  pub fn is_strict_subdomain_of(&self, parent: &Self) -> bool {
    self
      .as_name_ref()
      .is_strict_subdomain_of(&parent.as_name_ref())
      .unwrap_or(false)
  }

  /// Returns `true` when `self` is the immediate parent of `child`.
  #[inline]
  pub fn is_immediate_parent_of(&self, child: &Self) -> bool {
    self
      .as_name_ref()
      .is_immediate_parent_of(&child.as_name_ref())
      .unwrap_or(false)
  }

  cfg_cower_heap! {
    /// Formats this owned domain name in canonical RFC 1035 §5.1 presentation
    /// form into a [`cower::Cow<'_, str, P>`](cower::Cow).
    ///
    /// Borrows `"."` directly with zero allocation for the root domain name;
    /// otherwise formats directly into `P`'s owned string storage via
    /// [`fmt::Write`].
    pub fn try_presentation_to_cower<P>(&self) -> Result<cower::Cow<'_, str, P>, fmt::Error>
    where
      P: ?Sized,
      str: cower::ToOwned<P>,
      <str as cower::ToOwned<P>>::Owned: Default + fmt::Write,
    {
      if self.is_root() {
        return Ok(cower::Cow::borrowed("."));
      }
      let mut owned = <str as cower::ToOwned<P>>::Owned::default();
      match self.as_name_ref().write_presentation(&mut owned) {
        Ok(()) => Ok(cower::Cow::owned(owned)),
        Err(crate::name::PresentationError::Fmt(err)) => Err(err),
        Err(crate::name::PresentationError::Parse(_)) => Err(fmt::Error),
      }
    }
  }
}

impl Default for Name {
  #[inline]
  fn default() -> Self {
    Self::root()
  }
}

impl FromStr for Name {
  type Err = NameError;

  #[inline]
  fn from_str(s: &str) -> Result<Self, Self::Err> {
    Self::parse(s)
  }
}

impl PartialEq for Name {
  #[inline]
  fn eq(&self, other: &Self) -> bool {
    // Uncompressed length octets are 0x00..=0x3F (never ASCII letters), so
    // whole-buffer ASCII case-insensitive equality matches RFC 4343 label equality.
    swar::eq_ignore_ascii_case(&self.wire, &other.wire)
  }
}

impl Eq for Name {}

impl Hash for Name {
  fn hash<H: Hasher>(&self, state: &mut H) {
    let mut lower = [0u8; MAX_NAME_BYTES];
    let len = self.wire.len().min(MAX_NAME_BYTES);
    if let (Some(src), Some(dst)) = (self.wire.get(..len), lower.get_mut(..len))
      && dst.len() == src.len()
    {
      dst.copy_from_slice(src);
      swar::make_ascii_lowercase(dst);
      state.write(dst);
    }
  }
}

impl PartialOrd for Name {
  #[inline]
  fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
    Some(self.cmp(other))
  }
}

impl Ord for Name {
  #[inline]
  fn cmp(&self, other: &Self) -> Ordering {
    self
      .as_name_ref()
      .cmp_canonical(&other.as_name_ref())
      .unwrap_or(Ordering::Equal)
  }
}

impl fmt::Display for Name {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    self
      .as_name_ref()
      .write_presentation(f)
      .map_err(|_| fmt::Error)
  }
}

impl fmt::Debug for Name {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Name")
      .field("wire_len", &self.wire.len())
      .field("is_root", &self.is_root())
      .finish()
  }
}

#[cfg(test)]
mod tests {
  use super::Name;
  use crate::{
    debug_probe::{self, Rendered},
    error::{NameError, ParseError},
    name::{NameCase, NameRef},
  };
  use core::{
    cmp::Ordering,
    hash::{Hash, Hasher},
  };

  struct FnvHasher(u64);
  impl Hasher for FnvHasher {
    fn finish(&self) -> u64 {
      self.0
    }
    fn write(&mut self, bytes: &[u8]) {
      for &b in bytes {
        self.0 ^= u64::from(b);
        self.0 = self.0.wrapping_mul(0x0000_0100_0000_01B3);
      }
    }
  }

  fn hash_of(n: &Name) -> u64 {
    let mut h = FnvHasher(0xCBF2_9CE4_8422_2325);
    n.hash(&mut h);
    h.finish()
  }

  #[test]
  fn trailing_dot_canonicalization_and_case_insensitive_eq_hash() {
    let a = Name::parse("Example.COM").unwrap();
    let b = Name::parse("example.com.").unwrap();
    let c = Name::parse_lowercase("EXAMPLE.COM.").unwrap();

    // Case is preserved in wire bytes for `parse`, folded for `parse_lowercase` / `to_lowercase`.
    assert_eq!(a.as_wire(), b"\x07Example\x03COM\x00");
    assert_eq!(b.as_wire(), b"\x07example\x03com\x00");
    assert_eq!(c.as_wire(), b"\x07example\x03com\x00");
    assert_eq!(a.to_lowercase().as_wire(), b"\x07example\x03com\x00");

    // Eq, Hash, and Ord agree unconditionally across case & trailing dot.
    assert_eq!(a, b);
    assert_eq!(a, c);
    assert_eq!(hash_of(&a), hash_of(&b));
    assert_eq!(hash_of(&a), hash_of(&c));
    assert_eq!(a.cmp(&b), Ordering::Equal);

    // Display always emits canonical trailing dot.
    assert_eq!(Rendered::new(format_args!("{a}")).as_str(), "Example.COM.");
    assert_eq!(Rendered::new(format_args!("{}", Name::root())).as_str(), ".");
    assert_eq!(Name::parse("").unwrap(), Name::root());
    assert_eq!(Name::parse(".").unwrap(), Name::root());
  }

  #[test]
  fn owned_name_rfc4034_ord_and_from_wire_validation() {
    let ordered = [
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
    ]
    .map(|s| Name::parse(s).unwrap());

    for pair in ordered.windows(2) {
      assert!(pair[0] < pair[1], "{} < {}", pair[0], pair[1]);
    }

    // from_wire rejects trailing bytes and compression pointers.
    assert_eq!(
      Name::from_wire(b"\x07example\x03com\x00").unwrap(),
      Name::parse("example.com.").unwrap()
    );
    assert!(matches!(
      Name::from_wire(b"\x01a\x00\x00"),
      Err(ParseError::TrailingRdata(_))
    ));
    assert!(matches!(
      Name::from_wire(b"\xC0\x00"),
      Err(ParseError::UnexpectedCompression(0))
    ));

    // Escape errors and empty labels rejected.
    assert_eq!(Name::parse(".example"), Err(NameError::EmptyLabel));
    assert_eq!(Name::parse("a..b"), Err(NameError::EmptyLabel));
    assert_eq!(Name::parse("a.b.."), Err(NameError::EmptyLabel));
    assert_eq!(Name::parse("a\\"), Err(NameError::InvalidEscape(1)));
    assert_eq!(Name::parse("\\256.com"), Err(NameError::InvalidEscape(0)));
    assert_eq!(Name::parse("\\12.com"), Err(NameError::InvalidEscape(0)));

    // from_ref expands compressed wire name.
    let msg = b"\x03com\x00\x07Example\xC0\x00";
    let (nr, _) = NameRef::try_parse(msg, 5).unwrap();
    let owned = Name::from_ref(nr, NameCase::Lowercase).unwrap();
    assert_eq!(owned.as_wire(), b"\x07example\x03com\x00");
  }

  #[test]
  fn debug_withholds_owned_name_bytes() {
    let n = Name::parse("secret-host.internal.example.").unwrap();
    debug_probe::assert_withholds_all(&n, n.as_wire(), &["secret-host", "internal", "example"]);
  }

  #[cfg(feature = "cower")]
  #[test]
  fn cower_owned_name_try_presentation() {
    let root = Name::root();
    let root_cow = root
      .try_presentation_to_cower::<cower::DefaultPolicy>()
      .unwrap();
    assert!(root_cow.is_borrowed());
    assert_eq!(root_cow.as_ref(), ".");

    let ex = Name::parse("Example.COM.").unwrap();
    let ex_cow = ex
      .try_presentation_to_cower::<cower::DefaultPolicy>()
      .unwrap();
    assert!(ex_cow.is_owned());
    assert_eq!(ex_cow.as_ref(), "Example.COM.");
  }
}
