//! Pure wire views and bare `no_alloc` encoders for DNSSEC and TSIG records
//! (`DS`, `RRSIG`, `DNSKEY`, `NSEC3`, `NSEC3PARAM`, `TSIG`) with zero
//! cryptography.

use crate::{
  builder::MessageBuilder,
  error::{BufferTooShortDetail, EncodeError, ParseError, TrailingRdataDetail},
  name::NameRef,
  rcode::ResponseCode,
  record::{
    NameInput,
    core::{checked_rdata_bounds, parse_character_string},
    nsec::{TypeBitmap, encode_type_bitmap},
  },
  rtype::ResourceType,
};
use core::fmt;

/// `DS` resource record view (Delegation Signer, RFC 4034 §5.1).
///
/// [`fmt::Debug`] is redacted and never prints raw digest octets.
#[derive(Copy, Clone, Eq, PartialEq, Hash)]
pub struct Ds<'a> {
  key_tag: u16,
  algorithm: u8,
  digest_type: u8,
  digest: &'a [u8],
}

impl fmt::Debug for Ds<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Ds")
      .field("key_tag", &self.key_tag)
      .field("algorithm", &self.algorithm)
      .field("digest_type", &self.digest_type)
      .field("digest_len", &self.digest.len())
      .finish()
  }
}

impl<'a> Ds<'a> {
  /// Constructs a [`Ds`] value (also usable as builder input).
  #[inline]
  pub const fn new(key_tag: u16, algorithm: u8, digest_type: u8, digest: &'a [u8]) -> Self {
    Self {
      key_tag,
      algorithm,
      digest_type,
      digest,
    }
  }

  /// Parses a `DS` RDATA slice (`len >= 4`).
  pub fn try_parse(rdata: &'a [u8]) -> Result<Self, ParseError> {
    let Some((&[k0, k1, algorithm, digest_type], digest)) = rdata.split_first_chunk::<4>() else {
      return Err(ParseError::MalformedRdata(ResourceType::Ds));
    };
    Ok(Self {
      key_tag: u16::from_be_bytes([k0, k1]),
      algorithm,
      digest_type,
      digest,
    })
  }

  /// Key tag of the referenced `DNSKEY` RR.
  #[inline]
  pub const fn key_tag(&self) -> u16 {
    self.key_tag
  }

  /// DNSSEC signing algorithm number.
  #[inline]
  pub const fn algorithm(&self) -> u8 {
    self.algorithm
  }

  /// Digest algorithm identifier (`1` = SHA-1, `2` = SHA-256, `4` = SHA-384).
  #[inline]
  pub const fn digest_type(&self) -> u8 {
    self.digest_type
  }

  /// Raw digest octets.
  #[inline]
  pub const fn digest(&self) -> &'a [u8] {
    self.digest
  }
}

/// Zero-allocation builder input for a `DS` resource record.
pub type DsWrite<'a> = Ds<'a>;

/// `RRSIG` resource record view (DNSSEC signature, RFC 4034 §3.1).
///
/// Pure wire view only; performs no cryptographic verification.
/// [`fmt::Debug`] is redacted and never prints `signer_name` or `signature`
/// octets.
#[derive(Copy, Clone)]
pub struct Rrsig<'a> {
  type_covered: ResourceType,
  algorithm: u8,
  labels: u8,
  original_ttl: u32,
  sig_expiration: u32,
  sig_inception: u32,
  key_tag: u16,
  signer_name: NameRef<'a>,
  signature: &'a [u8],
}

impl fmt::Debug for Rrsig<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Rrsig")
      .field("type_covered", &self.type_covered)
      .field("algorithm", &self.algorithm)
      .field("labels", &self.labels)
      .field("original_ttl", &self.original_ttl)
      .field("sig_expiration", &self.sig_expiration)
      .field("sig_inception", &self.sig_inception)
      .field("key_tag", &self.key_tag)
      .field("signer_name", &self.signer_name)
      .field("signature_len", &self.signature.len())
      .finish()
  }
}

impl<'a> Rrsig<'a> {
  /// Parses an `RRSIG` record's `RDATA` at `rdata_start..rdata_start+rdata_len`
  /// inside `message`, rejecting compressed `Signer's Name` per RFC 4034 §3.1.7.
  pub fn try_parse(
    message: &'a [u8],
    rdata_start: usize,
    rdata_len: usize,
  ) -> Result<Self, ParseError> {
    let rdata_end = checked_rdata_bounds(message, rdata_start, rdata_len)?;
    let rdata_prefix = message.get(..rdata_end).unwrap_or(message);
    let rdata = message.get(rdata_start..rdata_end).unwrap_or(&[]);
    let Some(
      &[
        tc0,
        tc1,
        algorithm,
        labels,
        ttl0,
        ttl1,
        ttl2,
        ttl3,
        exp0,
        exp1,
        exp2,
        exp3,
        inc0,
        inc1,
        inc2,
        inc3,
        kt0,
        kt1,
      ],
    ) = rdata.first_chunk::<18>()
    else {
      return Err(ParseError::MalformedRdata(ResourceType::Rrsig));
    };

    let name_start = rdata_start.saturating_add(18);
    let (signer_name, name_len) = NameRef::try_parse_uncompressed(rdata_prefix, name_start)?;
    let rem_after_hdr = rdata_len.saturating_sub(18);
    if name_len > rem_after_hdr {
      return Err(ParseError::BufferTooShort(BufferTooShortDetail::new(
        name_len,
        name_start,
        rem_after_hdr,
      )));
    }
    let sig_start = name_start.saturating_add(name_len);
    let signature = message.get(sig_start..rdata_end).unwrap_or(&[]);

    Ok(Self {
      type_covered: ResourceType::from_u16(u16::from_be_bytes([tc0, tc1])),
      algorithm,
      labels,
      original_ttl: u32::from_be_bytes([ttl0, ttl1, ttl2, ttl3]),
      sig_expiration: u32::from_be_bytes([exp0, exp1, exp2, exp3]),
      sig_inception: u32::from_be_bytes([inc0, inc1, inc2, inc3]),
      key_tag: u16::from_be_bytes([kt0, kt1]),
      signer_name,
      signature,
    })
  }

  /// RRset type covered by this signature.
  #[inline]
  pub const fn type_covered(&self) -> ResourceType {
    self.type_covered
  }

  /// DNSSEC signing algorithm number.
  #[inline]
  pub const fn algorithm(&self) -> u8 {
    self.algorithm
  }

  /// Number of labels in the original `RRSIG` owner name.
  #[inline]
  pub const fn labels(&self) -> u8 {
    self.labels
  }

  /// Original TTL of the covered RRset in seconds.
  #[inline]
  pub const fn original_ttl(&self) -> u32 {
    self.original_ttl
  }

  /// Signature expiration timestamp (RFC 1982 serial seconds since Unix epoch).
  #[inline]
  pub const fn sig_expiration(&self) -> u32 {
    self.sig_expiration
  }

  /// Signature inception timestamp (RFC 1982 serial seconds since Unix epoch).
  #[inline]
  pub const fn sig_inception(&self) -> u32 {
    self.sig_inception
  }

  /// Key tag of the signing `DNSKEY`.
  #[inline]
  pub const fn key_tag(&self) -> u16 {
    self.key_tag
  }

  /// Uncompressed signer domain name (`Signer's Name`).
  #[inline]
  pub const fn signer_name(&self) -> NameRef<'a> {
    self.signer_name
  }

  /// Raw signature octets.
  #[inline]
  pub const fn signature(&self) -> &'a [u8] {
    self.signature
  }
}

/// Zero-allocation builder input for an `RRSIG` resource record.
#[derive(Copy, Clone)]
pub struct RrsigWrite<'a> {
  type_covered: ResourceType,
  algorithm: u8,
  labels: u8,
  original_ttl: u32,
  sig_expiration: u32,
  sig_inception: u32,
  key_tag: u16,
  signer_name: NameInput<'a>,
  signature: &'a [u8],
}

impl fmt::Debug for RrsigWrite<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("RrsigWrite")
      .field("type_covered", &self.type_covered)
      .field("algorithm", &self.algorithm)
      .field("key_tag", &self.key_tag)
      .field("signer_name", &self.signer_name)
      .field("signature_len", &self.signature.len())
      .finish()
  }
}

impl<'a> RrsigWrite<'a> {
  /// Constructs an [`RrsigWrite`] descriptor.
  #[inline]
  // Mirrors all 9 RFC 4034 §3.1 RRSIG wire fields verbatim.
  #[allow(clippy::too_many_arguments)]
  pub const fn new(
    type_covered: ResourceType,
    algorithm: u8,
    labels: u8,
    original_ttl: u32,
    sig_expiration: u32,
    sig_inception: u32,
    key_tag: u16,
    signer_name: NameInput<'a>,
    signature: &'a [u8],
  ) -> Self {
    Self {
      type_covered,
      algorithm,
      labels,
      original_ttl,
      sig_expiration,
      sig_inception,
      key_tag,
      signer_name,
      signature,
    }
  }
}

/// Encodes an [`RrsigWrite`] into `builder` with uncompressed `signer_name`
/// per RFC 4034 §3.1.7.
pub(crate) fn encode_rrsig_write<const COMP_N: usize>(
  builder: &mut MessageBuilder<'_, COMP_N>,
  rrsig: &RrsigWrite<'_>,
) -> Result<(), EncodeError> {
  let [tc0, tc1] = rrsig.type_covered.to_u16().to_be_bytes();
  let [t0, t1, t2, t3] = rrsig.original_ttl.to_be_bytes();
  let [e0, e1, e2, e3] = rrsig.sig_expiration.to_be_bytes();
  let [i0, i1, i2, i3] = rrsig.sig_inception.to_be_bytes();
  let [k0, k1] = rrsig.key_tag.to_be_bytes();
  builder.write_slice(&[
    tc0,
    tc1,
    rrsig.algorithm,
    rrsig.labels,
    t0,
    t1,
    t2,
    t3,
    e0,
    e1,
    e2,
    e3,
    i0,
    i1,
    i2,
    i3,
    k0,
    k1,
  ])?;
  builder.write_name(&rrsig.signer_name, false)?;
  builder.write_slice(rrsig.signature)
}

/// `DNSKEY` resource record view (DNSSEC Public Key, RFC 4034 §2.1).
///
/// Pure wire view plus non-cryptographic RFC 4034 Appendix B key-tag
/// calculation. [`fmt::Debug`] is redacted and never prints `public_key` bytes.
#[derive(Copy, Clone, Eq, PartialEq, Hash)]
pub struct Dnskey<'a> {
  flags: u16,
  protocol: u8,
  algorithm: u8,
  public_key: &'a [u8],
}

impl fmt::Debug for Dnskey<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Dnskey")
      .field("flags", &self.flags)
      .field("protocol", &self.protocol)
      .field("algorithm", &self.algorithm)
      .field("public_key_len", &self.public_key.len())
      .finish()
  }
}

impl<'a> Dnskey<'a> {
  /// Constructs a [`Dnskey`] value (also usable as builder input).
  #[inline]
  pub const fn new(flags: u16, protocol: u8, algorithm: u8, public_key: &'a [u8]) -> Self {
    Self {
      flags,
      protocol,
      algorithm,
      public_key,
    }
  }

  /// Parses a `DNSKEY` RDATA slice (`len >= 4`).
  pub fn try_parse(rdata: &'a [u8]) -> Result<Self, ParseError> {
    let Some((&[f0, f1, protocol, algorithm], public_key)) = rdata.split_first_chunk::<4>() else {
      return Err(ParseError::MalformedRdata(ResourceType::Dnskey));
    };
    Ok(Self {
      flags: u16::from_be_bytes([f0, f1]),
      protocol,
      algorithm,
      public_key,
    })
  }

  /// 16-bit `DNSKEY` flags field.
  #[inline]
  pub const fn flags(&self) -> u16 {
    self.flags
  }

  /// Protocol octet (RFC 4034 §2.1.2 specifies `3`).
  #[inline]
  pub const fn protocol(&self) -> u8 {
    self.protocol
  }

  /// Public key algorithm number.
  #[inline]
  pub const fn algorithm(&self) -> u8 {
    self.algorithm
  }

  /// Raw public key material octets.
  #[inline]
  pub const fn public_key(&self) -> &'a [u8] {
    self.public_key
  }

  /// Returns `true` when the Zone Key flag (bit 7, `0x0100`) is set.
  #[inline]
  pub const fn is_zone_key(&self) -> bool {
    (self.flags & 0x0100) != 0
  }

  /// Returns `true` when the Secure Entry Point (SEP) flag (bit 15, `0x0001`)
  /// is set.
  #[inline]
  pub const fn is_sep(&self) -> bool {
    (self.flags & 0x0001) != 0
  }

  /// Returns `true` when the Revoke flag (bit 8, `0x0080`, RFC 5011) is set.
  #[inline]
  pub const fn is_revoke(&self) -> bool {
    (self.flags & 0x0080) != 0
  }

  /// Computes the pure non-cryptographic 16-bit RFC 4034 Appendix B key tag
  /// (including the Algorithm 1 RSA/MD5 Appendix B.1 / Errata 193 rule).
  ///
  /// Returns `None` only for Algorithm 1 when `public_key` has fewer than 3
  /// octets.
  pub fn key_tag(&self) -> Option<u16> {
    if self.algorithm == 1 {
      let len = self.public_key.len();
      if len < 3 {
        return None;
      }
      let hi = self.public_key.get(len.wrapping_sub(3)).copied()?;
      let lo = self.public_key.get(len.wrapping_sub(2)).copied()?;
      return Some(u16::from_be_bytes([hi, lo]));
    }

    let [f0, f1] = self.flags.to_be_bytes();
    let header = [f0, f1, self.protocol, self.algorithm];
    let mut ac = 0u32;
    let mut idx = 0usize;
    for &b in header.iter().chain(self.public_key.iter()) {
      if (idx & 1) == 0 {
        ac = ac.wrapping_add(u32::from(b) << 8);
      } else {
        ac = ac.wrapping_add(u32::from(b));
      }
      idx = idx.wrapping_add(1);
    }
    ac = ac.wrapping_add((ac >> 16) & 0xFFFF);
    u16::try_from(ac & 0xFFFF).ok()
  }
}

/// Zero-allocation builder input for a `DNSKEY` resource record.
pub type DnskeyWrite<'a> = Dnskey<'a>;

/// `NSEC3` resource record view (Hashed Next Secure, RFC 5155 §3.2).
///
/// [`fmt::Debug`] is redacted and never prints `salt` or `next_hashed_owner`
/// octets.
#[derive(Copy, Clone, Eq, PartialEq, Hash)]
pub struct Nsec3<'a> {
  hash_algorithm: u8,
  flags: u8,
  iterations: u16,
  salt: &'a [u8],
  next_hashed_owner: &'a [u8],
  type_bitmap: TypeBitmap<'a>,
}

impl fmt::Debug for Nsec3<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Nsec3")
      .field("hash_algorithm", &self.hash_algorithm)
      .field("flags", &self.flags)
      .field("iterations", &self.iterations)
      .field("salt_len", &self.salt.len())
      .field("next_hashed_owner_len", &self.next_hashed_owner.len())
      .field("type_bitmap", &self.type_bitmap)
      .finish()
  }
}

impl<'a> Nsec3<'a> {
  /// Parses and validates an `NSEC3` RDATA slice per RFC 5155 §3.2 (permitting
  /// an empty type bitmap for empty non-terminals per §7.1).
  pub fn try_parse(rdata: &'a [u8]) -> Result<Self, ParseError> {
    let Some((&[hash_algorithm, flags, i0, i1], rest)) = rdata.split_first_chunk::<4>() else {
      return Err(ParseError::MalformedRdata(ResourceType::Nsec3));
    };
    let (salt, rest) = parse_character_string(rest, 4)?;
    let hash_offset = 5usize.saturating_add(salt.len());
    let (next_hashed_owner, bm_raw) = parse_character_string(rest, hash_offset)?;
    if next_hashed_owner.is_empty() {
      return Err(ParseError::MalformedRdata(ResourceType::Nsec3));
    }
    let type_bitmap = TypeBitmap::try_parse(bm_raw)?;
    Ok(Self {
      hash_algorithm,
      flags,
      iterations: u16::from_be_bytes([i0, i1]),
      salt,
      next_hashed_owner,
      type_bitmap,
    })
  }

  /// Hash algorithm identifier (`1` = SHA-1).
  #[inline]
  pub const fn hash_algorithm(&self) -> u8 {
    self.hash_algorithm
  }

  /// Raw `NSEC3` flags octet.
  #[inline]
  pub const fn flags(&self) -> u8 {
    self.flags
  }

  /// Returns `true` when the Opt-Out flag (bit 0) is set.
  #[inline]
  pub const fn is_opt_out(&self) -> bool {
    (self.flags & 0x01) != 0
  }

  /// Number of additional hash iterations.
  #[inline]
  pub const fn iterations(&self) -> u16 {
    self.iterations
  }

  /// Raw salt octets (`0..=255` bytes).
  #[inline]
  pub const fn salt(&self) -> &'a [u8] {
    self.salt
  }

  /// Raw next hashed owner name octets (`1..=255` bytes).
  #[inline]
  pub const fn next_hashed_owner(&self) -> &'a [u8] {
    self.next_hashed_owner
  }

  /// Validated multi-window type bit map.
  #[inline]
  pub const fn type_bitmap(&self) -> TypeBitmap<'a> {
    self.type_bitmap
  }
}

/// Zero-allocation builder input for an `NSEC3` resource record.
#[derive(Copy, Clone)]
pub struct Nsec3Write<'a> {
  hash_algorithm: u8,
  flags: u8,
  iterations: u16,
  salt: &'a [u8],
  next_hashed_owner: &'a [u8],
  types: &'a [ResourceType],
}

impl fmt::Debug for Nsec3Write<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Nsec3Write")
      .field("hash_algorithm", &self.hash_algorithm)
      .field("flags", &self.flags)
      .field("iterations", &self.iterations)
      .field("salt_len", &self.salt.len())
      .field("next_hashed_owner_len", &self.next_hashed_owner.len())
      .field("types_count", &self.types.len())
      .finish()
  }
}

impl<'a> Nsec3Write<'a> {
  /// Constructs an [`Nsec3Write`] descriptor.
  #[inline]
  pub const fn new(
    hash_algorithm: u8,
    flags: u8,
    iterations: u16,
    salt: &'a [u8],
    next_hashed_owner: &'a [u8],
    types: &'a [ResourceType],
  ) -> Self {
    Self {
      hash_algorithm,
      flags,
      iterations,
      salt,
      next_hashed_owner,
      types,
    }
  }
}

/// Validates and encodes an [`Nsec3Write`] into `builder`.
pub(crate) fn encode_nsec3_write<const COMP_N: usize>(
  builder: &mut MessageBuilder<'_, COMP_N>,
  nsec3: &Nsec3Write<'_>,
) -> Result<(), EncodeError> {
  let Ok(salt_len) = u8::try_from(nsec3.salt.len()) else {
    return Err(EncodeError::InvalidRdata(ResourceType::Nsec3));
  };
  let Ok(hash_len) = u8::try_from(nsec3.next_hashed_owner.len()) else {
    return Err(EncodeError::InvalidRdata(ResourceType::Nsec3));
  };
  if hash_len == 0 {
    return Err(EncodeError::InvalidRdata(ResourceType::Nsec3));
  }
  let [i0, i1] = nsec3.iterations.to_be_bytes();
  builder.write_slice(&[nsec3.hash_algorithm, nsec3.flags, i0, i1, salt_len])?;
  builder.write_slice(nsec3.salt)?;
  builder.write_u8(hash_len)?;
  builder.write_slice(nsec3.next_hashed_owner)?;
  encode_type_bitmap(nsec3.types, |chunk| builder.write_slice(chunk))
}

/// `NSEC3PARAM` resource record view (RFC 5155 §4.2).
///
/// [`fmt::Debug`] is redacted and never prints `salt` octets.
#[derive(Copy, Clone, Eq, PartialEq, Hash)]
pub struct Nsec3Param<'a> {
  hash_algorithm: u8,
  flags: u8,
  iterations: u16,
  salt: &'a [u8],
}

impl fmt::Debug for Nsec3Param<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Nsec3Param")
      .field("hash_algorithm", &self.hash_algorithm)
      .field("flags", &self.flags)
      .field("iterations", &self.iterations)
      .field("salt_len", &self.salt.len())
      .finish()
  }
}

impl<'a> Nsec3Param<'a> {
  /// Constructs an [`Nsec3Param`] value (also usable as builder input).
  #[inline]
  pub const fn new(hash_algorithm: u8, flags: u8, iterations: u16, salt: &'a [u8]) -> Self {
    Self {
      hash_algorithm,
      flags,
      iterations,
      salt,
    }
  }

  /// Parses an exact-length `NSEC3PARAM` RDATA slice.
  pub fn try_parse(rdata: &'a [u8]) -> Result<Self, ParseError> {
    let Some((&[hash_algorithm, flags, i0, i1], rest)) = rdata.split_first_chunk::<4>() else {
      return Err(ParseError::MalformedRdata(ResourceType::Nsec3Param));
    };
    let (salt, trailing) = parse_character_string(rest, 4)?;
    if !trailing.is_empty() {
      return Err(ParseError::TrailingRdata(TrailingRdataDetail::new(
        rdata.len().saturating_sub(trailing.len()),
        rdata.len(),
      )));
    }
    Ok(Self {
      hash_algorithm,
      flags,
      iterations: u16::from_be_bytes([i0, i1]),
      salt,
    })
  }

  /// Hash algorithm identifier.
  #[inline]
  pub const fn hash_algorithm(&self) -> u8 {
    self.hash_algorithm
  }

  /// Flags octet (RFC 5155 §4.1.2 specifies `0`).
  #[inline]
  pub const fn flags(&self) -> u8 {
    self.flags
  }

  /// Additional hash iterations.
  #[inline]
  pub const fn iterations(&self) -> u16 {
    self.iterations
  }

  /// Raw salt octets (`0..=255` bytes).
  #[inline]
  pub const fn salt(&self) -> &'a [u8] {
    self.salt
  }
}

/// Zero-allocation builder input for an `NSEC3PARAM` resource record.
pub type Nsec3ParamWrite<'a> = Nsec3Param<'a>;

/// `TSIG` resource record view (Secret Key Transaction Authentication,
/// RFC 8945 §4.2).
///
/// Pure wire view only; performs no HMAC computation. [`fmt::Debug`] is
/// redacted and never prints `algorithm_name`, `mac`, or `other_data` bytes.
#[derive(Copy, Clone)]
pub struct Tsig<'a> {
  algorithm_name: NameRef<'a>,
  time_signed: u64,
  fudge: u16,
  mac: &'a [u8],
  original_id: u16,
  error: ResponseCode,
  other_data: &'a [u8],
}

impl fmt::Debug for Tsig<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Tsig")
      .field("algorithm_name", &self.algorithm_name)
      .field("time_signed", &self.time_signed)
      .field("fudge", &self.fudge)
      .field("mac_len", &self.mac.len())
      .field("original_id", &self.original_id)
      .field("error", &self.error)
      .field("other_data_len", &self.other_data.len())
      .finish()
  }
}

impl<'a> Tsig<'a> {
  /// Parses a `TSIG` record's `RDATA` at `rdata_start..rdata_start+rdata_len`
  /// inside `message`, rejecting compressed `Algorithm Name` per RFC 8945 §4.2.
  pub fn try_parse(
    message: &'a [u8],
    rdata_start: usize,
    rdata_len: usize,
  ) -> Result<Self, ParseError> {
    let rdata_end = checked_rdata_bounds(message, rdata_start, rdata_len)?;
    let rdata_prefix = message.get(..rdata_end).unwrap_or(message);
    let (algorithm_name, name_len) = NameRef::try_parse_uncompressed(rdata_prefix, rdata_start)?;
    if name_len > rdata_len {
      return Err(ParseError::BufferTooShort(BufferTooShortDetail::new(
        name_len,
        rdata_start,
        rdata_len,
      )));
    }
    let after_name = rdata_start.saturating_add(name_len);
    let rest = message.get(after_name..rdata_end).unwrap_or(&[]);

    // 6-byte time_signed + 2-byte fudge + 2-byte mac_size = 10 bytes.
    let Some((&[t0, t1, t2, t3, t4, t5, f0, f1, m0, m1], after_mac_hdr)) =
      rest.split_first_chunk::<10>()
    else {
      return Err(ParseError::MalformedRdata(ResourceType::Tsig));
    };
    let time_signed = u64::from_be_bytes([0, 0, t0, t1, t2, t3, t4, t5]);
    let fudge = u16::from_be_bytes([f0, f1]);
    let mac_size = usize::from(u16::from_be_bytes([m0, m1]));
    let Some((mac, after_mac)) = after_mac_hdr.split_at_checked(mac_size) else {
      return Err(ParseError::MalformedRdata(ResourceType::Tsig));
    };

    // 2-byte original_id + 2-byte error + 2-byte other_len = 6 bytes.
    let Some((&[id0, id1, e0, e1, ol0, ol1], after_other_hdr)) = after_mac.split_first_chunk::<6>()
    else {
      return Err(ParseError::MalformedRdata(ResourceType::Tsig));
    };
    let original_id = u16::from_be_bytes([id0, id1]);
    let error = ResponseCode::from_u16(u16::from_be_bytes([e0, e1]));
    let other_len = usize::from(u16::from_be_bytes([ol0, ol1]));
    let Some((other_data, trailing)) = after_other_hdr.split_at_checked(other_len) else {
      return Err(ParseError::MalformedRdata(ResourceType::Tsig));
    };
    if !trailing.is_empty() {
      return Err(ParseError::TrailingRdata(TrailingRdataDetail::new(
        rdata_len.saturating_sub(trailing.len()),
        rdata_len,
      )));
    }
    // RFC 8945 §4.2 / §5.2.3: BADTIME (18) requires 6-byte Other Data, and any
    // other non-zero TSIG Error is invalid in requests and requires empty Other Data
    // in responses (so non-empty Other Data with non-zero, non-BADTIME Error is
    // invalid in both directions).
    let error_code = error.to_u16();
    if error_code == ResponseCode::BadTime.to_u16() {
      if other_data.len() != 6 {
        return Err(ParseError::MalformedRdata(ResourceType::Tsig));
      }
    } else if error_code != 0 && !other_data.is_empty() {
      return Err(ParseError::MalformedRdata(ResourceType::Tsig));
    }

    Ok(Self {
      algorithm_name,
      time_signed,
      fudge,
      mac,
      original_id,
      error,
      other_data,
    })
  }

  /// Validates direction-dependent RFC 8945 §4.2 TSIG `Error` and `Other Data`
  /// wire constraints against the enclosing DNS message's `QR` bit.
  #[inline]
  pub(crate) const fn validate_message_direction(
    &self,
    is_response: bool,
  ) -> Result<(), ParseError> {
    let error_code = self.error.to_u16();
    if (!is_response && error_code != 0)
      || (is_response
        && !self.other_data.is_empty()
        && error_code != ResponseCode::BadTime.to_u16())
    {
      return Err(ParseError::MalformedRdata(ResourceType::Tsig));
    }
    Ok(())
  }

  /// Uncompressed MAC algorithm domain name (for example `hmac-sha256.`).
  #[inline]
  pub const fn algorithm_name(&self) -> NameRef<'a> {
    self.algorithm_name
  }

  /// 48-bit unsigned Unix timestamp in seconds (`0..=0xFFFF_FFFF_FFFF`).
  #[inline]
  pub const fn time_signed(&self) -> u64 {
    self.time_signed
  }

  /// Permitted clock skew in seconds (`Fudge`).
  #[inline]
  pub const fn fudge(&self) -> u16 {
    self.fudge
  }

  /// Raw MAC digest octets.
  #[inline]
  pub const fn mac(&self) -> &'a [u8] {
    self.mac
  }

  /// Original DNS message ID prior to forwarding.
  #[inline]
  pub const fn original_id(&self) -> u16 {
    self.original_id
  }

  /// 16-bit TSIG error code (`ResponseCode::BAD_SIG`, `BadKey`, `BadTime`,
  /// `BadTrunc`, etc.).
  #[inline]
  pub const fn error(&self) -> ResponseCode {
    self.error
  }

  /// Raw `Other Data` octets (typically 6-byte server time on `BADTIME`).
  #[inline]
  pub const fn other_data(&self) -> &'a [u8] {
    self.other_data
  }
}

/// Zero-allocation builder input for a `TSIG` resource record.
#[derive(Copy, Clone)]
pub struct TsigWrite<'a> {
  algorithm_name: NameInput<'a>,
  time_signed: u64,
  fudge: u16,
  mac: &'a [u8],
  original_id: u16,
  error: ResponseCode,
  other_data: &'a [u8],
}

impl fmt::Debug for TsigWrite<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("TsigWrite")
      .field("algorithm_name", &self.algorithm_name)
      .field("time_signed", &self.time_signed)
      .field("fudge", &self.fudge)
      .field("mac_len", &self.mac.len())
      .field("original_id", &self.original_id)
      .field("error", &self.error)
      .field("other_data_len", &self.other_data.len())
      .finish()
  }
}

impl<'a> TsigWrite<'a> {
  /// Constructs a [`TsigWrite`] descriptor (`time_signed` must fit in 48 bits).
  #[inline]
  pub const fn new(
    algorithm_name: NameInput<'a>,
    time_signed: u64,
    fudge: u16,
    mac: &'a [u8],
    original_id: u16,
    error: ResponseCode,
    other_data: &'a [u8],
  ) -> Self {
    Self {
      algorithm_name,
      time_signed,
      fudge,
      mac,
      original_id,
      error,
      other_data,
    }
  }

  /// Numeric 16-bit TSIG `Error` wire code.
  #[inline]
  pub(crate) const fn error_code(&self) -> u16 {
    self.error.to_u16()
  }

  /// Returns `true` when `other_data` is non-empty.
  #[inline]
  pub(crate) const fn has_other_data(&self) -> bool {
    !self.other_data.is_empty()
  }
}

/// Validates and encodes a [`TsigWrite`] into `builder` with uncompressed
/// `algorithm_name` per RFC 8945 §4.2 and §5.2.3.
pub(crate) fn encode_tsig_write<const COMP_N: usize>(
  builder: &mut MessageBuilder<'_, COMP_N>,
  tsig: &TsigWrite<'_>,
) -> Result<(), EncodeError> {
  if tsig.time_signed > 0x0000_FFFF_FFFF_FFFF {
    return Err(EncodeError::InvalidRdata(ResourceType::Tsig));
  }
  let error_code = tsig.error.to_u16();
  // RFC 8945 §4.2 / §5.2.3: BADTIME (18) requires 6-byte Other Data; any other
  // non-zero Error with non-empty Other Data is invalid in both requests and responses.
  if error_code == ResponseCode::BadTime.to_u16() {
    if tsig.other_data.len() != 6 {
      return Err(EncodeError::InvalidRdata(ResourceType::Tsig));
    }
  } else if error_code != 0 && !tsig.other_data.is_empty() {
    return Err(EncodeError::InvalidRdata(ResourceType::Tsig));
  }
  let Ok(mac_len) = u16::try_from(tsig.mac.len()) else {
    return Err(EncodeError::InvalidRdata(ResourceType::Tsig));
  };
  let Ok(other_len) = u16::try_from(tsig.other_data.len()) else {
    return Err(EncodeError::InvalidRdata(ResourceType::Tsig));
  };
  builder.write_name(&tsig.algorithm_name, false)?;
  let [_, _, t0, t1, t2, t3, t4, t5] = tsig.time_signed.to_be_bytes();
  let [f0, f1] = tsig.fudge.to_be_bytes();
  let [m0, m1] = mac_len.to_be_bytes();
  builder.write_slice(&[t0, t1, t2, t3, t4, t5, f0, f1, m0, m1])?;
  builder.write_slice(tsig.mac)?;
  let [id0, id1] = tsig.original_id.to_be_bytes();
  let [e0, e1] = error_code.to_be_bytes();
  let [ol0, ol1] = other_len.to_be_bytes();
  builder.write_slice(&[id0, id1, e0, e1, ol0, ol1])?;
  builder.write_slice(tsig.other_data)
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::{
    DnsClass, Header, MessageBuilder, MessageView, Rdata, RdataWrite, RecordSection, debug_probe,
  };

  // Appendix B §B.7 V-D1: DNSKEY Key Tag (RFC 4034 App. B).
  #[test]
  fn vector_d1_dnskey_key_tag_and_alg1_edge_case() {
    let v_d1 = [0x01, 0x01, 0x03, 0x0d, 0x01, 0x02, 0x03, 0x04];
    let key = Dnskey::try_parse(&v_d1).unwrap();
    assert_eq!(key.flags(), 257);
    assert!(key.is_zone_key());
    assert!(key.is_sep());
    assert!(!key.is_revoke());
    assert_eq!(key.protocol(), 3);
    assert_eq!(key.algorithm(), 13);
    assert_eq!(key.key_tag(), Some(2068));

    // Algorithm 1 (RSA/MD5, RFC 4034 App. B.1 / Errata 193): uses [len-3..len-1], None if < 3 B.
    let alg1_ok = Dnskey::new(256, 3, 1, &[0x11, 0xAB, 0xCD, 0xEF]);
    assert_eq!(alg1_ok.key_tag(), Some(0xABCD));
    let alg1_short = Dnskey::new(256, 3, 1, &[0x11, 0x22]);
    assert_eq!(alg1_short.key_tag(), None);

    debug_probe::assert_withholds_all(
      &Dnskey::new(257, 3, 13, b"secret-pubkey"),
      b"secret-pubkey",
      &["secret-pubkey"],
    );
  }

  // Appendix B §B.7 V-D2: NSEC3 empty non-terminal (empty type bitmap).
  #[test]
  fn vector_d2_nsec3_ent_and_non_empty_hash_guard() {
    let mut v_d2 = [0u8; 26];
    v_d2[0] = 1; // SHA-1
    v_d2[1] = 0; // flags
    v_d2[2..4].copy_from_slice(&0u16.to_be_bytes());
    v_d2[4] = 0; // salt_len = 0
    v_d2[5] = 20; // hash_len = 20
    v_d2[6..26].fill(0xaa);

    let n3 = Nsec3::try_parse(&v_d2).unwrap();
    assert_eq!(n3.hash_algorithm(), 1);
    assert!(!n3.is_opt_out());
    assert_eq!(n3.iterations(), 0);
    assert!(n3.salt().is_empty());
    assert_eq!(n3.next_hashed_owner(), &[0xaa; 20]);
    assert!(n3.type_bitmap().is_empty());

    // Empty next_hashed_owner rejected.
    let empty_hash = [1, 0, 0, 0, 0, 0];
    assert_eq!(
      Nsec3::try_parse(&empty_hash),
      Err(ParseError::MalformedRdata(ResourceType::Nsec3))
    );

    // Round-trip encode matches V-D2 byte-for-byte.
    let mut msg = [0u8; 128];
    let mut b = MessageBuilder::<8>::try_new(&mut msg, Header::query(7)).unwrap();
    b.push_record(
      RecordSection::Authority,
      "hash.example.",
      ResourceType::Nsec3,
      DnsClass::In,
      300,
      &RdataWrite::Nsec3(Nsec3Write::new(1, 0, 0, &[], &[0xaa; 20], &[])),
    )
    .unwrap();
    let n = b.finish().unwrap();
    let view = MessageView::try_parse(&msg[..n]).unwrap();
    assert_eq!(view.authority().next().unwrap().rdata(), &v_d2);
  }

  // Appendix B §B.7 V-D3: TSIG pure wire parse & encode.
  #[test]
  fn vector_d3_tsig_parse_encode_and_48bit_overflow() {
    let v_d3: [u8; 33] = [
      0x0b, 0x68, 0x6d, 0x61, 0x63, 0x2d, 0x73, 0x68, 0x61, 0x32, 0x35, 0x36, 0x00, 0x00, 0x00,
      0x67, 0x63, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x04, 0xde, 0xad, 0xbe, 0xef, 0x12, 0x34, 0x00,
      0x10, 0x00, 0x00,
    ];
    let tsig = Tsig::try_parse(&v_d3, 0, v_d3.len()).unwrap();
    assert_eq!(tsig.time_signed(), 0x0000_6763_0000);
    assert_eq!(tsig.fudge(), 300);
    assert_eq!(tsig.mac(), &[0xde, 0xad, 0xbe, 0xef]);
    assert_eq!(tsig.original_id(), 0x1234);
    assert_eq!(tsig.error(), ResponseCode::BAD_SIG);
    assert!(tsig.other_data().is_empty());
    debug_probe::assert_withholds_all(&tsig, &v_d3, &["hmac-sha256"]);

    // Compressed TSIG algorithm_name rejected.
    assert_eq!(
      Tsig::try_parse(&[0xC0, 0x00], 0, 2).unwrap_err(),
      ParseError::UnexpectedCompression(0)
    );

    // Round-trip encode reproduces V-D3 byte-for-byte in a response (`QR = 1`).
    let mut msg = [0u8; 128];
    let mut b =
      MessageBuilder::<8>::try_new(&mut msg, Header::response_for(&Header::query(0x1234))).unwrap();
    b.push_record(
      RecordSection::Additional,
      "key.example.",
      ResourceType::Tsig,
      DnsClass::Any,
      0,
      &RdataWrite::Tsig(TsigWrite::new(
        "hmac-sha256.".into(),
        0x0000_6763_0000,
        300,
        &[0xde, 0xad, 0xbe, 0xef],
        0x1234,
        ResponseCode::BAD_SIG,
        &[],
      )),
    )
    .unwrap();
    let n = b.finish().unwrap();
    let view = MessageView::try_parse(&msg[..n]).unwrap();
    assert_eq!(view.additional().next().unwrap().rdata(), &v_d3);
    assert_eq!(view.tsig_record().unwrap().unwrap().rdata(), &v_d3);
    let parsed_vd3 = view.tsig().unwrap().unwrap();
    assert_eq!(parsed_vd3.error(), ResponseCode::BAD_SIG);
    assert_eq!(parsed_vd3.mac(), &[0xde, 0xad, 0xbe, 0xef]);

    // 48-bit time_signed overflow rejected by builder.
    let mut msg2 = [0u8; 128];
    let mut b2 = MessageBuilder::<8>::try_new(&mut msg2, Header::query(1)).unwrap();
    assert_eq!(
      b2.push_record(
        RecordSection::Additional,
        "key.example.",
        ResourceType::Tsig,
        DnsClass::Any,
        0,
        &RdataWrite::Tsig(TsigWrite::new(
          "hmac-sha256.".into(),
          0x0001_0000_0000_0000,
          300,
          &[],
          1,
          ResponseCode::NoError,
          &[],
        )),
      ),
      Err(EncodeError::InvalidRdata(ResourceType::Tsig))
    );
  }

  #[test]
  fn rrsig_ds_nsec3param_roundtrip_and_uncompressed_signer() {
    let mut msg = [0u8; 256];
    let mut b = MessageBuilder::<16>::try_new(&mut msg, Header::query(9)).unwrap();
    b.push_question("example.com.", ResourceType::Dnskey, DnsClass::In)
      .unwrap();
    b.push_record(
      RecordSection::Answer,
      "example.com.",
      ResourceType::Ds,
      DnsClass::In,
      300,
      &RdataWrite::Ds(DsWrite::new(2068, 13, 2, b"digest-secret")),
    )
    .unwrap();
    b.push_record(
      RecordSection::Answer,
      "example.com.",
      ResourceType::Rrsig,
      DnsClass::In,
      300,
      &RdataWrite::Rrsig(RrsigWrite::new(
        ResourceType::Dnskey,
        13,
        2,
        300,
        2_000_000_000,
        1_900_000_000,
        2068,
        "example.com.".into(),
        b"sig-secret",
      )),
    )
    .unwrap();
    b.push_record(
      RecordSection::Answer,
      "example.com.",
      ResourceType::Nsec3Param,
      DnsClass::In,
      300,
      &RdataWrite::Nsec3Param(Nsec3ParamWrite::new(1, 0, 0, b"z9q8")),
    )
    .unwrap();
    let n = b.finish().unwrap();

    let view = MessageView::try_parse(&msg[..n]).unwrap();
    let mut ans = view.answers();
    let Rdata::Ds(ds) = ans.next().unwrap().rdata_view().unwrap() else {
      panic!("expected DS");
    };
    assert_eq!(ds.key_tag(), 2068);
    assert_eq!(ds.digest(), b"digest-secret");
    debug_probe::assert_withholds_all(&ds, b"digest-secret", &["digest-secret"]);

    let Rdata::Rrsig(rrsig) = ans.next().unwrap().rdata_view().unwrap() else {
      panic!("expected RRSIG");
    };
    assert_eq!(rrsig.type_covered(), ResourceType::Dnskey);
    assert!(rrsig.signer_name().as_uncompressed_wire().is_some());
    assert_eq!(rrsig.signature(), b"sig-secret");
    debug_probe::assert_withholds_all(&rrsig, b"sig-secret", &["sig-secret"]);

    let Rdata::Nsec3Param(p) = ans.next().unwrap().rdata_view().unwrap() else {
      panic!("expected NSEC3PARAM");
    };
    assert_eq!(p.salt(), b"z9q8");
    debug_probe::assert_withholds_all(&p, b"z9q8", &["z9q8"]);

    // Compressed RRSIG signer_name rejected.
    let mut bad_rrsig = [0u8; 20];
    bad_rrsig[18] = 0xC0;
    bad_rrsig[19] = 0x00;
    assert_eq!(
      Rrsig::try_parse(&bad_rrsig, 0, 20).unwrap_err(),
      ParseError::UnexpectedCompression(18)
    );
  }

  #[test]
  fn tsig_builder_enforces_rfc8945_placement_and_rollback() {
    use crate::OptWrite;
    let tsig = TsigWrite::new(
      "hmac-sha256.".into(),
      1_700_000_000,
      300,
      &[0xAA, 0xBB],
      0x1234,
      ResponseCode::NoError,
      &[],
    );
    let mut out = [0u8; 256];
    let mut b = MessageBuilder::<8>::try_new(&mut out, Header::query(0x1234)).unwrap();

    // Non-Additional section rejected.
    assert_eq!(
      b.push_record(
        RecordSection::Answer,
        "key.example.",
        ResourceType::Tsig,
        DnsClass::Any,
        0,
        &RdataWrite::Tsig(tsig),
      ),
      Err(EncodeError::InvalidRdata(ResourceType::Tsig))
    );
    // Non-ANY class rejected.
    assert_eq!(
      b.push_record(
        RecordSection::Additional,
        "key.example.",
        ResourceType::Tsig,
        DnsClass::In,
        0,
        &RdataWrite::Tsig(tsig),
      ),
      Err(EncodeError::InvalidRdata(ResourceType::Tsig))
    );
    // Non-zero TTL rejected.
    assert_eq!(
      b.push_record(
        RecordSection::Additional,
        "key.example.",
        ResourceType::Tsig,
        DnsClass::Any,
        60,
        &RdataWrite::Tsig(tsig),
      ),
      Err(EncodeError::InvalidRdata(ResourceType::Tsig))
    );

    // Valid TSIG inside a checkpoint blocks subsequent appends, and rollback restores state.
    {
      let mut cp = b.checkpoint();
      cp.push_record(
        RecordSection::Additional,
        "key.example.",
        ResourceType::Tsig,
        DnsClass::Any,
        0,
        &RdataWrite::Tsig(tsig),
      )
      .unwrap();
      // Subsequent OPT, TSIG, typed record, and raw record all rejected.
      assert_eq!(
        cp.push_opt_additional(&OptWrite::new(1232)),
        Err(EncodeError::InvalidRdata(ResourceType::Tsig))
      );
      assert_eq!(
        cp.push_record(
          RecordSection::Additional,
          "key2.example.",
          ResourceType::Tsig,
          DnsClass::Any,
          0,
          &RdataWrite::Tsig(tsig),
        ),
        Err(EncodeError::InvalidRdata(ResourceType::Tsig))
      );
      assert_eq!(
        cp.push_record(
          RecordSection::Additional,
          "a.example.",
          ResourceType::A,
          DnsClass::In,
          60,
          &RdataWrite::A(core::net::Ipv4Addr::LOCALHOST),
        ),
        Err(EncodeError::InvalidRdata(ResourceType::Tsig))
      );
      assert_eq!(
        cp.push_record_raw_bytes(
          RecordSection::Additional,
          "raw.example.",
          ResourceType::Txt,
          DnsClass::In.to_u16(),
          60,
          b"\x01x",
        ),
        Err(EncodeError::InvalidRdata(ResourceType::Tsig))
      );
      cp.rollback();
    }

    // After rollback, OPT followed by final TSIG succeeds cleanly.
    b.push_opt_additional(&OptWrite::new(1232)).unwrap();
    b.push_record(
      RecordSection::Additional,
      "key.example.",
      ResourceType::Tsig,
      DnsClass::Any,
      0,
      &RdataWrite::Tsig(tsig),
    )
    .unwrap();
    let n = b.finish().unwrap();
    let view = MessageView::try_parse(&out[..n]).unwrap();
    assert_eq!(view.additional().count(), 2);

    // BADTIME (18) and Unknown(18) require a 6-byte server timestamp in Other Data;
    // failed writes roll back atomically so the builder remains usable.
    let mut out2 = [0u8; 256];
    let mut b2 =
      MessageBuilder::<8>::try_new(&mut out2, Header::response_for(&Header::query(0x5678)))
        .unwrap();
    for code in [ResponseCode::BadTime, ResponseCode::Unknown(18)] {
      for bad_other in [&[][..], &[1, 2, 3, 4, 5][..], &[1, 2, 3, 4, 5, 6, 7][..]] {
        assert_eq!(
          b2.push_record(
            RecordSection::Additional,
            "key.example.",
            ResourceType::Tsig,
            DnsClass::Any,
            0,
            &RdataWrite::Tsig(TsigWrite::new(
              "hmac-sha256.".into(),
              1_700_000_000,
              300,
              &[0xAA, 0xBB],
              0x5678,
              code,
              bad_other,
            )),
          ),
          Err(EncodeError::InvalidRdata(ResourceType::Tsig))
        );
      }
    }
    // Builder rolled back cleanly: valid 6-byte BADTIME response now succeeds.
    b2.push_record(
      RecordSection::Additional,
      "key.example.",
      ResourceType::Tsig,
      DnsClass::Any,
      0,
      &RdataWrite::Tsig(TsigWrite::new(
        "hmac-sha256.".into(),
        1_700_000_000,
        300,
        &[0xAA, 0xBB],
        0x5678,
        ResponseCode::BadTime,
        &[0x00, 0x00, 0x67, 0x63, 0x00, 0x01],
      )),
    )
    .unwrap();
    let n2 = b2.finish().unwrap();
    let view2 = MessageView::try_parse(&out2[..n2]).unwrap();
    let Rdata::Tsig(parsed_bt) = view2.additional().next().unwrap().rdata_view().unwrap() else {
      panic!("expected TSIG");
    };
    assert_eq!(parsed_bt.error(), ResponseCode::BadTime);
    assert_eq!(
      parsed_bt.other_data(),
      &[0x00, 0x00, 0x67, 0x63, 0x00, 0x01]
    );

    // Requests (QR bit clear) cannot carry a non-zero TSIG Error (RFC 8945 §4.2).
    let mut out3 = [0u8; 256];
    let mut b3 = MessageBuilder::<8>::try_new(&mut out3, Header::query(0x9999)).unwrap();
    b3.push_record(
      RecordSection::Additional,
      "key.example.",
      ResourceType::Tsig,
      DnsClass::Any,
      0,
      &RdataWrite::Tsig(TsigWrite::new(
        "hmac-sha256.".into(),
        1_700_000_000,
        300,
        &[0xAA, 0xBB],
        0x9999,
        ResponseCode::BAD_SIG,
        &[],
      )),
    )
    .unwrap();
    assert_eq!(
      b3.finish(),
      Err(EncodeError::InvalidRdata(ResourceType::Tsig))
    );

    // Setting the QR bit via `header_mut()` before `finish()` allows non-zero TSIG Error.
    let mut out4 = [0u8; 256];
    let mut b4 = MessageBuilder::<8>::try_new(&mut out4, Header::query(0x9999)).unwrap();
    b4.push_record(
      RecordSection::Additional,
      "key.example.",
      ResourceType::Tsig,
      DnsClass::Any,
      0,
      &RdataWrite::Tsig(TsigWrite::new(
        "hmac-sha256.".into(),
        1_700_000_000,
        300,
        &[0xAA, 0xBB],
        0x9999,
        ResponseCode::BAD_SIG,
        &[],
      )),
    )
    .unwrap();
    b4.header_mut().flags_mut().set_response(true);
    assert!(b4.finish().is_ok());

    // Standalone Tsig::try_parse rejects BADTIME unless Other Data is exactly 6 bytes.
    for (other_len, expect_ok) in [(0u16, false), (5, false), (6, true), (7, false)] {
      let mut raw = [0u8; 24];
      raw[0] = 0x00; // alg "."
      raw[1..7].copy_from_slice(&[0x00, 0x00, 0x67, 0x63, 0x00, 0x00]); // time_signed
      raw[7..9].copy_from_slice(&300u16.to_be_bytes()); // fudge
      raw[9..11].copy_from_slice(&0u16.to_be_bytes()); // mac_size
      raw[11..13].copy_from_slice(&0x1234u16.to_be_bytes()); // original_id
      raw[13..15].copy_from_slice(&18u16.to_be_bytes()); // error BADTIME (18)
      raw[15..17].copy_from_slice(&other_len.to_be_bytes());
      let total = 17 + usize::from(other_len);
      let res = Tsig::try_parse(&raw[..total], 0, total);
      assert_eq!(res.is_ok(), expect_ok);
      if !expect_ok {
        assert_eq!(
          res.unwrap_err(),
          ParseError::MalformedRdata(ResourceType::Tsig)
        );
      }
    }

    // Helper builds a 1-Additional-RR wire message with arbitrary header, owner bytes,
    // class, TTL, and TSIG RDATA (bypassing MessageBuilder to test receive-side validation).
    let build_wire_msg = |hdr: Header, owner: &[u8], rclass: u16, ttl: u32, rdata: &[u8]| {
      let mut wire = [0u8; 128];
      hdr.write_into(&mut wire).unwrap();
      let mut pos = 12usize;
      wire[pos..pos + owner.len()].copy_from_slice(owner);
      pos += owner.len();
      wire[pos..pos + 2].copy_from_slice(&ResourceType::Tsig.to_u16().to_be_bytes());
      pos += 2;
      wire[pos..pos + 2].copy_from_slice(&rclass.to_be_bytes());
      pos += 2;
      wire[pos..pos + 4].copy_from_slice(&ttl.to_be_bytes());
      pos += 4;
      wire[pos..pos + 2].copy_from_slice(&u16::try_from(rdata.len()).unwrap().to_be_bytes());
      pos += 2;
      wire[pos..pos + rdata.len()].copy_from_slice(rdata);
      pos += rdata.len();
      (wire, pos)
    };

    // Receive-side validation: mutate V-D3 response error from BADSIG (16) to BADTIME (18)
    // with empty Other Data and verify MessageView::tsig(), tsig_record(), rdata_view(), and
    // canonicalization all reject while raw rdata() stays lossless.
    let vd3_valid: [u8; 33] = [
      0x0b, 0x68, 0x6d, 0x61, 0x63, 0x2d, 0x73, 0x68, 0x61, 0x32, 0x35, 0x36, 0x00, 0x00, 0x00,
      0x67, 0x63, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x04, 0xde, 0xad, 0xbe, 0xef, 0x12, 0x34, 0x00,
      0x10, 0x00, 0x00,
    ];
    let mut vd3_mutated = vd3_valid;
    vd3_mutated[30] = 0x12; // BADTIME (18) with empty Other Data
    let (bad_bt_msg, n_vd3_bad) = build_wire_msg(
      Header::response_for(&Header::query(0x1234)).with_additional_count(1),
      b"\x03key\x07example\x00",
      DnsClass::Any.to_u16(),
      0,
      &vd3_mutated,
    );
    let v_vd3_bad = MessageView::try_parse(&bad_bt_msg[..n_vd3_bad]).unwrap();
    assert_eq!(
      v_vd3_bad.tsig().unwrap_err(),
      ParseError::MalformedRdata(ResourceType::Tsig)
    );
    assert_eq!(
      v_vd3_bad.tsig_record().unwrap_err(),
      ParseError::MalformedRdata(ResourceType::Tsig)
    );
    let rr_bad_bt = v_vd3_bad.additional().next().unwrap();
    assert_eq!(rr_bad_bt.rdata(), &vd3_mutated);
    assert_eq!(
      rr_bad_bt.rdata_view().unwrap_err(),
      ParseError::MalformedRdata(ResourceType::Tsig)
    );
    let mut canon = [0u8; 64];
    assert_eq!(
      rr_bad_bt
        .write_canonical_rdata_into(crate::CanonicalRdataForm::UNICAST_CANONICAL, &mut canon),
      Err(crate::CanonicalRdataError::Parse(
        ParseError::MalformedRdata(ResourceType::Tsig)
      ))
    );

    // Receive-side validation: non-BADTIME response carrying Other Data is rejected on
    // tsig(), rdata_view(), and canonicalization while raw rdata() stays lossless.
    let raw_tsig_noerr_other: [u8; 18] = [
      0x00, 0x00, 0x00, 0x67, 0x63, 0x00, 0x00, 0x01, 0x2C, 0x00, 0x00, 0x77, 0x7A, 0x00, 0x00,
      0x00, 0x01, 0x01,
    ];
    let (resp_other_buf, n_ro) = build_wire_msg(
      Header::response_for(&Header::query(0x777A)).with_additional_count(1),
      b"\x03key\x07example\x00",
      DnsClass::Any.to_u16(),
      0,
      &raw_tsig_noerr_other,
    );
    let v_ro = MessageView::try_parse(&resp_other_buf[..n_ro]).unwrap();
    assert_eq!(
      v_ro.tsig().unwrap_err(),
      ParseError::MalformedRdata(ResourceType::Tsig)
    );
    let rr_ro = v_ro.additional().next().unwrap();
    assert_eq!(rr_ro.rdata(), &raw_tsig_noerr_other);
    assert_eq!(
      rr_ro.rdata_view().unwrap_err(),
      ParseError::MalformedRdata(ResourceType::Tsig)
    );
    assert_eq!(
      rr_ro.write_canonical_rdata_into(crate::CanonicalRdataForm::UNICAST_CANONICAL, &mut canon),
      Err(crate::CanonicalRdataError::Parse(
        ParseError::MalformedRdata(ResourceType::Tsig)
      ))
    );

    // Receive-side validation: request with nonzero Error is rejected on tsig(), rdata_view(),
    // and canonicalization.
    let raw_tsig_badsig: [u8; 17] = [
      0x00, 0x00, 0x00, 0x67, 0x63, 0x00, 0x00, 0x01, 0x2C, 0x00, 0x00, 0x77, 0x7B, 0x00, 0x10,
      0x00, 0x00,
    ];
    let (req_err_buf, n_qe) = build_wire_msg(
      Header::query(0x777B).with_additional_count(1),
      b"\x03key\x07example\x00",
      DnsClass::Any.to_u16(),
      0,
      &raw_tsig_badsig,
    );
    let v_qe = MessageView::try_parse(&req_err_buf[..n_qe]).unwrap();
    assert_eq!(
      v_qe.tsig().unwrap_err(),
      ParseError::MalformedRdata(ResourceType::Tsig)
    );
    let rr_qe = v_qe.additional().next().unwrap();
    assert_eq!(rr_qe.rdata(), &raw_tsig_badsig);
    assert_eq!(
      rr_qe.rdata_view().unwrap_err(),
      ParseError::MalformedRdata(ResourceType::Tsig)
    );
    assert_eq!(
      rr_qe.write_canonical_rdata_into(crate::CanonicalRdataForm::UNICAST_CANONICAL, &mut canon),
      Err(crate::CanonicalRdataError::Parse(
        ParseError::MalformedRdata(ResourceType::Tsig)
      ))
    );

    // Receive-side validation: malformed TSIG owner name (self-pointer 0xC00C at offset 12
    // and header pointer 0xC000) is rejected by tsig_record(), tsig(), rdata_view(), and
    // canonicalization while raw rdata() stays lossless.
    let (self_ptr_buf, n_sp) = build_wire_msg(
      Header::response_for(&Header::query(0x1234)).with_additional_count(1),
      &[0xC0, 0x0C],
      DnsClass::Any.to_u16(),
      0,
      &vd3_valid,
    );
    let v_sp = MessageView::try_parse(&self_ptr_buf[..n_sp]).unwrap();
    assert!(matches!(
      v_sp.tsig_record(),
      Err(ParseError::PointerForward(_))
    ));
    assert!(matches!(v_sp.tsig(), Err(ParseError::PointerForward(_))));
    let rr_sp = v_sp.additional().next().unwrap();
    assert_eq!(rr_sp.rdata(), &vd3_valid);
    assert!(matches!(
      rr_sp.rdata_view(),
      Err(ParseError::PointerForward(_))
    ));
    assert!(matches!(
      rr_sp.write_canonical_rdata_into(crate::CanonicalRdataForm::UNICAST_CANONICAL, &mut canon),
      Err(crate::CanonicalRdataError::Parse(
        ParseError::PointerForward(_)
      ))
    ));

    let (hdr_ptr_buf, n_hp) = build_wire_msg(
      Header::response_for(&Header::query(0x1234)).with_additional_count(1),
      &[0xC0, 0x00],
      DnsClass::Any.to_u16(),
      0,
      &vd3_valid,
    );
    let v_hp = MessageView::try_parse(&hdr_ptr_buf[..n_hp]).unwrap();
    assert_eq!(v_hp.tsig().unwrap_err(), ParseError::PointerIntoHeader(0));

    // Legitimate compressed TSIG owner name (pointing to QNAME at offset 12) succeeds.
    let mut comp_owner_buf = [0u8; 128];
    let mut cb_comp = MessageBuilder::<8>::try_new(
      &mut comp_owner_buf,
      Header::response_for(&Header::query(0x1234)),
    )
    .unwrap();
    cb_comp
      .push_question("key.example.", ResourceType::A, DnsClass::In)
      .unwrap();
    cb_comp
      .push_record_raw_bytes(
        RecordSection::Additional,
        "key.example.",
        ResourceType::Tsig,
        DnsClass::Any.to_u16(),
        0,
        &vd3_valid,
      )
      .unwrap();
    let n_comp = cb_comp.finish().unwrap();
    let v_comp = MessageView::try_parse(&comp_owner_buf[..n_comp]).unwrap();
    let comp_rr = v_comp.tsig_record().unwrap().unwrap();
    assert!(comp_rr.name().as_uncompressed_wire().is_none());
    let comp_tsig = v_comp.tsig().unwrap().unwrap();
    assert_eq!(comp_tsig.error(), ResponseCode::BAD_SIG);
    assert_eq!(comp_tsig.mac(), &[0xde, 0xad, 0xbe, 0xef]);

    // Receive-side validation: invalid CLASS, non-zero TTL, misplaced section, non-final
    // Additional, and duplicate TSIG records are rejected while MessageView::try_parse and
    // raw rdata() remain lossless.
    let raw_tsig_ok: [u8; 17] = [
      0x00, 0x00, 0x00, 0x67, 0x63, 0x00, 0x00, 0x01, 0x2C, 0x00, 0x00, 0x77, 0x7C, 0x00, 0x00,
      0x00, 0x00,
    ];
    // Helper closure builds a 1-RR wire message with arbitrary section counts, class, and TTL.
    let build_raw_rr = |ancount: u16, nscount: u16, arcount: u16, rclass: u16, ttl: u32| {
      let mut wire = [0u8; 12 + 1 + 10 + 17];
      let hdr = Header::response_for(&Header::query(0x777C))
        .with_answer_count(ancount)
        .with_authority_count(nscount)
        .with_additional_count(arcount);
      hdr.write_into(&mut wire).unwrap();
      wire[12] = 0x00; // owner "."
      wire[13..15].copy_from_slice(&ResourceType::Tsig.to_u16().to_be_bytes());
      wire[15..17].copy_from_slice(&rclass.to_be_bytes());
      wire[17..21].copy_from_slice(&ttl.to_be_bytes());
      wire[21..23].copy_from_slice(&(raw_tsig_ok.len() as u16).to_be_bytes());
      wire[23..40].copy_from_slice(&raw_tsig_ok);
      wire
    };
    for wire in [
      // Wrong class (IN instead of ANY).
      build_raw_rr(0, 0, 1, DnsClass::In.to_u16(), 0),
      // Non-zero TTL.
      build_raw_rr(0, 0, 1, DnsClass::Any.to_u16(), 60),
      // Misplaced in Answer section.
      build_raw_rr(1, 0, 0, DnsClass::Any.to_u16(), 0),
      // Misplaced in Authority section.
      build_raw_rr(0, 1, 0, DnsClass::Any.to_u16(), 0),
    ] {
      let v = MessageView::try_parse(&wire).unwrap();
      assert_eq!(
        v.tsig().unwrap_err(),
        ParseError::MalformedRdata(ResourceType::Tsig)
      );
      assert_eq!(
        v.tsig_record().unwrap_err(),
        ParseError::MalformedRdata(ResourceType::Tsig)
      );
      let rr = v
        .answers()
        .chain(v.authority())
        .chain(v.additional())
        .next()
        .unwrap();
      assert_eq!(rr.rdata(), &raw_tsig_ok);
      assert_eq!(
        rr.rdata_view().unwrap_err(),
        ParseError::MalformedRdata(ResourceType::Tsig)
      );
      assert_eq!(
        rr.write_canonical_rdata_into(crate::CanonicalRdataForm::UNICAST_CANONICAL, &mut canon),
        Err(crate::CanonicalRdataError::Parse(
          ParseError::MalformedRdata(ResourceType::Tsig)
        ))
      );
    }

    // Non-final TSIG in Additional (followed by an A record) and duplicate TSIG in Additional.
    let mut non_final = [0u8; 12 + 28 + 15];
    Header::response_for(&Header::query(0x777D))
      .with_additional_count(2)
      .write_into(&mut non_final)
      .unwrap();
    non_final[12] = 0x00;
    non_final[13..15].copy_from_slice(&ResourceType::Tsig.to_u16().to_be_bytes());
    non_final[15..17].copy_from_slice(&DnsClass::Any.to_u16().to_be_bytes());
    non_final[17..21].copy_from_slice(&0u32.to_be_bytes());
    non_final[21..23].copy_from_slice(&17u16.to_be_bytes());
    non_final[23..40].copy_from_slice(&raw_tsig_ok);
    non_final[40] = 0x00;
    non_final[41..43].copy_from_slice(&ResourceType::A.to_u16().to_be_bytes());
    non_final[43..45].copy_from_slice(&DnsClass::In.to_u16().to_be_bytes());
    non_final[45..49].copy_from_slice(&60u32.to_be_bytes());
    non_final[49..51].copy_from_slice(&4u16.to_be_bytes());
    non_final[51..55].copy_from_slice(&[127, 0, 0, 1]);
    let v_nf = MessageView::try_parse(&non_final).unwrap();
    assert_eq!(
      v_nf.tsig().unwrap_err(),
      ParseError::MalformedRdata(ResourceType::Tsig)
    );
    let rr_nf = v_nf.additional().next().unwrap();
    assert_eq!(
      rr_nf.rdata_view().unwrap_err(),
      ParseError::MalformedRdata(ResourceType::Tsig)
    );

    let mut dup_tsig = [0u8; 12 + 28 + 28];
    Header::response_for(&Header::query(0x777E))
      .with_additional_count(2)
      .write_into(&mut dup_tsig)
      .unwrap();
    for off in [12usize, 40usize] {
      dup_tsig[off] = 0x00;
      dup_tsig[off + 1..off + 3].copy_from_slice(&ResourceType::Tsig.to_u16().to_be_bytes());
      dup_tsig[off + 3..off + 5].copy_from_slice(&DnsClass::Any.to_u16().to_be_bytes());
      dup_tsig[off + 5..off + 9].copy_from_slice(&0u32.to_be_bytes());
      dup_tsig[off + 9..off + 11].copy_from_slice(&17u16.to_be_bytes());
      dup_tsig[off + 11..off + 28].copy_from_slice(&raw_tsig_ok);
    }
    let v_dup = MessageView::try_parse(&dup_tsig).unwrap();
    assert_eq!(
      v_dup.tsig().unwrap_err(),
      ParseError::MalformedRdata(ResourceType::Tsig)
    );
    for rr_d in v_dup.additional() {
      assert_eq!(
        rr_d.rdata_view().unwrap_err(),
        ParseError::MalformedRdata(ResourceType::Tsig)
      );
    }

    // Responses cannot carry non-empty Other Data unless Error is BADTIME (18).
    // Error 0 with non-empty Other Data is valid in requests, so push_record succeeds
    // and finish() rejects on response; non-zero non-BADTIME errors with non-empty
    // Other Data are invalid in both directions and rejected immediately at push time.
    for err in [ResponseCode::NoError, ResponseCode::Unknown(0)] {
      let mut resp_out = [0u8; 256];
      let mut rb =
        MessageBuilder::<8>::try_new(&mut resp_out, Header::response_for(&Header::query(0x9999)))
          .unwrap();
      rb.push_record(
        RecordSection::Additional,
        "key.example.",
        ResourceType::Tsig,
        DnsClass::Any,
        0,
        &RdataWrite::Tsig(TsigWrite::new(
          "hmac-sha256.".into(),
          1_700_000_000,
          300,
          &[0xAA, 0xBB],
          0x9999,
          err,
          &[1],
        )),
      )
      .unwrap();
      assert_eq!(
        rb.finish(),
        Err(EncodeError::InvalidRdata(ResourceType::Tsig))
      );
    }
    for err in [ResponseCode::BAD_SIG, ResponseCode::Unknown(16)] {
      let mut resp_out = [0u8; 256];
      let mut rb =
        MessageBuilder::<8>::try_new(&mut resp_out, Header::response_for(&Header::query(0x9999)))
          .unwrap();
      assert_eq!(
        rb.push_record(
          RecordSection::Additional,
          "key.example.",
          ResourceType::Tsig,
          DnsClass::Any,
          0,
          &RdataWrite::Tsig(TsigWrite::new(
            "hmac-sha256.".into(),
            1_700_000_000,
            300,
            &[0xAA, 0xBB],
            0x9999,
            err,
            &[1],
          )),
        ),
        Err(EncodeError::InvalidRdata(ResourceType::Tsig))
      );
    }

    // Standalone RecordRef and Tsig::try_parse reject V-D3 modified to Error 16 with
    // Other Len 1 (invalid in both request and response directions) while preserving raw
    // rdata() and continuing to accept standalone Error 0 with non-empty Other Data.
    let mut vd3_bad_other = [0u8; 34];
    vd3_bad_other[..33].copy_from_slice(&vd3_valid);
    vd3_bad_other[32] = 0x01; // other_len = 1
    vd3_bad_other[33] = 0x42; // 1 byte of Other Data
    assert_eq!(
      Tsig::try_parse(&vd3_bad_other, 0, vd3_bad_other.len()).unwrap_err(),
      ParseError::MalformedRdata(ResourceType::Tsig)
    );
    let mut standalone_rr = [0u8; 1 + 10 + 34];
    standalone_rr[0] = 0x00;
    standalone_rr[1..3].copy_from_slice(&ResourceType::Tsig.to_u16().to_be_bytes());
    standalone_rr[3..5].copy_from_slice(&DnsClass::Any.to_u16().to_be_bytes());
    standalone_rr[5..9].copy_from_slice(&0u32.to_be_bytes());
    standalone_rr[9..11].copy_from_slice(&34u16.to_be_bytes());
    standalone_rr[11..45].copy_from_slice(&vd3_bad_other);
    let (srr, _) = crate::RecordRef::try_parse(&standalone_rr, 0).unwrap();
    assert_eq!(srr.rdata(), &vd3_bad_other);
    assert_eq!(
      srr.rdata_view().unwrap_err(),
      ParseError::MalformedRdata(ResourceType::Tsig)
    );
    assert_eq!(
      srr.write_canonical_rdata_into(crate::CanonicalRdataForm::UNICAST_CANONICAL, &mut canon),
      Err(crate::CanonicalRdataError::Parse(
        ParseError::MalformedRdata(ResourceType::Tsig)
      ))
    );
    // Standalone Error 0 with non-empty Other Data (valid in requests) stays accepted.
    let mut standalone_req_rr = [0u8; 1 + 10 + 18];
    standalone_req_rr[0] = 0x00;
    standalone_req_rr[1..3].copy_from_slice(&ResourceType::Tsig.to_u16().to_be_bytes());
    standalone_req_rr[3..5].copy_from_slice(&DnsClass::Any.to_u16().to_be_bytes());
    standalone_req_rr[5..9].copy_from_slice(&0u32.to_be_bytes());
    standalone_req_rr[9..11].copy_from_slice(&18u16.to_be_bytes());
    standalone_req_rr[11..29].copy_from_slice(&raw_tsig_noerr_other);
    let (sreq, _) = crate::RecordRef::try_parse(&standalone_req_rr, 0).unwrap();
    let Rdata::Tsig(parsed_sreq) = sreq.rdata_view().unwrap() else {
      panic!("expected standalone TSIG");
    };
    assert_eq!(parsed_sreq.other_data(), &[1]);

    // Requests with error 0 (NoError or Unknown(0)) preserve non-empty Other Data
    // when QR stays clear, but fail finish() if QR is later flipped to response.
    for err in [ResponseCode::NoError, ResponseCode::Unknown(0)] {
      let mut req_out = [0u8; 256];
      let mut qb = MessageBuilder::<8>::try_new(&mut req_out, Header::query(0x7777)).unwrap();
      qb.push_record(
        RecordSection::Additional,
        "key.example.",
        ResourceType::Tsig,
        DnsClass::Any,
        0,
        &RdataWrite::Tsig(TsigWrite::new(
          "hmac-sha256.".into(),
          1_700_000_000,
          300,
          &[0xAA, 0xBB],
          0x7777,
          err,
          &[1],
        )),
      )
      .unwrap();
      let nq = qb.finish().unwrap();
      let vq = MessageView::try_parse(&req_out[..nq]).unwrap();
      let Rdata::Tsig(parsed_req) = vq.additional().next().unwrap().rdata_view().unwrap() else {
        panic!("expected TSIG");
      };
      assert_eq!(parsed_req.other_data(), &[1]);

      let mut flip_out = [0u8; 256];
      let mut fb = MessageBuilder::<8>::try_new(&mut flip_out, Header::query(0x7777)).unwrap();
      fb.push_record(
        RecordSection::Additional,
        "key.example.",
        ResourceType::Tsig,
        DnsClass::Any,
        0,
        &RdataWrite::Tsig(TsigWrite::new(
          "hmac-sha256.".into(),
          1_700_000_000,
          300,
          &[0xAA, 0xBB],
          0x7777,
          err,
          &[1],
        )),
      )
      .unwrap();
      fb.header_mut().flags_mut().set_response(true);
      assert_eq!(
        fb.finish(),
        Err(EncodeError::InvalidRdata(ResourceType::Tsig))
      );
    }

    // Response mutated to request after insertion permits error 0 with Other Data.
    let mut flip_back = [0u8; 256];
    let mut bb =
      MessageBuilder::<8>::try_new(&mut flip_back, Header::response_for(&Header::query(0x7778)))
        .unwrap();
    bb.push_record(
      RecordSection::Additional,
      "key.example.",
      ResourceType::Tsig,
      DnsClass::Any,
      0,
      &RdataWrite::Tsig(TsigWrite::new(
        "hmac-sha256.".into(),
        1_700_000_000,
        300,
        &[0xAA, 0xBB],
        0x7778,
        ResponseCode::NoError,
        &[1],
      )),
    )
    .unwrap();
    bb.header_mut().flags_mut().set_response(false);
    assert!(bb.finish().is_ok());

    // Checkpoint rollback clears TsigState including other_data_nonempty.
    let mut cp_out = [0u8; 256];
    let mut cb =
      MessageBuilder::<8>::try_new(&mut cp_out, Header::response_for(&Header::query(0x7779)))
        .unwrap();
    {
      let mut guard = cb.checkpoint();
      guard
        .push_record(
          RecordSection::Additional,
          "key.example.",
          ResourceType::Tsig,
          DnsClass::Any,
          0,
          &RdataWrite::Tsig(TsigWrite::new(
            "hmac-sha256.".into(),
            1_700_000_000,
            300,
            &[0xAA, 0xBB],
            0x7779,
            ResponseCode::NoError,
            &[1],
          )),
        )
        .unwrap();
      guard.rollback();
    }
    cb.push_record(
      RecordSection::Additional,
      "key.example.",
      ResourceType::Tsig,
      DnsClass::Any,
      0,
      &RdataWrite::Tsig(TsigWrite::new(
        "hmac-sha256.".into(),
        1_700_000_000,
        300,
        &[0xAA, 0xBB],
        0x7779,
        ResponseCode::NoError,
        &[],
      )),
    )
    .unwrap();
    assert!(cb.finish().is_ok());

    // Both raw TSIG writers (`push_record_raw_bytes` and `RdataWrite::Raw`) enforce
    // TSIG framing and final QR-direction symmetry with MessageView::tsig().
    let mut raw_out = [0u8; 256];
    let mut raw_b =
      MessageBuilder::<8>::try_new(&mut raw_out, Header::response_for(&Header::query(0x1234)))
        .unwrap();
    // Malformed BADTIME without 6-byte Other Data rejected at push time with atomic rollback.
    assert_eq!(
      raw_b.push_record_raw_bytes(
        RecordSection::Additional,
        "key.example.",
        ResourceType::Tsig,
        DnsClass::Any.to_u16(),
        0,
        &vd3_mutated,
      ),
      Err(EncodeError::InvalidRdata(ResourceType::Tsig))
    );
    assert_eq!(
      raw_b.push_record(
        RecordSection::Additional,
        "key.example.",
        ResourceType::Tsig,
        DnsClass::Any,
        0,
        &RdataWrite::Raw(&vd3_mutated),
      ),
      Err(EncodeError::InvalidRdata(ResourceType::Tsig))
    );
    // Valid V-D3 raw RDATA succeeds on response, but fails finish() if QR is cleared.
    raw_b
      .push_record_raw_bytes(
        RecordSection::Additional,
        "key.example.",
        ResourceType::Tsig,
        DnsClass::Any.to_u16(),
        0,
        &vd3_valid,
      )
      .unwrap();
    raw_b.header_mut().flags_mut().set_response(false);
    assert_eq!(
      raw_b.finish(),
      Err(EncodeError::InvalidRdata(ResourceType::Tsig))
    );

    let mut raw_vd3_out = [0u8; 256];
    let mut raw_vd3_b = MessageBuilder::<8>::try_new(
      &mut raw_vd3_out,
      Header::response_for(&Header::query(0x1234)),
    )
    .unwrap();
    raw_vd3_b
      .push_record(
        RecordSection::Additional,
        "key.example.",
        ResourceType::Tsig,
        DnsClass::Any,
        0,
        &RdataWrite::Raw(&vd3_valid),
      )
      .unwrap();
    raw_vd3_b.header_mut().flags_mut().set_response(false);
    assert_eq!(
      raw_vd3_b.finish(),
      Err(EncodeError::InvalidRdata(ResourceType::Tsig))
    );

    // Raw TSIG with NoError and non-empty Other Data succeeds on request (QR clear)
    // and fails finish() on response (QR set) via both raw paths.
    let mut raw_req_out = [0u8; 256];
    let mut raw_req =
      MessageBuilder::<8>::try_new(&mut raw_req_out, Header::query(0x777A)).unwrap();
    raw_req
      .push_record(
        RecordSection::Additional,
        "key.example.",
        ResourceType::Tsig,
        DnsClass::Any,
        0,
        &RdataWrite::Raw(&raw_tsig_noerr_other),
      )
      .unwrap();
    let n_rrq = raw_req.finish().unwrap();
    let v_rrq = MessageView::try_parse(&raw_req_out[..n_rrq]).unwrap();
    assert_eq!(v_rrq.tsig().unwrap().unwrap().other_data(), &[1]);

    let mut raw_resp_out = [0u8; 256];
    let mut raw_resp = MessageBuilder::<8>::try_new(
      &mut raw_resp_out,
      Header::response_for(&Header::query(0x777A)),
    )
    .unwrap();
    raw_resp
      .push_record_raw_bytes(
        RecordSection::Additional,
        "key.example.",
        ResourceType::Tsig,
        DnsClass::Any.to_u16(),
        0,
        &raw_tsig_noerr_other,
      )
      .unwrap();
    assert_eq!(
      raw_resp.finish(),
      Err(EncodeError::InvalidRdata(ResourceType::Tsig))
    );
  }
}
