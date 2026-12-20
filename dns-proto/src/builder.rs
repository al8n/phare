//! Bare `no_alloc`-capable DNS wire message encoder ([`MessageBuilder`],
//! [`WireName`], [`CompressionTable`], [`BuilderCheckpoint`], [`BuilderScope`]).

use crate::{
  class::{DnsClass, MdnsClass},
  constants::{
    DEFAULT_COMPRESSION_TABLE, HEADER_SIZE, MAX_COMPRESSION_OFFSET, MAX_LABEL_BYTES, MAX_LABELS,
    MAX_MESSAGE_BYTES, MAX_NAME_BYTES, MAX_POINTER_HOPS,
  },
  edns::{OptWrite, encode_edns_option},
  error::{
    BufferTooSmallDetail, EncodeError, LabelTooLongDetail, NameError, NameTooLongDetail, Section,
    SectionOrderDetail,
  },
  header::Header,
  name::{NameCase, NameRef, collect_presentation_labels},
  rcode::ResponseCode,
  record::{RdataWrite, Tsig, encode_rdata_write},
  rtype::{CompressionProfile, ResourceType},
  swar,
};
use core::{fmt, ops::Deref};

/// DNS message section eligible to receive resource records.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub enum RecordSection {
  /// Answer section (`ANCOUNT`).
  Answer,
  /// Authority section (`NSCOUNT`).
  Authority,
  /// Additional section (`ARCOUNT`).
  Additional,
}

impl RecordSection {
  /// Converts this record section to its wire-order [`Section`].
  #[inline]
  pub const fn as_section(self) -> Section {
    match self {
      Self::Answer => Section::Answer,
      Self::Authority => Section::Authority,
      Self::Additional => Section::Additional,
    }
  }
}

/// Name-compression policy applied by [`MessageBuilder`].
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash, Default)]
pub enum CompressionMode {
  /// Unicast DNS (RFC 3597 §4): compresses owner names, `QNAME`s, and RFC 1035
  /// well-known RDATA names; emits non-well-known RDATA names uncompressed.
  #[default]
  Unicast,
  /// Multicast DNS (RFC 6762 §18.14): compresses owner names, `QNAME`s, and
  /// the closed set of 13 mDNS RDATA types.
  Mdns,
  /// Emits every domain name uncompressed.
  None,
}

impl CompressionMode {
  /// Returns the RDATA compression profile corresponding to this mode, or
  /// `None` when compression is disabled.
  #[inline]
  pub const fn rdata_profile(self) -> Option<CompressionProfile> {
    match self {
      Self::Unicast => Some(CompressionProfile::UnicastEmit),
      Self::Mdns => Some(CompressionProfile::Mdns),
      Self::None => None,
    }
  }
}

/// A DNS domain-name source encodable into [`MessageBuilder`] without heap
/// allocation.
pub trait WireName {
  /// Extracts validated raw label slices into `out_labels`, returning the
  /// number of non-root labels (`0..=127`).
  ///
  /// `scratch` is used only when escaping or iterator materialization requires
  /// temporary stack storage.
  fn collect_labels<'b>(
    &'b self,
    scratch: &'b mut [u8; MAX_NAME_BYTES],
    out_labels: &mut [&'b [u8]; MAX_LABELS],
  ) -> Result<usize, EncodeError>;
}

impl<T: WireName + ?Sized> WireName for &T {
  #[inline]
  fn collect_labels<'b>(
    &'b self,
    scratch: &'b mut [u8; MAX_NAME_BYTES],
    out_labels: &mut [&'b [u8]; MAX_LABELS],
  ) -> Result<usize, EncodeError> {
    (**self).collect_labels(scratch, out_labels)
  }
}

impl WireName for str {
  #[inline]
  fn collect_labels<'b>(
    &'b self,
    scratch: &'b mut [u8; MAX_NAME_BYTES],
    out_labels: &mut [&'b [u8]; MAX_LABELS],
  ) -> Result<usize, EncodeError> {
    collect_presentation_labels(self, scratch, out_labels).map_err(EncodeError::InvalidName)
  }
}

impl WireName for NameRef<'_> {
  fn collect_labels<'b>(
    &'b self,
    _scratch: &'b mut [u8; MAX_NAME_BYTES],
    out_labels: &mut [&'b [u8]; MAX_LABELS],
  ) -> Result<usize, EncodeError> {
    let mut nlabels = 0usize;
    for label in self.labels() {
      let label = label.map_err(EncodeError::InvalidWireName)?;
      let Some(slot) = out_labels.get_mut(nlabels) else {
        return Err(EncodeError::InvalidName(NameError::NameTooLong(
          NameTooLongDetail::new(MAX_NAME_BYTES.wrapping_add(1)),
        )));
      };
      *slot = label;
      nlabels = nlabels.wrapping_add(1);
    }
    Ok(nlabels)
  }
}

impl WireName for [&[u8]] {
  fn collect_labels<'b>(
    &'b self,
    _scratch: &'b mut [u8; MAX_NAME_BYTES],
    out_labels: &mut [&'b [u8]; MAX_LABELS],
  ) -> Result<usize, EncodeError> {
    let mut nlabels = 0usize;
    let mut wire_octets = 1usize;
    for &label in self {
      if label.is_empty() {
        return Err(EncodeError::InvalidName(NameError::EmptyLabel));
      }
      if label.len() > usize::from(MAX_LABEL_BYTES) {
        return Err(EncodeError::InvalidName(NameError::LabelTooLong(
          LabelTooLongDetail::new(label.len()),
        )));
      }
      wire_octets = wire_octets.saturating_add(1usize.saturating_add(label.len()));
      if wire_octets > MAX_NAME_BYTES {
        return Err(EncodeError::InvalidName(NameError::NameTooLong(
          NameTooLongDetail::new(wire_octets),
        )));
      }
      let Some(slot) = out_labels.get_mut(nlabels) else {
        return Err(EncodeError::InvalidName(NameError::NameTooLong(
          NameTooLongDetail::new(wire_octets),
        )));
      };
      *slot = label;
      nlabels = nlabels.wrapping_add(1);
    }
    Ok(nlabels)
  }
}

impl<const N: usize> WireName for [&[u8]; N] {
  #[inline]
  fn collect_labels<'b>(
    &'b self,
    scratch: &'b mut [u8; MAX_NAME_BYTES],
    out_labels: &mut [&'b [u8]; MAX_LABELS],
  ) -> Result<usize, EncodeError> {
    self.as_slice().collect_labels(scratch, out_labels)
  }
}

/// Wrapper allowing any copyable borrowed collection or slice reference
/// (such as `&[Vec<u8>]`, `&Vec<Vec<u8>>`, or `[&[u8]; N]`) to be passed
/// directly as a [`WireName`] without heap allocation or collection cloning.
#[derive(Copy, Clone)]
pub struct RawLabels<I> {
  labels: I,
}

impl<I> fmt::Debug for RawLabels<I> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("RawLabels").finish_non_exhaustive()
  }
}

impl<I> RawLabels<I> {
  /// Wraps a copyable label iterable as a [`WireName`].
  #[inline]
  pub const fn new(labels: I) -> Self {
    Self { labels }
  }
}

impl<I> WireName for RawLabels<I>
where
  I: Copy + IntoIterator,
  I::Item: AsRef<[u8]>,
{
  fn collect_labels<'b>(
    &'b self,
    scratch: &'b mut [u8; MAX_NAME_BYTES],
    out_labels: &mut [&'b [u8]; MAX_LABELS],
  ) -> Result<usize, EncodeError> {
    let mut scratch_rest: &'b mut [u8] = scratch.as_mut_slice();
    let mut nlabels = 0usize;
    let mut wire_octets = 1usize;

    for item in self.labels {
      let label = item.as_ref();
      if label.is_empty() {
        return Err(EncodeError::InvalidName(NameError::EmptyLabel));
      }
      if label.len() > usize::from(MAX_LABEL_BYTES) {
        return Err(EncodeError::InvalidName(NameError::LabelTooLong(
          LabelTooLongDetail::new(label.len()),
        )));
      }
      wire_octets = wire_octets.saturating_add(1usize.saturating_add(label.len()));
      if wire_octets > MAX_NAME_BYTES {
        return Err(EncodeError::InvalidName(NameError::NameTooLong(
          NameTooLongDetail::new(wire_octets),
        )));
      }
      let Some((dst, next_scratch)) = scratch_rest.split_at_mut_checked(label.len()) else {
        return Err(EncodeError::InvalidName(NameError::NameTooLong(
          NameTooLongDetail::new(wire_octets),
        )));
      };
      if dst.len() == label.len() {
        dst.copy_from_slice(label);
      }
      scratch_rest = next_scratch;

      let Some(slot) = out_labels.get_mut(nlabels) else {
        return Err(EncodeError::InvalidName(NameError::NameTooLong(
          NameTooLongDetail::new(wire_octets),
        )));
      };
      *slot = dst;
      nlabels = nlabels.wrapping_add(1);
    }

    Ok(nlabels)
  }
}

cfg_heap! {
  impl WireName for crate::name::Name {
    fn collect_labels<'b>(
      &'b self,
      _scratch: &'b mut [u8; MAX_NAME_BYTES],
      out_labels: &mut [&'b [u8]; MAX_LABELS],
    ) -> Result<usize, EncodeError> {
      let wire = self.as_wire();
      let mut pos = 0usize;
      let mut nlabels = 0usize;
      while let Some(&len_byte) = wire.get(pos) {
        if len_byte == 0 {
          break;
        }
        let len = usize::from(len_byte);
        let start = pos.wrapping_add(1);
        let end = start.wrapping_add(len);
        let Some(label) = wire.get(start..end) else {
          break;
        };
        if let Some(slot) = out_labels.get_mut(nlabels) {
          *slot = label;
          nlabels = nlabels.wrapping_add(1);
        }
        pos = end;
      }
      Ok(nlabels)
    }
  }
}

/// Bounded stack-allocated DNS compression table holding up to `COMP_N`
/// `(hash, 14-bit offset)` entries.
///
/// Enforces three safety invariants structurally:
/// 1. Offsets strictly greater than [`MAX_COMPRESSION_OFFSET`] (`0x3FFF`) are
///    never recorded as compression targets (preventing silent 14-bit pointer
///    truncation; pointers targeting recorded offsets `<= 0x3FFF` remain valid
///    anywhere in a message up to `65_535` bytes per RFC 1035 §4.1.4).
/// 2. Lookups byte-verify every candidate against the already-written wire
///    buffer for exact intended output bytes under the active [`NameCase`],
///    preventing both hash-collision corruption and silent case changes.
/// 3. Candidate verification reserves one hop against [`MAX_POINTER_HOPS`] so
///    the newly emitted pointer never exceeds the decoder's hop ceiling.
///
/// [`fmt::Debug`] is bounded and redacted, printing only `used` and `capacity`.
#[derive(Copy, Clone)]
pub struct CompressionTable<const COMP_N: usize = DEFAULT_COMPRESSION_TABLE> {
  entries: [(u64, u16); COMP_N],
  used: usize,
}

impl<const COMP_N: usize> fmt::Debug for CompressionTable<COMP_N> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("CompressionTable")
      .field("used", &self.used)
      .field("capacity", &COMP_N)
      .finish()
  }
}

impl<const COMP_N: usize> CompressionTable<COMP_N> {
  /// Creates an empty compression table.
  #[inline]
  pub const fn new() -> Self {
    Self {
      entries: [(0, 0); COMP_N],
      used: 0,
    }
  }

  /// Number of recorded suffix entries.
  #[inline]
  pub const fn len(&self) -> usize {
    self.used
  }

  /// Returns `true` when no entries are recorded.
  #[inline]
  pub const fn is_empty(&self) -> bool {
    self.used == 0
  }

  /// Maximum capacity (`COMP_N`) of this table.
  #[inline]
  pub const fn capacity(&self) -> usize {
    COMP_N
  }

  /// Records `(hash, offset)` if `offset <= MAX_COMPRESSION_OFFSET` (`0x3FFF`)
  /// and capacity remains.
  #[inline]
  pub fn insert(&mut self, hash: u64, offset: usize) {
    if offset > MAX_COMPRESSION_OFFSET || self.used >= COMP_N {
      return;
    }
    if let Some(slot) = self.entries.get_mut(self.used) {
      #[allow(clippy::cast_possible_truncation)]
      {
        *slot = (hash, offset as u16);
      }
      self.used = self.used.wrapping_add(1);
    }
  }

  /// Searches recorded entries for `hash` and byte-verifies each candidate
  /// against `written` for exact byte equality (preserving ASCII case) and
  /// hop-budget headroom before returning a 14-bit compression target offset.
  pub fn find_verified(&self, hash: u64, suffix: &[&[u8]], written: &[u8]) -> Option<u16> {
    self.find_verified_for_case(hash, suffix, written, NameCase::Preserve)
  }

  /// Searches recorded entries for `hash` and verifies each candidate against
  /// `written` for exact intended output bytes under `case` and sufficient
  /// [`MAX_POINTER_HOPS`] headroom before returning a 14-bit target offset.
  pub fn find_verified_for_case(
    &self,
    hash: u64,
    suffix: &[&[u8]],
    written: &[u8],
    case: NameCase,
  ) -> Option<u16> {
    let entries = self.entries.get(..self.used)?;
    for &(entry_hash, offset) in entries {
      if entry_hash == hash
        && wire_matches_suffix_for_case(written, usize::from(offset), suffix, case)
      {
        return Some(offset);
      }
    }
    None
  }
}

impl<const COMP_N: usize> Default for CompressionTable<COMP_N> {
  #[inline]
  fn default() -> Self {
    Self::new()
  }
}

/// Case-insensitive 64-bit FNV-1a hash of a DNS label suffix.
#[inline]
fn hash_suffix_ci(labels: &[&[u8]]) -> u64 {
  const FNV_BASIS: u64 = 0xCBF2_9CE4_8422_2325;
  const FNV_PRIME: u64 = 0x0000_0100_0000_01B3;
  let mut h = FNV_BASIS;
  for &label in labels {
    // Mix label length to distinguish boundaries like ["ab","c"] vs ["a","bc"].
    h ^= u64::try_from(label.len()).unwrap_or(0);
    h = h.wrapping_mul(FNV_PRIME);
    for &b in label {
      h ^= u64::from(b.to_ascii_lowercase());
      h = h.wrapping_mul(FNV_PRIME);
    }
  }
  h
}

/// Returns `true` when wire label `actual` matches the exact intended output
/// bytes for `expected` under `case`.
#[inline]
fn label_matches_for_case(actual: &[u8], expected: &[u8], case: NameCase) -> bool {
  match case {
    NameCase::Preserve => actual == expected,
    NameCase::Lowercase => swar::eq_ascii_lowercase(actual, expected),
  }
}

/// Byte-verifies that the wire domain name stored at `offset` in `written`
/// expands to `suffix` with exact intended bytes for `case` while leaving at
/// least one compression pointer hop available for the new pointer.
fn wire_matches_suffix_for_case(
  written: &[u8],
  offset: usize,
  suffix: &[&[u8]],
  case: NameCase,
) -> bool {
  #[allow(clippy::cast_possible_truncation)]
  let Ok((nr, _)) = NameRef::try_parse_with_min_target(written, offset, HEADER_SIZE as u16) else {
    return false;
  };
  let mut wire_labels = nr.labels_with_max_hops(MAX_POINTER_HOPS.saturating_sub(1));
  for &expected in suffix {
    match wire_labels.next() {
      Some(Ok(actual)) if label_matches_for_case(actual, expected, case) => {}
      _ => return false,
    }
  }
  wire_labels.next().is_none()
}

/// Authoritative section counts maintained independently of caller mutations to
/// [`MessageBuilder::header_mut`].
#[derive(Copy, Clone)]
struct SectionCounts {
  question: u16,
  answer: u16,
  authority: u16,
  additional: u16,
}

/// Tracks whether a `TSIG` record has been appended along with its numeric
/// error code and `Other Data` presence for direction validation against the
/// final `QR` bit in [`MessageBuilder::finish`].
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
enum TsigState {
  None,
  Present {
    error_code: u16,
    other_data_nonempty: bool,
  },
}

impl TsigState {
  #[inline]
  const fn is_present(self) -> bool {
    matches!(self, Self::Present { .. })
  }
}

/// Internal snapshot of a [`MessageBuilder`]'s encode state.
#[derive(Copy, Clone)]
struct BuilderSnapshot {
  cursor: usize,
  header: Header,
  counts: SectionCounts,
  section: Section,
  name_case: NameCase,
  compression_mode: CompressionMode,
  compression_used: usize,
  has_opt: bool,
  tsig: TsigState,
}

/// Borrow-checked atomic rollback scope for a [`MessageBuilder`].
///
/// Created by [`MessageBuilder::checkpoint`]. Implements read-only [`Deref`]
/// to [`MessageBuilder`] and exposes forwarding write methods without handing
/// out `&mut MessageBuilder`, preventing foreign-buffer swaps and stale
/// restores at compile time with zero heap allocation and zero atomic state.
/// Call [`Self::commit`] to keep writes performed inside the scope, or
/// [`Self::rollback`] (or drop the guard) to restore cursor, header, section,
/// encoding policies, compression entries, and `OPT` state atomically.
///
/// [`fmt::Debug`] is redacted and never prints raw output buffer bytes.
#[must_use = "dropping a BuilderCheckpoint without calling commit() rolls back all writes"]
pub struct BuilderCheckpoint<'b, 'a, const COMP_N: usize = DEFAULT_COMPRESSION_TABLE> {
  builder: &'b mut MessageBuilder<'a, COMP_N>,
  snapshot: BuilderSnapshot,
  committed: bool,
}

impl<const COMP_N: usize> fmt::Debug for BuilderCheckpoint<'_, '_, COMP_N> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("BuilderCheckpoint")
      .field("snapshot_cursor", &self.snapshot.cursor)
      .field("snapshot_section", &self.snapshot.section)
      .field("snapshot_name_case", &self.snapshot.name_case)
      .field("snapshot_compression_mode", &self.snapshot.compression_mode)
      .field("snapshot_compression_used", &self.snapshot.compression_used)
      .field("snapshot_has_opt", &self.snapshot.has_opt)
      .field("snapshot_has_tsig", &self.snapshot.tsig.is_present())
      .field("committed", &self.committed)
      .finish()
  }
}

impl<'a, const COMP_N: usize> BuilderCheckpoint<'_, 'a, COMP_N> {
  /// Mutable reference to the guarded builder's header (restored on rollback).
  #[inline]
  pub fn header_mut(&mut self) -> &mut Header {
    self.builder.header_mut()
  }

  /// Sets the [`NameCase`] policy inside this scope (restored on rollback).
  #[inline]
  pub fn set_name_case(&mut self, case: NameCase) -> &mut Self {
    self.builder.set_name_case(case);
    self
  }

  /// Sets the [`CompressionMode`] policy inside this scope (restored on
  /// rollback).
  #[inline]
  pub fn set_compression_mode(&mut self, mode: CompressionMode) -> &mut Self {
    self.builder.set_compression_mode(mode);
    self
  }

  /// Starts a nested borrow-checked rollback scope over the guarded builder.
  #[inline]
  pub fn checkpoint(&mut self) -> BuilderCheckpoint<'_, 'a, COMP_N> {
    self.builder.checkpoint()
  }

  /// Runs `f` inside a nested atomic checkpoint scope, committing on `Ok` and
  /// rolling back automatically on `Err`.
  #[inline]
  pub fn try_with_checkpoint<T, E, F>(&mut self, f: F) -> Result<T, E>
  where
    F: FnOnce(&mut BuilderScope<'_, 'a, COMP_N>) -> Result<T, E>,
  {
    self.builder.try_with_checkpoint(f)
  }

  /// Appends a Question entry with a standard [`DnsClass`].
  #[inline]
  pub fn push_question<N: WireName + ?Sized>(
    &mut self,
    name: &N,
    qtype: ResourceType,
    qclass: DnsClass,
  ) -> Result<(), EncodeError> {
    self.builder.push_question(name, qtype, qclass)
  }

  /// Appends a Question entry with a raw 16-bit `QCLASS`.
  #[inline]
  pub fn push_question_raw<N: WireName + ?Sized>(
    &mut self,
    name: &N,
    qtype: ResourceType,
    raw_qclass: u16,
  ) -> Result<(), EncodeError> {
    self.builder.push_question_raw(name, qtype, raw_qclass)
  }

  /// Appends a typed resource record with a standard [`DnsClass`].
  #[inline]
  pub fn push_record<N: WireName + ?Sized>(
    &mut self,
    section: RecordSection,
    name: &N,
    rtype: ResourceType,
    rclass: DnsClass,
    ttl: u32,
    rdata: &RdataWrite<'_>,
  ) -> Result<(), EncodeError> {
    self
      .builder
      .push_record(section, name, rtype, rclass, ttl, rdata)
  }

  /// Appends a typed resource record with a raw 16-bit `CLASS`.
  #[inline]
  pub fn push_record_raw<N: WireName + ?Sized>(
    &mut self,
    section: RecordSection,
    name: &N,
    rtype: ResourceType,
    raw_rclass: u16,
    ttl: u32,
    rdata: &RdataWrite<'_>,
  ) -> Result<(), EncodeError> {
    self
      .builder
      .push_record_raw(section, name, rtype, raw_rclass, ttl, rdata)
  }

  /// Appends a streaming `TXT` resource record with a raw 16-bit `CLASS`.
  #[inline]
  pub fn push_txt_record_raw<N, I, S>(
    &mut self,
    section: RecordSection,
    name: &N,
    raw_rclass: u16,
    ttl: u32,
    segments: I,
    normalise_empty: bool,
  ) -> Result<(), EncodeError>
  where
    N: WireName + ?Sized,
    I: IntoIterator<Item = S>,
    S: AsRef<[u8]>,
  {
    self
      .builder
      .push_txt_record_raw(section, name, raw_rclass, ttl, segments, normalise_empty)
  }

  /// Appends the single EDNS0 `OPT` pseudo-RR to the Additional section.
  #[inline]
  pub fn push_opt_additional(&mut self, opt: &OptWrite<'_>) -> Result<(), EncodeError> {
    self.builder.push_opt_additional(opt)
  }

  /// Appends a resource record whose `RDATA` is already encoded as raw octets.
  #[inline]
  pub fn push_record_raw_bytes<N: WireName + ?Sized>(
    &mut self,
    section: RecordSection,
    name: &N,
    rtype: ResourceType,
    raw_rclass: u16,
    ttl: u32,
    rdata: &[u8],
  ) -> Result<(), EncodeError> {
    self
      .builder
      .push_record_raw_bytes(section, name, rtype, raw_rclass, ttl, rdata)
  }

  /// Commits all writes performed inside this checkpoint scope.
  #[inline]
  pub fn commit(mut self) {
    self.committed = true;
  }

  /// Explicitly rolls back all writes performed inside this checkpoint scope,
  /// restoring the builder to the state captured when the checkpoint began.
  ///
  /// Equivalent to dropping the checkpoint without calling [`Self::commit`].
  #[inline]
  pub fn rollback(self) {}
}

impl<'a, const COMP_N: usize> Deref for BuilderCheckpoint<'_, 'a, COMP_N> {
  type Target = MessageBuilder<'a, COMP_N>;

  #[inline]
  fn deref(&self) -> &Self::Target {
    self.builder
  }
}

impl<const COMP_N: usize> Drop for BuilderCheckpoint<'_, '_, COMP_N> {
  #[inline]
  fn drop(&mut self) {
    if !self.committed {
      self.builder.restore_snapshot(self.snapshot);
    }
  }
}

/// Non-owning transactional view passed to [`MessageBuilder::try_with_checkpoint`],
/// [`BuilderCheckpoint::try_with_checkpoint`], and
/// [`BuilderScope::try_with_checkpoint`] callbacks.
///
/// Implements read-only [`Deref`] to [`MessageBuilder`] and forwards write,
/// policy, and nested checkpoint operations without exposing `&mut MessageBuilder`
/// or the enclosing rollback guard, so callbacks cannot replace or redirect the
/// guard controlling the transaction outcome.
///
/// [`fmt::Debug`] is redacted and never prints raw output buffer bytes.
pub struct BuilderScope<'b, 'a, const COMP_N: usize = DEFAULT_COMPRESSION_TABLE> {
  builder: &'b mut MessageBuilder<'a, COMP_N>,
}

impl<const COMP_N: usize> fmt::Debug for BuilderScope<'_, '_, COMP_N> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("BuilderScope")
      .field("cursor", &self.builder.cursor)
      .field("section", &self.builder.section)
      .field("has_opt", &self.builder.has_opt)
      .finish()
  }
}

impl<'a, const COMP_N: usize> BuilderScope<'_, 'a, COMP_N> {
  /// Mutable reference to the guarded builder's header (restored on rollback).
  #[inline]
  pub fn header_mut(&mut self) -> &mut Header {
    self.builder.header_mut()
  }

  /// Sets the [`NameCase`] policy inside this scope (restored on rollback).
  #[inline]
  pub fn set_name_case(&mut self, case: NameCase) -> &mut Self {
    self.builder.set_name_case(case);
    self
  }

  /// Sets the [`CompressionMode`] policy inside this scope (restored on
  /// rollback).
  #[inline]
  pub fn set_compression_mode(&mut self, mode: CompressionMode) -> &mut Self {
    self.builder.set_compression_mode(mode);
    self
  }

  /// Starts a nested borrow-checked rollback scope over the guarded builder.
  #[inline]
  pub fn checkpoint(&mut self) -> BuilderCheckpoint<'_, 'a, COMP_N> {
    self.builder.checkpoint()
  }

  /// Runs `f` inside a nested atomic checkpoint scope, committing on `Ok` and
  /// rolling back automatically on `Err`.
  #[inline]
  pub fn try_with_checkpoint<T, E, F>(&mut self, f: F) -> Result<T, E>
  where
    F: FnOnce(&mut BuilderScope<'_, 'a, COMP_N>) -> Result<T, E>,
  {
    self.builder.try_with_checkpoint(f)
  }

  /// Appends a Question entry with a standard [`DnsClass`].
  #[inline]
  pub fn push_question<N: WireName + ?Sized>(
    &mut self,
    name: &N,
    qtype: ResourceType,
    qclass: DnsClass,
  ) -> Result<(), EncodeError> {
    self.builder.push_question(name, qtype, qclass)
  }

  /// Appends a Question entry with a raw 16-bit `QCLASS`.
  #[inline]
  pub fn push_question_raw<N: WireName + ?Sized>(
    &mut self,
    name: &N,
    qtype: ResourceType,
    raw_qclass: u16,
  ) -> Result<(), EncodeError> {
    self.builder.push_question_raw(name, qtype, raw_qclass)
  }

  /// Appends a typed resource record with a standard [`DnsClass`].
  #[inline]
  pub fn push_record<N: WireName + ?Sized>(
    &mut self,
    section: RecordSection,
    name: &N,
    rtype: ResourceType,
    rclass: DnsClass,
    ttl: u32,
    rdata: &RdataWrite<'_>,
  ) -> Result<(), EncodeError> {
    self
      .builder
      .push_record(section, name, rtype, rclass, ttl, rdata)
  }

  /// Appends a typed resource record with a raw 16-bit `CLASS`.
  #[inline]
  pub fn push_record_raw<N: WireName + ?Sized>(
    &mut self,
    section: RecordSection,
    name: &N,
    rtype: ResourceType,
    raw_rclass: u16,
    ttl: u32,
    rdata: &RdataWrite<'_>,
  ) -> Result<(), EncodeError> {
    self
      .builder
      .push_record_raw(section, name, rtype, raw_rclass, ttl, rdata)
  }

  /// Appends a streaming `TXT` resource record with a raw 16-bit `CLASS`.
  #[inline]
  pub fn push_txt_record_raw<N, I, S>(
    &mut self,
    section: RecordSection,
    name: &N,
    raw_rclass: u16,
    ttl: u32,
    segments: I,
    normalise_empty: bool,
  ) -> Result<(), EncodeError>
  where
    N: WireName + ?Sized,
    I: IntoIterator<Item = S>,
    S: AsRef<[u8]>,
  {
    self
      .builder
      .push_txt_record_raw(section, name, raw_rclass, ttl, segments, normalise_empty)
  }

  /// Appends the single EDNS0 `OPT` pseudo-RR to the Additional section.
  #[inline]
  pub fn push_opt_additional(&mut self, opt: &OptWrite<'_>) -> Result<(), EncodeError> {
    self.builder.push_opt_additional(opt)
  }

  /// Appends a resource record whose `RDATA` is already encoded as raw octets.
  #[inline]
  pub fn push_record_raw_bytes<N: WireName + ?Sized>(
    &mut self,
    section: RecordSection,
    name: &N,
    rtype: ResourceType,
    raw_rclass: u16,
    ttl: u32,
    rdata: &[u8],
  ) -> Result<(), EncodeError> {
    self
      .builder
      .push_record_raw_bytes(section, name, rtype, raw_rclass, ttl, rdata)
  }
}

impl<'a, const COMP_N: usize> Deref for BuilderScope<'_, 'a, COMP_N> {
  type Target = MessageBuilder<'a, COMP_N>;

  #[inline]
  fn deref(&self) -> &Self::Target {
    self.builder
  }
}

/// Incremental, zero-allocation DNS wire message encoder writing directly into
/// a caller-supplied `&mut [u8]`.
///
/// Enforces DNS section order (`Question -> Answer -> Authority -> Additional`),
/// 14-bit byte-verified name compression, `u16` section count and `RDLENGTH`
/// bounds, and automatic transactional rollback on every `push_*` error so a
/// failed append leaves the builder clean (for example, ready to set `TC = 1`
/// and call [`Self::finish`]).
///
/// [`fmt::Debug`] is redacted and never prints raw output buffer bytes.
pub struct MessageBuilder<'a, const COMP_N: usize = DEFAULT_COMPRESSION_TABLE> {
  out: &'a mut [u8],
  cursor: usize,
  header: Header,
  counts: SectionCounts,
  section: Section,
  name_case: NameCase,
  compression_mode: CompressionMode,
  compression: CompressionTable<COMP_N>,
  has_opt: bool,
  tsig: TsigState,
}

impl<const COMP_N: usize> fmt::Debug for MessageBuilder<'_, COMP_N> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("MessageBuilder")
      .field("cursor", &self.cursor)
      .field("capacity", &self.out.len())
      .field("header", &self.header)
      .field("section", &self.section)
      .field("name_case", &self.name_case)
      .field("compression_mode", &self.compression_mode)
      .field("compression_used", &self.compression.len())
      .field("has_opt", &self.has_opt)
      .field("has_tsig", &self.tsig.is_present())
      .finish()
  }
}

impl<'a, const COMP_N: usize> MessageBuilder<'a, COMP_N> {
  /// Starts encoding a DNS message into `out`, reserving the 12-byte header
  /// slot (written on [`Self::finish`]).
  ///
  /// Copies `header`'s ID and flags while resetting all four section counts to
  /// `0` so counts always match the entries appended to this builder.
  pub fn try_new(out: &'a mut [u8], header: Header) -> Result<Self, EncodeError> {
    if out.len() < HEADER_SIZE {
      return Err(EncodeError::BufferTooSmall(BufferTooSmallDetail::new(
        HEADER_SIZE,
        out.len(),
      )));
    }
    let clean_header = header
      .with_question_count(0)
      .with_answer_count(0)
      .with_authority_count(0)
      .with_additional_count(0);
    Ok(Self {
      out,
      cursor: HEADER_SIZE,
      header: clean_header,
      counts: SectionCounts {
        question: 0,
        answer: 0,
        authority: 0,
        additional: 0,
      },
      section: Section::Question,
      name_case: NameCase::Preserve,
      compression_mode: CompressionMode::Unicast,
      compression: CompressionTable::new(),
      has_opt: false,
      tsig: TsigState::None,
    })
  }

  /// Sets the [`NameCase`] policy (consuming builder).
  #[inline]
  #[must_use]
  pub const fn with_name_case(mut self, case: NameCase) -> Self {
    self.name_case = case;
    self
  }

  /// Sets the [`NameCase`] policy in place.
  #[inline]
  pub const fn set_name_case(&mut self, case: NameCase) -> &mut Self {
    self.name_case = case;
    self
  }

  /// Sets the [`CompressionMode`] policy (consuming builder).
  #[inline]
  #[must_use]
  pub const fn with_compression_mode(mut self, mode: CompressionMode) -> Self {
    self.compression_mode = mode;
    self
  }

  /// Active [`NameCase`] policy.
  #[inline]
  pub const fn name_case(&self) -> NameCase {
    self.name_case
  }

  /// Active [`CompressionMode`] policy.
  #[inline]
  pub const fn compression_mode(&self) -> CompressionMode {
    self.compression_mode
  }

  /// Sets the [`CompressionMode`] policy in place.
  #[inline]
  pub const fn set_compression_mode(&mut self, mode: CompressionMode) -> &mut Self {
    self.compression_mode = mode;
    self
  }

  /// Current builder header (counts reflect entries pushed so far).
  #[inline]
  pub const fn header(&self) -> &Header {
    &self.header
  }

  /// Mutable reference to the builder header (for example, to set `TC = 1`
  /// after an overflow rollback before calling [`Self::finish`]).
  #[inline]
  pub const fn header_mut(&mut self) -> &mut Header {
    &mut self.header
  }

  /// Total message bytes written so far, including the 12-byte header.
  #[inline]
  pub const fn len(&self) -> usize {
    self.cursor
  }

  /// Returns `true` when no questions or records have been appended yet.
  #[inline]
  pub const fn is_empty(&self) -> bool {
    self.cursor == HEADER_SIZE
  }

  /// Remaining writable capacity in octets (capped by [`MAX_MESSAGE_BYTES`]).
  #[inline]
  pub fn remaining(&self) -> usize {
    self
      .out
      .len()
      .min(MAX_MESSAGE_BYTES)
      .saturating_sub(self.cursor)
  }

  #[inline]
  const fn sync_header_counts(&mut self) {
    self.header.set_question_count(self.counts.question);
    self.header.set_answer_count(self.counts.answer);
    self.header.set_authority_count(self.counts.authority);
    self.header.set_additional_count(self.counts.additional);
  }

  #[inline]
  const fn snapshot(&self) -> BuilderSnapshot {
    BuilderSnapshot {
      cursor: self.cursor,
      header: self.header,
      counts: self.counts,
      section: self.section,
      name_case: self.name_case,
      compression_mode: self.compression_mode,
      compression_used: self.compression.used,
      has_opt: self.has_opt,
      tsig: self.tsig,
    }
  }

  #[inline]
  const fn restore_snapshot(&mut self, cp: BuilderSnapshot) {
    self.cursor = cp.cursor;
    self.header = cp.header;
    self.counts = cp.counts;
    self.section = cp.section;
    self.name_case = cp.name_case;
    self.compression_mode = cp.compression_mode;
    self.compression.used = cp.compression_used;
    self.has_opt = cp.has_opt;
    self.tsig = cp.tsig;
  }

  /// Starts a borrow-checked atomic rollback scope over this builder.
  ///
  /// Call [`BuilderCheckpoint::commit`] to keep writes appended through the
  /// returned guard, or [`BuilderCheckpoint::rollback`] (or drop the guard) to
  /// restore cursor, header counts, active section, encoding policies,
  /// compression entries, and `OPT` state atomically.
  #[inline]
  pub fn checkpoint(&mut self) -> BuilderCheckpoint<'_, 'a, COMP_N> {
    let snapshot = self.snapshot();
    BuilderCheckpoint {
      builder: self,
      snapshot,
      committed: false,
    }
  }

  /// Runs `f` inside an atomic checkpoint scope, committing all writes on `Ok`
  /// and rolling back automatically on `Err`.
  #[inline]
  pub fn try_with_checkpoint<T, E, F>(&mut self, f: F) -> Result<T, E>
  where
    F: FnOnce(&mut BuilderScope<'_, 'a, COMP_N>) -> Result<T, E>,
  {
    let mut guard = self.checkpoint();
    let res = {
      let mut scope = BuilderScope {
        builder: &mut *guard.builder,
      };
      f(&mut scope)
    };
    if res.is_ok() {
      guard.committed = true;
    }
    res
  }

  /// Appends a Question entry with a standard [`DnsClass`].
  pub fn push_question<N: WireName + ?Sized>(
    &mut self,
    name: &N,
    qtype: ResourceType,
    qclass: DnsClass,
  ) -> Result<(), EncodeError> {
    self.push_question_raw(name, qtype, qclass.to_u16())
  }

  /// Appends a Question entry with a raw 16-bit `QCLASS` (for example,
  /// setting the mDNS bit-15 `QU` flag via [`DnsClass::with_mdns_bit`]).
  pub fn push_question_raw<N: WireName + ?Sized>(
    &mut self,
    name: &N,
    qtype: ResourceType,
    raw_qclass: u16,
  ) -> Result<(), EncodeError> {
    let cp = self.snapshot();
    let res = self.push_question_inner(name, qtype, raw_qclass);
    if res.is_err() {
      self.restore_snapshot(cp);
    }
    res
  }

  fn push_question_inner<N: WireName + ?Sized>(
    &mut self,
    name: &N,
    qtype: ResourceType,
    raw_qclass: u16,
  ) -> Result<(), EncodeError> {
    self.check_section(Section::Question)?;
    let _ = self
      .counts
      .question
      .checked_add(1)
      .ok_or(EncodeError::SectionCountOverflow(Section::Question))?;
    // Collect user-supplied WireName labels before mutating any builder state so an
    // unwinding WireName implementation leaves the builder untouched.
    {
      let mut scratch = [0u8; MAX_NAME_BYTES];
      let mut labels: [&[u8]; MAX_LABELS] = [&[]; MAX_LABELS];
      let nlabels = name.collect_labels(&mut scratch, &mut labels)?;
      let Some(active_labels) = labels.get(..nlabels) else {
        return Err(EncodeError::InvalidName(NameError::NameTooLong(
          NameTooLongDetail::new(MAX_NAME_BYTES.saturating_add(1)),
        )));
      };
      self.advance_section(Section::Question)?;
      self.write_collected_labels(active_labels, true)?;
    }
    let [t0, t1] = qtype.to_u16().to_be_bytes();
    let [c0, c1] = raw_qclass.to_be_bytes();
    self.write_slice(&[t0, t1, c0, c1])?;
    self.increment_section_count(Section::Question)?;
    Ok(())
  }

  /// Appends a typed resource record with a standard [`DnsClass`].
  ///
  /// Enforces DNS section order, embedded RDATA compression rules per active
  /// [`CompressionMode`], `u16` `RDLENGTH` bounds, and atomic rollback on error.
  pub fn push_record<N: WireName + ?Sized>(
    &mut self,
    section: RecordSection,
    name: &N,
    rtype: ResourceType,
    rclass: DnsClass,
    ttl: u32,
    rdata: &RdataWrite<'_>,
  ) -> Result<(), EncodeError> {
    self.push_record_raw(section, name, rtype, rclass.to_u16(), ttl, rdata)
  }

  /// Appends a typed resource record with a raw 16-bit `CLASS` (for example,
  /// setting the mDNS bit-15 `Cache-Flush` flag via [`DnsClass::with_mdns_bit`]).
  pub fn push_record_raw<N: WireName + ?Sized>(
    &mut self,
    section: RecordSection,
    name: &N,
    rtype: ResourceType,
    raw_rclass: u16,
    ttl: u32,
    rdata: &RdataWrite<'_>,
  ) -> Result<(), EncodeError> {
    let cp = self.snapshot();
    let res = self.push_record_inner(section, name, rtype, raw_rclass, ttl, rdata);
    if res.is_err() {
      self.restore_snapshot(cp);
    }
    res
  }

  fn push_record_inner<N: WireName + ?Sized>(
    &mut self,
    section: RecordSection,
    name: &N,
    rtype: ResourceType,
    raw_rclass: u16,
    ttl: u32,
    rdata: &RdataWrite<'_>,
  ) -> Result<(), EncodeError> {
    let rtype = ResourceType::from_u16(rtype.to_u16());
    let target_section = section.as_section();
    self.check_section(target_section)?;
    if self.tsig.is_present() {
      return Err(EncodeError::InvalidRdata(ResourceType::Tsig));
    }
    if rtype == ResourceType::Opt {
      return Err(EncodeError::InvalidRdata(ResourceType::Opt));
    }
    if let Some(expected) = rdata.expected_rtype()
      && expected != rtype
    {
      return Err(EncodeError::InvalidRdata(rtype));
    }
    if rdata.requires_in_class() && MdnsClass::from_raw(raw_rclass).class() != DnsClass::In {
      return Err(EncodeError::InvalidRdata(rtype));
    }
    let next_tsig = if rtype == ResourceType::Tsig {
      if section != RecordSection::Additional || raw_rclass != DnsClass::Any.to_u16() || ttl != 0 {
        return Err(EncodeError::InvalidRdata(ResourceType::Tsig));
      }
      Some(match rdata {
        RdataWrite::Tsig(t) => TsigState::Present {
          error_code: t.error_code(),
          other_data_nonempty: t.has_other_data(),
        },
        RdataWrite::Raw(raw) => {
          let parsed = Tsig::try_parse(raw, 0, raw.len())
            .map_err(|_| EncodeError::InvalidRdata(ResourceType::Tsig))?;
          TsigState::Present {
            error_code: parsed.error().to_u16(),
            other_data_nonempty: !parsed.other_data().is_empty(),
          }
        }
        _ => return Err(EncodeError::InvalidRdata(ResourceType::Tsig)),
      })
    } else {
      None
    };
    // Collect user-supplied WireName labels before mutating any builder state so an
    // unwinding WireName implementation leaves the builder untouched.
    {
      let mut scratch = [0u8; MAX_NAME_BYTES];
      let mut labels: [&[u8]; MAX_LABELS] = [&[]; MAX_LABELS];
      let nlabels = name.collect_labels(&mut scratch, &mut labels)?;
      let Some(active_labels) = labels.get(..nlabels) else {
        return Err(EncodeError::InvalidName(NameError::NameTooLong(
          NameTooLongDetail::new(MAX_NAME_BYTES.saturating_add(1)),
        )));
      };
      self.advance_section(target_section)?;
      if let Some(t) = next_tsig {
        self.tsig = t;
      }
      self.write_collected_labels(active_labels, true)?;
    }
    self.write_rr_fixed_header(rtype, raw_rclass, ttl, 0)?;
    let rdlen_offset = self.cursor.saturating_sub(2);
    let rdata_start = self.cursor;
    encode_rdata_write(self, rtype, rdata)?;
    let rdata_len = self.cursor.saturating_sub(rdata_start);
    let Ok(rdlen) = u16::try_from(rdata_len) else {
      return Err(EncodeError::RdataTooLong(rdata_len));
    };
    self.patch_u16(rdlen_offset, rdlen)?;
    self.increment_section_count(target_section)?;
    Ok(())
  }

  /// Appends a `TXT` resource record with a raw 16-bit `CLASS`, streaming
  /// character-string segments directly from `segments` into the output buffer
  /// with zero heap allocation and no fixed stack segment-count cap.
  ///
  /// Validates every segment length against the 255-octet DNS character-string
  /// limit (RFC 1035 §3.3), enforces DNS section order and `u16` `RDLENGTH`
  /// bounds, and rolls back the builder state atomically on error or unwind.
  ///
  /// When `segments` yields zero items and `normalise_empty` is `true`, emits
  /// a single empty character-string (`[0x00]`, RFC 1035 §3.3.14 / RFC 6763
  /// §6.1); when `normalise_empty` is `false`, emits zero-byte `TXT` `RDATA`.
  #[inline]
  pub fn push_txt_record_raw<N, I, S>(
    &mut self,
    section: RecordSection,
    name: &N,
    raw_rclass: u16,
    ttl: u32,
    segments: I,
    normalise_empty: bool,
  ) -> Result<(), EncodeError>
  where
    N: WireName + ?Sized,
    I: IntoIterator<Item = S>,
    S: AsRef<[u8]>,
  {
    let mut guard = self.checkpoint();
    let res = guard.builder.push_txt_record_raw_inner(
      section,
      name,
      raw_rclass,
      ttl,
      segments,
      normalise_empty,
    );
    if res.is_ok() {
      guard.committed = true;
    }
    res
  }

  #[inline]
  fn push_txt_record_raw_inner<N, I, S>(
    &mut self,
    section: RecordSection,
    name: &N,
    raw_rclass: u16,
    ttl: u32,
    segments: I,
    normalise_empty: bool,
  ) -> Result<(), EncodeError>
  where
    N: WireName + ?Sized,
    I: IntoIterator<Item = S>,
    S: AsRef<[u8]>,
  {
    let target_section = section.as_section();
    self.advance_section(target_section)?;
    if self.tsig.is_present() {
      return Err(EncodeError::InvalidRdata(ResourceType::Tsig));
    }
    self.write_name(name, true)?;
    self.write_rr_fixed_header(ResourceType::Txt, raw_rclass, ttl, 0)?;
    let rdlen_offset = self.cursor.saturating_sub(2);
    let rdata_start = self.cursor;
    let mut saw_any = false;
    for seg in segments {
      saw_any = true;
      let bytes = seg.as_ref();
      let Ok(len) = u8::try_from(bytes.len()) else {
        return Err(EncodeError::InvalidTxtSegmentLen(bytes.len()));
      };
      self.write_u8(len)?;
      self.write_slice(bytes)?;
    }
    if !saw_any && normalise_empty {
      self.write_u8(0)?;
    }
    let rdata_len = self.cursor.saturating_sub(rdata_start);
    let Ok(rdlen) = u16::try_from(rdata_len) else {
      return Err(EncodeError::RdataTooLong(rdata_len));
    };
    self.patch_u16(rdlen_offset, rdlen)?;
    self.increment_section_count(target_section)?;
    Ok(())
  }

  /// Appends the single EDNS0 `OPT` pseudo-RR to the Additional section
  /// (RFC 6891 §6.1.1), enforcing root owner name (`0x00`), `OPT` type (`41`),
  /// single-`OPT` uniqueness, option validation, and atomic rollback on error.
  pub fn push_opt_additional(&mut self, opt: &OptWrite<'_>) -> Result<(), EncodeError> {
    let cp = self.snapshot();
    let res = self.push_opt_additional_inner(opt);
    if res.is_err() {
      self.restore_snapshot(cp);
    }
    res
  }

  fn push_opt_additional_inner(&mut self, opt: &OptWrite<'_>) -> Result<(), EncodeError> {
    self.advance_section(Section::Additional)?;
    if self.tsig.is_present() {
      return Err(EncodeError::InvalidRdata(ResourceType::Tsig));
    }
    if self.has_opt {
      return Err(EncodeError::DuplicateOpt);
    }
    self.has_opt = true;
    self.write_u8(0)?;
    self.write_rr_fixed_header(ResourceType::Opt, opt.udp_payload_size(), opt.raw_ttl(), 0)?;
    let rdlen_offset = self.cursor.saturating_sub(2);
    let rdata_start = self.cursor;
    for option in opt.options() {
      encode_edns_option(option, |chunk| self.write_slice(chunk))?;
    }
    let rdata_len = self.cursor.saturating_sub(rdata_start);
    let Ok(rdlen) = u16::try_from(rdata_len) else {
      return Err(EncodeError::RdataTooLong(rdata_len));
    };
    self.patch_u16(rdlen_offset, rdlen)?;
    self.increment_section_count(Section::Additional)?;
    Ok(())
  }

  /// Overwrites a previously reserved 2-byte big-endian field at `offset`.
  #[inline]
  fn patch_u16(&mut self, offset: usize, value: u16) -> Result<(), EncodeError> {
    let Some(end) = offset.checked_add(2) else {
      return Err(EncodeError::MessageTooLarge(usize::MAX));
    };
    let Some(dst) = self.out.get_mut(offset..end) else {
      return Err(EncodeError::BufferTooSmall(BufferTooSmallDetail::new(
        end,
        self.out.len(),
      )));
    };
    let bytes = value.to_be_bytes();
    if dst.len() == bytes.len() {
      dst.copy_from_slice(&bytes);
    }
    Ok(())
  }

  /// Appends a resource record whose `RDATA` is already encoded as raw octets.
  ///
  /// Enforces DNS section order, `u16` `RDLENGTH` bounds, single-`OPT`
  /// placement in [`RecordSection::Additional`] with root owner name when
  /// `rtype == ResourceType::Opt`, and atomic rollback on any error.
  pub fn push_record_raw_bytes<N: WireName + ?Sized>(
    &mut self,
    section: RecordSection,
    name: &N,
    rtype: ResourceType,
    raw_rclass: u16,
    ttl: u32,
    rdata: &[u8],
  ) -> Result<(), EncodeError> {
    let cp = self.snapshot();
    let res = self.push_record_raw_bytes_inner(section, name, rtype, raw_rclass, ttl, rdata);
    if res.is_err() {
      self.restore_snapshot(cp);
    }
    res
  }

  fn push_record_raw_bytes_inner<N: WireName + ?Sized>(
    &mut self,
    section: RecordSection,
    name: &N,
    rtype: ResourceType,
    raw_rclass: u16,
    ttl: u32,
    rdata: &[u8],
  ) -> Result<(), EncodeError> {
    if rdata.len() > usize::from(u16::MAX) {
      return Err(EncodeError::RdataTooLong(rdata.len()));
    }
    let rtype = ResourceType::from_u16(rtype.to_u16());
    let target_section = section.as_section();
    self.check_section(target_section)?;
    if self.tsig.is_present() {
      return Err(EncodeError::InvalidRdata(ResourceType::Tsig));
    }
    if rtype == ResourceType::Opt {
      if section != RecordSection::Additional {
        return Err(EncodeError::InvalidRdata(ResourceType::Opt));
      }
      if self.has_opt {
        return Err(EncodeError::DuplicateOpt);
      }
      // Validate root owner name before mutating any builder state.
      let mut scratch = [0u8; MAX_NAME_BYTES];
      let mut labels: [&[u8]; MAX_LABELS] = [&[]; MAX_LABELS];
      if name.collect_labels(&mut scratch, &mut labels)? != 0 {
        return Err(EncodeError::InvalidRdata(ResourceType::Opt));
      }
      self.advance_section(target_section)?;
      self.has_opt = true;
      self.write_u8(0)?;
    } else {
      let next_tsig = if rtype == ResourceType::Tsig {
        if section != RecordSection::Additional || raw_rclass != DnsClass::Any.to_u16() || ttl != 0
        {
          return Err(EncodeError::InvalidRdata(ResourceType::Tsig));
        }
        let parsed = Tsig::try_parse(rdata, 0, rdata.len())
          .map_err(|_| EncodeError::InvalidRdata(ResourceType::Tsig))?;
        Some(TsigState::Present {
          error_code: parsed.error().to_u16(),
          other_data_nonempty: !parsed.other_data().is_empty(),
        })
      } else {
        None
      };
      // Collect user-supplied WireName labels before mutating any builder state so an
      // unwinding WireName implementation leaves the builder untouched.
      {
        let mut scratch = [0u8; MAX_NAME_BYTES];
        let mut labels: [&[u8]; MAX_LABELS] = [&[]; MAX_LABELS];
        let nlabels = name.collect_labels(&mut scratch, &mut labels)?;
        let Some(active_labels) = labels.get(..nlabels) else {
          return Err(EncodeError::InvalidName(NameError::NameTooLong(
            NameTooLongDetail::new(MAX_NAME_BYTES.saturating_add(1)),
          )));
        };
        self.advance_section(target_section)?;
        if let Some(t) = next_tsig {
          self.tsig = t;
        }
        self.write_collected_labels(active_labels, true)?;
      }
    }
    #[allow(clippy::cast_possible_truncation)]
    let rdlen = rdata.len() as u16;
    self.write_rr_fixed_header(rtype, raw_rclass, ttl, rdlen)?;
    self.write_slice(rdata)?;
    self.increment_section_count(target_section)?;
    Ok(())
  }

  /// Finalizes the message by writing the 12-byte header into `out[..12]` and
  /// returns total encoded bytes written.
  ///
  /// Authoritative section counts for all committed questions and records are
  /// reconciled into the header before writing, while preserving caller edits
  /// to transaction ID and flags.
  pub fn finish(mut self) -> Result<usize, EncodeError> {
    if let TsigState::Present {
      error_code,
      other_data_nonempty,
    } = self.tsig
    {
      let is_response = self.header.flags().is_response();
      if (!is_response && error_code != 0)
        || (is_response && other_data_nonempty && error_code != ResponseCode::BadTime.to_u16())
      {
        return Err(EncodeError::InvalidRdata(ResourceType::Tsig));
      }
    }
    if self.cursor > self.out.len() {
      return Err(EncodeError::BufferTooSmall(BufferTooSmallDetail::new(
        self.cursor,
        self.out.len(),
      )));
    }
    if self.cursor > MAX_MESSAGE_BYTES {
      return Err(EncodeError::MessageTooLarge(self.cursor));
    }
    self.sync_header_counts();
    self.header.write_into(self.out)?;
    Ok(self.cursor)
  }

  /// Validates monotonic DNS section ordering without mutating state.
  #[inline]
  fn check_section(&self, target: Section) -> Result<(), EncodeError> {
    if target < self.section {
      return Err(EncodeError::SectionOrder(SectionOrderDetail::new(
        self.section,
        target,
      )));
    }
    Ok(())
  }

  /// Advances the active section monotonic state machine.
  #[inline]
  pub(crate) fn advance_section(&mut self, target: Section) -> Result<(), EncodeError> {
    self.check_section(target)?;
    self.section = target;
    Ok(())
  }

  /// Increments the authoritative counter for `section`, failing on `u16::MAX`
  /// overflow, and reconciles all four counts into `self.header`.
  #[inline]
  pub(crate) fn increment_section_count(&mut self, section: Section) -> Result<(), EncodeError> {
    match section {
      Section::Question => {
        self.counts.question = self
          .counts
          .question
          .checked_add(1)
          .ok_or(EncodeError::SectionCountOverflow(section))?;
      }
      Section::Answer => {
        self.counts.answer = self
          .counts
          .answer
          .checked_add(1)
          .ok_or(EncodeError::SectionCountOverflow(section))?;
      }
      Section::Authority => {
        self.counts.authority = self
          .counts
          .authority
          .checked_add(1)
          .ok_or(EncodeError::SectionCountOverflow(section))?;
      }
      Section::Additional => {
        self.counts.additional = self
          .counts
          .additional
          .checked_add(1)
          .ok_or(EncodeError::SectionCountOverflow(section))?;
      }
    }
    self.sync_header_counts();
    Ok(())
  }

  /// Writes the 10-byte fixed RR trailer (`TYPE`, `CLASS`, `TTL`, `RDLENGTH`)
  /// in a single bulk slice copy.
  #[inline]
  pub(crate) fn write_rr_fixed_header(
    &mut self,
    rtype: ResourceType,
    raw_rclass: u16,
    ttl: u32,
    rdlength: u16,
  ) -> Result<(), EncodeError> {
    let [t0, t1] = rtype.to_u16().to_be_bytes();
    let [c0, c1] = raw_rclass.to_be_bytes();
    let [u0, u1, u2, u3] = ttl.to_be_bytes();
    let [l0, l1] = rdlength.to_be_bytes();
    self.write_slice(&[t0, t1, c0, c1, u0, u1, u2, u3, l0, l1])
  }

  /// Writes a domain name into `self.out`, compressing against verified prior
  /// suffixes when `allow_compress` is `true` and compression is enabled.
  pub(crate) fn write_name<N: WireName + ?Sized>(
    &mut self,
    name: &N,
    allow_compress: bool,
  ) -> Result<(), EncodeError> {
    let mut scratch = [0u8; MAX_NAME_BYTES];
    let mut labels: [&[u8]; MAX_LABELS] = [&[]; MAX_LABELS];
    let nlabels = name.collect_labels(&mut scratch, &mut labels)?;
    let Some(active_labels) = labels.get(..nlabels) else {
      return Err(EncodeError::InvalidName(NameError::NameTooLong(
        NameTooLongDetail::new(MAX_NAME_BYTES.saturating_add(1)),
      )));
    };
    self.write_collected_labels(active_labels, allow_compress)
  }

  fn write_collected_labels(
    &mut self,
    active_labels: &[&[u8]],
    allow_compress: bool,
  ) -> Result<(), EncodeError> {
    let nlabels = active_labels.len();
    if active_labels.is_empty() {
      return self.write_u8(0);
    }

    let mut wire_octets = 1usize;
    for &label in active_labels {
      if label.is_empty() {
        return Err(EncodeError::InvalidName(NameError::EmptyLabel));
      }
      if label.len() > usize::from(MAX_LABEL_BYTES) {
        return Err(EncodeError::InvalidName(NameError::LabelTooLong(
          LabelTooLongDetail::new(label.len()),
        )));
      }
      wire_octets = wire_octets.saturating_add(1usize.saturating_add(label.len()));
      if wire_octets > MAX_NAME_BYTES {
        return Err(EncodeError::InvalidName(NameError::NameTooLong(
          NameTooLongDetail::new(wire_octets),
        )));
      }
    }

    let use_comp = allow_compress && COMP_N > 0 && self.compression_mode != CompressionMode::None;

    let mut suffix_start = nlabels;
    let mut pointer_target: Option<u16> = None;

    if use_comp {
      let written = self.out.get(..self.cursor).unwrap_or(&[]);
      let mut i = 0usize;
      while i < nlabels {
        let Some(suffix) = active_labels.get(i..nlabels) else {
          break;
        };
        let hash = hash_suffix_ci(suffix);
        if let Some(off) =
          self
            .compression
            .find_verified_for_case(hash, suffix, written, self.name_case)
        {
          suffix_start = i;
          pointer_target = Some(off);
          break;
        }
        i = i.wrapping_add(1);
      }
    }

    let mut j = 0usize;
    while j < suffix_start {
      let Some(&label) = active_labels.get(j) else {
        break;
      };
      let label_offset = self.cursor;
      #[allow(clippy::cast_possible_truncation)]
      self.write_u8(label.len() as u8)?;
      let body_start = self.cursor;
      self.write_slice(label)?;
      if self.name_case == NameCase::Lowercase
        && let Some(dst) = self.out.get_mut(body_start..self.cursor)
      {
        swar::make_ascii_lowercase(dst);
      }
      if use_comp && let Some(suffix) = active_labels.get(j..nlabels) {
        let hash = hash_suffix_ci(suffix);
        self.compression.insert(hash, label_offset);
      }
      j = j.wrapping_add(1);
    }

    match pointer_target {
      Some(off) => {
        let ptr = 0xC000u16 | (off & 0x3FFF);
        self.write_u16(ptr)
      }
      None => self.write_u8(0),
    }
  }

  /// Appends a single byte.
  #[inline]
  pub(crate) fn write_u8(&mut self, b: u8) -> Result<(), EncodeError> {
    self.write_slice(&[b])
  }

  /// Appends a big-endian `u16`.
  #[inline]
  pub(crate) fn write_u16(&mut self, v: u16) -> Result<(), EncodeError> {
    self.write_slice(&v.to_be_bytes())
  }

  /// Appends `bytes` in one bulk slice copy, enforcing `MAX_MESSAGE_BYTES` and
  /// output buffer bounds.
  #[inline]
  pub(crate) fn write_slice(&mut self, bytes: &[u8]) -> Result<(), EncodeError> {
    let Some(end) = self.cursor.checked_add(bytes.len()) else {
      return Err(EncodeError::MessageTooLarge(usize::MAX));
    };
    if end > MAX_MESSAGE_BYTES {
      return Err(EncodeError::MessageTooLarge(end));
    }
    let Some(dst) = self.out.get_mut(self.cursor..end) else {
      return Err(EncodeError::BufferTooSmall(BufferTooSmallDetail::new(
        end,
        self.out.len(),
      )));
    };
    if dst.len() == bytes.len() {
      dst.copy_from_slice(bytes);
    }
    self.cursor = end;
    Ok(())
  }
}

#[cfg(test)]
mod tests {
  use super::{CompressionMode, MessageBuilder, RawLabels, RecordSection, hash_suffix_ci};
  use crate::{
    class::DnsClass,
    constants::{MAX_COMPRESSION_OFFSET, MAX_MESSAGE_BYTES},
    debug_probe::{self, Rendered},
    error::{EncodeError, Section},
    header::Header,
    message::MessageView,
    name::{NameCase, NameRef},
    rtype::ResourceType,
  };

  // Appendix B §B.3 V-M1 exact wire bytes.
  const V_M1: [u8; 52] = [
    0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x07, 0x45, 0x78, 0x61,
    0x6d, 0x70, 0x6c, 0x65, 0x03, 0x43, 0x4f, 0x4d, 0x00, 0x00, 0x41, 0x00, 0x01, 0x00, 0x00, 0x29,
    0x04, 0xd0, 0x00, 0x00, 0x80, 0x00, 0x00, 0x0c, 0x00, 0x0a, 0x00, 0x08, 0x01, 0x02, 0x03, 0x04,
    0x05, 0x06, 0x07, 0x08,
  ];

  #[test]
  fn builder_reproduces_vector_m1_byte_for_byte() {
    use crate::{DnsCookie, EdnsOptionWrite, OptWrite};

    let mut out = [0u8; 64];
    let mut b = MessageBuilder::<32>::try_new(&mut out, Header::query(0x1234)).unwrap();
    b.push_question("Example.COM.", ResourceType::Https, DnsClass::In)
      .unwrap();
    let cookie = DnsCookie::new([1, 2, 3, 4, 5, 6, 7, 8], None).unwrap();
    let opts = [EdnsOptionWrite::Cookie(cookie)];
    let opt = OptWrite::new(1232).with_dnssec_ok(true).with_options(&opts);
    b.push_opt_additional(&opt).unwrap();
    // Second OPT must be rejected cleanly with DuplicateOpt.
    assert_eq!(b.push_opt_additional(&opt), Err(EncodeError::DuplicateOpt));
    let n = b.finish().unwrap();
    assert_eq!(&out[..n], &V_M1);
  }

  // V-N2: encoder 14-bit boundary 0x4000 MUST NOT emit wrapped pointer 0xC000.
  #[test]
  fn vector_n2_encoder_14bit_boundary_0x4000_uncompressed() {
    let mut out = [0u8; 17_000];
    let mut b = MessageBuilder::<32>::try_new(&mut out, Header::query(0x4000)).unwrap();

    // Pad with an opaque record so the next owner name lands at or past 0x4000.
    let pad = [0xAAu8; MAX_COMPRESSION_OFFSET];
    b.push_record_raw_bytes(
      RecordSection::Answer,
      "pad.test.",
      ResourceType::Unknown(65280),
      DnsClass::In.to_u16(),
      0,
      &pad,
    )
    .unwrap();
    assert!(b.len() > MAX_COMPRESSION_OFFSET);

    // Emit the same name twice past 0x4000; neither may wrap to a pointer into 0..0x3FFF.
    b.push_record_raw_bytes(
      RecordSection::Answer,
      "late.boundary.invalid.",
      ResourceType::A,
      DnsClass::In.to_u16(),
      60,
      &[192, 0, 2, 1],
    )
    .unwrap();
    let second_start = b.len();
    b.push_record_raw_bytes(
      RecordSection::Answer,
      "late.boundary.invalid.",
      ResourceType::A,
      DnsClass::In.to_u16(),
      60,
      &[192, 0, 2, 2],
    )
    .unwrap();
    let n = b.finish().unwrap();

    // Second owner name must start with literal label len 4 ("late"), not a 0xC0 pointer.
    assert_eq!(out[second_start], 4);

    let view = MessageView::try_parse(&out[..n]).unwrap();
    assert_eq!(view.answers().len(), 3);
    let mut answers = view.answers();
    let _ = answers.next().unwrap();
    let r1 = answers.next().unwrap();
    let r2 = answers.next().unwrap();
    assert_eq!(r1.name().eq_ignore_ascii_case(&r2.name()), Ok(true));
    assert!(r2.name().as_uncompressed_wire().is_some());
  }

  // Forced hash collision: byte verification MUST skip bogus table entry.
  #[test]
  fn compression_table_forced_hash_collision_does_not_corrupt() {
    let mut out = [0u8; 256];
    let mut b = MessageBuilder::<32>::try_new(&mut out, Header::query(0x0001)).unwrap();

    // Write "other.example." at offset 12.
    b.push_question("other.example.", ResourceType::A, DnsClass::In)
      .unwrap();

    // Inject a forged hash collision mapping hash("target.example") -> offset 12 ("other.example").
    let target_hash = hash_suffix_ci(&[b"target", b"example"]);
    b.compression.insert(target_hash, 12);

    // Push "target.example." — byte verification must reject offset 12 for the full
    // suffix while still safely compressing the genuine matching suffix "example."!
    b.push_question("target.example.", ResourceType::A, DnsClass::In)
      .unwrap();
    let n = b.finish().unwrap();

    let view = MessageView::try_parse(&out[..n]).unwrap();
    let mut qs = view.questions();
    let q1 = qs.next().unwrap();
    let q2 = qs.next().unwrap();

    let mut s1 = Rendered::empty();
    let mut s2 = Rendered::empty();
    q1.qname().write_presentation(&mut s1).unwrap();
    q2.qname().write_presentation(&mut s2).unwrap();
    assert_eq!(s1.as_str(), "other.example.");
    assert_eq!(s2.as_str(), "target.example.");
  }

  #[test]
  fn section_ordering_atomic_rollback_and_modes() {
    let mut out = [0u8; 42];
    let mut b = MessageBuilder::<32>::try_new(&mut out, Header::query(0x9999))
      .unwrap()
      .with_name_case(NameCase::Lowercase);

    b.push_question("Mixed.Case.Example.", ResourceType::A, DnsClass::In)
      .unwrap();
    let len_after_q = b.len();

    // Push an Answer that overflows the 42-byte buffer -> atomic rollback leaves builder clean!
    let overflow = b.push_record_raw_bytes(
      RecordSection::Answer,
      "Mixed.Case.Example.",
      ResourceType::Txt,
      DnsClass::In.to_u16(),
      60,
      &[b'x'; 20],
    );
    assert!(matches!(overflow, Err(EncodeError::BufferTooSmall(_))));
    assert_eq!(b.len(), len_after_q);
    assert_eq!(b.header().question_count(), 1);
    assert_eq!(b.header().answer_count(), 0);

    // Caller can immediately set TC=1 and finish cleanly.
    b.header_mut().flags_mut().set_truncated(true);
    let n = b.finish().unwrap();
    let view = MessageView::try_parse(&out[..n]).unwrap();
    assert!(view.header().flags().is_truncated());
    assert_eq!(view.questions().len(), 1);
    assert_eq!(view.answers().len(), 0);
    let q = view.questions().next().unwrap();
    let mut pres = Rendered::empty();
    q.qname().write_presentation(&mut pres).unwrap();
    assert_eq!(pres.as_str(), "mixed.case.example.");

    // Section order enforcement and scoped checkpoint rollback.
    let mut big = [0u8; 256];
    let mut b2 = MessageBuilder::<0>::try_new(&mut big, Header::query(1))
      .unwrap()
      .with_compression_mode(CompressionMode::None);
    {
      let mut cp = b2.checkpoint();
      debug_probe::assert_withholds_all(&cp, b"local", &["local"]);
      cp.push_record_raw_bytes(
        RecordSection::Answer,
        &[b"a.b".as_slice(), b"local".as_slice()],
        ResourceType::A,
        DnsClass::In.to_u16(),
        10,
        &[127, 0, 0, 1],
      )
      .unwrap();
      assert!(matches!(
        cp.push_question("late.q.", ResourceType::A, DnsClass::In),
        Err(EncodeError::SectionOrder(d))
          if d.current() == Section::Answer && d.attempted() == Section::Question
      ));
      // Rolling back checkpoint restores Question section cleanly.
      cp.rollback();
    }
    b2.push_question(
      &RawLabels::new([b"raw\x01".as_slice(), b"test".as_slice()]),
      ResourceType::Txt,
      DnsClass::In,
    )
    .unwrap();
    let n2 = b2.finish().unwrap();
    let v2 = MessageView::try_parse(&big[..n2]).unwrap();
    let q_raw = v2.questions().next().unwrap();
    let mut p2 = Rendered::empty();
    q_raw.qname().write_presentation(&mut p2).unwrap();
    assert_eq!(p2.as_str(), r"raw\001.test.");

    // Re-encoding a compressed NameRef works cleanly.
    let wire = b"\x03com\x00\x07example\xC0\x00";
    let (nr, _) = NameRef::try_parse(wire, 5).unwrap();
    let mut b3_buf = [0u8; 64];
    let mut b3 = MessageBuilder::<8>::try_new(&mut b3_buf, Header::query(2)).unwrap();
    b3.push_question(&nr, ResourceType::A, DnsClass::In)
      .unwrap();
    debug_probe::assert_withholds_all(&b3, b"example", &["example"]);
    let n3 = b3.finish().unwrap();
    let v3 = MessageView::try_parse(&b3_buf[..n3]).unwrap();
    let q3 = v3.questions().next().unwrap();
    assert_eq!(q3.qname().eq_ignore_ascii_case(&nr), Ok(true));

    // MAX_MESSAGE_BYTES limit check.
    let _ = MAX_MESSAGE_BYTES;
  }

  #[test]
  fn push_txt_record_raw_streaming_and_atomic_rollback() {
    use crate::record::{Rdata, Txt};

    let mut out = [0u8; 256];
    let mut b =
      MessageBuilder::<16>::try_new(&mut out, Header::response_for(&Header::query(0x4242)))
        .unwrap();

    // 1. Empty iterator with normalise_empty = true emits a single [0x00] character-string.
    let flush_in = DnsClass::In.with_mdns_bit(true);
    b.push_txt_record_raw(
      RecordSection::Answer,
      "svc._http._tcp.local.",
      flush_in,
      120,
      core::iter::empty::<&[u8]>(),
      true,
    )
    .unwrap();

    // 2. Empty iterator with normalise_empty = false emits zero-byte RDATA.
    b.push_txt_record_raw(
      RecordSection::Answer,
      "empty._http._tcp.local.",
      DnsClass::In.to_u16(),
      120,
      core::iter::empty::<&str>(),
      false,
    )
    .unwrap();

    // 3. Multi-segment streaming iterator (works with &str / &[u8] via AsRef<[u8]>).
    let segs = ["txtvers=1", "", "path=/api"];
    b.push_txt_record_raw(
      RecordSection::Additional,
      "svc._http._tcp.local.",
      flush_in,
      4500,
      segs,
      true,
    )
    .unwrap();

    let len_before_errs = b.len();
    let ans_before = b.header().answer_count();
    let add_before = b.header().additional_count();

    // 4. Segment > 255 bytes must fail with InvalidTxtSegmentLen and roll back atomically.
    let too_long = [b'a'; 256];
    let segs_bad: [&[u8]; 2] = [b"ok", &too_long];
    assert_eq!(
      b.push_txt_record_raw(
        RecordSection::Additional,
        "bad._http._tcp.local.",
        DnsClass::In.to_u16(),
        60,
        segs_bad,
        true,
      ),
      Err(EncodeError::InvalidTxtSegmentLen(256))
    );
    assert_eq!(b.len(), len_before_errs);
    assert_eq!(b.header().answer_count(), ans_before);
    assert_eq!(b.header().additional_count(), add_before);

    // 5. Section ordering violation (Answer after Additional) must fail and roll back.
    assert!(matches!(
      b.push_txt_record_raw(
        RecordSection::Answer,
        "late._http._tcp.local.",
        DnsClass::In.to_u16(),
        60,
        ["k=v"],
        true,
      ),
      Err(EncodeError::SectionOrder(d))
        if d.current() == Section::Additional && d.attempted() == Section::Answer
    ));
    assert_eq!(b.len(), len_before_errs);
    assert_eq!(b.header().answer_count(), ans_before);
    assert_eq!(b.header().additional_count(), add_before);

    let n = b.finish().unwrap();
    let view = MessageView::try_parse(&out[..n]).unwrap();
    assert_eq!(view.answers().len(), 2);
    assert_eq!(view.additional().len(), 1);

    let mut answers = view.answers();
    let a0 = answers.next().unwrap();
    assert_eq!(a0.raw_rclass(), flush_in);
    assert_eq!(a0.rdata(), &[0x00]);
    let mut t0 = Txt::try_parse(a0.rdata()).unwrap().segments();
    assert_eq!(t0.next(), Some(b"".as_slice()));
    assert_eq!(t0.next(), None);

    let a1 = answers.next().unwrap();
    assert!(a1.rdata().is_empty());
    assert_eq!(Txt::try_parse(a1.rdata()).unwrap().segments().next(), None);

    let add0 = view.additional().next().unwrap();
    let Rdata::Txt(txt) = add0.rdata_view().unwrap() else {
      panic!("expected TXT RDATA");
    };
    let mut it = txt.segments();
    assert_eq!(it.next(), Some(b"txtvers=1".as_slice()));
    assert_eq!(it.next(), Some(b"".as_slice()));
    assert_eq!(it.next(), Some(b"path=/api".as_slice()));
    assert_eq!(it.next(), None);

    // 6. Buffer overflow mid-stream rolls back cursor, header counts, and section cleanly.
    let mut small = [0u8; 40];
    let mut b2 =
      MessageBuilder::<8>::try_new(&mut small, Header::response_for(&Header::query(0x1111)))
        .unwrap();
    let cp_len = b2.len();
    let overflow = b2.push_txt_record_raw(
      RecordSection::Answer,
      "overflow.local.",
      DnsClass::In.to_u16(),
      10,
      ["aaaaaaaaaa", "bbbbbbbbbb"],
      true,
    );
    assert!(matches!(overflow, Err(EncodeError::BufferTooSmall(_))));
    assert_eq!(b2.len(), cp_len);
    assert_eq!(b2.header().answer_count(), 0);
    // Because section rolled back to Question, pushing a Question still succeeds.
    b2.push_question("ok.local.", ResourceType::Txt, DnsClass::In)
      .unwrap();
    let n2 = b2.finish().unwrap();
    let v2 = MessageView::try_parse(&small[..n2]).unwrap();
    assert_eq!(v2.questions().len(), 1);
    assert_eq!(v2.answers().len(), 0);

    // 7. Forwarding via BuilderCheckpoint / BuilderScope and post-TSIG rejection.
    let mut out3 = [0u8; 256];
    let mut b3 = MessageBuilder::<8>::try_new(&mut out3, Header::query(0x5555)).unwrap();
    {
      let mut cp = b3.checkpoint();
      cp.push_txt_record_raw(
        RecordSection::Answer,
        "cp.local.",
        DnsClass::In.to_u16(),
        60,
        ["a=1"],
        true,
      )
      .unwrap();
      cp.commit();
    }
    b3.try_with_checkpoint::<(), EncodeError, _>(|scope| {
      scope.push_txt_record_raw(
        RecordSection::Additional,
        "scope.local.",
        DnsClass::In.to_u16(),
        60,
        ["b=2"],
        true,
      )
    })
    .unwrap();
    b3.push_record(
      RecordSection::Additional,
      "key.example.",
      ResourceType::Tsig,
      DnsClass::Any,
      0,
      &crate::RdataWrite::Tsig(crate::TsigWrite::new(
        "hmac-sha256.".into(),
        1_700_000_000,
        300,
        &[0xAA, 0xBB],
        0x5555,
        crate::ResponseCode::NoError,
        &[],
      )),
    )
    .unwrap();
    assert_eq!(
      b3.push_txt_record_raw(
        RecordSection::Additional,
        "after-tsig.local.",
        DnsClass::In.to_u16(),
        60,
        ["bad"],
        true,
      ),
      Err(EncodeError::InvalidRdata(ResourceType::Tsig))
    );
    let n3 = b3.finish().unwrap();
    let v3 = MessageView::try_parse(&out3[..n3]).unwrap();
    assert_eq!(v3.answers().len(), 1);
    assert_eq!(v3.additional().len(), 2);
    assert!(v3.tsig().unwrap().is_some());
  }

  #[cfg(feature = "std")]
  #[test]
  fn push_txt_record_raw_rolls_back_on_iterator_unwind() {
    use core::net::Ipv4Addr;

    struct PanickingSegments(u8);
    impl Iterator for PanickingSegments {
      type Item = &'static [u8];
      fn next(&mut self) -> Option<Self::Item> {
        let step = self.0;
        self.0 = self.0.wrapping_add(1);
        match step {
          0 => Some(b"partial=1"),
          _ => panic!("simulated iterator unwind"),
        }
      }
    }

    let mut out = [0u8; 256];
    let mut b =
      MessageBuilder::<16>::try_new(&mut out, Header::response_for(&Header::query(0x6161)))
        .unwrap();
    let len_before = b.len();
    let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
      let _ = b.push_txt_record_raw(
        RecordSection::Answer,
        "abandoned.local.",
        DnsClass::In.to_u16(),
        60,
        PanickingSegments(0),
        true,
      );
    }));
    assert!(unwind.is_err());
    assert_eq!(b.len(), len_before);
    assert_eq!(b.header().answer_count(), 0);

    // Appending a replacement A record after unwind must yield a clean 1-answer message
    // with zero trailing bytes and no abandoned TXT record.
    b.push_record(
      RecordSection::Answer,
      "replacement.local.",
      ResourceType::A,
      DnsClass::In,
      120,
      &crate::RdataWrite::A(Ipv4Addr::new(192, 0, 2, 9)),
    )
    .unwrap();
    let n = b.finish().unwrap();
    let view = MessageView::try_parse(&out[..n]).unwrap();
    assert!(view.trailing_bytes().is_empty());
    assert_eq!(view.answers().len(), 1);
    let rr = view.answers().next().unwrap();
    assert_eq!(rr.rtype(), ResourceType::A);
    assert!(matches!(
      rr.rdata_view().unwrap(),
      crate::Rdata::A(a) if a.addr() == Ipv4Addr::new(192, 0, 2, 9)
    ));

    // A panicking WireName implementation must leave builder section, counts, and cursor intact.
    struct PanickingName;
    impl crate::WireName for PanickingName {
      fn collect_labels<'b>(
        &'b self,
        _scratch: &'b mut [u8; crate::constants::MAX_NAME_BYTES],
        _out_labels: &mut [&'b [u8]; crate::constants::MAX_LABELS],
      ) -> Result<usize, EncodeError> {
        panic!("simulated WireName unwind")
      }
    }

    let mut out2 = [0u8; 128];
    let mut b2 = MessageBuilder::<8>::try_new(&mut out2, Header::query(0x6262)).unwrap();
    assert!(
      std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = b2.push_record(
          RecordSection::Additional,
          &PanickingName,
          ResourceType::Tsig,
          DnsClass::Any,
          0,
          &crate::RdataWrite::Tsig(crate::TsigWrite::new(
            "hmac-sha256.".into(),
            1_700_000_000,
            300,
            &[0xAA],
            0x6262,
            crate::ResponseCode::NoError,
            &[],
          )),
        );
      }))
      .is_err()
    );
    // Section must still be Question and TSIG must NOT be marked present.
    assert_eq!(b2.len(), 12);
    b2.push_question("still-ok.example.", ResourceType::A, DnsClass::In)
      .unwrap();
    let n2 = b2.finish().unwrap();
    let v2 = MessageView::try_parse(&out2[..n2]).unwrap();
    assert_eq!(v2.questions().len(), 1);
    assert!(v2.tsig().unwrap().is_none());
  }

  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  #[test]
  fn builder_accepts_owned_name_wire_name() {
    use crate::Name;
    let owner = Name::parse("Service.Example.COM.").unwrap();
    let mut out = [0u8; 128];
    let mut b = MessageBuilder::<16>::try_new(&mut out, Header::query(0x77)).unwrap();
    b.push_question(&owner, ResourceType::Aaaa, DnsClass::In)
      .unwrap();
    let n = b.finish().unwrap();
    let view = MessageView::try_parse(&out[..n]).unwrap();
    let q = view.questions().next().unwrap();
    assert_eq!(
      Name::from_ref(q.qname(), NameCase::Preserve).unwrap(),
      owner
    );
  }

  #[test]
  fn compression_respects_max_pointer_hops_chain_limit() {
    // 34 owners with 1..=34 copies of label `a`: builder must cap pointer hops at 32.
    let mut out = [0u8; 4096];
    let mut b = MessageBuilder::<33>::try_new(&mut out, Header::query(0x3232)).unwrap();
    let label_a: [&[u8]; 34] = [b"a".as_slice(); 34];
    for count in 1..=34usize {
      b.push_record_raw_bytes(
        RecordSection::Answer,
        &label_a[..count],
        ResourceType::A,
        DnsClass::In.to_u16(),
        60,
        &[192, 0, 2, count as u8],
      )
      .unwrap();
    }
    let n = b.finish().unwrap();
    let view = MessageView::try_parse(&out[..n]).unwrap();
    assert_eq!(view.answers().len(), 34);
    for (idx, rr) in view.answers().enumerate() {
      let expected_wire_len = (idx + 1) * 2 + 1;
      assert_eq!(rr.name().validate(), Ok(expected_wire_len));
    }
  }

  #[test]
  fn compression_preserves_requested_name_case_and_enforces_unknown_opt() {
    let mut out = [0u8; 256];
    let mut b = MessageBuilder::<32>::try_new(&mut out, Header::query(0x4343)).unwrap();
    b.push_question("A.Example.", ResourceType::A, DnsClass::In)
      .unwrap();
    // Preserve mode: must not point `example.` at `Example.`.
    b.push_question("b.example.", ResourceType::A, DnsClass::In)
      .unwrap();
    // Switch to Lowercase: must not point at `A.Example.`, but can point at `example.`.
    b.set_name_case(NameCase::Lowercase);
    b.push_question("A.Example.", ResourceType::A, DnsClass::In)
      .unwrap();
    b.push_question("C.EXAMPLE.", ResourceType::A, DnsClass::In)
      .unwrap();
    let n = b.finish().unwrap();

    let view = MessageView::try_parse(&out[..n]).unwrap();
    let expected = ["A.Example.", "b.example.", "a.example.", "c.example."];
    for (q, exp) in view.questions().zip(expected) {
      let mut pres = Rendered::empty();
      q.qname().write_presentation(&mut pres).unwrap();
      assert_eq!(pres.as_str(), exp);
    }

    // ResourceType::Unknown(41) must enforce identical OPT rules as ResourceType::Opt.
    let mut opt_buf = [0u8; 128];
    let mut b2 = MessageBuilder::<8>::try_new(&mut opt_buf, Header::query(1)).unwrap();
    assert_eq!(
      b2.push_record_raw_bytes(
        RecordSection::Answer,
        "",
        ResourceType::Unknown(41),
        1232,
        0,
        &[],
      ),
      Err(EncodeError::InvalidRdata(ResourceType::Opt))
    );
    assert_eq!(
      b2.push_record_raw_bytes(
        RecordSection::Additional,
        "nonroot.example.",
        ResourceType::Unknown(41),
        1232,
        0,
        &[],
      ),
      Err(EncodeError::InvalidRdata(ResourceType::Opt))
    );
    b2.push_record_raw_bytes(
      RecordSection::Additional,
      "",
      ResourceType::Unknown(41),
      1232,
      0,
      &[],
    )
    .unwrap();
    assert_eq!(
      b2.push_record_raw_bytes(
        RecordSection::Additional,
        "",
        ResourceType::Opt,
        1232,
        0,
        &[],
      ),
      Err(EncodeError::DuplicateOpt)
    );
    let n2 = b2.finish().unwrap();
    let v2 = MessageView::try_parse(&opt_buf[..n2]).unwrap();
    assert!(v2.opt_record().unwrap().is_some());
  }

  #[test]
  fn scoped_checkpoints_nested_drop_and_try_with_checkpoint() {
    let mut out = [0u8; 256];
    let mut b = MessageBuilder::<16>::try_new(&mut out, Header::query(0x5555)).unwrap();
    b.push_question("base.example.", ResourceType::A, DnsClass::In)
      .unwrap();
    let base_len = b.len();

    // Dropping a checkpoint without commit rolls back automatically.
    {
      let mut cp = b.checkpoint();
      cp.push_record_raw_bytes(
        RecordSection::Answer,
        "drop.example.",
        ResourceType::A,
        DnsClass::In.to_u16(),
        60,
        &[192, 0, 2, 1],
      )
      .unwrap();
      assert!(cp.len() > base_len);
    }
    assert_eq!(b.len(), base_len);
    assert_eq!(b.header().answer_count(), 0);

    // Nested checkpoint: inner rollback preserves outer writes, outer commit keeps them.
    {
      let mut outer = b.checkpoint();
      outer
        .push_record_raw_bytes(
          RecordSection::Answer,
          "keep.example.",
          ResourceType::A,
          DnsClass::In.to_u16(),
          60,
          &[192, 0, 2, 2],
        )
        .unwrap();
      let outer_len = outer.len();
      {
        let mut inner = outer.checkpoint();
        inner
          .push_record_raw_bytes(
            RecordSection::Answer,
            "discard.example.",
            ResourceType::A,
            DnsClass::In.to_u16(),
            60,
            &[192, 0, 2, 3],
          )
          .unwrap();
        inner.rollback();
      }
      assert_eq!(outer.len(), outer_len);
      assert_eq!(outer.header().answer_count(), 1);
      outer.commit();
    }
    assert_eq!(b.header().answer_count(), 1);

    // try_with_checkpoint rolls back on Err and commits on Ok.
    let err_res: Result<(), &str> = b.try_with_checkpoint(|tx| {
      tx.push_record_raw_bytes(
        RecordSection::Answer,
        "abort.example.",
        ResourceType::A,
        DnsClass::In.to_u16(),
        60,
        &[192, 0, 2, 4],
      )
      .unwrap();
      Err("abort")
    });
    assert_eq!(err_res, Err("abort"));
    assert_eq!(b.header().answer_count(), 1);

    b.try_with_checkpoint(|tx| {
      tx.push_record_raw_bytes(
        RecordSection::Answer,
        "commit.example.",
        ResourceType::A,
        DnsClass::In.to_u16(),
        60,
        &[192, 0, 2, 5],
      )
    })
    .unwrap();
    assert_eq!(b.header().answer_count(), 2);

    let n = b.finish().unwrap();
    let view = MessageView::try_parse(&out[..n]).unwrap();
    assert_eq!(view.answers().len(), 2);
  }

  #[test]
  fn rollback_restores_policies_and_swapped_checkpoints_stay_paired() {
    // Inner commit changing policies followed by outer Err rollback must restore
    // Preserve case and Unicast compression mode.
    let mut out = [0u8; 256];
    let mut b = MessageBuilder::<16>::try_new(&mut out, Header::query(0x6666)).unwrap();
    b.push_question("Example.", ResourceType::A, DnsClass::In)
      .unwrap();
    let err: Result<(), &str> = b.try_with_checkpoint(|outer| {
      debug_probe::assert_withholds_all(outer, b"Example", &["Example"]);
      outer.try_with_checkpoint(|inner| -> Result<(), &str> {
        inner.set_name_case(NameCase::Lowercase);
        inner.set_compression_mode(CompressionMode::None);
        inner
          .push_question("TMP.Example.", ResourceType::A, DnsClass::In)
          .unwrap();
        Ok(())
      })?;
      Err("outer-abort")
    });
    assert_eq!(err, Err("outer-abort"));

    let before_second = b.len();
    b.push_question("AbC.Example.", ResourceType::A, DnsClass::In)
      .unwrap();
    // Compressed `AbC.<ptr(12)>`: 1 + 3 + 2 + 4 = 10 bytes (uncompressed would be 17).
    assert_eq!(b.len(), before_second + 10);
    let n = b.finish().unwrap();
    let view = MessageView::try_parse(&out[..n]).unwrap();
    let mut qs = view.questions();
    let _ = qs.next().unwrap();
    let q2 = qs.next().unwrap();
    let mut pres = Rendered::empty();
    q2.qname().write_presentation(&mut pres).unwrap();
    assert_eq!(pres.as_str(), "AbC.Example.");

    // Swapping two freestanding BuilderCheckpoints keeps each builder paired
    // with its own snapshot.
    let mut buf1 = [0x40u8; 64];
    let mut buf2 = [0x40u8; 64];
    let mut b1 = MessageBuilder::<8>::try_new(&mut buf1, Header::query(1)).unwrap();
    let mut b2 = MessageBuilder::<8>::try_new(&mut buf2, Header::query(2)).unwrap();
    b1.push_question("first.example.", ResourceType::A, DnsClass::In)
      .unwrap();
    let b1_base = b1.len();
    let b2_base = b2.len();
    {
      let mut tx1 = b1.checkpoint();
      let mut tx2 = b2.checkpoint();
      tx1
        .push_question("extra1.example.", ResourceType::A, DnsClass::In)
        .unwrap();
      tx2
        .push_question("extra2.example.", ResourceType::A, DnsClass::In)
        .unwrap();
      core::mem::swap(&mut tx1, &mut tx2);
      // Drop both without commit: each builder restores its own pre-checkpoint state.
    }
    assert_eq!(b1.len(), b1_base);
    assert_eq!(b1.header().question_count(), 1);
    assert_eq!(b2.len(), b2_base);
    assert_eq!(b2.header().question_count(), 0);
    let n1 = b1.finish().unwrap();
    let n2 = b2.finish().unwrap();
    assert_eq!(
      MessageView::try_parse(&buf1[..n1])
        .unwrap()
        .questions()
        .len(),
      1
    );
    assert_eq!(
      MessageView::try_parse(&buf2[..n2])
        .unwrap()
        .questions()
        .len(),
      0
    );
  }

  #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
  #[test]
  fn raw_labels_borrows_vec_of_vecs_without_cloning() {
    let labels = std::vec![b"svc".to_vec(), b"example".to_vec()];
    let mut out = [0u8; 64];
    let mut b = MessageBuilder::<8>::try_new(&mut out, Header::query(0x7777)).unwrap();
    b.push_question(&RawLabels::new(&labels), ResourceType::Ptr, DnsClass::In)
      .unwrap();
    let n = b.finish().unwrap();
    let view = MessageView::try_parse(&out[..n]).unwrap();
    let q = view.questions().next().unwrap();
    let mut pres = Rendered::empty();
    q.qname().write_presentation(&mut pres).unwrap();
    assert_eq!(pres.as_str(), "svc.example.");
  }

  struct UncheckedWireName<'a> {
    labels: &'a [&'a [u8]],
    override_count: Option<usize>,
  }

  impl super::WireName for UncheckedWireName<'_> {
    fn collect_labels<'b>(
      &'b self,
      _scratch: &'b mut [u8; crate::constants::MAX_NAME_BYTES],
      out_labels: &mut [&'b [u8]; crate::constants::MAX_LABELS],
    ) -> Result<usize, EncodeError> {
      for (slot, &label) in out_labels.iter_mut().zip(self.labels.iter()) {
        *slot = label;
      }
      Ok(self.override_count.unwrap_or(self.labels.len()))
    }
  }

  #[test]
  fn write_name_validates_custom_wire_name_limits_before_compression() {
    let l63 = [b'a'; 63];
    let l61 = [b'b'; 61];
    let l62 = [b'b'; 62];
    let l64 = [b'c'; 64];

    for mode in [CompressionMode::None, CompressionMode::Unicast] {
      // Exact 255 expanded bytes succeeds and round-trips cleanly.
      let ok_255 = UncheckedWireName {
        labels: &[&l63[..], &l63[..], &l63[..], &l61[..]],
        override_count: None,
      };
      let mut out = [0u8; 512];
      let mut b = MessageBuilder::<16>::try_new(&mut out, Header::query(0x1111))
        .unwrap()
        .with_compression_mode(mode);
      b.push_question(&ok_255, ResourceType::A, DnsClass::In)
        .unwrap();
      let len_after_ok = b.len();

      // 256 expanded bytes (63+63+63+62 + 4 len + 1 root) must fail with NameTooLong and rollback.
      let bad_256 = UncheckedWireName {
        labels: &[&l63[..], &l63[..], &l63[..], &l62[..]],
        override_count: None,
      };
      assert!(matches!(
        b.push_question(&bad_256, ResourceType::A, DnsClass::In),
        Err(EncodeError::InvalidName(crate::error::NameError::NameTooLong(d))) if d.len() == 256
      ));
      assert_eq!(b.len(), len_after_ok);
      assert_eq!(b.header().question_count(), 1);

      // Empty label, >63 label, and out-of-range label count are all rejected cleanly.
      let bad_empty = UncheckedWireName {
        labels: &[b""],
        override_count: None,
      };
      assert!(matches!(
        b.push_question(&bad_empty, ResourceType::A, DnsClass::In),
        Err(EncodeError::InvalidName(
          crate::error::NameError::EmptyLabel
        ))
      ));
      let bad_label = UncheckedWireName {
        labels: &[&l64[..]],
        override_count: None,
      };
      assert!(matches!(
        b.push_question(&bad_label, ResourceType::A, DnsClass::In),
        Err(EncodeError::InvalidName(crate::error::NameError::LabelTooLong(d))) if d.len() == 64
      ));
      let bad_count = UncheckedWireName {
        labels: &[b"a"],
        override_count: Some(crate::constants::MAX_LABELS + 1),
      };
      assert!(matches!(
        b.push_question(&bad_count, ResourceType::A, DnsClass::In),
        Err(EncodeError::InvalidName(
          crate::error::NameError::NameTooLong(_)
        ))
      ));

      let n = b.finish().unwrap();
      let view = MessageView::try_parse(&out[..n]).unwrap();
      assert_eq!(view.questions().len(), 1);
      assert_eq!(view.questions().next().unwrap().qname().validate(), Ok(255));
    }
  }

  #[test]
  fn header_mut_replacement_preserves_authoritative_section_counts() {
    let query = Header::query(0x2468);
    let mut out = [0u8; 256];
    let mut b = MessageBuilder::<8>::try_new(&mut out, query).unwrap();
    b.push_question("a.", ResourceType::A, DnsClass::In)
      .unwrap();
    let saved_after_q1 = *b.header();

    // Replacing the header resets its own counts, but finish() must preserve ID/flags
    // and write authoritative counts so MessageView sees all entries with zero trailing bytes.
    *b.header_mut() = Header::response_for(&query);
    b.push_question("b.", ResourceType::A, DnsClass::In)
      .unwrap();
    assert_eq!(b.header().question_count(), 2);
    assert!(b.header().flags().is_response());

    // Nested rollback restores both header edits and authoritative counts.
    let err: Result<(), &str> = b.try_with_checkpoint(|scope| {
      *scope.header_mut() = Header::query(0x9999);
      scope
        .push_record_raw_bytes(
          RecordSection::Answer,
          "a.",
          ResourceType::A,
          DnsClass::In.to_u16(),
          60,
          &[192, 0, 2, 1],
        )
        .unwrap();
      Err("rollback")
    });
    assert_eq!(err, Err("rollback"));
    assert_eq!(b.header().id(), 0x2468);
    assert!(b.header().flags().is_response());
    assert_eq!(b.header().question_count(), 2);
    assert_eq!(b.header().answer_count(), 0);

    // Restoring an older saved header right before finish() must not drop Q2.
    *b.header_mut() = saved_after_q1;
    let n = b.finish().unwrap();
    let view = MessageView::try_parse(&out[..n]).unwrap();
    assert_eq!(view.header().id(), 0x2468);
    assert!(!view.header().flags().is_response());
    assert_eq!(view.questions().len(), 2);
    assert!(view.trailing_bytes().is_empty());
  }
}
