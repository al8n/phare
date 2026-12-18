//! DNS wire-format constants (RFC 1035, RFC 6891, RFC 6762).

/// Fixed length in octets of a DNS message header (RFC 1035 §4.1.1).
pub const HEADER_SIZE: usize = 12;

/// Maximum length in octets of a single DNS label (RFC 1035 §2.3.4, §3.1).
///
/// RFC 1035 §4.1.4: "The first two bits are ones. This allows a pointer to be
/// distinguished from a label, since the label must begin with two zero bits
/// because labels are restricted to 63 octets or less. (The 10 and 01
/// combinations are reserved for future use.)"
pub const MAX_LABEL_BYTES: u8 = 63;

/// Maximum expanded wire length in octets of a DNS domain name, including
/// length octets and the terminating root `0x00` octet (RFC 1035 §2.3.4, §3.1).
///
/// RFC 1035 §3.1: "To simplify implementations, the total length of a domain
/// name (i.e., label octets and label length octets) is restricted to 255
/// octets or less."
pub const MAX_NAME_BYTES: usize = 255;

/// Maximum number of non-root labels in a 255-octet wire domain name
/// (`127 * 2 + 1 = 255`).
pub const MAX_LABELS: usize = 127;

/// Defensive ceiling on compression pointer hops followed when reading one
/// domain name.
pub const MAX_POINTER_HOPS: u8 = 32;

/// Maximum 14-bit compression pointer offset representable on the wire
/// (`0x3FFF = 16_383`, RFC 1035 §4.1.4).
pub const MAX_COMPRESSION_OFFSET: usize = 0x3FFF;

/// Maximum DNS message length in octets supported by wire offsets and the
/// 16-bit TCP length prefix (RFC 1035 §4.2.2).
pub const MAX_MESSAGE_BYTES: usize = 65_535;

/// Length in octets of the big-endian TCP/DoT/DoQ message length prefix
/// (RFC 1035 §4.2.2).
pub const TCP_FRAME_PREFIX_SIZE: usize = 2;

/// Wire bit 15 of the 16-bit CLASS field, repurposed in Multicast DNS for the
/// unicast-response (QU) question bit (RFC 6762 §5.4) and cache-flush RR bit
/// (RFC 6762 §10.2).
pub const MDNS_HIGH_BIT: u16 = 0x8000;

/// Recommended IPv6-safe default EDNS0 UDP payload size (DNS Flag Day 2020).
pub const DEFAULT_EDNS_UDP_SIZE: u16 = 1232;

/// Default compression-table capacity (`COMP_N`) for message encoding.
pub const DEFAULT_COMPRESSION_TABLE: usize = 32;
