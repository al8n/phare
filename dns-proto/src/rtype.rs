//! DNS resource record types (`ResourceType`) and RFC 3597 §4 / RFC 6762 §18.14
//! RDATA name-compression profiles (`CompressionProfile`, `RdataCompression`).

use core::fmt;

/// 16-bit DNS resource record type (`TYPE` / `QTYPE`).
///
/// RFC 3597 §3: "To enable new RR types to be deployed without server changes,
/// name servers and resolvers MUST handle RRs of unknown type transparently."
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash, Ord, PartialOrd)]
#[non_exhaustive]
pub enum ResourceType {
  /// Host IPv4 address (`1`, RFC 1035 §3.4.1).
  A,
  /// Authoritative name server (`2`, RFC 1035 §3.3.11).
  Ns,
  /// Mail destination (`3`, RFC 1035 §3.3.4, obsolete).
  Md,
  /// Mail forwarder (`4`, RFC 1035 §3.3.5, obsolete).
  Mf,
  /// Canonical name for an alias (`5`, RFC 1035 §3.3.1).
  Cname,
  /// Start of a zone of authority (`6`, RFC 1035 §3.3.13).
  Soa,
  /// Mailbox domain name (`7`, RFC 1035 §3.3.3, experimental).
  Mb,
  /// Mail group member (`8`, RFC 1035 §3.3.6, experimental).
  Mg,
  /// Mail rename domain name (`9`, RFC 1035 §3.3.8, experimental).
  Mr,
  /// Null RR (`10`, RFC 1035 §3.3.10, experimental).
  Null,
  /// Well known service description (`11`, RFC 1035 §3.4.2).
  Wks,
  /// Domain name pointer (`12`, RFC 1035 §3.3.12).
  Ptr,
  /// Host information (`13`, RFC 1035 §3.3.2).
  Hinfo,
  /// Mailbox or mail list information (`14`, RFC 1035 §3.3.7).
  Minfo,
  /// Mail exchange (`15`, RFC 1035 §3.3.9).
  Mx,
  /// Text strings (`16`, RFC 1035 §3.3.14).
  Txt,
  /// Responsible person (`17`).
  Rp,
  /// AFS database location (`18`).
  Afsdb,
  /// Route through (`21`).
  Rt,
  /// Legacy DNSSEC signature (`24`).
  Sig,
  /// Legacy DNSSEC key (`25`).
  Key,
  /// X.400 mail mapping information (`26`).
  Px,
  /// Host IPv6 address (`28`, RFC 3596 §2.2).
  Aaaa,
  /// Legacy DNSSEC next domain (`30`).
  Nxt,
  /// Service locator (`33`, RFC 2782).
  Srv,
  /// Naming authority pointer (`35`, RFC 3403).
  Naptr,
  /// Key exchanger (`36`).
  Kx,
  /// Certificate record (`37`).
  Cert,
  /// Delegation name (`39`, RFC 6672).
  Dname,
  /// EDNS0 option pseudo-RR (`41`, RFC 6891).
  Opt,
  /// Delegation signer (`43`, RFC 4034 §5.1).
  Ds,
  /// SSH public key fingerprint (`44`, RFC 4255).
  Sshfp,
  /// IPsec key (`45`).
  Ipseckey,
  /// DNSSEC resource record signature (`46`, RFC 4034 §3.1).
  Rrsig,
  /// Next secure record (`47`, RFC 4034 §4).
  Nsec,
  /// DNSSEC public key (`48`, RFC 4034 §2.1).
  Dnskey,
  /// DHCP identifier (`49`).
  Dhcid,
  /// Hashed next secure record (`50`, RFC 5155 §3.2).
  Nsec3,
  /// NSEC3 parameters (`51`, RFC 5155 §4.2).
  Nsec3Param,
  /// TLSA certificate association (`52`, RFC 6698).
  Tlsa,
  /// S/MIME certificate association (`53`).
  Smimea,
  /// Child DS (`59`).
  Cds,
  /// Child DNSKEY (`60`).
  Cdnskey,
  /// OpenPGP key (`61`).
  Openpgpkey,
  /// Child-to-parent synchronization (`62`).
  Csync,
  /// Message digest for DNS zone (`63`).
  Zonemd,
  /// Service binding (`64`, RFC 9460).
  Svcb,
  /// HTTPS service binding (`65`, RFC 9460).
  Https,
  /// Legacy SPF (`99`).
  Spf,
  /// Transaction key (`249`, RFC 2930).
  Tkey,
  /// Transaction signature (`250`, RFC 8945).
  Tsig,
  /// Incremental zone transfer QTYPE (`251`).
  Ixfr,
  /// Full zone transfer QTYPE (`252`).
  Axfr,
  /// Mailbox-related QTYPE (`253`).
  Mailb,
  /// Mail agent QTYPE (`254`).
  Maila,
  /// Wildcard QTYPE (`255`, RFC 1035 §3.2.3).
  Any,
  /// Uniform Resource Identifier (`256`).
  Uri,
  /// Certification Authority Authorization (`257`, RFC 8659).
  Caa,
  /// Unrecognized or private 16-bit RR type code, preserved losslessly.
  Unknown(u16),
}

impl ResourceType {
  /// Decodes a 16-bit wire resource type code.
  #[inline]
  pub const fn from_u16(raw: u16) -> Self {
    match raw {
      1 => Self::A,
      2 => Self::Ns,
      3 => Self::Md,
      4 => Self::Mf,
      5 => Self::Cname,
      6 => Self::Soa,
      7 => Self::Mb,
      8 => Self::Mg,
      9 => Self::Mr,
      10 => Self::Null,
      11 => Self::Wks,
      12 => Self::Ptr,
      13 => Self::Hinfo,
      14 => Self::Minfo,
      15 => Self::Mx,
      16 => Self::Txt,
      17 => Self::Rp,
      18 => Self::Afsdb,
      21 => Self::Rt,
      24 => Self::Sig,
      25 => Self::Key,
      26 => Self::Px,
      28 => Self::Aaaa,
      30 => Self::Nxt,
      33 => Self::Srv,
      35 => Self::Naptr,
      36 => Self::Kx,
      37 => Self::Cert,
      39 => Self::Dname,
      41 => Self::Opt,
      43 => Self::Ds,
      44 => Self::Sshfp,
      45 => Self::Ipseckey,
      46 => Self::Rrsig,
      47 => Self::Nsec,
      48 => Self::Dnskey,
      49 => Self::Dhcid,
      50 => Self::Nsec3,
      51 => Self::Nsec3Param,
      52 => Self::Tlsa,
      53 => Self::Smimea,
      59 => Self::Cds,
      60 => Self::Cdnskey,
      61 => Self::Openpgpkey,
      62 => Self::Csync,
      63 => Self::Zonemd,
      64 => Self::Svcb,
      65 => Self::Https,
      99 => Self::Spf,
      249 => Self::Tkey,
      250 => Self::Tsig,
      251 => Self::Ixfr,
      252 => Self::Axfr,
      253 => Self::Mailb,
      254 => Self::Maila,
      255 => Self::Any,
      256 => Self::Uri,
      257 => Self::Caa,
      other => Self::Unknown(other),
    }
  }

  /// Returns the 16-bit wire numeric value of this resource type.
  #[inline]
  pub const fn to_u16(self) -> u16 {
    match self {
      Self::A => 1,
      Self::Ns => 2,
      Self::Md => 3,
      Self::Mf => 4,
      Self::Cname => 5,
      Self::Soa => 6,
      Self::Mb => 7,
      Self::Mg => 8,
      Self::Mr => 9,
      Self::Null => 10,
      Self::Wks => 11,
      Self::Ptr => 12,
      Self::Hinfo => 13,
      Self::Minfo => 14,
      Self::Mx => 15,
      Self::Txt => 16,
      Self::Rp => 17,
      Self::Afsdb => 18,
      Self::Rt => 21,
      Self::Sig => 24,
      Self::Key => 25,
      Self::Px => 26,
      Self::Aaaa => 28,
      Self::Nxt => 30,
      Self::Srv => 33,
      Self::Naptr => 35,
      Self::Kx => 36,
      Self::Cert => 37,
      Self::Dname => 39,
      Self::Opt => 41,
      Self::Ds => 43,
      Self::Sshfp => 44,
      Self::Ipseckey => 45,
      Self::Rrsig => 46,
      Self::Nsec => 47,
      Self::Dnskey => 48,
      Self::Dhcid => 49,
      Self::Nsec3 => 50,
      Self::Nsec3Param => 51,
      Self::Tlsa => 52,
      Self::Smimea => 53,
      Self::Cds => 59,
      Self::Cdnskey => 60,
      Self::Openpgpkey => 61,
      Self::Csync => 62,
      Self::Zonemd => 63,
      Self::Svcb => 64,
      Self::Https => 65,
      Self::Spf => 99,
      Self::Tkey => 249,
      Self::Tsig => 250,
      Self::Ixfr => 251,
      Self::Axfr => 252,
      Self::Mailb => 253,
      Self::Maila => 254,
      Self::Any => 255,
      Self::Uri => 256,
      Self::Caa => 257,
      Self::Unknown(v) => v,
    }
  }

  /// Returns the RDATA name-compression layout for this type under `profile`.
  #[inline]
  pub const fn rdata_compression(self, profile: CompressionProfile) -> RdataCompression {
    RdataCompression::for_type(self, profile)
  }

  /// Returns the canonical uppercase DNS mnemonic for known types, or `"UNKNOWN"`.
  pub const fn as_str(&self) -> &'static str {
    match self {
      Self::A => "A",
      Self::Ns => "NS",
      Self::Md => "MD",
      Self::Mf => "MF",
      Self::Cname => "CNAME",
      Self::Soa => "SOA",
      Self::Mb => "MB",
      Self::Mg => "MG",
      Self::Mr => "MR",
      Self::Null => "NULL",
      Self::Wks => "WKS",
      Self::Ptr => "PTR",
      Self::Hinfo => "HINFO",
      Self::Minfo => "MINFO",
      Self::Mx => "MX",
      Self::Txt => "TXT",
      Self::Rp => "RP",
      Self::Afsdb => "AFSDB",
      Self::Rt => "RT",
      Self::Sig => "SIG",
      Self::Key => "KEY",
      Self::Px => "PX",
      Self::Aaaa => "AAAA",
      Self::Nxt => "NXT",
      Self::Srv => "SRV",
      Self::Naptr => "NAPTR",
      Self::Kx => "KX",
      Self::Cert => "CERT",
      Self::Dname => "DNAME",
      Self::Opt => "OPT",
      Self::Ds => "DS",
      Self::Sshfp => "SSHFP",
      Self::Ipseckey => "IPSECKEY",
      Self::Rrsig => "RRSIG",
      Self::Nsec => "NSEC",
      Self::Dnskey => "DNSKEY",
      Self::Dhcid => "DHCID",
      Self::Nsec3 => "NSEC3",
      Self::Nsec3Param => "NSEC3PARAM",
      Self::Tlsa => "TLSA",
      Self::Smimea => "SMIMEA",
      Self::Cds => "CDS",
      Self::Cdnskey => "CDNSKEY",
      Self::Openpgpkey => "OPENPGPKEY",
      Self::Csync => "CSYNC",
      Self::Zonemd => "ZONEMD",
      Self::Svcb => "SVCB",
      Self::Https => "HTTPS",
      Self::Spf => "SPF",
      Self::Tkey => "TKEY",
      Self::Tsig => "TSIG",
      Self::Ixfr => "IXFR",
      Self::Axfr => "AXFR",
      Self::Mailb => "MAILB",
      Self::Maila => "MAILA",
      Self::Any => "ANY",
      Self::Uri => "URI",
      Self::Caa => "CAA",
      Self::Unknown(_) => "UNKNOWN",
    }
  }
}

impl fmt::Display for ResourceType {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Unknown(v) => write!(f, "TYPE{v}"),
      _ => f.write_str(self.as_str()),
    }
  }
}

/// Governing specification profile selecting which RR types permit embedded
/// domain-name compression inside RDATA.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub enum CompressionProfile {
  /// RFC 3597 §4 emit rule: RFC 1035 well-known types only (`NS`, `MD`, `MF`,
  /// `CNAME`, `SOA`, `MB`, `MG`, `MR`, `PTR`, `MINFO`, `MX`).
  ///
  /// RFC 3597 §4: "To avoid such corruption, servers MUST NOT compress domain
  /// names embedded in the RDATA of types that are class-specific or not
  /// well-known."
  UnicastEmit,
  /// RFC 3597 §4 receive rule: RFC 1035 well-known types plus `RP`, `AFSDB`,
  /// `RT`, `SIG`, `PX`, `NXT`, `NAPTR`, and `SRV`.
  ///
  /// RFC 3597 §4: "Receiving servers MUST decompress domain names in RRs of
  /// well-known type, and SHOULD also decompress RRs of type RP, AFSDB, RT,
  /// SIG, PX, NXT, NAPTR, and SRV"
  UnicastReceive,
  /// RFC 6762 §18.14 closed Multicast DNS set of 13 types: `NS`, `CNAME`,
  /// `PTR`, `DNAME`, `SOA`, `MX`, `AFSDB`, `RT`, `KX`, `RP`, `PX`, `SRV`,
  /// `NSEC`.
  ///
  /// RFC 6762 §18.14: "In addition to compressing the *names* of resource
  /// records, names that appear within the *rdata* of the following rrtypes
  /// SHOULD also be compressed in all Multicast DNS messages: NS, CNAME, PTR,
  /// DNAME, SOA, MX, AFSDB, RT, KX, RP, PX, SRV, NSEC"
  ///
  /// RFC 6762 §18.14: "Until future IETF Standards Action \[RFC5226\]
  /// specifying that names in the rdata of other types should be compressed,
  /// names that appear within the rdata of any type not listed above MUST NOT
  /// be compressed."
  Mdns,
}

/// Prefix-plus-names layout for compressible RDATA formats.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct LeadNamesLayout {
  lead: usize,
  names: u8,
}

impl LeadNamesLayout {
  /// Constructs a [`LeadNamesLayout`] with `lead` fixed prefix octets followed
  /// by `names` consecutive compressible domain names.
  #[inline]
  pub const fn new(lead: usize, names: u8) -> Self {
    Self { lead, names }
  }

  /// Fixed prefix length in octets preceding the first embedded domain name.
  #[inline]
  pub const fn lead(self) -> usize {
    self.lead
  }

  /// Number of consecutive embedded domain names following the fixed prefix.
  #[inline]
  pub const fn names(self) -> u8 {
    self.names
  }
}

/// RDATA domain-name compression layout for a given `(ResourceType, CompressionProfile)`.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub enum RdataCompression {
  /// Type is not compressible under the selected profile; RDATA octets are
  /// self-contained and must never be interpreted as compression pointers.
  Opaque,
  /// `lead` fixed prefix octets, followed by `names` compressible domain names,
  /// followed by a name-free remainder.
  LeadNames(LeadNamesLayout),
  /// `NAPTR` (`35`): 4 fixed octets + 3 `<character-string>`s + 1 domain name
  /// (`UnicastReceive` only).
  Naptr,
}

impl RdataCompression {
  /// Returns the exact RDATA compression layout for `rtype` under `profile`.
  pub const fn for_type(rtype: ResourceType, profile: CompressionProfile) -> Self {
    let code = rtype.to_u16();
    match profile {
      CompressionProfile::UnicastEmit => match code {
        // NS(2), MD(3), MF(4), CNAME(5), MB(7), MG(8), MR(9), PTR(12)
        2 | 3 | 4 | 5 | 7 | 8 | 9 | 12 => Self::LeadNames(LeadNamesLayout::new(0, 1)),
        // SOA(6), MINFO(14)
        6 | 14 => Self::LeadNames(LeadNamesLayout::new(0, 2)),
        // MX(15)
        15 => Self::LeadNames(LeadNamesLayout::new(2, 1)),
        _ => Self::Opaque,
      },
      CompressionProfile::UnicastReceive => match code {
        // RFC 1035 well-known + NXT(30)
        2 | 3 | 4 | 5 | 7 | 8 | 9 | 12 | 30 => Self::LeadNames(LeadNamesLayout::new(0, 1)),
        // SOA(6), MINFO(14), RP(17)
        6 | 14 | 17 => Self::LeadNames(LeadNamesLayout::new(0, 2)),
        // MX(15), AFSDB(18), RT(21)
        15 | 18 | 21 => Self::LeadNames(LeadNamesLayout::new(2, 1)),
        // PX(26)
        26 => Self::LeadNames(LeadNamesLayout::new(2, 2)),
        // SRV(33)
        33 => Self::LeadNames(LeadNamesLayout::new(6, 1)),
        // SIG(24)
        24 => Self::LeadNames(LeadNamesLayout::new(18, 1)),
        // NAPTR(35)
        35 => Self::Naptr,
        _ => Self::Opaque,
      },
      CompressionProfile::Mdns => match code {
        // NS(2), CNAME(5), PTR(12), DNAME(39), NSEC(47)
        2 | 5 | 12 | 39 | 47 => Self::LeadNames(LeadNamesLayout::new(0, 1)),
        // SOA(6), RP(17)
        6 | 17 => Self::LeadNames(LeadNamesLayout::new(0, 2)),
        // MX(15), AFSDB(18), RT(21), KX(36)
        15 | 18 | 21 | 36 => Self::LeadNames(LeadNamesLayout::new(2, 1)),
        // PX(26)
        26 => Self::LeadNames(LeadNamesLayout::new(2, 2)),
        // SRV(33)
        33 => Self::LeadNames(LeadNamesLayout::new(6, 1)),
        _ => Self::Opaque,
      },
    }
  }
}

#[cfg(test)]
mod tests {
  use super::{CompressionProfile, LeadNamesLayout, RdataCompression, ResourceType};
  use crate::debug_probe::Rendered;

  #[test]
  fn rtype_roundtrip_and_display() {
    for code in [
      1u16, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 21, 24, 25, 26, 28, 30, 33,
      35, 36, 37, 39, 41, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 59, 60, 61, 62, 63, 64, 65,
      99, 249, 250, 251, 252, 253, 254, 255, 256, 257, 65280,
    ] {
      let rt = ResourceType::from_u16(code);
      assert_eq!(rt.to_u16(), code);
    }
    assert_eq!(
      Rendered::new(format_args!("{}", ResourceType::Https)).as_str(),
      "HTTPS"
    );
    assert_eq!(
      Rendered::new(format_args!("{}", ResourceType::Unknown(65280))).as_str(),
      "TYPE65280"
    );
  }

  #[test]
  fn compression_profiles_match_rfc_3597_and_rfc_6762_tables() {
    let lead = |l, n| RdataCompression::LeadNames(LeadNamesLayout::new(l, n));

    // UnicastEmit: exact 11 RFC 1035 well-known types.
    let mut emit_count = 0usize;
    let mut recv_count = 0usize;
    let mut mdns_count = 0usize;
    for raw in 0u16..=512 {
      let rt = ResourceType::from_u16(raw);
      if rt.rdata_compression(CompressionProfile::UnicastEmit) != RdataCompression::Opaque {
        emit_count += 1;
      }
      if rt.rdata_compression(CompressionProfile::UnicastReceive) != RdataCompression::Opaque {
        recv_count += 1;
      }
      if rt.rdata_compression(CompressionProfile::Mdns) != RdataCompression::Opaque {
        mdns_count += 1;
      }
    }
    assert_eq!(emit_count, 11);
    assert_eq!(recv_count, 19);
    assert_eq!(mdns_count, 13);

    // Spot-check profile divergences.
    assert_eq!(
      ResourceType::Srv.rdata_compression(CompressionProfile::UnicastEmit),
      RdataCompression::Opaque
    );
    assert_eq!(
      ResourceType::Srv.rdata_compression(CompressionProfile::UnicastReceive),
      lead(6, 1)
    );
    assert_eq!(
      ResourceType::Srv.rdata_compression(CompressionProfile::Mdns),
      lead(6, 1)
    );

    assert_eq!(
      ResourceType::Naptr.rdata_compression(CompressionProfile::UnicastEmit),
      RdataCompression::Opaque
    );
    assert_eq!(
      ResourceType::Naptr.rdata_compression(CompressionProfile::UnicastReceive),
      RdataCompression::Naptr
    );
    assert_eq!(
      ResourceType::Naptr.rdata_compression(CompressionProfile::Mdns),
      RdataCompression::Opaque
    );

    assert_eq!(
      ResourceType::Nsec.rdata_compression(CompressionProfile::UnicastReceive),
      RdataCompression::Opaque
    );
    assert_eq!(
      ResourceType::Nsec.rdata_compression(CompressionProfile::Mdns),
      lead(0, 1)
    );

    assert_eq!(
      ResourceType::Dname.rdata_compression(CompressionProfile::UnicastReceive),
      RdataCompression::Opaque
    );
    assert_eq!(
      ResourceType::Dname.rdata_compression(CompressionProfile::Mdns),
      lead(0, 1)
    );

    assert_eq!(
      ResourceType::Kx.rdata_compression(CompressionProfile::UnicastReceive),
      RdataCompression::Opaque
    );
    assert_eq!(
      ResourceType::Kx.rdata_compression(CompressionProfile::Mdns),
      lead(2, 1)
    );

    // Modern / DNSSEC / private types are opaque under every profile.
    for rt in [
      ResourceType::Svcb,
      ResourceType::Https,
      ResourceType::Rrsig,
      ResourceType::Tsig,
      ResourceType::Caa,
      ResourceType::Unknown(65280),
    ] {
      for profile in [
        CompressionProfile::UnicastEmit,
        CompressionProfile::UnicastReceive,
        CompressionProfile::Mdns,
      ] {
        assert_eq!(rt.rdata_compression(profile), RdataCompression::Opaque);
      }
    }
  }
}
