#![doc = include_str!("../README.md")]
#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(docsrs, allow(unused_attributes))]
#![cfg_attr(
  not(test),
  deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::panic_in_result_fn,
    clippy::indexing_slicing,
    clippy::integer_division,
    clippy::arithmetic_side_effects,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::string_slice
  )
)]

// Aliased so heap-gated modules name heap items via `std::` uniformly across
// `std`, `no_std + alloc`, and `no-atomic` (a CAS-less `no_std` heap).
#[cfg(all(not(feature = "std"), any(feature = "alloc", feature = "no-atomic")))]
extern crate alloc as std;

#[cfg(feature = "std")]
extern crate std;

#[macro_use]
mod macros;

mod builder;
mod class;
pub mod constants;
mod edns;
mod error;
mod flags;
mod frame;
mod header;
mod message;
mod name;
mod opcode;
mod question;
mod rcode;
mod record;
mod rtype;
mod swar;

#[cfg(feature = "test-no-panic")]
#[doc(hidden)]
pub mod __no_panic_internals {
  pub use crate::no_panic_internals::{
    swar_eq_ignore_ascii_case, swar_find_dot_or_backslash, swar_make_ascii_lowercase,
  };
}
#[cfg(feature = "test-no-panic")]
mod no_panic_internals;

#[cfg(test)]
mod debug_probe;

pub use builder::{
  BuilderCheckpoint, BuilderScope, CompressionMode, CompressionTable, MessageBuilder, RawLabels,
  RecordSection, WireName,
};
pub use class::{DnsClass, MdnsClass};
pub use constants::{
  DEFAULT_COMPRESSION_TABLE, DEFAULT_EDNS_UDP_SIZE, HEADER_SIZE, MAX_COMPRESSION_OFFSET,
  MAX_LABEL_BYTES, MAX_LABELS, MAX_MESSAGE_BYTES, MAX_NAME_BYTES, MAX_POINTER_HOPS, MDNS_HIGH_BIT,
  TCP_FRAME_PREFIX_SIZE,
};
pub use edns::{
  ClientSubnet, DnsCookie, ECS_FAMILY_IPV4, ECS_FAMILY_IPV6, EDNS_OPTION_COOKIE, EDNS_OPTION_DAU,
  EDNS_OPTION_DHU, EDNS_OPTION_ECS, EDNS_OPTION_EDE, EDNS_OPTION_KEEPALIVE, EDNS_OPTION_N3U,
  EDNS_OPTION_NSID, EDNS_OPTION_PADDING, EdeCode, EdnsOption, EdnsOptionWrite, EdnsOptions,
  ExtendedDnsError, KeepaliveTimeout, OptRef, OptWrite, UnknownEdnsOption,
};
pub use error::{
  BufferTooShortDetail, BufferTooSmallDetail, CaaErrorReason, CanonicalRdataError, EdnsErrorReason,
  EdnsOptionErrorDetail, EncodeError, FrameError, LabelTooLongDetail, NameError, NameTooLongDetail,
  ParseError, PointerCycleDetail, PointerForwardDetail, RdlengthOverrunDetail, Section,
  SectionOrderDetail, SvcParamErrorDetail, SvcParamErrorReason, TrailingRdataDetail,
  TypeBitmapErrorReason,
};
pub use flags::Flags;
pub use frame::{CompleteFrame, FrameStatus, TcpFrame};
pub use header::Header;
pub use message::{MessageView, Questions, Records};
pub use name::{NameCase, NameLabels, NameRef, PresentationError};
cfg_heap! {
  pub use name::Name;
}
pub use opcode::Opcode;
pub use question::QuestionRef;
pub use rcode::ResponseCode;
pub use record::{
  A, Aaaa, AlpnList, Caa, CaaWrite, CanonicalRdataForm, Cname, Dname, Dnskey, DnskeyWrite, Ds,
  DsWrite, Hinfo, HinfoWrite, Ipv4Hints, Ipv6Hints, MandatoryKeys, Mx, MxWrite, NameInput, Naptr,
  NaptrWrite, Ns, Nsec, Nsec3, Nsec3Param, Nsec3ParamWrite, Nsec3Write, NsecTypes, NsecWrite, Ptr,
  Rdata, RdataWrite, RecordRef, Rrsig, RrsigWrite, SVC_PARAM_ALPN, SVC_PARAM_DOHPATH,
  SVC_PARAM_ECH, SVC_PARAM_INVALID, SVC_PARAM_IPV4HINT, SVC_PARAM_IPV6HINT, SVC_PARAM_MANDATORY,
  SVC_PARAM_NO_DEFAULT_ALPN, SVC_PARAM_PORT, Serial, Soa, SoaWrite, Srv, SrvWrite, Sshfp,
  SshfpWrite, SvcParam, SvcParamWrite, SvcParams, Svcb, SvcbWrite, Tlsa, TlsaWrite, Tsig,
  TsigWrite, Txt, TxtSegments, TxtWrite, TypeBitmap, UnknownSvcParam,
};
pub use rtype::{CompressionProfile, LeadNamesLayout, RdataCompression, ResourceType};
