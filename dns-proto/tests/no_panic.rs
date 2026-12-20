//! Link-time panic-freedom verification for `dns-proto` wire parsers, names,
//! messages, and bare `no_alloc` builder.
//!
//! Built in `--release` with `CARGO_PROFILE_RELEASE_LTO=fat` so the optimizer
//! proves every shimmed entry point across the crate boundary lowers to zero
//! panic branches. Audited by `xtask shim-check` and paired with the must-fail
//! `test-no-panic-lie` control (`shim_lie`).

#![cfg(feature = "test-no-panic")]

macro_rules! no_panic_shim {
  ($(#[$meta:meta])* fn $name:ident ($($arg:tt)*) $(-> $ret:ty)? $body:block) => {
    $(#[$meta])*
    #[cfg_attr(not(debug_assertions), no_panic::no_panic)]
    #[inline(never)]
    fn $name($($arg)*) $(-> $ret)? {
      ::core::hint::black_box($body)
    }
  };
}

use core::{
  fmt,
  hint::black_box,
  net::{Ipv4Addr, Ipv6Addr},
};
use dns_proto::{
  __no_panic_internals as internal, A, Aaaa, Caa, CaaWrite, CanonicalRdataForm, ClientSubnet,
  Cname, CompressionMode, CompressionProfile, Dname, DnsClass, DnsCookie, Dnskey, DnskeyWrite, Ds,
  DsWrite, ECS_FAMILY_IPV4, EdeCode, EdnsOption, EdnsOptionWrite, ExtendedDnsError, Flags,
  FrameStatus, Header, Hinfo, HinfoWrite, KeepaliveTimeout, MdnsClass, MessageBuilder, MessageView,
  Mx, MxWrite, NameCase, NameRef, Naptr, NaptrWrite, Ns, Nsec, Nsec3, Nsec3Param, Nsec3ParamWrite,
  Nsec3Write, NsecWrite, Opcode, OptWrite, Ptr, RawLabels, Rdata, RdataCompression, RdataWrite,
  RecordSection, ResourceType, ResponseCode, Rrsig, RrsigWrite, Serial, Soa, SoaWrite, Srv,
  SrvWrite, Sshfp, SshfpWrite, SvcParam, SvcParamWrite, Svcb, SvcbWrite, TcpFrame, Tlsa, TlsaWrite,
  Tsig, TsigWrite, TxtWrite, TypeBitmap, UnknownSvcParam,
};

struct FixedFmt<'a> {
  buf: &'a mut [u8],
  len: usize,
}

impl fmt::Write for FixedFmt<'_> {
  fn write_str(&mut self, s: &str) -> fmt::Result {
    let Some(end) = self.len.checked_add(s.len()) else {
      return Err(fmt::Error);
    };
    let Some(dst) = self.buf.get_mut(self.len..end) else {
      return Err(fmt::Error);
    };
    if dst.len() == s.len() {
      dst.copy_from_slice(s.as_bytes());
    }
    self.len = end;
    Ok(())
  }
}

no_panic_shim! {
  /// Shim over `Header::try_parse`, `Header::response_for`, and `Header::write_into`.
  fn shim_header_roundtrip(input: &[u8], out: &mut [u8]) -> usize {
    match Header::try_parse(input) {
      Ok(hdr) => {
        let resp = Header::response_for(&hdr)
          .with_question_count(hdr.question_count())
          .with_answer_count(hdr.answer_count())
          .with_authority_count(hdr.authority_count())
          .with_additional_count(hdr.additional_count());
        match resp.write_into(out) {
          Ok(n) => n,
          Err(err) => usize::from(matches!(err, dns_proto::EncodeError::BufferTooSmall(_))),
        }
      }
      Err(_) => 0,
    }
  }
}

no_panic_shim! {
  /// Shim over `Flags` getters, mutators, and consuming builders.
  fn shim_flags_ops(raw: u16, op: u8, rc: u8, bit: bool) -> u16 {
    let mut flags = Flags::from_u16(raw)
      .with_response(bit)
      .with_opcode(Opcode::from_u8(op))
      .with_authoritative(bit)
      .with_truncated(!bit)
      .with_recursion_desired(bit)
      .with_recursion_available(!bit)
      .with_z(bit)
      .with_authentic_data(!bit)
      .with_checking_disabled(bit)
      .with_response_code(ResponseCode::from_u8(rc));
    flags.set_truncated(flags.is_response() ^ flags.is_authoritative());
    flags.to_u16()
  }
}

no_panic_shim! {
  /// Shim over `ResponseCode`, `DnsClass`, and `MdnsClass` bit-15 conversions.
  fn shim_rcode_and_class(raw_class: u16, high_bit: bool, lo4: u8, hi8: u8) -> u16 {
    let rc = ResponseCode::from_parts(lo4, hi8);
    let mdns = MdnsClass::from_raw(raw_class);
    let norm = MdnsClass::new(DnsClass::from_u16(raw_class), high_bit);
    let rebuilt = mdns.class().with_mdns_bit(high_bit ^ mdns.high_bit());
    let (cls, _) = DnsClass::split_mdns_bit(rebuilt);
    cls.to_u16() ^ norm.to_raw() ^ rc.to_u16()
  }
}

no_panic_shim! {
  /// Shim over `ResourceType::from_u16` and `RdataCompression::for_type`.
  fn shim_rtype_compression(raw_type: u16, profile: CompressionProfile) -> usize {
    let rt = ResourceType::from_u16(raw_type);
    match rt.rdata_compression(profile) {
      RdataCompression::Opaque => usize::from(rt.to_u16()),
      RdataCompression::LeadNames(layout) => layout.lead().wrapping_add(usize::from(layout.names())),
      RdataCompression::Naptr => 35,
    }
  }
}

no_panic_shim! {
  /// Shim over `TcpFrame::try_parse`, `encode_prefix`, `prefix_bytes`, and `build_into`.
  fn shim_tcp_frame(input: &[u8], out: &mut [u8]) -> usize {
    let parsed = match TcpFrame::try_parse(input) {
      FrameStatus::Incomplete(need) => need,
      FrameStatus::Complete(frame) => frame.consumed().wrapping_add(frame.payload().len()),
    };
    let prefix_ok = usize::from(TcpFrame::prefix_bytes(parsed).is_ok());
    let wrote_prefix = TcpFrame::encode_prefix(12, out).unwrap_or(0);
    let built = TcpFrame::build_into(out, |body| Header::query(0x1234).write_into(body)).unwrap_or(0);
    parsed
      .wrapping_add(prefix_ok)
      .wrapping_add(wrote_prefix)
      .wrapping_add(built)
  }
}

no_panic_shim! {
  /// Shim over safe 64-bit SWAR case folding, comparison, and boundary scanning.
  fn shim_swar_ops(a: &[u8], b: &[u8], scratch: &mut [u8]) -> usize {
    internal::swar_make_ascii_lowercase(scratch);
    let eq = usize::from(internal::swar_eq_ignore_ascii_case(a, b));
    let found = internal::swar_find_dot_or_backslash(a).unwrap_or(0);
    eq.wrapping_add(found).wrapping_add(scratch.len())
  }
}

no_panic_shim! {
  /// Shim over `NameRef` parsing, compression traversal, RFC 4034 §6.1 canonical
  /// ordering, subdomain hierarchy, wire expansion, and RFC 1035 §5.1 presentation.
  fn shim_name_parse_and_compare(
    msg_a: &[u8],
    off_a: usize,
    msg_b: &[u8],
    off_b: usize,
    wire_out: &mut [u8],
    pres_out: &mut [u8],
  ) -> usize {
    let mut acc = 0usize;
    if let Ok((na, consumed)) = NameRef::try_parse(msg_a, off_a) {
      acc = acc.wrapping_add(consumed);
      acc = acc.wrapping_add(na.validate().unwrap_or(0));
      acc = acc.wrapping_add(na.as_uncompressed_wire().map_or(0, <[u8]>::len));
      acc = acc.wrapping_add(na.write_wire_into(wire_out, NameCase::Lowercase).unwrap_or(0));
      let mut fmt_buf = FixedFmt { buf: pres_out, len: 0 };
      if na.write_presentation(&mut fmt_buf).is_ok() {
        acc = acc.wrapping_add(fmt_buf.len);
      }
      if let Ok((nb, _)) = NameRef::try_parse_uncompressed(msg_b, off_b) {
        acc = acc.wrapping_add(usize::from(na.eq_ignore_ascii_case(&nb).unwrap_or(false)));
        acc = acc.wrapping_add(usize::from(na.cmp_canonical(&nb).is_ok()));
        acc = acc.wrapping_add(usize::from(na.is_subdomain_of(&nb).unwrap_or(false)));
        acc = acc.wrapping_add(usize::from(na.is_strict_subdomain_of(&nb).unwrap_or(false)));
        acc = acc.wrapping_add(usize::from(na.is_immediate_parent_of(&nb).unwrap_or(false)));
      }
    }
    acc
  }
}

no_panic_shim! {
  /// Shim over single-pass `MessageView::try_parse` and all four section iterators
  /// plus O(1) `opt_record`.
  fn shim_message_view_parse(input: &[u8]) -> usize {
    let Ok(view) = MessageView::try_parse(input) else {
      return 0;
    };
    let mut acc = view.as_bytes().len().wrapping_add(view.trailing_bytes().len());
    for q in view.questions() {
      acc = acc
        .wrapping_add(usize::from(q.qtype().to_u16()))
        .wrapping_add(usize::from(q.raw_qclass()))
        .wrapping_add(q.qname().validate().unwrap_or(0));
    }
    for rr in view.answers().chain(view.authority()).chain(view.additional()) {
      acc = acc
        .wrapping_add(usize::from(rr.rtype().to_u16()))
        .wrapping_add(rr.rdata().len())
        .wrapping_add(rr.name().validate().unwrap_or(0));
    }
    if let Ok(Some(opt)) = view.opt_record() {
      acc = acc.wrapping_add(opt.rdata().len());
    }
    if let Ok(Some(tsig_rr)) = view.tsig_record() {
      acc = acc.wrapping_add(tsig_rr.rdata().len());
    }
    if let Ok(Some(tsig)) = view.tsig() {
      acc = acc.wrapping_add(tsig.mac().len());
    }
    acc
  }
}

no_panic_shim! {
  /// Shim over bare `no_alloc` `MessageBuilder` with `&str`, `RawLabels`, `NameRef`,
  /// byte-verified compression, checkpoint/restore, and atomic rollback.
  fn shim_message_builder_roundtrip(
    out: &mut [u8],
    qname: &str,
    raw_label: &[u8],
    rdata: &[u8],
    mode: CompressionMode,
    case: NameCase,
  ) -> usize {
    let Ok(mut b) = MessageBuilder::<16>::try_new(out, Header::query(0x1234)) else {
      return 0;
    };
    b.set_compression_mode(mode);
    b.set_name_case(case);
    let _ = b.push_question(qname, ResourceType::Https, DnsClass::In);
    let mut cp = b.checkpoint();
    let _ = cp.push_record_raw_bytes(
      RecordSection::Answer,
      &RawLabels::new([raw_label]),
      ResourceType::A,
      DnsClass::In.to_u16(),
      60,
      rdata,
    );
    cp.rollback();
    let _ = b.try_with_checkpoint(|tx| {
      tx.push_record_raw_bytes(
        RecordSection::Answer,
        qname,
        ResourceType::A,
        DnsClass::In.to_u16(),
        60,
        rdata,
      )
    });
    let _ = b.push_record_raw_bytes(
      RecordSection::Additional,
      "",
      ResourceType::Opt,
      1232,
      0x0000_8000,
      rdata,
    );
    b.finish().unwrap_or(0)
  }
}

no_panic_shim! {
  /// Shim over EDNS0 `OptRef`, `EdnsOptions`, `extended_rcode`, and `push_opt_additional`.
  fn shim_edns_parse_and_encode(
    input: &[u8],
    out: &mut [u8],
    cookie_client: [u8; 8],
    ecs_prefix: &[u8],
    ede_text: &[u8],
  ) -> usize {
    let mut acc = 0usize;
    if let Ok(view) = MessageView::try_parse(input) {
      acc = acc.wrapping_add(usize::from(view.extended_rcode().map_or(0, ResponseCode::to_u16)));
      if let Ok(Some(opt)) = view.edns() {
        acc = acc.wrapping_add(usize::from(opt.udp_payload_size()));
        for item in opt.options() {
          match item {
            Ok(EdnsOption::Ecs(ecs)) => {
              acc = acc
                .wrapping_add(usize::from(ecs.as_ipv4().is_some()))
                .wrapping_add(usize::from(ecs.as_ipv6().is_some()));
            }
            Ok(EdnsOption::Cookie(c)) => {
              acc = acc.wrapping_add(usize::from(c.client()[0]));
            }
            Ok(EdnsOption::Ede(e)) => {
              acc = acc.wrapping_add(e.extra_text().map_or(0, str::len));
            }
            Ok(other) => {
              acc = acc.wrapping_add(usize::from(other.code()));
            }
            Err(_) => {
              acc = acc.wrapping_add(1);
            }
          }
        }
      }
    }
    if let Ok(mut b) = MessageBuilder::<8>::try_new(out, Header::query(0x4242)) {
      let mut options = [
        EdnsOptionWrite::Keepalive(KeepaliveTimeout::new(Some(300))),
        EdnsOptionWrite::Ede(ExtendedDnsError::new(EdeCode::Blocked, ede_text)),
        EdnsOptionWrite::Padding(&[0, 0, 0, 0]),
      ];
      if let Ok(cookie) = DnsCookie::new(cookie_client, None) {
        options[2] = EdnsOptionWrite::Cookie(cookie);
      }
      if let Ok(ecs) = ClientSubnet::new(ECS_FAMILY_IPV4, 24, 0, ecs_prefix) {
        options[0] = EdnsOptionWrite::Ecs(ecs);
      }
      let opt = OptWrite::new(1232).with_dnssec_ok(true).with_options(&options);
      let _ = b.push_opt_additional(&opt);
      acc = acc.wrapping_add(b.finish().unwrap_or(0));
    }
    acc
  }
}

no_panic_shim! {
  /// Shim over typed core RDATA parsing/encoding, multi-window `TypeBitmap`, and `Serial`.
  fn shim_core_rdata_parse_and_encode(
    input: &[u8],
    bitmap_raw: &[u8],
    out: &mut [u8],
    types: &[ResourceType],
    txt_seg: &[u8],
    serial_a: u32,
    serial_b: u32,
  ) -> usize {
    let mut acc = usize::from(Serial::new(serial_a).serial_lt(Serial::new(serial_b)));
    if let Ok(bm) = TypeBitmap::try_parse(bitmap_raw) {
      acc = acc.wrapping_add(usize::from(bm.contains(ResourceType::Https)));
      for rt in bm.types() {
        acc = acc.wrapping_add(usize::from(rt.to_u16()));
      }
    }
    if let Ok(view) = MessageView::try_parse(input) {
      for rr in view.answers().chain(view.authority()).chain(view.additional()) {
        match rr.rdata_view() {
          Ok(Rdata::A(a)) => acc = acc.wrapping_add(usize::from(a.addr().octets()[0])),
          Ok(Rdata::Aaaa(a)) => acc = acc.wrapping_add(usize::from(a.addr().octets()[0])),
          Ok(Rdata::Soa(s)) => acc = acc.wrapping_add(s.serial().to_u32() as usize),
          Ok(Rdata::Txt(t)) => {
            for seg in t.segments() {
              acc = acc.wrapping_add(seg.len());
            }
          }
          Ok(Rdata::Nsec(n)) => {
            acc = acc.wrapping_add(usize::from(n.type_bitmap().contains(ResourceType::A)));
          }
          Ok(_) => acc = acc.wrapping_add(1),
          Err(_) => {}
        }
      }
    }
    if let Ok(mut b) = MessageBuilder::<16>::try_new(out, Header::query(0x5555)) {
      let _ = b.push_record(
        RecordSection::Answer,
        "a.example.",
        ResourceType::A,
        DnsClass::In,
        60,
        &RdataWrite::A(Ipv4Addr::LOCALHOST),
      );
      let _ = b.push_record(
        RecordSection::Answer,
        "a.example.",
        ResourceType::Aaaa,
        DnsClass::In,
        60,
        &RdataWrite::Aaaa(Ipv6Addr::LOCALHOST),
      );
      let _ = b.push_record(
        RecordSection::Answer,
        "a.example.",
        ResourceType::Soa,
        DnsClass::In,
        60,
        &RdataWrite::Soa(SoaWrite::new(
          "ns.example.".into(),
          "host.example.".into(),
          Serial::new(serial_a),
          3600,
          900,
          604_800,
          300,
        )),
      );
      let _ = b.push_record(
        RecordSection::Answer,
        "a.example.",
        ResourceType::Mx,
        DnsClass::In,
        60,
        &RdataWrite::Mx(MxWrite::new(10, "mail.example.".into())),
      );
      let _ = b.push_record(
        RecordSection::Answer,
        "a.example.",
        ResourceType::Srv,
        DnsClass::In,
        60,
        &RdataWrite::Srv(SrvWrite::new(1, 2, 443, "a.example.".into())),
      );
      let _ = b.push_record(
        RecordSection::Answer,
        "a.example.",
        ResourceType::Hinfo,
        DnsClass::In,
        60,
        &RdataWrite::Hinfo(HinfoWrite::new(txt_seg, txt_seg)),
      );
      let _ = b.push_record(
        RecordSection::Answer,
        "a.example.",
        ResourceType::Txt,
        DnsClass::In,
        60,
        &RdataWrite::Txt(TxtWrite::new(&[txt_seg]).with_normalise_empty(true)),
      );
      let _ = b.push_record(
        RecordSection::Answer,
        "a.example.",
        ResourceType::Nsec,
        DnsClass::In,
        60,
        &RdataWrite::Nsec(NsecWrite::new("b.example.".into(), types)),
      );
      acc = acc.wrapping_add(b.finish().unwrap_or(0));
    }
    acc
  }
}

no_panic_shim! {
  /// Shim over `RecordRef::write_canonical_rdata_into` across all four forms.
  fn shim_canonical_rdata(input: &[u8], out: &mut [u8], form: CanonicalRdataForm) -> usize {
    let Ok(view) = MessageView::try_parse(input) else {
      return 0;
    };
    let mut acc = 0usize;
    for rr in view.answers().chain(view.authority()).chain(view.additional()) {
      acc = acc.wrapping_add(rr.write_canonical_rdata_into(form, out).unwrap_or(0));
    }
    acc
  }
}

no_panic_shim! {
  /// Shim over RFC 9460/9461 `SVCB`/`HTTPS` parsing, O(1)-stack `SvcParams`
  /// validation/iteration, and `SvcbWrite` encoding.
  fn shim_svcb_parse_and_encode(
    input: &[u8],
    out: &mut [u8],
    alpn: &[u8],
    ech: &[u8],
    dohpath: &str,
    unk_key: u16,
    unk_val: &[u8],
  ) -> usize {
    let mut acc = 0usize;
    if let Ok(view) = MessageView::try_parse(input) {
      for rr in view.answers() {
        if let Ok(Rdata::Svcb(s) | Rdata::Https(s)) = rr.rdata_view() {
          acc = acc
            .wrapping_add(usize::from(s.priority()))
            .wrapping_add(s.params_raw().len());
          for param in s.params() {
            match param {
              SvcParam::Mandatory(keys) => {
                for k in keys {
                  acc = acc.wrapping_add(usize::from(k));
                }
              }
              SvcParam::Alpn(ids) => {
                for id in ids {
                  acc = acc.wrapping_add(id.len());
                }
              }
              SvcParam::NoDefaultAlpn => acc = acc.wrapping_add(2),
              SvcParam::Port(p) => acc = acc.wrapping_add(usize::from(p)),
              SvcParam::Ipv4Hint(addrs) => {
                for a in addrs {
                  acc = acc.wrapping_add(usize::from(a.octets()[0]));
                }
              }
              SvcParam::Ech(b) => acc = acc.wrapping_add(b.len()),
              SvcParam::Ipv6Hint(addrs) => {
                for a in addrs {
                  acc = acc.wrapping_add(usize::from(a.octets()[0]));
                }
              }
              SvcParam::DohPath(p) => acc = acc.wrapping_add(p.len()),
              SvcParam::Unknown(u) => {
                acc = acc
                  .wrapping_add(usize::from(u.key()))
                  .wrapping_add(u.value().len());
              }
              _ => {}
            }
          }
        }
      }
    }
    if let Ok(mut b) = MessageBuilder::<8>::try_new(out, Header::query(0x6465)) {
      let _ = b.push_record(
        RecordSection::Answer,
        "alias.example.",
        ResourceType::Svcb,
        DnsClass::In,
        60,
        &RdataWrite::Svcb(SvcbWrite::alias("target.example.".into())),
      );
      let alpns = [alpn];
      let v4s = [Ipv4Addr::LOCALHOST];
      let v6s = [Ipv6Addr::LOCALHOST];
      let params = [
        SvcParamWrite::Mandatory(&[1, 3]),
        SvcParamWrite::Alpn(&alpns),
        SvcParamWrite::NoDefaultAlpn,
        SvcParamWrite::Port(443),
        SvcParamWrite::Ipv4Hint(&v4s),
        SvcParamWrite::Ech(ech),
        SvcParamWrite::Ipv6Hint(&v6s),
        SvcParamWrite::DohPath(dohpath),
        SvcParamWrite::Unknown(UnknownSvcParam::new(unk_key, unk_val)),
      ];
      let _ = b.push_record(
        RecordSection::Answer,
        "svc.example.",
        ResourceType::Https,
        DnsClass::In,
        60,
        &RdataWrite::Https(SvcbWrite::new(1, ".".into(), &params)),
      );
      acc = acc.wrapping_add(b.finish().unwrap_or(0));
    }
    acc
  }
}

no_panic_shim! {
  /// Shim over modern (`CAA`, `NAPTR`, `TLSA`, `SSHFP`) and DNSSEC/TSIG
  /// (`DS`, `RRSIG`, `DNSKEY` + `key_tag`, `NSEC3`, `NSEC3PARAM`, `TSIG`)
  /// parsing and bare `no_alloc` encoding.
  fn shim_modern_and_dnssec_rdata(
    input: &[u8],
    out: &mut [u8],
    tag: &str,
    val: &[u8],
    key_bytes: &[u8],
    types: &[ResourceType],
  ) -> usize {
    let mut acc = usize::from(Dnskey::new(256, 3, 1, key_bytes).key_tag().unwrap_or(0));
    if let Ok(view) = MessageView::try_parse(input) {
      for rr in view.answers().chain(view.additional()) {
        match rr.rdata_view() {
          Ok(Rdata::Caa(c)) => acc = acc.wrapping_add(c.tag().len()).wrapping_add(c.value().len()),
          Ok(Rdata::Naptr(n)) => {
            acc = acc
              .wrapping_add(usize::from(n.order()))
              .wrapping_add(n.flags().len())
              .wrapping_add(n.replacement().validate().unwrap_or(0));
          }
          Ok(Rdata::Tlsa(t)) => acc = acc.wrapping_add(t.cert_assoc_data().len()),
          Ok(Rdata::Sshfp(s)) => acc = acc.wrapping_add(s.fingerprint().len()),
          Ok(Rdata::Ds(d)) => acc = acc.wrapping_add(usize::from(d.key_tag())).wrapping_add(d.digest().len()),
          Ok(Rdata::Rrsig(r)) => {
            acc = acc
              .wrapping_add(usize::from(r.key_tag()))
              .wrapping_add(r.signature().len());
          }
          Ok(Rdata::Dnskey(k)) => acc = acc.wrapping_add(usize::from(k.key_tag().unwrap_or(0))),
          Ok(Rdata::Nsec3(n)) => {
            acc = acc.wrapping_add(usize::from(n.type_bitmap().contains(ResourceType::A)));
          }
          Ok(Rdata::Nsec3Param(p)) => acc = acc.wrapping_add(p.salt().len()),
          Ok(Rdata::Tsig(t)) => {
            acc = acc
              .wrapping_add(usize::from(t.error().to_u16()))
              .wrapping_add(t.mac().len());
          }
          Ok(_) | Err(_) => {}
        }
      }
    }
    if let Ok(mut b) = MessageBuilder::<16>::try_new(out, Header::query(0x7777)) {
      let _ = b.push_record(
        RecordSection::Answer,
        "example.",
        ResourceType::Caa,
        DnsClass::In,
        60,
        &RdataWrite::Caa(CaaWrite::new(true, tag, val)),
      );
      let _ = b.push_record(
        RecordSection::Answer,
        "example.",
        ResourceType::Naptr,
        DnsClass::In,
        60,
        &RdataWrite::Naptr(NaptrWrite::new(
          100,
          10,
          b"u",
          b"E2U+sip",
          b"",
          "sip.example.".into(),
        )),
      );
      let _ = b.push_record(
        RecordSection::Answer,
        "example.",
        ResourceType::Tlsa,
        DnsClass::In,
        60,
        &RdataWrite::Tlsa(TlsaWrite::new(3, 1, 1, val)),
      );
      let _ = b.push_record(
        RecordSection::Answer,
        "example.",
        ResourceType::Sshfp,
        DnsClass::In,
        60,
        &RdataWrite::Sshfp(SshfpWrite::new(4, 2, val)),
      );
      let _ = b.push_record(
        RecordSection::Answer,
        "example.",
        ResourceType::Ds,
        DnsClass::In,
        60,
        &RdataWrite::Ds(DsWrite::new(12345, 13, 2, val)),
      );
      let _ = b.push_record(
        RecordSection::Answer,
        "example.",
        ResourceType::Rrsig,
        DnsClass::In,
        60,
        &RdataWrite::Rrsig(RrsigWrite::new(
          ResourceType::A,
          13,
          2,
          300,
          1_800_000_000,
          1_700_000_000,
          12345,
          "example.".into(),
          val,
        )),
      );
      let _ = b.push_record(
        RecordSection::Answer,
        "example.",
        ResourceType::Dnskey,
        DnsClass::In,
        60,
        &RdataWrite::Dnskey(DnskeyWrite::new(257, 3, 13, key_bytes)),
      );
      let _ = b.push_record(
        RecordSection::Answer,
        "example.",
        ResourceType::Nsec3,
        DnsClass::In,
        60,
        &RdataWrite::Nsec3(Nsec3Write::new(1, 0, 0, val, val, types)),
      );
      let _ = b.push_record(
        RecordSection::Answer,
        "example.",
        ResourceType::Nsec3Param,
        DnsClass::In,
        60,
        &RdataWrite::Nsec3Param(Nsec3ParamWrite::new(1, 0, 0, val)),
      );
      let _ = b.push_record(
        RecordSection::Additional,
        "tsig.example.",
        ResourceType::Tsig,
        DnsClass::Any,
        0,
        &RdataWrite::Tsig(TsigWrite::new(
          "hmac-sha256.".into(),
          1_700_000_000,
          300,
          val,
          0x7777,
          ResponseCode::NoError,
          &[],
        )),
      );
      acc = acc.wrapping_add(b.finish().unwrap_or(0));
    }
    acc
  }
}

no_panic_shim! {
  /// Shim over streaming `MessageBuilder::push_txt_record_raw` and standalone
  /// `TypeBitmap::encode_into`.
  fn shim_streaming_txt_and_bitmap_encode(
    out: &mut [u8],
    bitmap_out: &mut [u8],
    name: &str,
    segs: &[&[u8]],
    normalise_empty: bool,
    types: &[ResourceType],
  ) -> usize {
    let mut acc = TypeBitmap::encode_into(types, bitmap_out).unwrap_or(0);
    if let Ok(mut b) = MessageBuilder::<8>::try_new(out, Header::query(0x4242)) {
      let _ = b.push_txt_record_raw(
        RecordSection::Answer,
        name,
        DnsClass::In.with_mdns_bit(true),
        120,
        segs.iter().copied(),
        normalise_empty,
      );
      acc = acc.wrapping_add(b.finish().unwrap_or(0));
    }
    acc
  }
}

no_panic_shim! {
  /// Shim over every standalone RDATA `try_parse` entry point including
  /// defensive `(message, rdata_start, rdata_len)` bounds checks.
  fn shim_standalone_rdata_try_parse(raw: &[u8], start: usize, len: usize) -> usize {
    let mut acc = 0usize;
    acc = acc.wrapping_add(usize::from(A::try_parse(raw).is_ok()));
    acc = acc.wrapping_add(usize::from(Aaaa::try_parse(raw).is_ok()));
    acc = acc.wrapping_add(usize::from(Ns::try_parse(raw, start, len).is_ok()));
    acc = acc.wrapping_add(usize::from(Cname::try_parse(raw, start, len).is_ok()));
    acc = acc.wrapping_add(usize::from(Ptr::try_parse(raw, start, len).is_ok()));
    acc = acc.wrapping_add(usize::from(Dname::try_parse(raw, start, len).is_ok()));
    acc = acc.wrapping_add(usize::from(Soa::try_parse(raw, start, len).is_ok()));
    acc = acc.wrapping_add(usize::from(Hinfo::try_parse(raw).is_ok()));
    acc = acc.wrapping_add(usize::from(Mx::try_parse(raw, start, len).is_ok()));
    acc = acc.wrapping_add(usize::from(Srv::try_parse(raw, start, len).is_ok()));
    acc = acc.wrapping_add(usize::from(Nsec::try_parse(raw, start, len).is_ok()));
    acc = acc.wrapping_add(usize::from(Svcb::try_parse(raw, start, len).is_ok()));
    acc = acc.wrapping_add(usize::from(Caa::try_parse(raw).is_ok()));
    acc = acc.wrapping_add(usize::from(Naptr::try_parse(raw, start, len).is_ok()));
    acc = acc.wrapping_add(usize::from(Tlsa::try_parse(raw).is_ok()));
    acc = acc.wrapping_add(usize::from(Sshfp::try_parse(raw).is_ok()));
    acc = acc.wrapping_add(usize::from(Ds::try_parse(raw).is_ok()));
    acc = acc.wrapping_add(usize::from(Rrsig::try_parse(raw, start, len).is_ok()));
    acc = acc.wrapping_add(usize::from(Dnskey::try_parse(raw).is_ok()));
    acc = acc.wrapping_add(usize::from(Nsec3::try_parse(raw).is_ok()));
    acc = acc.wrapping_add(usize::from(Nsec3Param::try_parse(raw).is_ok()));
    acc = acc.wrapping_add(usize::from(Tsig::try_parse(raw, start, len).is_ok()));
    acc
  }
}

#[test]
fn wire_primitives_names_messages_and_builder_are_panic_free() {
  let wire = Header::query(0x1234).with_question_count(1).to_bytes();
  let mut out = [0u8; 256];
  assert_eq!(
    shim_header_roundtrip(black_box(wire.as_slice()), black_box(out.as_mut_slice())),
    12
  );
  assert_eq!(
    shim_header_roundtrip(black_box(&wire[..4]), black_box(out.as_mut_slice())),
    0
  );

  let mut tiny = [0u8; 4];
  assert_eq!(
    shim_header_roundtrip(black_box(wire.as_slice()), black_box(tiny.as_mut_slice())),
    1
  );

  assert!(
    shim_flags_ops(
      black_box(0x0100),
      black_box(0),
      black_box(3),
      black_box(true)
    ) > 0
  );
  assert!(
    shim_rcode_and_class(
      black_box(0x8001),
      black_box(true),
      black_box(7),
      black_box(1)
    ) > 0
  );

  for profile in [
    CompressionProfile::UnicastEmit,
    CompressionProfile::UnicastReceive,
    CompressionProfile::Mdns,
  ] {
    assert!(shim_rtype_compression(black_box(33), black_box(profile)) > 0);
    assert!(shim_rtype_compression(black_box(35), black_box(profile)) > 0);
    assert!(shim_rtype_compression(black_box(65), black_box(profile)) > 0);
  }

  let framed = [0x00, 0x04, 0xAA, 0xBB, 0xCC, 0xDD];
  assert!(shim_tcp_frame(black_box(framed.as_slice()), black_box(out.as_mut_slice())) > 0);
  assert!(shim_tcp_frame(black_box(&framed[..1]), black_box(tiny.as_mut_slice())) > 0);

  let mut scratch = *b"Example.COM\\001xyz";
  assert!(
    shim_swar_ops(
      black_box(b"Example.COM\\001xyz".as_slice()),
      black_box(b"example.com\\001XYZ".as_slice()),
      black_box(scratch.as_mut_slice())
    ) > 0
  );

  let comp_msg = b"\x03com\x00\x07Example\xC0\x00";
  let plain_msg = b"\x07example\x03com\x00";
  let mut wire_out = [0u8; 255];
  let mut pres_out = [0u8; 512];
  assert!(
    shim_name_parse_and_compare(
      black_box(comp_msg.as_slice()),
      black_box(5),
      black_box(plain_msg.as_slice()),
      black_box(0),
      black_box(wire_out.as_mut_slice()),
      black_box(pres_out.as_mut_slice()),
    ) > 0
  );

  let built_len = black_box(shim_message_builder_roundtrip(
    black_box(out.as_mut_slice()),
    black_box("Example\\.1.COM."),
    black_box(b"host"),
    black_box(&[192, 0, 2, 1]),
    black_box(CompressionMode::Unicast),
    black_box(NameCase::Preserve),
  ));
  assert!(built_len > 12);
  assert!(shim_message_view_parse(black_box(&out[..built_len])) > 0);
  assert_eq!(shim_message_view_parse(black_box(&out[..4])), 0);

  let mut edns_out = [0u8; 256];
  assert!(
    shim_edns_parse_and_encode(
      black_box(&out[..built_len]),
      black_box(edns_out.as_mut_slice()),
      black_box([1, 2, 3, 4, 5, 6, 7, 8]),
      black_box(&[192, 0, 2]),
      black_box(b"Blocked"),
    ) > 0
  );

  let mut core_out = [0u8; 512];
  let bm_wire = [0x00u8, 0x06, 0x40, 0x01, 0x00, 0x00, 0x00, 0x03];
  let nsec_types = [
    ResourceType::A,
    ResourceType::Aaaa,
    ResourceType::Unknown(1234),
  ];
  assert!(
    shim_core_rdata_parse_and_encode(
      black_box(&out[..built_len]),
      black_box(bm_wire.as_slice()),
      black_box(core_out.as_mut_slice()),
      black_box(nsec_types.as_slice()),
      black_box(b"k=v"),
      black_box(10),
      black_box(20),
    ) > 0
  );

  let mut canon_out = [0u8; 256];
  for form in [
    CanonicalRdataForm::UNICAST_CANONICAL,
    CanonicalRdataForm::MDNS_AS_SENT,
    CanonicalRdataForm::MDNS_PRESERVING_CASE,
    CanonicalRdataForm::MDNS_FOLDED,
  ] {
    assert!(
      shim_canonical_rdata(
        black_box(core_out.as_slice()),
        black_box(canon_out.as_mut_slice()),
        black_box(form),
      ) > 0
    );
  }

  let mut svcb_out = [0u8; 512];
  let svcb_len = black_box(shim_svcb_parse_and_encode(
    black_box(&[]),
    black_box(svcb_out.as_mut_slice()),
    black_box(b"h2"),
    black_box(&[0xde, 0xad, 0xbe, 0xef]),
    black_box("/dns-query{?dns}"),
    black_box(667),
    black_box(b"hello"),
  ));
  assert!(svcb_len > 12 && svcb_len <= svcb_out.len());
  let mut svcb_out2 = [0u8; 512];
  assert!(
    shim_svcb_parse_and_encode(
      black_box(&svcb_out[..svcb_len]),
      black_box(svcb_out2.as_mut_slice()),
      black_box(b"h3"),
      black_box(&[1, 2, 3, 4]),
      black_box("/dns-query{?dns}"),
      black_box(667),
      black_box(b"v"),
    ) > svcb_len
  );

  let mut sec_out = [0u8; 1024];
  let sec_acc = black_box(shim_modern_and_dnssec_rdata(
    black_box(&[]),
    black_box(sec_out.as_mut_slice()),
    black_box("issue"),
    black_box(b"ca.example"),
    black_box(&[1, 2, 3, 4]),
    black_box(nsec_types.as_slice()),
  ));
  assert!(sec_acc > 12);
  let mut sec_out2 = [0u8; 1024];
  assert!(
    shim_modern_and_dnssec_rdata(
      black_box(sec_out.as_slice()),
      black_box(sec_out2.as_mut_slice()),
      black_box("issuewild"),
      black_box(b"ca.example"),
      black_box(&[1, 2, 3, 4]),
      black_box(nsec_types.as_slice()),
    ) > sec_acc
  );

  let mut txt_out = [0u8; 128];
  let mut bm_out = [0u8; 64];
  let txt_segs: [&[u8]; 2] = [b"txtvers=1", b"path=/"];
  assert!(
    shim_streaming_txt_and_bitmap_encode(
      black_box(txt_out.as_mut_slice()),
      black_box(bm_out.as_mut_slice()),
      black_box("svc._http._tcp.local."),
      black_box(txt_segs.as_slice()),
      black_box(true),
      black_box(nsec_types.as_slice()),
    ) > 12
  );
  assert!(
    shim_streaming_txt_and_bitmap_encode(
      black_box(txt_out.as_mut_slice()),
      black_box(bm_out.as_mut_slice()),
      black_box("svc._http._tcp.local."),
      black_box(&[]),
      black_box(false),
      black_box(&[]),
    ) >= 12
  );

  assert!(
    shim_standalone_rdata_try_parse(
      black_box(b"\x04host\x05local\x00".as_slice()),
      black_box(0),
      black_box(12),
    ) >= 4
  );
  assert_eq!(
    shim_standalone_rdata_try_parse(black_box(&[]), black_box(100), black_box(50)),
    0
  );
}

// ── the lie-check: this file's own guard against going vacuous ────────────────
#[cfg(feature = "test-no-panic-lie")]
no_panic_shim! {
  /// A shim with a REACHABLE panic, fed the same way the real ones are.
  #[allow(clippy::indexing_slicing)]
  fn shim_lie(input: &[u8]) -> u8 {
    input[0]
  }
}

/// Building this test with `--features test-no-panic-lie --release` MUST FAIL
/// to link.
#[cfg(feature = "test-no-panic-lie")]
#[test]
fn the_link_proof_is_not_vacuous() {
  assert_eq!(shim_lie(black_box(b"x")), b'x');
}
