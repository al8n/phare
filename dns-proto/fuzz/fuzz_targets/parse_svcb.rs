#![no_main]

use std::net::{Ipv4Addr, Ipv6Addr};

use dns_proto::{
  DnsClass, Header, MessageBuilder, MessageView, Rdata, RdataWrite, RecordSection, ResourceType,
  SVC_PARAM_INVALID, SVC_PARAM_MANDATORY, SvcParam, SvcParamWrite, SvcbWrite, UnknownSvcParam,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
  if data.len() > 2048 {
    return;
  }

  // Wrap raw fuzzer bytes as the RDATA of a single HTTPS answer record.
  let mut msg = Vec::with_capacity(23 + data.len());
  msg.extend_from_slice(&Header::query(0x9460).with_answer_count(1).to_bytes());
  msg.push(0x00); // owner: "."
  msg.extend_from_slice(&ResourceType::Https.to_u16().to_be_bytes());
  msg.extend_from_slice(&DnsClass::In.to_u16().to_be_bytes());
  msg.extend_from_slice(&60u32.to_be_bytes());
  msg.extend_from_slice(&(data.len() as u16).to_be_bytes());
  msg.extend_from_slice(data);

  let Ok(view) = MessageView::try_parse(&msg) else {
    return;
  };
  let Some(rr) = view.answers().next() else {
    return;
  };
  let Ok(Rdata::Https(svcb)) = rr.rdata_view() else {
    return;
  };

  // RFC 9460 §2.2: TargetName MUST NOT be compressed.
  assert!(svcb.target().as_uncompressed_wire().is_some());

  if svcb.is_alias_mode() {
    assert!(svcb.params().next().is_none());
    return;
  }

  // Validate all ServiceMode invariants and collect owned storage for round-trip.
  let mut prev_key: Option<u16> = None;
  let mut saw_alpn = false;
  let mut saw_no_default_alpn = false;
  let mut mandatory_list: Vec<u16> = Vec::new();
  let mut present_keys: Vec<u16> = Vec::new();

  let mut alpn_slices: Vec<&[u8]> = Vec::new();
  let mut v4_addrs: Vec<Ipv4Addr> = Vec::new();
  let mut v6_addrs: Vec<Ipv6Addr> = Vec::new();

  // First pass: verify invariants and populate backing vecs (single pass per param type
  // since keys are unique and strictly ascending!).
  let mut param_order: Vec<u16> = Vec::new();
  let mut port_val: u16 = 0;
  let mut ech_val: &[u8] = &[];
  let mut doh_val: &str = "";
  let mut unknowns: Vec<UnknownSvcParam<'_>> = Vec::new();

  for param in svcb.params() {
    let key = param.key();
    assert_ne!(key, SVC_PARAM_INVALID);
    if let Some(prev) = prev_key {
      assert!(key > prev, "SvcParams must be strictly ascending");
    }
    prev_key = Some(key);
    present_keys.push(key);
    param_order.push(key);

    match param {
      SvcParam::Mandatory(keys) => {
        let mut mp: Option<u16> = None;
        for mk in keys {
          assert_ne!(mk, SVC_PARAM_MANDATORY);
          if let Some(prev_mk) = mp {
            assert!(mk > prev_mk);
          }
          mp = Some(mk);
          mandatory_list.push(mk);
        }
        assert!(!mandatory_list.is_empty());
      }
      SvcParam::Alpn(ids) => {
        saw_alpn = true;
        for id in ids {
          assert!(!id.is_empty());
          alpn_slices.push(id);
        }
        assert!(!alpn_slices.is_empty());
      }
      SvcParam::NoDefaultAlpn => {
        saw_no_default_alpn = true;
      }
      SvcParam::Port(p) => {
        port_val = p;
      }
      SvcParam::Ipv4Hint(addrs) => {
        for a in addrs {
          v4_addrs.push(a);
        }
        assert!(!v4_addrs.is_empty());
      }
      SvcParam::Ech(b) => {
        assert!(!b.is_empty());
        ech_val = b;
      }
      SvcParam::Ipv6Hint(addrs) => {
        for a in addrs {
          v6_addrs.push(a);
        }
        assert!(!v6_addrs.is_empty());
      }
      SvcParam::DohPath(p) => {
        assert!(!p.is_empty());
        doh_val = p;
      }
      SvcParam::Unknown(u) => {
        unknowns.push(u);
      }
      _ => {}
    }
  }

  assert!(!saw_no_default_alpn || saw_alpn);
  for mk in &mandatory_list {
    assert!(present_keys.contains(mk));
  }

  // Re-encode through MessageBuilder and verify byte-for-byte identity.
  let mut unk_idx = 0usize;
  let mut write_params: Vec<SvcParamWrite<'_>> = Vec::with_capacity(param_order.len());
  for &key in &param_order {
    let w = match key {
      0 => SvcParamWrite::Mandatory(&mandatory_list),
      1 => SvcParamWrite::Alpn(&alpn_slices),
      2 => SvcParamWrite::NoDefaultAlpn,
      3 => SvcParamWrite::Port(port_val),
      4 => SvcParamWrite::Ipv4Hint(&v4_addrs),
      5 => SvcParamWrite::Ech(ech_val),
      6 => SvcParamWrite::Ipv6Hint(&v6_addrs),
      7 => SvcParamWrite::DohPath(doh_val),
      _ => {
        let u = unknowns[unk_idx];
        unk_idx += 1;
        SvcParamWrite::Unknown(u)
      }
    };
    write_params.push(w);
  }

  let mut out = vec![0u8; data.len() + 64];
  let mut b = MessageBuilder::<8>::try_new(&mut out, Header::query(0x9460)).unwrap();
  b.push_record(
    RecordSection::Answer,
    ".",
    ResourceType::Https,
    DnsClass::In,
    60,
    &RdataWrite::Https(SvcbWrite::new(
      svcb.priority(),
      svcb.target().into(),
      &write_params,
    )),
  )
  .unwrap();
  let written = b.finish().unwrap();
  let reparsed = MessageView::try_parse(&out[..written]).unwrap();
  let reparsed_rr = reparsed.answers().next().unwrap();
  assert_eq!(reparsed_rr.rdata(), data);
});
