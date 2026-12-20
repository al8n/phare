#![no_main]

use dns_proto::{CanonicalRdataForm, EdnsOption, MessageView, Rdata, SvcParam, TypeBitmap};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
  // Direct TypeBitmap fuzzing on raw bytes.
  if let Ok(bm) = TypeBitmap::try_parse(data) {
    let mut prev: Option<u16> = None;
    for rt in bm.types() {
      let code = rt.to_u16();
      if let Some(p) = prev {
        assert!(code > p, "NsecTypes must yield strictly ascending codes");
      }
      assert!(bm.contains(rt));
      prev = Some(code);
    }
  }

  // Full MessageView + EDNS0 + typed RDATA + canonical RDATA decompression.
  let Ok(view) = MessageView::try_parse(data) else {
    return;
  };
  let _ = view.extended_rcode();
  if let Ok(Some(opt)) = view.edns() {
    for item in opt.options() {
      if let Ok(opt_val) = item {
        match opt_val {
          EdnsOption::Ecs(ecs) => {
            let _ = ecs.as_ipv4();
            let _ = ecs.as_ipv6();
          }
          EdnsOption::Ede(ede) => {
            let _ = ede.extra_text();
          }
          _ => {}
        }
      }
    }
  }

  let mut canon_buf = [0u8; 512];
  for rr in view
    .answers()
    .chain(view.authority())
    .chain(view.additional())
  {
    if let Ok(rdata) = rr.rdata_view() {
      match rdata {
        Rdata::Txt(txt) => {
          for seg in txt.segments() {
            let _ = seg.len();
          }
        }
        Rdata::Nsec(nsec) => {
          let _ = nsec.next_domain().validate();
          for rt in nsec.type_bitmap().types() {
            assert!(nsec.type_bitmap().contains(rt));
          }
        }
        Rdata::Soa(soa) => {
          let _ = soa.mname().validate();
          let _ = soa.rname().validate();
        }
        Rdata::Srv(srv) => {
          let _ = srv.target().validate();
        }
        Rdata::Svcb(svcb) | Rdata::Https(svcb) => {
          let _ = svcb.target().validate();
          for param in svcb.params() {
            match param {
              SvcParam::Mandatory(keys) => for _ in keys {},
              SvcParam::Alpn(ids) => for _ in ids {},
              SvcParam::Ipv4Hint(addrs) => for _ in addrs {},
              SvcParam::Ipv6Hint(addrs) => for _ in addrs {},
              _ => {}
            }
          }
        }
        Rdata::Naptr(naptr) => {
          let _ = naptr.replacement().validate();
        }
        Rdata::Rrsig(rrsig) => {
          let _ = rrsig.signer_name().validate();
        }
        Rdata::Dnskey(key) => {
          let _ = key.key_tag();
        }
        Rdata::Nsec3(nsec3) => {
          for rt in nsec3.type_bitmap().types() {
            assert!(nsec3.type_bitmap().contains(rt));
          }
        }
        Rdata::Tsig(tsig) => {
          let _ = tsig.algorithm_name().validate();
        }
        _ => {}
      }
    }
    for form in [
      CanonicalRdataForm::UNICAST_CANONICAL,
      CanonicalRdataForm::MDNS_AS_SENT,
      CanonicalRdataForm::MDNS_PRESERVING_CASE,
      CanonicalRdataForm::MDNS_FOLDED,
    ] {
      let _ = rr.write_canonical_rdata_into(form, &mut canon_buf);
      let mut vec = Vec::new();
      let _ = rr.write_canonical_rdata_vec(form, &mut vec);
    }
  }
});
