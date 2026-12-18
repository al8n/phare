//! Property-based round-trip and panic-freedom tests for `dns-proto` names,
//! messages, and builder.

#![cfg(feature = "std")]

use dns_proto::{
  CompressionMode, DnsClass, Header, MAX_NAME_BYTES, MessageBuilder, MessageView, Name, NameCase,
  NameRef, RecordSection, ResourceType,
};
use proptest::prelude::*;

fn arb_label() -> impl Strategy<Value = Vec<u8>> {
  prop::collection::vec(any::<u8>(), 1..=12)
}

fn arb_labels() -> impl Strategy<Value = Vec<Vec<u8>>> {
  prop::collection::vec(arb_label(), 0..=6)
}

fn labels_to_wire(labels: &[Vec<u8>]) -> Vec<u8> {
  let mut wire = Vec::new();
  for label in labels {
    wire.push(label.len() as u8);
    wire.extend_from_slice(label);
  }
  wire.push(0);
  wire
}

proptest! {
  #[test]
  fn arbitrary_8bit_name_presentation_roundtrips(labels in arb_labels()) {
    let wire = labels_to_wire(&labels);
    prop_assume!(wire.len() <= MAX_NAME_BYTES);

    let owned = Name::from_wire(&wire).expect("valid uncompressed wire name");
    let pres = owned.to_string();
    let reparsed = Name::parse(&pres).expect("presentation must round-trip");
    prop_assert_eq!(owned.as_wire(), reparsed.as_wire());
    prop_assert_eq!(owned.clone(), reparsed);

    // Lowercasing preserves Eq and Ord == Equal.
    let lower = owned.to_lowercase();
    prop_assert_eq!(owned.clone(), lower.clone());
    prop_assert_eq!(owned.cmp(&lower), core::cmp::Ordering::Equal);
  }

  #[test]
  fn builder_message_view_roundtrip(
    id in any::<u16>(),
    case_lower in any::<bool>(),
    comp_mode_idx in 0u8..3,
    q_labels in prop::collection::vec(arb_labels(), 0..=4),
    a_labels in prop::collection::vec((arb_labels(), prop::collection::vec(any::<u8>(), 0..=16)), 0..=4),
  ) {
    let mut buf = vec![0u8; 4096];
    let mode = match comp_mode_idx {
      0 => CompressionMode::Unicast,
      1 => CompressionMode::Mdns,
      _ => CompressionMode::None,
    };
    let case = if case_lower { NameCase::Lowercase } else { NameCase::Preserve };

    let mut b = MessageBuilder::<32>::try_new(&mut buf, Header::query(id))
      .expect("buffer fits header")
      .with_compression_mode(mode)
      .with_name_case(case);

    let mut expected_q = Vec::new();
    for labels in &q_labels {
      let slices: Vec<&[u8]> = labels.iter().map(Vec::as_slice).collect();
      if b.push_question(slices.as_slice(), ResourceType::A, DnsClass::In).is_ok() {
        expected_q.push(labels_to_wire(labels));
      }
    }

    let mut expected_a = Vec::new();
    for (labels, rdata) in &a_labels {
      let slices: Vec<&[u8]> = labels.iter().map(Vec::as_slice).collect();
      if b.push_record_raw_bytes(
        RecordSection::Answer,
        slices.as_slice(),
        ResourceType::Unknown(65280),
        DnsClass::In.to_u16(),
        300,
        rdata,
      ).is_ok() {
        expected_a.push((labels_to_wire(labels), rdata.clone()));
      }
    }

    let len = b.finish().expect("finish succeeds");
    let view = MessageView::try_parse(&buf[..len]).expect("built message must parse");
    prop_assert_eq!(view.header().id(), id);
    prop_assert_eq!(view.questions().len(), expected_q.len());
    prop_assert_eq!(view.answers().len(), expected_a.len());
    prop_assert!(view.trailing_bytes().is_empty());

    for (q, want_wire) in view.questions().zip(expected_q.iter()) {
      let want = Name::from_wire(want_wire).expect("valid");
      let got = Name::from_ref(q.qname(), NameCase::Preserve).expect("valid");
      prop_assert_eq!(got, want);
    }
    for (rr, (want_wire, want_rdata)) in view.answers().zip(expected_a.iter()) {
      let want = Name::from_wire(want_wire).expect("valid");
      let got = Name::from_ref(rr.name(), NameCase::Preserve).expect("valid");
      prop_assert_eq!(got, want);
      prop_assert_eq!(rr.rdata(), want_rdata.as_slice());
    }
  }

  #[test]
  fn arbitrary_bytes_never_panic_on_parse(bytes in prop::collection::vec(any::<u8>(), 0..=128)) {
    if let Ok((name, _)) = NameRef::try_parse(&bytes, 0) {
      let _ = name.validate();
      let _ = name.as_uncompressed_wire();
      let _ = name.cmp_canonical(&name);
      let mut out = String::new();
      let _ = name.write_presentation(&mut out);
    }
    if let Ok(view) = MessageView::try_parse(&bytes) {
      let _ = view.opt_record();
      for q in view.questions() {
        let _ = q.qname().validate();
      }
      for rr in view.answers().chain(view.authority()).chain(view.additional()) {
        let _ = rr.name().validate();
        let _ = rr.rdata().len();
      }
    }
  }
}
