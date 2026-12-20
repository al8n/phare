#![no_main]

use dns_proto::{
  CompressionMode, DnsClass, Header, MessageBuilder, MessageView, NameCase, RecordSection,
  ResourceType,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
  if data.len() < 4 {
    return;
  }
  let mode = match data[0] % 3 {
    0 => CompressionMode::Unicast,
    1 => CompressionMode::Mdns,
    _ => CompressionMode::None,
  };
  let case = if (data[0] & 0x80) != 0 {
    NameCase::Lowercase
  } else {
    NameCase::Preserve
  };
  let id = u16::from_be_bytes([data[1], data[2]]);
  let cap = 12 + usize::from(data[3]) * 8;
  let mut out = vec![0u8; cap];

  let Ok(mut builder) = MessageBuilder::<32>::try_new(&mut out, Header::query(id)) else {
    return;
  };
  builder.set_compression_mode(mode);
  builder.set_name_case(case);

  let mut cursor = 4usize;
  let mut expected_q = 0usize;
  let mut expected_a = 0usize;

  // Push up to 4 questions from raw label slices.
  let q_iters = usize::from(data[0] >> 3) & 3;
  for _ in 0..q_iters {
    if cursor >= data.len() {
      break;
    }
    let label_len = usize::from(data[cursor] & 0x1F);
    cursor += 1;
    let end = cursor.saturating_add(label_len).min(data.len());
    let label = &data[cursor..end];
    cursor = end;
    let labels = [label, b"example".as_slice()];
    if builder
      .push_question(&labels, ResourceType::A, DnsClass::In)
      .is_ok()
    {
      expected_q += 1;
    }
  }

  // Push up to 4 answers from remaining slices.
  let a_iters = usize::from(data[0] >> 5) & 3;
  for _ in 0..a_iters {
    if cursor + 2 > data.len() {
      break;
    }
    let label_len = usize::from(data[cursor] & 0x1F);
    let rdata_len = usize::from(data[cursor + 1] & 0x1F);
    cursor += 2;
    let l_end = cursor.saturating_add(label_len).min(data.len());
    let label = &data[cursor..l_end];
    cursor = l_end;
    let r_end = cursor.saturating_add(rdata_len).min(data.len());
    let rdata = &data[cursor..r_end];
    cursor = r_end;
    let labels = [label, b"example".as_slice()];
    let mut cp = builder.checkpoint();
    if cp
      .push_record_raw_bytes(
        RecordSection::Answer,
        &labels,
        ResourceType::Unknown(65280),
        DnsClass::In.to_u16(),
        60,
        rdata,
      )
      .is_ok()
    {
      if (rdata_len & 1) == 1 && expected_a > 1 {
        cp.rollback();
      } else {
        cp.commit();
        expected_a += 1;
      }
    }
  }

  if let Ok(len) = builder.finish() {
    let view = MessageView::try_parse(&out[..len]).expect("builder output must always parse");
    assert_eq!(view.header().id(), id);
    assert_eq!(view.questions().len(), expected_q);
    assert_eq!(view.answers().len(), expected_a);
    assert!(view.trailing_bytes().is_empty());
  }
});
