#![no_main]

use dns_proto::{FrameStatus, MessageView, Name, NameCase, TcpFrame};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
  if let FrameStatus::Complete(frame) = TcpFrame::try_parse(data) {
    let _ = MessageView::try_parse(frame.payload());
  }

  let Ok(view) = MessageView::try_parse(data) else {
    return;
  };
  assert_eq!(
    view.as_bytes().len() + view.trailing_bytes().len(),
    data.len()
  );
  let _ = view.opt_record();

  for q in view.questions() {
    let name = q.qname();
    let _ = name.validate();
    let _ = name.as_uncompressed_wire();
    let mut pres = String::new();
    let _ = name.write_presentation(&mut pres);
    let _ = Name::from_ref(name, NameCase::Preserve);
  }

  for rr in view
    .answers()
    .chain(view.authority())
    .chain(view.additional())
  {
    let name = rr.name();
    let _ = name.validate();
    let _ = rr.rdata().len();
    let _ = Name::from_ref(name, NameCase::Lowercase);
  }
});
