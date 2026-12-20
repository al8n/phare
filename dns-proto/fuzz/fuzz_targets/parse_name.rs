#![no_main]

use dns_proto::{MAX_NAME_BYTES, Name, NameCase, NameRef};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
  if let Ok((n0, _)) = NameRef::try_parse(data, 0) {
    let _ = n0.validate();
    let _ = n0.as_uncompressed_wire();
    let mut wire = [0u8; MAX_NAME_BYTES];
    let _ = n0.write_wire_into(&mut wire, NameCase::Lowercase);
    let mut pres = String::new();
    if n0.write_presentation(&mut pres).is_ok() {
      let reparsed = Name::parse(&pres).expect("valid presentation must reparse");
      let owned = Name::from_ref(n0, NameCase::Preserve).expect("valid ref materializes");
      assert_eq!(reparsed.as_wire(), owned.as_wire());
    }
    if let Some(&first) = data.first() {
      let off = usize::from(first);
      if let Ok((n1, _)) = NameRef::try_parse(data, off) {
        let _ = n0.eq_ignore_ascii_case(&n1);
        let _ = n0.cmp_canonical(&n1);
        let _ = n0.is_subdomain_of(&n1);
        let _ = n0.is_strict_subdomain_of(&n1);
        let _ = n0.is_immediate_parent_of(&n1);
      }
    }
  }

  if let Ok(s) = core::str::from_utf8(data) {
    if let Ok(owned) = Name::parse(s) {
      let pres = owned.to_string();
      let roundtrip = Name::parse(&pres).expect("formatted Name must reparse");
      assert_eq!(owned.as_wire(), roundtrip.as_wire());
    }
  }
});
