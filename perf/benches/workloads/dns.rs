//! Workloads D1 through D8 exercising `dns-proto`'s zero-allocation parsing,
//! validation, bare `no_alloc` encoding, canonical name ordering, and
//! canonical RDATA decompression hot paths.

use std::{
  cmp::Ordering,
  hint::black_box,
  net::{Ipv4Addr, Ipv6Addr},
};

use dns_proto::{
  CanonicalRdataForm, ClientSubnet, CompressionMode, DnsClass, DnsCookie, DnskeyWrite, DsWrite,
  ECS_FAMILY_IPV4, EdnsOption, EdnsOptionWrite, Header, KeepaliveTimeout, MessageBuilder,
  MessageView, MxWrite, NameRef, NsecWrite, OptWrite, Rdata, RdataWrite, RecordSection,
  ResourceType, RrsigWrite, Serial, SoaWrite, SrvWrite, SvcParam, SvcParamWrite, SvcbWrite,
};

use super::{Region, lines};

const NAMES: &str = include_str!("../../fixtures/dns/names.txt");

fn fixture_names(n: usize) -> Vec<&'static str> {
  let corpus: Vec<&'static str> = lines(NAMES).collect();
  assert_eq!(corpus.len(), 16, "names fixture holds 16 domain names");
  corpus.into_iter().cycle().take(n).collect()
}

// ── D1: parse_query_edns ──────────────────────────────────────────────────────

pub(super) fn parse_query_edns(n: usize, region: &mut Region<'_>) {
  let names = fixture_names(n);
  let ecs = ClientSubnet::new(ECS_FAMILY_IPV4, 24, 0, &[192, 0, 2]).expect("valid ecs");
  let cookie = DnsCookie::new(
    [1, 2, 3, 4, 5, 6, 7, 8],
    Some(&[9, 10, 11, 12, 13, 14, 15, 16]),
  )
  .expect("valid cookie");
  let options = [
    EdnsOptionWrite::Ecs(ecs),
    EdnsOptionWrite::Cookie(cookie),
    EdnsOptionWrite::Keepalive(KeepaliveTimeout::new(Some(300))),
    EdnsOptionWrite::Padding(&[0, 0, 0, 0]),
  ];
  let opt = OptWrite::new(1232)
    .with_dnssec_ok(true)
    .with_options(&options);

  let packets: Vec<Vec<u8>> = names
    .iter()
    .enumerate()
    .map(|(i, &qname)| {
      let mut buf = [0u8; 512];
      let mut b =
        MessageBuilder::<16>::try_new(&mut buf, Header::query(i as u16)).expect("header fits");
      b.push_question(qname, ResourceType::Https, DnsClass::In)
        .expect("question fits");
      b.push_opt_additional(&opt).expect("opt fits");
      let len = b.finish().expect("finish succeeds");
      buf[..len].to_vec()
    })
    .collect();

  assert!(run_d1(&packets) > 0);
  region(&mut || {
    black_box(run_d1(black_box(&packets)));
  });
}

fn run_d1(packets: &[Vec<u8>]) -> usize {
  let mut acc = 0usize;
  for pkt in packets {
    let view = MessageView::try_parse(pkt).expect("valid query");
    for q in view.questions() {
      acc = acc.wrapping_add(usize::from(q.qtype().to_u16()));
      for lbl in q.qname().labels() {
        acc = acc.wrapping_add(lbl.expect("valid label").len());
      }
    }
    if let Some(opt) = view.edns().expect("valid edns") {
      acc = acc.wrapping_add(usize::from(opt.udp_payload_size()));
      for item in opt.options() {
        match item.expect("valid edns option") {
          EdnsOption::Ecs(e) => acc = acc.wrapping_add(usize::from(e.source_prefix_len())),
          EdnsOption::Cookie(c) => acc = acc.wrapping_add(usize::from(c.client()[0])),
          EdnsOption::Keepalive(k) => acc = acc.wrapping_add(usize::from(k.timeout().unwrap_or(0))),
          EdnsOption::Padding(p) => acc = acc.wrapping_add(p.len()),
          other => acc = acc.wrapping_add(usize::from(other.code())),
        }
      }
    }
  }
  acc
}

// ── D2: parse_response_a_aaaa ─────────────────────────────────────────────────

pub(super) fn parse_response_a_aaaa(n: usize, region: &mut Region<'_>) {
  let names = fixture_names(n);
  let mut buf = vec![0u8; 8192];
  let hdr = Header::response_for(&Header::query(0x2002));
  let mut b = MessageBuilder::<32>::try_new(&mut buf, hdr)
    .expect("header fits")
    .with_compression_mode(CompressionMode::Unicast);
  b.push_question("www.example.com.", ResourceType::A, DnsClass::In)
    .expect("question fits");
  for (i, &owner) in names.iter().enumerate() {
    match i % 3 {
      0 => {
        b.push_record(
          RecordSection::Answer,
          owner,
          ResourceType::Cname,
          DnsClass::In,
          120,
          &RdataWrite::Cname("cdn-01.assets.example.com.".into()),
        )
        .expect("cname fits");
      }
      1 => {
        let oct = (i & 0xFF) as u8;
        b.push_record(
          RecordSection::Answer,
          owner,
          ResourceType::A,
          DnsClass::In,
          60,
          &RdataWrite::A(Ipv4Addr::new(192, 0, 2, oct)),
        )
        .expect("a fits");
      }
      _ => {
        let lo = (i & 0xFFFF) as u16;
        b.push_record(
          RecordSection::Answer,
          owner,
          ResourceType::Aaaa,
          DnsClass::In,
          60,
          &RdataWrite::Aaaa(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, lo)),
        )
        .expect("aaaa fits");
      }
    }
  }
  let len = b.finish().expect("finish succeeds");
  let packet = buf[..len].to_vec();

  assert!(run_d2(&packet) > 0);
  region(&mut || {
    black_box(run_d2(black_box(&packet)));
  });
}

fn run_d2(packet: &[u8]) -> usize {
  let view = MessageView::try_parse(packet).expect("valid response");
  let mut acc = 0usize;
  for rr in view.answers() {
    for lbl in rr.name().labels() {
      acc = acc.wrapping_add(lbl.expect("valid owner label").len());
    }
    match rr.rdata_view().expect("valid rdata") {
      Rdata::A(a) => acc = acc.wrapping_add(usize::from(a.addr().octets()[3])),
      Rdata::Aaaa(a) => acc = acc.wrapping_add(usize::from(a.addr().octets()[15])),
      Rdata::Cname(c) => {
        for lbl in c.target().labels() {
          acc = acc.wrapping_add(lbl.expect("valid target label").len());
        }
      }
      _ => {}
    }
  }
  acc
}

// ── D3: parse_response_https_svcb ─────────────────────────────────────────────

pub(super) fn parse_response_https_svcb(n: usize, region: &mut Region<'_>) {
  let names = fixture_names(n);
  let mut buf = vec![0u8; 8192];
  let hdr = Header::response_for(&Header::query(0x3003));
  let mut b = MessageBuilder::<32>::try_new(&mut buf, hdr).expect("header fits");
  b.push_question("www.example.com.", ResourceType::Https, DnsClass::In)
    .expect("question fits");

  let alpns: &[&[u8]] = &[b"h2", b"h3"];
  let v4 = [Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 2)];
  let v6 = [
    Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1),
    Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 2),
  ];
  let ech = [0xfe, 0x0d, 0x00, 0x10, 0xde, 0xad, 0xbe, 0xef];
  let params = [
    SvcParamWrite::Mandatory(&[1, 3]),
    SvcParamWrite::Alpn(alpns),
    SvcParamWrite::NoDefaultAlpn,
    SvcParamWrite::Port(443),
    SvcParamWrite::Ipv4Hint(&v4),
    SvcParamWrite::Ech(&ech),
    SvcParamWrite::Ipv6Hint(&v6),
    SvcParamWrite::DohPath("/dns-query{?dns}"),
  ];

  for (i, &owner) in names.iter().enumerate() {
    let prio = ((i % 4) + 1) as u16;
    b.push_record(
      RecordSection::Answer,
      owner,
      ResourceType::Https,
      DnsClass::In,
      300,
      &RdataWrite::Https(SvcbWrite::new(prio, ".".into(), &params)),
    )
    .expect("https fits");
  }
  let len = b.finish().expect("finish succeeds");
  let packet = buf[..len].to_vec();

  assert!(run_d3(&packet) > 0);
  region(&mut || {
    black_box(run_d3(black_box(&packet)));
  });
}

fn run_d3(packet: &[u8]) -> usize {
  let view = MessageView::try_parse(packet).expect("valid response");
  let mut acc = 0usize;
  for rr in view.answers() {
    let Rdata::Https(svcb) = rr.rdata_view().expect("valid https") else {
      continue;
    };
    acc = acc.wrapping_add(usize::from(svcb.priority()));
    for param in svcb.params() {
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
        SvcParam::Port(p) => acc = acc.wrapping_add(usize::from(p)),
        SvcParam::Ipv4Hint(addrs) => {
          for a in addrs {
            acc = acc.wrapping_add(usize::from(a.octets()[3]));
          }
        }
        SvcParam::Ech(e) => acc = acc.wrapping_add(e.len()),
        SvcParam::Ipv6Hint(addrs) => {
          for a in addrs {
            acc = acc.wrapping_add(usize::from(a.octets()[15]));
          }
        }
        SvcParam::DohPath(p) => acc = acc.wrapping_add(p.len()),
        SvcParam::NoDefaultAlpn => acc = acc.wrapping_add(1),
        _ => {}
      }
    }
  }
  acc
}

// ── D4: parse_response_dnssec_nsec ────────────────────────────────────────────

pub(super) fn parse_response_dnssec_nsec(n: usize, region: &mut Region<'_>) {
  let names = fixture_names(n);
  let mut buf = vec![0u8; 16_384];
  let hdr = Header::response_for(&Header::query(0x4004));
  let mut b = MessageBuilder::<32>::try_new(&mut buf, hdr).expect("header fits");
  b.push_question("example.com.", ResourceType::Dnskey, DnsClass::In)
    .expect("question fits");

  let pubkey = [0xABu8; 64];
  let sig = [0xCDu8; 64];
  let digest = [0xEFu8; 32];
  let nsec_types = [
    ResourceType::A,
    ResourceType::Ns,
    ResourceType::Soa,
    ResourceType::Aaaa,
    ResourceType::Rrsig,
    ResourceType::Nsec,
    ResourceType::Https,
    ResourceType::Caa,
    ResourceType::Unknown(1234),
    ResourceType::Unknown(65280),
  ];

  for (i, &owner) in names.iter().enumerate() {
    b.push_record(
      RecordSection::Answer,
      owner,
      ResourceType::Dnskey,
      DnsClass::In,
      3600,
      &RdataWrite::Dnskey(DnskeyWrite::new(257, 3, 13, &pubkey)),
    )
    .expect("dnskey fits");
    b.push_record(
      RecordSection::Answer,
      owner,
      ResourceType::Rrsig,
      DnsClass::In,
      3600,
      &RdataWrite::Rrsig(RrsigWrite::new(
        ResourceType::Dnskey,
        13,
        2,
        3600,
        1_800_000_000,
        1_700_000_000,
        (2068 + i) as u16,
        "example.com.".into(),
        &sig,
      )),
    )
    .expect("rrsig fits");
    b.push_record(
      RecordSection::Answer,
      owner,
      ResourceType::Nsec,
      DnsClass::In,
      3600,
      &RdataWrite::Nsec(NsecWrite::new("next.example.com.".into(), &nsec_types)),
    )
    .expect("nsec fits");
    b.push_record(
      RecordSection::Answer,
      owner,
      ResourceType::Ds,
      DnsClass::In,
      3600,
      &RdataWrite::Ds(DsWrite::new((2068 + i) as u16, 13, 2, &digest)),
    )
    .expect("ds fits");
  }
  let len = b.finish().expect("finish succeeds");
  let packet = buf[..len].to_vec();

  assert!(run_d4(&packet) > 0);
  region(&mut || {
    black_box(run_d4(black_box(&packet)));
  });
}

fn run_d4(packet: &[u8]) -> usize {
  let view = MessageView::try_parse(packet).expect("valid dnssec response");
  let mut acc = 0usize;
  for rr in view.answers() {
    match rr.rdata_view().expect("valid dnssec rdata") {
      Rdata::Dnskey(k) => acc = acc.wrapping_add(usize::from(k.key_tag().unwrap_or(0))),
      Rdata::Rrsig(r) => {
        acc = acc
          .wrapping_add(usize::from(r.key_tag()))
          .wrapping_add(r.signature().len());
      }
      Rdata::Nsec(ns) => {
        let bm = ns.type_bitmap();
        acc = acc.wrapping_add(usize::from(bm.contains(ResourceType::Https)));
        for rt in bm.types() {
          acc = acc.wrapping_add(usize::from(rt.to_u16()));
        }
      }
      Rdata::Ds(d) => {
        acc = acc
          .wrapping_add(usize::from(d.key_tag()))
          .wrapping_add(d.digest().len());
      }
      _ => {}
    }
  }
  acc
}

// ── D5: encode_query_edns ─────────────────────────────────────────────────────

pub(super) fn encode_query_edns(n: usize, region: &mut Region<'_>) {
  let names = fixture_names(n);
  let ecs = ClientSubnet::new(ECS_FAMILY_IPV4, 24, 0, &[192, 0, 2]).expect("valid ecs");
  let cookie = DnsCookie::new([1, 2, 3, 4, 5, 6, 7, 8], None).expect("valid cookie");
  let options = [EdnsOptionWrite::Cookie(cookie), EdnsOptionWrite::Ecs(ecs)];
  let opt = OptWrite::new(1232)
    .with_dnssec_ok(true)
    .with_options(&options);
  let mut out = [0u8; 512];

  assert!(run_d5(&names, &opt, &mut out) > 0);
  region(&mut || {
    black_box(run_d5(black_box(&names), black_box(&opt), &mut out));
  });
}

fn run_d5(names: &[&str], opt: &OptWrite<'_>, out: &mut [u8]) -> usize {
  let mut written = 0usize;
  for (i, &qname) in names.iter().enumerate() {
    let mut b = MessageBuilder::<16>::try_new(out, Header::query(i as u16)).expect("header fits");
    b.push_question(qname, ResourceType::Https, DnsClass::In)
      .expect("question fits");
    b.push_opt_additional(opt).expect("opt fits");
    written = written.wrapping_add(b.finish().expect("finish succeeds"));
  }
  written
}

// ── D6: encode_response_compressed ────────────────────────────────────────────

pub(super) fn encode_response_compressed(n: usize, region: &mut Region<'_>) {
  let names = fixture_names(n);
  let mut out = vec![0u8; 8192];

  assert!(run_d6(&names, &mut out) > 0);
  region(&mut || {
    black_box(run_d6(black_box(&names), &mut out));
  });
}

fn run_d6(names: &[&str], out: &mut [u8]) -> usize {
  let hdr = Header::response_for(&Header::query(0x6006));
  let mut b = MessageBuilder::<32>::try_new(out, hdr)
    .expect("header fits")
    .with_compression_mode(CompressionMode::Mdns);
  b.push_question("www.example.com.", ResourceType::Any, DnsClass::In)
    .expect("question fits");
  for (i, &owner) in names.iter().enumerate() {
    match i & 3 {
      0 => {
        b.push_record(
          RecordSection::Answer,
          owner,
          ResourceType::A,
          DnsClass::In,
          60,
          &RdataWrite::A(Ipv4Addr::new(192, 0, 2, (i & 0xFF) as u8)),
        )
        .expect("a fits");
      }
      1 => {
        b.push_record(
          RecordSection::Answer,
          owner,
          ResourceType::Aaaa,
          DnsClass::In,
          60,
          &RdataWrite::Aaaa(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, i as u16)),
        )
        .expect("aaaa fits");
      }
      2 => {
        b.push_record(
          RecordSection::Answer,
          owner,
          ResourceType::Ptr,
          DnsClass::In,
          120,
          &RdataWrite::Ptr("api.edge.example.com.".into()),
        )
        .expect("ptr fits");
      }
      _ => {
        b.push_record(
          RecordSection::Answer,
          owner,
          ResourceType::Srv,
          DnsClass::In,
          120,
          &RdataWrite::Srv(SrvWrite::new(
            10,
            20,
            443,
            "cdn-01.assets.example.com.".into(),
          )),
        )
        .expect("srv fits");
      }
    }
  }
  b.finish().expect("finish succeeds")
}

// ── D7: name_cmp_canonical_batch ──────────────────────────────────────────────

pub(super) fn name_cmp_canonical_batch(n: usize, region: &mut Region<'_>) {
  assert_eq!(n % 4, 0, "D7 size must be a multiple of 4");
  let names_str = fixture_names(n);
  let mut buf = vec![0u8; 8192];
  let mut b = MessageBuilder::<32>::try_new(&mut buf, Header::query(0x7007))
    .expect("header fits")
    .with_compression_mode(CompressionMode::Unicast);
  for &owner in &names_str {
    b.push_record(
      RecordSection::Answer,
      owner,
      ResourceType::A,
      DnsClass::In,
      60,
      &RdataWrite::A(Ipv4Addr::LOCALHOST),
    )
    .expect("record fits");
  }
  let len = b.finish().expect("finish succeeds");
  let packet = buf[..len].to_vec();

  let view = MessageView::try_parse(&packet).expect("valid packet");
  let refs: Vec<NameRef<'_>> = view.answers().map(|rr| rr.name()).collect();
  assert_eq!(refs.len(), n);

  assert!(run_d7(&refs) > 0);
  region(&mut || {
    black_box(run_d7(black_box(&refs)));
  });
}

#[inline]
fn cmp_swap<'a>(a: &mut NameRef<'a>, b: &mut NameRef<'a>) -> usize {
  match a.cmp_canonical(b).expect("valid names") {
    Ordering::Greater => {
      core::mem::swap(a, b);
      1
    }
    Ordering::Less => 2,
    Ordering::Equal => 3,
  }
}

/// Runs a fixed 5-comparison sorting network on each 4-name group in RFC 4034
/// §6.1 canonical order (zero heap allocation, strictly linear O(N) scaling).
fn run_d7(refs: &[NameRef<'_>]) -> usize {
  let mut acc = 0usize;
  for chunk in refs.chunks_exact(4) {
    let mut g = [chunk[0], chunk[1], chunk[2], chunk[3]];
    let (left, right) = g.split_at_mut(2);
    acc = acc.wrapping_add(cmp_swap(&mut left[0], &mut left[1]));
    acc = acc.wrapping_add(cmp_swap(&mut right[0], &mut right[1]));
    acc = acc.wrapping_add(cmp_swap(&mut left[0], &mut right[0]));
    acc = acc.wrapping_add(cmp_swap(&mut left[1], &mut right[1]));
    acc = acc.wrapping_add(cmp_swap(&mut left[1], &mut right[0]));
    acc = acc.wrapping_add(usize::from(g[0].start()));
  }
  acc
}

// ── D8: canonical_rdata_decompress ────────────────────────────────────────────

pub(super) fn canonical_rdata_decompress(n: usize, region: &mut Region<'_>) {
  let names = fixture_names(n);
  let mut buf = vec![0u8; 8192];
  let hdr = Header::response_for(&Header::query(0x8008));
  let mut b = MessageBuilder::<32>::try_new(&mut buf, hdr)
    .expect("header fits")
    .with_compression_mode(CompressionMode::Mdns);
  b.push_question(
    "Edge-Node-01.EU.Example.COM.",
    ResourceType::Any,
    DnsClass::In,
  )
  .expect("question fits");

  let nsec_types = [ResourceType::A, ResourceType::Aaaa, ResourceType::Srv];
  for (i, &owner) in names.iter().enumerate() {
    match i & 3 {
      0 => {
        b.push_record(
          RecordSection::Answer,
          owner,
          ResourceType::Srv,
          DnsClass::In,
          120,
          &RdataWrite::Srv(SrvWrite::new(
            0,
            0,
            443,
            "Edge-Node-01.EU.Example.COM.".into(),
          )),
        )
        .expect("srv fits");
      }
      1 => {
        b.push_record(
          RecordSection::Answer,
          owner,
          ResourceType::Soa,
          DnsClass::In,
          120,
          &RdataWrite::Soa(SoaWrite::new(
            "ns1.auth.example.com.".into(),
            "hostmaster.auth.example.com.".into(),
            Serial::new(2_026_121_901),
            7200,
            900,
            1_209_600,
            300,
          )),
        )
        .expect("soa fits");
      }
      2 => {
        b.push_record(
          RecordSection::Answer,
          owner,
          ResourceType::Mx,
          DnsClass::In,
          120,
          &RdataWrite::Mx(MxWrite::new(10, "mail.mx.example.net.".into())),
        )
        .expect("mx fits");
      }
      _ => {
        b.push_record(
          RecordSection::Answer,
          owner,
          ResourceType::Nsec,
          DnsClass::In,
          120,
          &RdataWrite::Nsec(NsecWrite::new(
            "Edge-Node-02.US.Example.COM.".into(),
            &nsec_types,
          )),
        )
        .expect("nsec fits");
      }
    }
  }
  let len = b.finish().expect("finish succeeds");
  let packet = buf[..len].to_vec();
  let mut scratch = [0u8; 512];

  assert!(run_d8(&packet, &mut scratch) > 0);
  region(&mut || {
    black_box(run_d8(black_box(&packet), &mut scratch));
  });
}

fn run_d8(packet: &[u8], scratch: &mut [u8]) -> usize {
  let view = MessageView::try_parse(packet).expect("valid packet");
  let mut total = 0usize;
  for rr in view.answers() {
    let n = rr
      .write_canonical_rdata_into(CanonicalRdataForm::MDNS_FOLDED, scratch)
      .expect("canonical rdata fits");
    total = total.wrapping_add(n);
  }
  total
}
