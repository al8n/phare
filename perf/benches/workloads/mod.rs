//! Workloads measured by the perf lane (`peak_alloc`, `wall_clock`, and
//! Callgrind instruction counts), their doubling sizes, and shared CLI / JSON
//! formatting plumbing.
//!
//! # Workloads
//!
//! | Family | Row | What one measured region does |
//! |---|---|---|
//! | D1 | `parse_query_edns` | `MessageView::try_parse` + `questions()` + `edns()` + `EdnsOptions` |
//! | D2 | `parse_response_a_aaaa` | Compressed CDN response parse + `A`/`AAAA`/`CNAME` + `labels()` |
//! | D3 | `parse_response_https_svcb` | RFC 9460/9461 `HTTPS` parse + `SvcParams` validation |
//! | D4 | `parse_response_dnssec_nsec` | `DNSKEY` (+ `key_tag`) + `RRSIG` + multi-window `NSEC` + `DS` |
//! | D5 | `encode_query_edns` | Bare `no_alloc` `MessageBuilder` query + EDNS0 (`Cookie` + `Ecs`) |
//! | D6 | `encode_response_compressed` | Bare `MessageBuilder` compressed `A`/`AAAA`/`PTR`/`SRV` response |
//! | D7 | `name_cmp_canonical_batch` | RFC 4034 §6.1 `NameRef::cmp_canonical` 4-way sorting networks |
//! | D8 | `canonical_rdata_decompress` | `RecordRef::write_canonical_rdata_into` decompression |

#![allow(dead_code)]

mod dns;

use std::fmt::Write as _;

/// Closure wrapper provided by each measurement instrument (`peak_alloc`,
/// `wall_clock`, or Callgrind count mode).
pub type Region<'a> = dyn FnMut(&mut dyn FnMut()) + 'a;

/// Design workload family identifier printed in tables and summaries.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Family {
  /// D1: query + EDNS0 parsing.
  ParseQueryEdns,
  /// D2: compressed CDN A/AAAA/CNAME response parsing.
  ParseResponseAAaaa,
  /// D3: HTTPS/SVCB parsing and SvcParams validation.
  ParseResponseHttpsSvcb,
  /// D4: DNSSEC wire views + multi-window NSEC + key_tag.
  ParseResponseDnssecNsec,
  /// D5: bare no_alloc query + EDNS0 encoding.
  EncodeQueryEdns,
  /// D6: bare no_alloc compressed response encoding.
  EncodeResponseCompressed,
  /// D7: RFC 4034 §6.1 canonical name comparison batch.
  NameCmpCanonicalBatch,
  /// D8: canonical RDATA decompression.
  CanonicalRdataDecompress,
}

impl Family {
  /// Short family tag printed in tables.
  pub fn name(self) -> &'static str {
    match self {
      Self::ParseQueryEdns => "D1",
      Self::ParseResponseAAaaa => "D2",
      Self::ParseResponseHttpsSvcb => "D3",
      Self::ParseResponseDnssecNsec => "D4",
      Self::EncodeQueryEdns => "D5",
      Self::EncodeResponseCompressed => "D6",
      Self::NameCmpCanonicalBatch => "D7",
      Self::CanonicalRdataDecompress => "D8",
    }
  }
}

pub struct Workload {
  pub name: &'static str,
  pub family: Family,
  /// Small size (`lo`).
  pub lo: usize,
  /// Large size (`hi`, always `2 * lo`).
  pub hi: usize,
  pub run: fn(usize, &mut Region<'_>),
}

pub const WORKLOADS: &[Workload] = &[
  Workload {
    name: "parse_query_edns",
    family: Family::ParseQueryEdns,
    lo: 16,
    hi: 32,
    run: dns::parse_query_edns,
  },
  Workload {
    name: "parse_response_a_aaaa",
    family: Family::ParseResponseAAaaa,
    lo: 16,
    hi: 32,
    run: dns::parse_response_a_aaaa,
  },
  Workload {
    name: "parse_response_https_svcb",
    family: Family::ParseResponseHttpsSvcb,
    lo: 8,
    hi: 16,
    run: dns::parse_response_https_svcb,
  },
  Workload {
    name: "parse_response_dnssec_nsec",
    family: Family::ParseResponseDnssecNsec,
    lo: 8,
    hi: 16,
    run: dns::parse_response_dnssec_nsec,
  },
  Workload {
    name: "encode_query_edns",
    family: Family::EncodeQueryEdns,
    lo: 16,
    hi: 32,
    run: dns::encode_query_edns,
  },
  Workload {
    name: "encode_response_compressed",
    family: Family::EncodeResponseCompressed,
    lo: 16,
    hi: 32,
    run: dns::encode_response_compressed,
  },
  Workload {
    name: "name_cmp_canonical_batch",
    family: Family::NameCmpCanonicalBatch,
    lo: 32,
    hi: 64,
    run: dns::name_cmp_canonical_batch,
  },
  Workload {
    name: "canonical_rdata_decompress",
    family: Family::CanonicalRdataDecompress,
    lo: 16,
    hi: 32,
    run: dns::canonical_rdata_decompress,
  },
];

/// Non-empty lines of a text fixture.
pub(crate) fn lines(text: &str) -> impl Iterator<Item = &str> {
  text.lines().filter(|line| !line.is_empty())
}

/// One workload's pair of readings in the active instrument's unit.
pub struct Reading {
  pub name: &'static str,
  pub family: Family,
  pub lo_size: usize,
  pub hi_size: usize,
  pub lo: f64,
  pub hi: f64,
}

impl Reading {
  /// Per-doubling ratio `hi / lo`, or `None` when `lo` is zero.
  pub fn ratio(&self) -> Option<f64> {
    if self.lo > 0.0 {
      Some(self.hi / self.lo)
    } else {
      None
    }
  }
}

/// Serializes readings into the JSON schema expected by `ci/perf/compare.py`.
pub fn emit_json(instrument: &str, unit: &str, rounds: usize, readings: &[Reading]) -> String {
  let mut out = String::with_capacity(readings.len() * 160 + 128);
  let _ = writeln!(
    out,
    "{{\n  \"instrument\": \"{instrument}\",\n  \"unit\": \"{unit}\",\n  \"rounds\": {rounds},\n  \"workloads\": {{"
  );
  for (index, reading) in readings.iter().enumerate() {
    let comma = if index + 1 == readings.len() { "" } else { "," };
    let _ = writeln!(
      out,
      "    \"{name}\": {{ \"family\": \"{family}\", \"lo_size\": {lo_size}, \"hi_size\": {hi_size}, \"lo\": {lo:.6}, \"hi\": {hi:.6} }}{comma}",
      name = reading.name,
      family = reading.family.name(),
      lo_size = reading.lo_size,
      hi_size = reading.hi_size,
      lo = reading.lo,
      hi = reading.hi,
    );
  }
  out.push_str("  }\n}\n");
  out
}

/// Prints readings as a plain table for local inspection.
pub fn print_table(unit: &str, readings: &[Reading]) {
  let width = readings.iter().map(|r| r.name.len()).max().unwrap_or(8);
  let (workload, family, ratio) = ("workload", "family", "hi/lo");
  let (lo, hi) = (format!("lo ({unit})"), format!("hi ({unit})"));
  println!("\n{workload:<width$}  {family:>8}  {lo:>16}  {hi:>16}  {ratio:>7}");
  println!("{}", "-".repeat(width + 56));
  for reading in readings {
    let ratio = match reading.ratio() {
      Some(value) => format!("{value:.3}"),
      None => "-".to_owned(),
    };
    println!(
      "{:<width$}  {:>8}  {:>16.0}  {:>16.0}  {ratio:>7}",
      reading.name,
      reading.family.name(),
      reading.lo,
      reading.hi,
    );
  }
  println!();
}

/// Size selector used by Callgrind count mode (`--size lo|hi`).
#[derive(Clone, Copy)]
pub enum Size {
  Lo,
  Hi,
}

impl Size {
  pub fn name(self) -> &'static str {
    match self {
      Self::Lo => "lo",
      Self::Hi => "hi",
    }
  }

  pub fn of(self, workload: &Workload) -> usize {
    match self {
      Self::Lo => workload.lo,
      Self::Hi => workload.hi,
    }
  }
}

/// Parsed CLI command for a perf binary.
pub enum Request {
  Measure {
    json: Option<String>,
    rounds: Option<usize>,
  },
  List,
  Count {
    workload: &'static Workload,
    size: Size,
    iterations: u64,
  },
}

/// Parses CLI arguments for `peak_alloc` (`rows = None`) or `wall_clock`.
pub fn request(args: &[String], rows: Option<&[&'static Workload]>) -> Request {
  let counting = rows.is_some();
  let mut json = None;
  let mut rounds = None;
  let mut list = false;
  let mut only = None;
  let mut size = None;
  let mut iterations = None;
  let mut index = 0;
  while index < args.len() {
    let flag = args[index].as_str();
    match flag {
      "--json" => json = Some(value(args, &mut index, flag).to_owned()),
      "--rounds" => {
        rounds = Some(
          value(args, &mut index, flag)
            .parse::<usize>()
            .ok()
            .filter(|&n| n > 0)
            .unwrap_or_else(|| panic!("--rounds needs a positive integer")),
        );
      }
      "--bench" | "--nocapture" => {}
      "--list" if counting => list = true,
      "--only" if counting => only = Some(value(args, &mut index, flag)),
      "--size" if counting => {
        size = Some(match value(args, &mut index, flag) {
          "lo" => Size::Lo,
          "hi" => Size::Hi,
          other => panic!("--size takes `lo` or `hi`, not `{other}`"),
        });
      }
      "--iterations" if counting => {
        iterations = Some(
          value(args, &mut index, flag)
            .parse::<u64>()
            .ok()
            .filter(|&n| n > 0)
            .unwrap_or_else(|| panic!("--iterations needs a positive integer")),
        );
      }
      other => panic!("unrecognised argument: {other}"),
    }
    index += 1;
  }

  let measuring = json.is_some() || rounds.is_some();
  if list {
    assert!(
      !measuring && only.is_none() && size.is_none() && iterations.is_none(),
      "--list takes no other argument"
    );
    return Request::List;
  }
  let Some(name) = only else {
    assert!(
      size.is_none() && iterations.is_none(),
      "--size and --iterations belong to the count mode, which --only <name> selects"
    );
    return Request::Measure { json, rounds };
  };
  assert!(
    !measuring,
    "--only counts one workload; --json and --rounds belong to the measuring mode"
  );
  let workload = rows
    .into_iter()
    .flatten()
    .copied()
    .find(|workload| workload.name == name)
    .unwrap_or_else(|| panic!("--only: no workload is named `{name}`; --list names them"));
  Request::Count {
    workload,
    size: size.unwrap_or_else(|| panic!("--only needs --size lo|hi")),
    iterations: iterations.unwrap_or_else(|| panic!("--only needs --iterations <n>")),
  }
}

fn value<'a>(args: &'a [String], index: &mut usize, flag: &str) -> &'a str {
  *index += 1;
  match args.get(*index) {
    Some(value) => value.as_str(),
    None => panic!("{flag} needs a value"),
  }
}

/// Extracts `--json <path>` for binaries without count mode (`peak_alloc`).
pub fn json_destination(args: &[String]) -> Option<String> {
  match request(args, None) {
    Request::Measure { json, .. } => json,
    Request::List | Request::Count { .. } => {
      unreachable!("`request` refuses count flags when count mode is not offered")
    }
  }
}

/// Panics unless `workload.hi == workload.lo * 2`.
pub fn assert_doubling(workload: &Workload) {
  assert_eq!(
    workload.hi,
    workload.lo * 2,
    "`{}` declares sizes that are not a doubling",
    workload.name
  );
}

/// Prints `<name> <family> <lo> <hi>` for every row (`--list`).
pub fn list(rows: &[&'static Workload]) {
  for &workload in rows {
    assert_doubling(workload);
    println!(
      "{} {} {} {}",
      workload.name,
      workload.family.name(),
      workload.lo,
      workload.hi
    );
  }
}
