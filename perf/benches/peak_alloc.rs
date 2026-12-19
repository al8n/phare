//! **Peak live bytes**, per workload, at two sizes: the perf lane's allocation
//! reading.
//!
//! Every `dns-proto` workload D1 through D8 operates on caller-owned buffers
//! and should read zero peak bytes; any non-zero allocation is immediately
//! reported as a regression.
//!
//! # Usage
//!
//! ```text
//! cargo bench -p perf --bench peak_alloc
//! cargo bench -p perf --bench peak_alloc -- --json out.json
//! ```

mod counting;
mod workloads;

use counting::peak_bytes;
use workloads::{Reading, Region, WORKLOADS};

fn main() {
  let args: Vec<String> = std::env::args().skip(1).collect();
  let destination = workloads::json_destination(&args);

  // Touch the thread-local counters once before any window opens.
  let _ = peak_bytes(|| {});

  let readings: Vec<Reading> = WORKLOADS
    .iter()
    .map(|workload| {
      workloads::assert_doubling(workload);
      let lo = measure(workload.run, workload.lo);
      let hi = measure(workload.run, workload.hi);
      Reading {
        name: workload.name,
        family: workload.family,
        lo_size: workload.lo,
        hi_size: workload.hi,
        lo: lo as f64,
        hi: hi as f64,
      }
    })
    .collect();

  workloads::print_table("bytes", &readings);

  if let Some(path) = destination {
    let json = workloads::emit_json("peak_alloc", "bytes", 1, &readings);
    std::fs::write(&path, json).unwrap_or_else(|error| panic!("cannot write {path}: {error}"));
    println!("peak_alloc: wrote {path}");
  }
}

/// Runs one workload at one size and returns the high-water mark of its
/// measured region.
fn measure(run: fn(usize, &mut Region<'_>), size: usize) -> usize {
  let mut peak = 0usize;
  run(size, &mut |body: &mut dyn FnMut()| {
    peak = peak_bytes(body);
  });
  peak
}
