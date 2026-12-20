//! **Wall clock**, per workload, at two sizes, and the **count mode** the
//! Callgrind instruction-count stage reads.
//!
//! # Usage
//!
//! ```text
//! cargo bench -p perf --bench wall_clock
//! cargo bench -p perf --bench wall_clock -- --rounds 7 --json out.json
//! <binary> --list
//! <binary> --only parse_query_edns --size hi --iterations 10
//! ```

mod workloads;

use std::{
  hint::black_box,
  time::{Duration, Instant},
};

use workloads::{Reading, Region, Request, Size, WORKLOADS, Workload};

/// Target duration of one timed batch.
const BATCH: Duration = Duration::from_millis(20);

/// Ceiling on calibrated batch iterations.
const MAX_ITERS: u64 = 100_000;

fn main() {
  let args: Vec<String> = std::env::args().skip(1).collect();
  let rows: Vec<&'static Workload> = WORKLOADS.iter().collect();
  match workloads::request(&args, Some(rows.as_slice())) {
    Request::Measure { json, rounds } => clock(&rows, json, rounds.unwrap_or(5)),
    Request::List => workloads::list(&rows),
    Request::Count {
      workload,
      size,
      iterations,
    } => count(workload, size, iterations),
  }
}

/// Count mode: runs `workload`'s measured region `iterations` times at `size`,
/// untimed, for external Callgrind instruction counting.
fn count(workload: &Workload, size: Size, iterations: u64) {
  workloads::assert_doubling(workload);
  (workload.run)(size.of(workload), &mut |body: &mut dyn FnMut()| {
    for _ in 0..iterations {
      body();
    }
  });
  println!("{} {} {iterations}", workload.name, size.name());
}

/// Measuring mode: times every row at both sizes, keeping the fastest batch.
fn clock(rows: &[&'static Workload], destination: Option<String>, rounds: usize) {
  let readings: Vec<Reading> = rows
    .iter()
    .map(|&workload| {
      workloads::assert_doubling(workload);
      Reading {
        name: workload.name,
        family: workload.family,
        lo_size: workload.lo,
        hi_size: workload.hi,
        lo: measure(workload.run, workload.lo, rounds),
        hi: measure(workload.run, workload.hi, rounds),
      }
    })
    .collect();

  workloads::print_table("ns/iter", &readings);

  if let Some(path) = destination {
    let json = workloads::emit_json("wall_clock", "ns", rounds, &readings);
    std::fs::write(&path, json).unwrap_or_else(|error| panic!("cannot write {path}: {error}"));
    println!("wall_clock: wrote {path}");
  }
}

/// Nanoseconds per run of the measured region: fastest of `rounds` batches.
fn measure(run: fn(usize, &mut Region<'_>), size: usize, rounds: usize) -> f64 {
  let mut best = f64::INFINITY;
  run(size, &mut |body: &mut dyn FnMut()| {
    let probe = Instant::now();
    body();
    let single = probe.elapsed().as_nanos().max(1) as u64;

    let iters = (BATCH.as_nanos() as u64 / single).clamp(1, MAX_ITERS);

    for _ in 0..rounds {
      let started = Instant::now();
      for _ in 0..iters {
        body();
      }
      let elapsed = started.elapsed();
      black_box(&elapsed);
      let per_iter = elapsed.as_nanos() as f64 / iters as f64;
      if per_iter < best {
        best = per_iter;
      }
    }
  });
  best
}
