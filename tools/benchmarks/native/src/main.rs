//! Isolated research harness. No benchmark instrumentation enters the library API.
mod workloads;
use serde::{Deserialize, Serialize};
use std::{
    hint::black_box,
    io::{self, Read, Write},
    time::Instant,
};

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Case {
    pub id: String,
    pub family: String,
    pub algorithm: String,
    pub operation: String,
    #[serde(default)]
    pub size: usize,
    #[serde(default)]
    pub chunk: usize,
    #[serde(default)]
    pub samples: usize,
    #[serde(default)]
    pub warmups: usize,
}
#[derive(Deserialize)]
struct Request {
    phase: String,
    trial: usize,
    cases: Vec<Case>,
}
fn peak_rss() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmHWM:"))
                .map(str::to_owned)
        })
        .and_then(|s| s.split_whitespace().nth(1)?.parse::<u64>().ok())
        .unwrap_or(0)
        * 1024
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut input = String::new();
    io::stdin().read_to_string(&mut input)?;
    let request: Request = serde_json::from_str(&input)?;
    let floor: Vec<u64> = (0..10_000)
        .map(|_| {
            let t = Instant::now();
            black_box(t.elapsed().as_nanos() as u64)
        })
        .collect();
    println!(
        "{}",
        serde_json::json!({"event":"worker_start","layer":"rust","phase":request.phase,"trial":request.trial,"pid":std::process::id(),"timer_floor_ns":floor})
    );
    io::stdout().flush()?;
    for case in request.cases {
        let mut work = workloads::prepare(&case)?;
        let control = (work.run)()?;
        (work.check)(&control)?;
        drop(control);
        if request.phase == "memory" {
            for _ in 0..10 {
                black_box((black_box(&mut work.run))()?);
            }
            println!(
                "{}",
                serde_json::json!({"case_id":case.id,"layer":"rust","trial":request.trial,"phase":"memory","peak_rss_bytes":peak_rss()})
            );
            io::stdout().flush()?;
            continue;
        }
        for _ in 0..case.warmups {
            black_box((black_box(&mut work.run))()?);
        }
        let mut samples = Vec::with_capacity(case.samples);
        let mut last = None;
        for _ in 0..case.samples {
            let start = Instant::now();
            let value = black_box((black_box(&mut work.run))()?);
            let ns = start.elapsed().as_nanos() as u64;
            samples.push(ns);
            last = Some(value);
        }
        if let Some(value) = last {
            (work.check)(&value)?;
        }
        let mut batches = Vec::new();
        if request.phase == "measure" {
            let mean = samples.iter().sum::<u64>() as f64 / samples.len() as f64;
            let n = ((100_000_000.0 / mean).ceil() as usize).clamp(1, 5000);
            for _ in 0..3 {
                let start = Instant::now();
                for _ in 0..n {
                    black_box((black_box(&mut work.run))()?);
                }
                batches.push(serde_json::json!({"operations":n,"elapsed_ns":start.elapsed().as_nanos() as u64}));
            }
        }
        println!(
            "{}",
            serde_json::json!({"case_id":case.id,"layer":"rust","trial":request.trial,"phase":request.phase,
            "samples_ns":samples,"batches":batches,"warmups":case.warmups,
            "signature_bytes":work.signature_bytes,"pid":std::process::id()})
        );
        io::stdout().flush()?;
    }
    Ok(())
}
