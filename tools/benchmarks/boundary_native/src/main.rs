use quantum_crypto::api::benchmark_api::{boundary_echo_sync, boundary_noop_sync};
use serde_json::{json, Value};
use std::hint::black_box;
use std::io::{self, Read, Write};
use std::time::{Duration, Instant};

fn invoke(operation: &str, input: &[u8]) -> Vec<u8> {
    if operation == "Noop" {
        black_box(boundary_noop_sync as fn())();
        Vec::new()
    } else {
        // Input ownership construction is part of this Rust baseline.
        black_box(boundary_echo_sync as fn(Vec<u8>) -> Vec<u8>)(input.to_vec())
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut text = String::new();
    io::stdin().read_to_string(&mut text)?;
    let request: Value = serde_json::from_str(&text)?;
    let floor: Vec<u64> = (0..10000).map(|_| Instant::now().elapsed().as_nanos() as u64).collect();
    println!("{}", json!({"event":"worker_start","layer":"rust","pid":std::process::id(),"timer_floor_ns":floor}));
    for case in request["cases"].as_array().ok_or("Missing cases")? {
        let operation = case["operation"].as_str().ok_or("Missing operation")?;
        if !matches!(operation, "Noop" | "Echo") { return Err("Unknown operation".into()); }
        let size = case["size"].as_u64().ok_or("Missing size")? as usize;
        let input: Vec<u8> = (0..size).map(|i| ((131 * i + 17) % 256) as u8).collect();
        let expected = if operation == "Echo" { input.as_slice() } else { &[] };
        assert_eq!(invoke(operation, &input), expected);
        for _ in 0..case["warmups"].as_u64().ok_or("Missing warmups")? {
            black_box(invoke(operation, &input));
        }
        println!("{}", json!({"event":"case_start","case_id":case["id"]}));
        io::stdout().flush()?;
        let mut samples = Vec::new();
        let mut previous = Vec::new();
        for _ in 0..case["samples"].as_u64().ok_or("Missing samples")? {
            let start = Instant::now();
            let result = black_box(invoke(operation, &input));
            samples.push(start.elapsed().as_nanos() as u64);
            previous = result; // old output cleanup occurs after timestamp
        }
        assert_eq!(previous, expected);
        let mut batches = Vec::new();
        if request["phase"] == "measure" {
            for _ in 0..3 {
                let start = Instant::now();
                let mut operations = 0;
                while operations < 1_000_000 && start.elapsed() < Duration::from_millis(100) {
                    black_box(invoke(operation, &input));
                    operations += 1;
                }
                let elapsed = start.elapsed().as_nanos() as u64;
                batches.push(json!({"operations":operations,"elapsed_ns":elapsed,
                    "cap_reached":operations==1_000_000,"target_met":elapsed>=100_000_000}));
            }
        }
        println!("{}", json!({"case_id":case["id"],"layer":"rust","phase":request["phase"],
            "trial":request["trial"],"pid":std::process::id(),"samples_ns":samples,
            "warmups":case["warmups"],"batches":batches,"signature_bytes":0}));
        io::stdout().flush()?;
    }
    Ok(())
}
