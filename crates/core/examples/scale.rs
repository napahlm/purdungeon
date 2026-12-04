//! Measure what a large Nessus report costs to import: how long it takes
//! and how large the project file is that comes out. Run it under the
//! system's `time` to see how much memory the process needed at its peak.
//!
//! ```text
//! cargo build --release -p purdungeon-core --example scale
//! /usr/bin/time -l target/release/examples/scale 500 100      # macOS
//! /usr/bin/time -v target/release/examples/scale 500 100      # Linux
//! target/release/examples/scale path/to/report.nessus
//! ```
//!
//! With two numbers it writes a made-up report of that many hosts and items
//! per host to the temp folder first (see `tests/common/nessus_report.rs`:
//! nothing in it comes from a real scan) and removes it afterwards. The
//! output is one JSON object.

#[path = "../tests/common/nessus_report.rs"]
mod nessus_report;

use std::io::BufWriter;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;
use std::time::Instant;

use purdungeon_core::Session;
use serde_json::json;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let dir = std::env::temp_dir().join(format!("purdungeon-scale-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("the temp folder is writable");
    let write = |path: &Path, hosts: &str, items: &str| {
        let file = std::fs::File::create(path).expect("the report's folder is writable");
        nessus_report::write_report(
            &mut BufWriter::new(file),
            hosts.parse().expect("the number of hosts is a number"),
            items.parse().expect("items per host is a number"),
        )
        .expect("the report is written");
    };
    let (report, made): (PathBuf, bool) = match args.as_slice() {
        // Only write the report, to measure two builds on the same bytes.
        [verb, hosts, items, path] if verb == "write" => {
            write(Path::new(path), hosts, items);
            let _ = std::fs::remove_dir(&dir);
            return;
        }
        [hosts, items] if hosts.parse::<usize>().is_ok() => {
            let path = dir.join("synthetic.nessus");
            write(&path, hosts, items);
            (path, true)
        }
        [path] => (PathBuf::from(path), false),
        _ => panic!("usage: scale HOSTS ITEMS | scale REPORT | scale write HOSTS ITEMS REPORT"),
    };
    let size = std::fs::metadata(&report).expect("the report exists").len();

    let started = Instant::now();
    let progress = AtomicU64::new(0);
    let (session, imported) =
        Session::open(Path::new(&report), &progress, &|_| {}).expect("the report imports");
    let import_seconds = started.elapsed().as_secs_f64();

    let project = dir.join("scale.purdungeon");
    let started = Instant::now();
    session.save_to(&project).expect("the project is saved");
    let save_seconds = started.elapsed().as_secs_f64();
    let project_size = std::fs::metadata(&project)
        .expect("the project exists")
        .len();

    println!(
        "{}",
        json!({
            "report_bytes": size,
            "devices": imported.source.devices,
            "open_ports": imported.source.services,
            "import_seconds": import_seconds,
            "save_seconds": save_seconds,
            "project_bytes": project_size,
        })
    );
    drop(session);
    if made {
        let _ = std::fs::remove_file(&report);
    }
    let _ = std::fs::remove_file(&project);
    let _ = std::fs::remove_dir(&dir);
}
