//! What a large Nessus report costs: the memory the import needs must not
//! grow with the report, and the project must hold a plugin's texts once
//! however many hosts repeat them.
//!
//! The report is made up (see `common/nessus_report.rs`) and written to the
//! temp folder at two sizes. This file is a test binary of its own because
//! it counts every allocation the process makes, and it has one test so
//! that nothing else is allocating while it counts.

#[path = "common/nessus_report.rs"]
mod nessus_report;

use std::alloc::{GlobalAlloc, Layout, System};
use std::io::BufWriter;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use purdungeon_core::Session;

/// The system allocator, counting what is held and the most that ever was.
struct Counting;

static HELD: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

fn took(bytes: usize) {
    let now = HELD.fetch_add(bytes, Ordering::Relaxed) + bytes;
    PEAK.fetch_max(now, Ordering::Relaxed);
}

// SAFETY: every call is handed on to the system allocator unchanged; the
// counters beside it are atomics and allocate nothing.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let pointer = System.alloc(layout);
        if !pointer.is_null() {
            took(layout.size());
        }
        pointer
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        System.dealloc(pointer, layout);
        HELD.fetch_sub(layout.size(), Ordering::Relaxed);
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        let moved = System.realloc(pointer, layout, size);
        if !moved.is_null() {
            HELD.fetch_sub(layout.size(), Ordering::Relaxed);
            took(size);
        }
        moved
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// A folder in the temp directory, removed with everything in it.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("purdungeon-scale-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// What importing a report of `hosts` hosts took.
struct Cost {
    report_bytes: u64,
    /// The most the Rust side of the import held at once, over what was
    /// held before it began. The database engine's own page cache is
    /// allocated by the C library and has a fixed ceiling of its own
    /// (`store::schema::configure`).
    peak_bytes: usize,
    project_bytes: u64,
    devices: usize,
    plugins: i64,
    findings: i64,
    longest_output: i64,
    longest_stated: i64,
}

fn import(dir: &Path, hosts: usize, items: usize) -> Cost {
    let report = dir.join(format!("report-{hosts}.nessus"));
    let report_bytes = nessus_report::write_report(
        &mut BufWriter::new(std::fs::File::create(&report).unwrap()),
        hosts,
        items,
    )
    .unwrap();

    let before = HELD.load(Ordering::Relaxed);
    PEAK.store(before, Ordering::Relaxed);
    let (session, imported) = Session::open(&report, &AtomicU64::new(0), &|_| {}).unwrap();
    let peak_bytes = PEAK.load(Ordering::Relaxed).saturating_sub(before);

    let project = dir.join(format!("report-{hosts}.purdungeon"));
    session.save_to(&project).unwrap();
    let project_bytes = std::fs::metadata(&project).unwrap().len();
    drop(session);
    let saved = rusqlite::Connection::open(&project).unwrap();
    let count = |sql: &str| -> i64 { saved.query_row(sql, [], |row| row.get(0)).unwrap() };
    Cost {
        report_bytes,
        peak_bytes,
        project_bytes,
        devices: imported.source.devices,
        plugins: count("SELECT COUNT(*) FROM scan_plugins"),
        findings: count("SELECT COUNT(*) FROM scan_findings"),
        longest_output: count("SELECT MAX(LENGTH(CAST(output AS BLOB))) FROM scan_findings"),
        longest_stated: count("SELECT MAX(output_bytes) FROM scan_findings"),
    }
}

const ITEMS: usize = 100;
const MIB: usize = 1024 * 1024;

#[test]
fn a_large_report_is_read_in_bounded_memory_and_stored_without_repeating_itself() {
    let dir = TempDir::new();
    let small = import(&dir.0, 40, ITEMS);
    let large = import(&dir.0, 160, ITEMS);
    println!(
        "40 hosts: report {} bytes, peak {} bytes, project {} bytes\n\
         160 hosts: report {} bytes, peak {} bytes, project {} bytes",
        small.report_bytes,
        small.peak_bytes,
        small.project_bytes,
        large.report_bytes,
        large.peak_bytes,
        large.project_bytes
    );

    // Everything was read: a device per host and a finding per item.
    assert_eq!((small.devices, small.findings), (40, 40 * ITEMS as i64));
    assert_eq!((large.devices, large.findings), (160, 160 * ITEMS as i64));
    assert!(large.report_bytes > 3 * small.report_bytes);

    // Memory: a few megabytes whatever the report's size. Four times the
    // report must not cost four times the memory, nor anything like the
    // report itself.
    assert!(
        large.peak_bytes < 12 * MIB,
        "peak {} bytes for a report of {} bytes",
        large.peak_bytes,
        large.report_bytes
    );
    assert!(
        large.peak_bytes < small.peak_bytes + 4 * MIB,
        "peak grew from {} to {} bytes with the report",
        small.peak_bytes,
        large.peak_bytes
    );

    // Storage: a plugin's texts once per file, not once per host. The
    // report draws on the same plugins at either size.
    assert_eq!(small.plugins, nessus_report::PLUGINS as i64);
    assert_eq!(large.plugins, nessus_report::PLUGINS as i64);
    // What a plugin printed for a host is kept up to the cap and no
    // further, with its full length beside it.
    assert_eq!(
        large.longest_output,
        purdungeon_core::formats::model::OUTPUT_CAP as i64
    );
    assert!(large.longest_stated > 40_000, "{}", large.longest_stated);
    // So the project is a fraction of the report it came from.
    assert!(
        large.project_bytes * 4 < large.report_bytes,
        "project {} bytes for a report of {} bytes",
        large.project_bytes,
        large.report_bytes
    );
}
