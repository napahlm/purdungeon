//! Build a session from the files named on the command line and print, as
//! JSON, everything the desktop app would be told about it after each one.
//!
//! ```text
//! cargo run -p purdungeon-core --example dump -- capture.pcap scan.xml \
//!     answer:address-conflict:192.168.10.77=split
//! ```
//!
//! Each argument is a file to stitch in, or `answer:KEY=CHOICE` to answer a
//! question the files so far have raised. The output is one step per
//! argument, each with the import's outcome (or the error a user would see)
//! and the whole session as the queries return it. It is how the frontend is
//! exercised without the desktop shell: a page that mocks the Tauri IPC
//! replays these steps.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::AtomicU64;

use purdungeon_core::formats;
use purdungeon_core::Session;
use serde_json::{json, Value};

/// Resolution of the traffic histogram the app asks for.
const HISTOGRAM_BUCKETS: usize = 120;

fn state(session: &Session) -> Result<Value, purdungeon_core::CoreError> {
    let hosts = session.hosts()?;
    let mut details = BTreeMap::new();
    let mut modbus = BTreeMap::new();
    for host in &hosts {
        details.insert(host.id, session.host_detail(host.id)?);
        if host.protocols.contains("modbus") {
            modbus.insert(host.id, session.modbus_host_activity(host.id)?);
        }
    }
    let connections = session.connections()?;
    let mut conversations = BTreeMap::new();
    for connection in &connections {
        if connection.app_protocol.as_deref() == Some("modbus") {
            conversations.insert(connection.id, session.modbus_conversation(connection.id)?);
        }
    }
    Ok(json!({
        "hosts": hosts,
        "connections": connections,
        "time_range": session.time_range()?,
        "histogram": session.traffic_histogram(HISTOGRAM_BUCKETS)?,
        "findings": session.findings()?,
        "positions": session.node_positions()?,
        "route_links": session.route_links()?,
        "questions": session.questions()?,
        "sources": session.sources()?,
        "host_details": details,
        "modbus_hosts": modbus,
        "modbus_conversations": conversations,
    }))
}

/// What the shell's `inspect_paths` would say about a file.
fn inspect(path: &Path) -> Value {
    match formats::detect(path) {
        Ok(format) => json!({
            "path": path.to_string_lossy(),
            "format": format.id(),
            "format_label": format.label(),
            "kind": format.kind().id(),
            "problem": null,
        }),
        Err(error) => json!({
            "path": path.to_string_lossy(),
            "format": null,
            "format_label": null,
            "kind": null,
            "problem": match error {
                purdungeon_core::CoreError::Unrecognized(reason) => reason,
                other => other.to_string(),
            },
        }),
    }
}

fn main() {
    let mut session: Option<Session> = None;
    let mut steps = Vec::new();
    let progress = AtomicU64::new(0);
    for arg in std::env::args().skip(1) {
        let mut step = serde_json::Map::new();
        if let Some(answer) = arg.strip_prefix("answer:") {
            let (key, choice) = answer
                .rsplit_once('=')
                .expect("an answer is written answer:KEY=CHOICE");
            step.insert("answer".into(), json!({ "key": key, "choice": choice }));
            let outcome = match session.as_ref() {
                Some(session) => session.answer_question(key, choice),
                None => panic!("no session to answer a question in"),
            };
            if let Err(error) = outcome {
                step.insert("error".into(), json!(error.to_string()));
            }
        } else {
            let path = Path::new(&arg);
            step.insert("path".into(), json!(arg));
            step.insert("inspected".into(), inspect(path));
            let outcome = match session.as_ref() {
                Some(session) => session.add(path, &progress, &|_| {}),
                None => Session::open(path, &progress, &|_| {}).map(|(opened, imported)| {
                    session = Some(opened);
                    imported
                }),
            };
            match outcome {
                Ok(imported) => step.insert("imported".into(), json!(imported)),
                Err(error) => step.insert("error".into(), json!(error.to_string())),
            };
        }
        if let Some(session) = session.as_ref() {
            match state(session) {
                Ok(state) => step.insert("state".into(), state),
                Err(error) => step.insert("state_error".into(), json!(error.to_string())),
            };
        }
        steps.push(Value::Object(step));
    }
    println!(
        "{}",
        serde_json::to_string(&json!({ "steps": steps })).expect("the dump is plain data")
    );
}
