//! Build a session from the files named on the command line and print, as
//! JSON, everything the desktop app would be told about it after each one.
//!
//! ```text
//! cargo run -p purdungeon-core --example dump -- capture.pcap scan.xml \
//!     answer:address-conflict:192.168.10.77=split
//! ```
//!
//! Each argument is one step:
//!
//! - a file to stitch in;
//! - `answer:KEY=CHOICE` to answer a question the files so far have raised;
//! - `remove:LABEL` to take the file of that name out again;
//! - `reorder:LABEL,LABEL,...` to put the files in that order;
//! - `settings:JSON` to store project settings;
//! - `save:PATH` to write the project file, `open:PATH` to open one.
//!
//! The output is one step per argument, each with the outcome (or the error
//! a user would see) and the whole session as the queries return it. It is
//! how the frontend is exercised without the desktop shell: a page that
//! mocks the Tauri IPC replays these steps.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::AtomicU64;

use purdungeon_core::formats;
use purdungeon_core::types::ViewMode;
use purdungeon_core::{CoreError, Session};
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
        "positions": {
            "network": session.node_positions(ViewMode::Network)?,
            "purdue": session.node_positions(ViewMode::Purdue)?,
        },
        "networks": session.networks()?,
        "settings": session.settings()?,
        "summary": session.summary()?,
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
    if let Some(file) = formats::inspect(&[path.to_path_buf()]).files.first() {
        if file.kind == Some(formats::PROJECT) {
            return json!(file);
        }
    }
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

/// The id of the source the user would know by `label`.
fn source_id(session: &Session, label: &str) -> Result<i64, CoreError> {
    session
        .sources()?
        .iter()
        .find(|source| source.label == label)
        .map(|source| source.id)
        .ok_or_else(|| CoreError::Internal(format!("no file named {label}")))
}

/// Carry out one step that is not a file. `None` when `arg` is a file.
fn operate(
    arg: &str,
    session: &mut Option<Session>,
    step: &mut serde_json::Map<String, Value>,
) -> Option<Result<(), CoreError>> {
    let (verb, rest) = arg.split_once(':')?;
    if verb == "open" {
        step.insert("open".into(), json!(rest));
        return Some(Session::open_project(Path::new(rest)).map(|opened| {
            *session = Some(opened);
        }));
    }
    if !matches!(verb, "answer" | "remove" | "reorder" | "settings" | "save") {
        return None;
    }
    step.insert(verb.into(), json!(rest));
    let current = session.as_ref().expect("this step needs a session");
    Some(match verb {
        "answer" => {
            let (key, choice) = rest
                .rsplit_once('=')
                .expect("an answer is written answer:KEY=CHOICE");
            current.answer_question(key, choice)
        }
        "remove" => source_id(current, rest).and_then(|id| current.remove_source(id, &|_| {})),
        "reorder" => rest
            .split(',')
            .map(|label| source_id(current, label))
            .collect::<Result<Vec<_>, _>>()
            .and_then(|ids| current.reorder_sources(&ids)),
        "settings" => serde_json::from_str(rest)
            .map_err(|e| CoreError::Invalid(e.to_string()))
            .and_then(|settings| current.set_settings(settings))
            .map(|_| ()),
        _ => current.save_to(Path::new(rest)),
    })
}

fn main() {
    let mut session: Option<Session> = None;
    let mut steps = Vec::new();
    let progress = AtomicU64::new(0);
    for arg in std::env::args().skip(1) {
        let mut step = serde_json::Map::new();
        if let Some(outcome) = operate(&arg, &mut session, &mut step) {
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
