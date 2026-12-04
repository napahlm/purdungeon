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
//! - `display:LABEL=shown|dimmed|hidden` to show, grey out or hide a file,
//!   `rename:LABEL=NAME` to rename one;
//! - `mark:ADDRESS=dimmed|hidden|none` to grey out, hide or restore a device;
//! - `highlight:JSON` to store a highlight (`{"name": ..., "host_ids": [...]}`);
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
use purdungeon_core::types::{Display, Mark, ViewMode};
use purdungeon_core::{CoreError, Session};
use serde_json::{json, Value};

/// Resolution of the traffic histogram the app asks for.
const HISTOGRAM_BUCKETS: usize = 120;

fn state(session: &Session) -> Result<Value, purdungeon_core::CoreError> {
    let hosts = session.hosts()?;
    let mut details = BTreeMap::new();
    let mut modbus = BTreeMap::new();
    // What the app fetches when a finding is opened, for every finding.
    let mut findings = BTreeMap::new();
    for host in &hosts {
        let detail = session.host_detail(host.id)?;
        for finding in &detail.findings {
            findings.insert(finding.id, session.finding_detail(finding.id)?);
        }
        details.insert(host.id, detail);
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
        "bubble_positions": session.bubble_positions()?,
        "highlights": session.highlights()?,
        "networks": session.networks()?,
        "settings": session.settings()?,
        "summary": session.summary()?,
        "route_links": session.route_links()?,
        "questions": session.questions()?,
        "sources": session.sources()?,
        "host_details": details,
        "finding_details": findings,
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

/// The steps that act on the open session.
const VERBS: [&str; 9] = [
    "answer",
    "remove",
    "reorder",
    "settings",
    "save",
    "display",
    "rename",
    "mark",
    "highlight",
];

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
    if !VERBS.contains(&verb) {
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
        "display" => {
            let (label, display) = rest.rsplit_once('=').expect("display:LABEL=HOW");
            source_id(current, label)
                .and_then(|id| current.set_source_display(id, Display::from_id(display)))
        }
        "rename" => {
            let (label, name) = rest.split_once('=').expect("rename:LABEL=NAME");
            source_id(current, label).and_then(|id| current.rename_source(id, Some(name)))
        }
        "mark" => {
            let (address, mark) = rest.rsplit_once('=').expect("mark:ADDRESS=HOW");
            current.hosts().and_then(|hosts| {
                let id = hosts
                    .iter()
                    .find(|h| h.ip_address.as_deref() == Some(address))
                    .map(|h| h.id)
                    .ok_or_else(|| CoreError::Internal(format!("no device at {address}")))?;
                current.set_host_mark(&[id], Mark::from_id(mark))
            })
        }
        "highlight" => serde_json::from_str(rest)
            .map_err(|e| CoreError::Invalid(e.to_string()))
            .and_then(|draft| current.save_highlight(&draft))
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
