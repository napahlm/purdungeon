//! Read commands over the loaded session. All of these are `async` so Tauri
//! runs them off the main thread - a long-running query (or one waiting on
//! the session mutex during an import) must never freeze the window.

use purdungeon_core::types::{
    Connection, Display, Finding, FindingDetail, Highlight, HighlightDraft, HistogramBucket, Host,
    HostDetail, Mark, ModbusConversation, ModbusHostActivity, NetworkInfo, Question, RouteLink,
    SourceInfo, ViewMode,
};
use purdungeon_core::{CoreError, Session};
use tauri::State;

use crate::AppState;

#[tauri::command]
pub async fn get_hosts(state: State<'_, AppState>) -> Result<Vec<Host>, CoreError> {
    state.with_session(Session::hosts)
}

#[tauri::command]
pub async fn get_connections(state: State<'_, AppState>) -> Result<Vec<Connection>, CoreError> {
    state.with_session(Session::connections)
}

#[tauri::command]
pub async fn get_time_range(state: State<'_, AppState>) -> Result<(f64, f64), CoreError> {
    state.with_session(Session::time_range)
}

#[tauri::command]
pub async fn get_traffic_histogram(
    buckets: usize,
    state: State<'_, AppState>,
) -> Result<Vec<HistogramBucket>, CoreError> {
    state.with_session(|s| s.traffic_histogram(buckets))
}

/// Where the user put a device, in the view (`network` or `purdue`) they
/// put it there in.
#[tauri::command]
pub async fn save_node_position(
    host_id: i64,
    layout: ViewMode,
    x: f64,
    y: f64,
    state: State<'_, AppState>,
) -> Result<(), CoreError> {
    state.with_session(|s| s.save_node_position(host_id, layout, x, y))?;
    state.changed();
    Ok(())
}

#[tauri::command]
pub async fn get_node_positions(
    layout: ViewMode,
    state: State<'_, AppState>,
) -> Result<Vec<(i64, f64, f64)>, CoreError> {
    state.with_session(|s| s.node_positions(layout))
}

/// Where several devices sit in one view, stored in one go: what the
/// network view writes once its layout has come to rest.
#[tauri::command]
pub async fn save_node_positions(
    layout: ViewMode,
    positions: Vec<(i64, f64, f64)>,
    state: State<'_, AppState>,
) -> Result<(), CoreError> {
    state.with_session(|s| s.save_node_positions(layout, &positions))?;
    state.changed();
    Ok(())
}

/// Where the user put each bubble of the network view, by its key.
#[tauri::command]
pub async fn get_bubble_positions(
    state: State<'_, AppState>,
) -> Result<Vec<(String, f64, f64)>, CoreError> {
    state.with_session(Session::bubble_positions)
}

#[tauri::command]
pub async fn save_bubble_positions(
    positions: Vec<(String, f64, f64)>,
    state: State<'_, AppState>,
) -> Result<(), CoreError> {
    state.with_session(|s| s.save_bubble_positions(&positions))?;
    state.changed();
    Ok(())
}

/// Grey out or hide devices on the canvas, or with no mark show them as
/// usual again. Nothing about the project's data changes.
#[tauri::command]
pub async fn set_host_mark(
    host_ids: Vec<i64>,
    mark: Option<Mark>,
    state: State<'_, AppState>,
) -> Result<(), CoreError> {
    state.with_session(|s| s.set_host_mark(&host_ids, mark))?;
    state.changed();
    Ok(())
}

/// Show, grey out or hide a file on the canvas, with what only it knows.
#[tauri::command]
pub async fn set_source_display(
    id: i64,
    display: Display,
    state: State<'_, AppState>,
) -> Result<(), CoreError> {
    state.with_session(|s| s.set_source_display(id, display))?;
    state.changed();
    Ok(())
}

/// Give a file a name of the user's own; no name goes back to its own.
#[tauri::command]
pub async fn rename_source(
    id: i64,
    name: Option<String>,
    state: State<'_, AppState>,
) -> Result<(), CoreError> {
    state.with_session(|s| s.rename_source(id, name.as_deref()))?;
    state.changed();
    Ok(())
}

/// The saved highlights, in the user's order.
#[tauri::command]
pub async fn get_highlights(state: State<'_, AppState>) -> Result<Vec<Highlight>, CoreError> {
    state.with_session(Session::highlights)
}

/// Store a highlight: a new one (no id), or one replaced whole (its id).
#[tauri::command]
pub async fn save_highlight(
    highlight: HighlightDraft,
    state: State<'_, AppState>,
) -> Result<Highlight, CoreError> {
    let saved = state.with_session(|s| s.save_highlight(&highlight))?;
    state.changed();
    Ok(saved)
}

#[tauri::command]
pub async fn delete_highlight(id: i64, state: State<'_, AppState>) -> Result<(), CoreError> {
    state.with_session(|s| s.delete_highlight(id))?;
    state.changed();
    Ok(())
}

#[tauri::command]
pub async fn reorder_highlights(
    ids: Vec<i64>,
    state: State<'_, AppState>,
) -> Result<(), CoreError> {
    state.with_session(|s| s.reorder_highlights(&ids))?;
    state.changed();
    Ok(())
}

/// The networks devices sit in, in address order.
#[tauri::command]
pub async fn get_networks(state: State<'_, AppState>) -> Result<Vec<NetworkInfo>, CoreError> {
    state.with_session(Session::networks)
}

#[tauri::command]
pub async fn get_host_detail(
    host_id: i64,
    state: State<'_, AppState>,
) -> Result<HostDetail, CoreError> {
    state.with_session(|s| s.host_detail(host_id))
}

/// Everything one finding of a vulnerability scan says: the texts a list of
/// findings leaves out, fetched when the finding is opened.
#[tauri::command]
pub async fn get_finding_detail(
    id: i64,
    state: State<'_, AppState>,
) -> Result<FindingDetail, CoreError> {
    state.with_session(|s| s.finding_detail(id))
}

#[tauri::command]
pub async fn get_findings(state: State<'_, AppState>) -> Result<Vec<Finding>, CoreError> {
    state.with_session(Session::findings)
}

#[tauri::command]
pub async fn get_modbus_host_activity(
    host_id: i64,
    state: State<'_, AppState>,
) -> Result<ModbusHostActivity, CoreError> {
    state.with_session(|s| s.modbus_host_activity(host_id))
}

#[tauri::command]
pub async fn get_modbus_conversation(
    connection_id: i64,
    state: State<'_, AppState>,
) -> Result<ModbusConversation, CoreError> {
    state.with_session(|s| s.modbus_conversation(connection_id))
}

#[tauri::command]
pub async fn set_role_override(
    host_id: i64,
    role: Option<String>,
    state: State<'_, AppState>,
) -> Result<(), CoreError> {
    state.with_session(|s| s.set_role_override(host_id, role.as_deref()))?;
    state.changed();
    Ok(())
}

#[tauri::command]
pub async fn set_level_override(
    host_id: i64,
    level: Option<i64>,
    state: State<'_, AppState>,
) -> Result<(), CoreError> {
    state.with_session(|s| s.set_level_override(host_id, level))?;
    state.changed();
    Ok(())
}

/// Every file and live run stitched into the session, in order.
#[tauri::command]
pub async fn get_sources(state: State<'_, AppState>) -> Result<Vec<SourceInfo>, CoreError> {
    state.with_session(Session::sources)
}

/// Links between neighbours on routes a scan traced: topology, not traffic.
#[tauri::command]
pub async fn get_route_links(state: State<'_, AppState>) -> Result<Vec<RouteLink>, CoreError> {
    state.with_session(Session::route_links)
}

/// The choices the files leave open. Each has a default already in force.
#[tauri::command]
pub async fn get_questions(state: State<'_, AppState>) -> Result<Vec<Question>, CoreError> {
    state.with_session(Session::questions)
}

/// Apply the user's answer to a question and re-derive the session. An
/// answer can merge or split devices, which a running capture's writer
/// would not know about, so it waits for the capture to stop like a file
/// does.
#[tauri::command]
pub async fn answer_question(
    key: String,
    choice: String,
    state: State<'_, AppState>,
) -> Result<(), CoreError> {
    let _lifecycle = state.lifecycle.lock().await;
    if state.capture_running() {
        return Err(CoreError::Internal(
            "stop the live capture before answering".into(),
        ));
    }
    let session = std::sync::Arc::clone(&state.session);
    tauri::async_runtime::spawn_blocking(move || {
        let guard = session
            .lock()
            .map_err(|e| CoreError::Internal(e.to_string()))?;
        let session = guard
            .as_ref()
            .ok_or_else(|| CoreError::Internal("no capture loaded".into()))?;
        session.answer_question(&key, &choice)
    })
    .await
    .map_err(|e| CoreError::Internal(format!("task join: {e}")))??;
    state.changed();
    Ok(())
}
