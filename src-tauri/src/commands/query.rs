//! Read commands over the loaded session. All of these are `async` so Tauri
//! runs them off the main thread - a long-running query (or one waiting on
//! the session mutex during an import) must never freeze the window.

use purdungeon_core::types::{
    Connection, Finding, HistogramBucket, Host, HostDetail, ModbusConversation, ModbusHostActivity,
    NetworkInfo, Question, RouteLink, SourceInfo, ViewMode,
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
