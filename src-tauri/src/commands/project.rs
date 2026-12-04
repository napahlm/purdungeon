//! Project commands: open one, start one, give the open session a place,
//! change its settings, list the recent ones, and manage the files in it.
//! Saving is not a command: every change is written to the project a moment
//! after it is made (see `projects.rs`).

use std::path::PathBuf;
use std::sync::Arc;

use purdungeon_core::types::Settings;
use purdungeon_core::{project, CoreError, Session};
use tauri::{AppHandle, State};

use crate::projects::{save_session, Home, ProjectInfo, RecentProject};
use crate::{sync_title, AppState};

fn internal(e: impl std::fmt::Display) -> CoreError {
    CoreError::Internal(e.to_string())
}

/// Work that reads or writes whole files runs off the async runtime.
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, CoreError> + Send + 'static,
) -> Result<T, CoreError> {
    tauri::async_runtime::spawn_blocking(work)
        .await
        .map_err(|e| internal(format!("task join: {e}")))?
}

fn refuse_during_capture(state: &AppState, what: &str) -> Result<(), CoreError> {
    if state.capture_running() {
        return Err(CoreError::Invalid(format!(
            "Stop the live capture before {what}."
        )));
    }
    Ok(())
}

/// A project file is named `.purdungeon`, whatever was typed.
fn with_extension(path: &str) -> PathBuf {
    let path = PathBuf::from(path);
    if path.extension().is_some_and(|e| e == project::EXTENSION) {
        return path;
    }
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".");
    name.push(project::EXTENSION);
    path.with_file_name(name)
}

/// The open project, or `None` on the start screen.
#[tauri::command]
pub async fn get_project(state: State<'_, AppState>) -> Result<Option<ProjectInfo>, CoreError> {
    state.project()
}

/// The open project after a change to it, with the window named after it.
fn opened(state: &AppState, app: &AppHandle) -> Result<ProjectInfo, CoreError> {
    let info = state
        .project()?
        .ok_or_else(|| internal("no project is open"))?;
    sync_title(app, Some(&info));
    Ok(info)
}

/// Start an empty project at `path`. The file is written at once, so the
/// place is taken and a mistyped folder is found out now, not later.
#[tauri::command]
pub async fn new_project(
    path: String,
    state: State<'_, AppState>,
    app: AppHandle,
) -> Result<ProjectInfo, CoreError> {
    let _lifecycle = state.lifecycle.lock().await;
    refuse_during_capture(&state, "starting another project")?;
    state.leave(false, false)?;
    let home = Home {
        path: with_extension(&path),
        unsaved: false,
    };
    let session = blocking({
        let home = home.clone();
        move || {
            let session = Session::empty()?;
            session.save_to(&home.path)?;
            Ok(session)
        }
    })
    .await?;
    state
        .places
        .remember(&home, &session.settings()?.name, session.summary()?);
    state.install(session, home)?;
    opened(&state, &app)
}

/// Open the project file at `path` in place of whatever is open. What is
/// open is saved first.
#[tauri::command]
pub async fn open_project(
    path: String,
    state: State<'_, AppState>,
    app: AppHandle,
) -> Result<ProjectInfo, CoreError> {
    let _lifecycle = state.lifecycle.lock().await;
    refuse_during_capture(&state, "opening another project")?;
    let path = PathBuf::from(path);
    // Checked before the open project is let go: a file that cannot be
    // opened must not cost the user the view they have.
    project::check(&path)?;
    state.leave(false, false)?;
    let session = blocking({
        let path = path.clone();
        move || Session::open_project(&path)
    })
    .await?;
    let home = state.places.home_of(&path);
    state
        .places
        .remember(&home, &session.settings()?.name, session.summary()?);
    state.install(session, home)?;
    opened(&state, &app)
}

/// Keep the open session at `path` from now on. A session that was never
/// saved moves there; a project that already had a place is copied, and the
/// copy is the one that stays open.
#[tauri::command]
pub async fn save_project_as(
    path: String,
    state: State<'_, AppState>,
    app: AppHandle,
) -> Result<ProjectInfo, CoreError> {
    let _lifecycle = state.lifecycle.lock().await;
    let target = Home {
        path: with_extension(&path),
        unsaved: false,
    };
    let home_slot = Arc::clone(&state.home);
    let session_slot = Arc::clone(&state.session);
    let places = Arc::clone(&state.places);
    blocking(move || {
        let mut home = home_slot.lock().map_err(internal)?;
        save_session(&session_slot, &target, &places)?;
        let previous = home.replace(target.clone());
        // The session's place among the unsaved ones is no longer needed.
        if let Some(previous) = previous.filter(|p| p.unsaved && p.path != target.path) {
            places.forget(&previous.path);
        }
        Ok(())
    })
    .await?;
    opened(&state, &app)
}

/// Store the project's settings. Declaring a new range regroups devices,
/// which a running capture's writer would not know about, so that waits for
/// the capture to stop; everything else, a network's name and colour
/// included, applies at once.
#[tauri::command]
pub async fn update_settings(
    settings: Settings,
    state: State<'_, AppState>,
    app: AppHandle,
) -> Result<ProjectInfo, CoreError> {
    let _lifecycle = state.lifecycle.lock().await;
    let session = Arc::clone(&state.session);
    let capturing = state.capture_running();
    blocking(move || {
        let guard = session.lock().map_err(internal)?;
        let session = guard
            .as_ref()
            .ok_or_else(|| internal("no project is open"))?;
        if capturing && session.would_regroup(&settings)? {
            return Err(CoreError::Invalid(
                "Stop the live capture before changing which ranges are networks. \
                 A name or a colour can be given while it runs."
                    .into(),
            ));
        }
        session.set_settings(settings)
    })
    .await?;
    state.changed();
    opened(&state, &app)
}

/// The start screen's list: projects opened lately, then sessions that
/// were never saved.
#[tauri::command]
pub async fn recent_projects(state: State<'_, AppState>) -> Result<Vec<RecentProject>, CoreError> {
    let open = state
        .home
        .lock()
        .map_err(internal)?
        .as_ref()
        .map(|home| home.path.clone());
    let places = Arc::clone(&state.places);
    blocking(move || Ok(places.list(open.as_deref()))).await
}

/// Take a project off the start screen's list. An unsaved session is
/// deleted with it; a project the user saved somewhere is left alone.
#[tauri::command]
pub async fn forget_project(path: String, state: State<'_, AppState>) -> Result<(), CoreError> {
    let path = PathBuf::from(path);
    let open = state.home.lock().map_err(internal)?;
    if open.as_ref().is_some_and(|home| home.path == path) {
        return Err(CoreError::Invalid(
            "This project is open. Close it first.".into(),
        ));
    }
    state.places.forget(&path);
    Ok(())
}

/// Take a file or a finished live run out of the project with everything
/// only it contributed.
#[tauri::command]
pub async fn remove_source(id: i64, state: State<'_, AppState>) -> Result<(), CoreError> {
    let _lifecycle = state.lifecycle.lock().await;
    refuse_during_capture(&state, "removing files")?;
    let session = Arc::clone(&state.session);
    blocking(move || {
        let guard = session.lock().map_err(internal)?;
        let session = guard
            .as_ref()
            .ok_or_else(|| internal("no project is open"))?;
        session.remove_source(id, &|_| {})
    })
    .await?;
    state.changed();
    Ok(())
}

/// Put the project's files in the order given.
#[tauri::command]
pub async fn reorder_sources(ids: Vec<i64>, state: State<'_, AppState>) -> Result<(), CoreError> {
    state.with_session(|s| s.reorder_sources(&ids))?;
    state.changed();
    Ok(())
}
