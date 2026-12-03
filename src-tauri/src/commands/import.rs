use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use purdungeon_core::formats::{self, Format, SourceKind};
use purdungeon_core::types::{ImportStage, Imported};
use purdungeon_core::{CoreError, Session};
use serde::Serialize;
use tauri::{AppHandle, Emitter, State};

use crate::AppState;

#[derive(Clone, Serialize)]
struct ImportProgress {
    bytes_done: u64,
    bytes_total: u64,
}

/// Run a parse job on the blocking pool while a reporter task emits
/// `import-progress` every 150 ms. The reporter is stopped by an explicit
/// signal - success or failure - so a failed import never leaves it spinning.
async fn run_import<R: Send + 'static>(
    app: &AppHandle,
    path: &Path,
    work: impl FnOnce(&AtomicU64, &(dyn Fn(ImportStage) + Send + Sync)) -> Result<R, CoreError>
        + Send
        + 'static,
) -> Result<R, CoreError> {
    let file_size = std::fs::metadata(path)?.len();
    let progress = Arc::new(AtomicU64::new(0));

    let (done_tx, mut done_rx) = tokio::sync::oneshot::channel::<()>();
    let progress_for_reporter = Arc::clone(&progress);
    let app_for_reporter = app.clone();
    let reporter = tauri::async_runtime::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut done_rx => break,
                () = tokio::time::sleep(std::time::Duration::from_millis(150)) => {
                    let done = progress_for_reporter.load(Ordering::Relaxed);
                    let _ = app_for_reporter.emit("import-progress", ImportProgress {
                        bytes_done: done,
                        bytes_total: file_size,
                    });
                }
            }
        }
    });

    let progress_for_parser = Arc::clone(&progress);
    let app_for_stages = app.clone();
    let result = tauri::async_runtime::spawn_blocking(move || {
        let on_stage = move |stage: ImportStage| {
            let _ = app_for_stages.emit("import-stage", stage);
        };
        work(&progress_for_parser, &on_stage)
    })
    .await
    .map_err(|e| CoreError::Internal(format!("task join: {e}")))?;

    let _ = done_tx.send(());
    let _ = reporter.await;
    if result.is_ok() {
        let _ = app.emit(
            "import-progress",
            ImportProgress {
                bytes_done: file_size,
                bytes_total: file_size,
            },
        );
    }
    result
}

/// A file cannot join a session while an interface is feeding it: the parse
/// would hold the session for its whole duration and stall every batch, and
/// the capture's writer would not know the hosts and flows it added. Called
/// with the lifecycle lock held, so no capture can start until the import is
/// done.
fn refuse_during_capture(state: &AppState) -> Result<(), CoreError> {
    if state.capture_running() {
        return Err(CoreError::Internal(
            "stop the live capture before adding files".into(),
        ));
    }
    Ok(())
}

/// Open a file as a new session, whatever kind of file it is: a capture, a
/// scan result, a neighbour table or an inventory. The core works that out
/// from its content.
#[tauri::command]
pub async fn import_file(
    path: String,
    state: State<'_, AppState>,
    app: AppHandle,
) -> Result<Imported, CoreError> {
    let _lifecycle = state.lifecycle.lock().await;
    refuse_during_capture(&state)?;
    // Drop the previous session (its temp DB goes with it) and the spool of
    // a capture that fed it.
    state.drop_capture();
    {
        let mut lock = state
            .session
            .lock()
            .map_err(|e| CoreError::Internal(e.to_string()))?;
        *lock = None;
    }

    let file_path = PathBuf::from(&path);
    let parse_path = file_path.clone();
    let (session, imported) = run_import(&app, &file_path, move |progress, on_stage| {
        Session::open(&parse_path, progress, on_stage)
    })
    .await?;

    let mut lock = state
        .session
        .lock()
        .map_err(|e| CoreError::Internal(e.to_string()))?;
    *lock = Some(session);

    Ok(imported)
}

/// Stitch another file into the loaded session. Unlike `import_file`, this
/// keeps the current session and adds to it, then re-derives roles, findings
/// and questions over the combined dataset.
#[tauri::command]
pub async fn add_file(
    path: String,
    state: State<'_, AppState>,
    app: AppHandle,
) -> Result<Imported, CoreError> {
    let _lifecycle = state.lifecycle.lock().await;
    refuse_during_capture(&state)?;
    let file_path = PathBuf::from(&path);
    let parse_path = file_path.clone();
    // Hand a clone of the shared session to the blocking parse task.
    let session_arc = Arc::clone(&state.session);
    run_import(&app, &file_path, move |progress, on_stage| {
        let guard = session_arc
            .lock()
            .map_err(|e| CoreError::Internal(e.to_string()))?;
        let session = guard
            .as_ref()
            .ok_or_else(|| CoreError::Internal("no capture loaded".into()))?;
        session.add(&parse_path, progress, on_stage)
    })
    .await
}

/// One file the user handed over, and what it is.
#[derive(Debug, Serialize)]
pub struct InputFile {
    pub path: String,
    /// `Format::id()`, or `None` when the file is not one purdungeon reads.
    pub format: Option<&'static str>,
    pub format_label: Option<&'static str>,
    /// `capture`, `scan`, `table` or `inventory`.
    pub kind: Option<&'static str>,
    /// Why it cannot be read, as a sentence for the user.
    pub problem: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Inputs {
    pub files: Vec<InputFile>,
    /// Files inside dropped folders that are not network data and were left
    /// out without a row of their own.
    pub ignored: usize,
}

/// How deep a dropped folder is searched, and how many files it may
/// contribute: enough for an engagement's working directory, not a disk.
const MAX_FOLDER_DEPTH: usize = 4;
const MAX_FOLDER_FILES: usize = 2000;

fn hidden(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.starts_with('.'))
}

/// Every regular file under `dir`, sorted by path so a folder always loads
/// in the same order. Hidden files and folders are skipped.
fn walk(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.filter_map(Result::ok).map(|e| e.path()).collect();
    paths.sort();
    for path in paths {
        if out.len() >= MAX_FOLDER_FILES || hidden(&path) {
            continue;
        }
        if path.is_dir() {
            if depth < MAX_FOLDER_DEPTH {
                walk(&path, depth + 1, out);
            }
        } else if path.is_file() {
            out.push(path);
        }
    }
}

fn describe(path: &Path, format: Result<Format, CoreError>) -> InputFile {
    let path = path.to_string_lossy().into_owned();
    match format {
        Ok(format) => InputFile {
            path,
            format: Some(format.id()),
            format_label: Some(format.label()),
            kind: Some(format.kind().id()),
            problem: None,
        },
        Err(error) => InputFile {
            path,
            format: None,
            format_label: None,
            kind: None,
            problem: Some(match error {
                CoreError::Unrecognized(reason) => reason,
                other => other.to_string(),
            }),
        },
    }
}

/// Load order within one drop: captures first, since they are what the rest
/// is matched against, then the richest description of each scan, so a
/// run's XML is read before its text outputs are recognised as the same
/// run. The sort is stable: otherwise files keep the order they came in.
fn load_rank(file: &InputFile) -> (u8, u8) {
    match file.format.and_then(Format::from_id) {
        Some(format) if format.kind() == SourceKind::Capture => (0, 0),
        Some(format) => (1, u8::MAX - format.info().richness),
        None => (2, 0),
    }
}

/// Work out what the user handed over: files are identified by content, and
/// folders are searched for the files in them that are network data. A file
/// named outright always gets an answer, even if the answer is that it is
/// not understood; a folder's other contents are only counted.
#[tauri::command]
pub async fn inspect_paths(paths: Vec<String>) -> Result<Inputs, CoreError> {
    tauri::async_runtime::spawn_blocking(move || {
        let mut files = Vec::new();
        let mut ignored = 0;
        for path in paths.iter().map(PathBuf::from) {
            if path.is_dir() {
                let mut inside = Vec::new();
                walk(&path, 0, &mut inside);
                for file in inside {
                    match formats::detect(&file) {
                        Ok(format) => files.push(describe(&file, Ok(format))),
                        Err(_) => ignored += 1,
                    }
                }
            } else {
                files.push(describe(&path, formats::detect(&path)));
            }
        }
        files.sort_by_key(load_rank);
        Inputs { files, ignored }
    })
    .await
    .map_err(|e| CoreError::Internal(format!("task join: {e}")))
}

/// File extensions the picker offers. Detection reads content, so this only
/// decides what the dialog shows by default.
#[tauri::command]
pub async fn known_extensions() -> Result<Vec<&'static str>, CoreError> {
    Ok(formats::known_extensions())
}
