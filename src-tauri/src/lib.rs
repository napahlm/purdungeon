mod commands;
mod preferences;
mod projects;

use std::sync::{Arc, Mutex};

use purdungeon_core::live::CaptureHandle;
use purdungeon_core::{CoreError, Session};
use tauri::Manager;

use projects::{Home, Places, ProjectInfo, Saver};

pub struct AppState {
    // Arc so an async command can hand a clone to a blocking task while the
    // session lives on in shared state.
    pub session: projects::SessionSlot,
    // Where the session is saved: the project file the user chose, or one
    // of purdungeon's own until they choose. Locked before `session`
    // wherever both are held.
    pub home: projects::HomeSlot,
    // The app's own folders: unsaved sessions and the recent list.
    pub places: Arc<Places>,
    // Writes the session to its home a moment after every change.
    pub saver: Saver,
    // Files the OS asked us to open before the window was ready to hear it.
    pub opens: Mutex<commands::open::PendingOpens>,
    // The live capture feeding the session, kept after it stops so its
    // packets stay listed and its spool can be saved.
    pub capture: projects::CaptureSlot,
    // Held for the whole of every operation that replaces or feeds the
    // session (import, add, start, stop, close), so none of them can start
    // between another's checks and its work. A tokio mutex, because an
    // import holds it across the await on its parse.
    pub lifecycle: tokio::sync::Mutex<()>,
}

impl AppState {
    pub fn with_session<T>(
        &self,
        f: impl FnOnce(&Session) -> Result<T, CoreError>,
    ) -> Result<T, CoreError> {
        let lock = self
            .session
            .lock()
            .map_err(|e| CoreError::Internal(e.to_string()))?;
        let session = lock
            .as_ref()
            .ok_or_else(|| CoreError::Internal("no capture loaded".into()))?;
        f(session)
    }

    pub fn capture_running(&self) -> bool {
        self.capture
            .lock()
            .is_ok_and(|lock| lock.as_ref().is_some_and(CaptureHandle::is_running))
    }

    /// Stop any capture and remove its spool. Dropping the handle does both.
    pub fn drop_capture(&self) {
        if let Ok(mut lock) = self.capture.lock() {
            *lock = None;
        }
    }

    /// The session changed: have it saved once things are quiet.
    pub fn changed(&self) {
        self.saver.changed();
    }

    /// The open project as the window shows it, if there is one.
    pub fn project(&self) -> Result<Option<ProjectInfo>, CoreError> {
        let home = self.home.lock().map_err(internal)?;
        let Some(home) = home.as_ref() else {
            return Ok(None);
        };
        let settings = self.with_session(Session::settings)?;
        Ok(Some(ProjectInfo::of(home, settings)))
    }

    /// Give a session that was just made a home among the unsaved ones, so
    /// it is kept from its first moment. One that has a home keeps it.
    pub fn adopt(&self) -> Result<(), CoreError> {
        let mut home = self.home.lock().map_err(internal)?;
        if home.is_none() {
            self.places.prune_unsaved(None);
            *home = Some(self.places.unsaved_home());
        }
        drop(home);
        self.changed();
        Ok(())
    }

    /// Put `session` in place as the open project, kept at `home`.
    pub fn install(&self, session: Session, home: Home) -> Result<(), CoreError> {
        let mut home_slot = self.home.lock().map_err(internal)?;
        let mut session_slot = self.session.lock().map_err(internal)?;
        *session_slot = Some(session);
        *home_slot = Some(home);
        Ok(())
    }

    /// Let go of the open project: stop any capture (which commits what it
    /// read), save what changed, then drop the session. A project whose
    /// last changes cannot be saved stays open, unless `discard` says to
    /// let them go.
    pub fn leave(&self, discard: bool, quiet: bool) -> Result<(), CoreError> {
        if self.capture_running() {
            self.changed();
        }
        self.drop_capture();
        let saved = self.saver.flush(quiet);
        if saved.is_err() && !discard {
            return saved;
        }
        let mut home = self.home.lock().map_err(internal)?;
        let mut session = self.session.lock().map_err(internal)?;
        *session = None;
        *home = None;
        Ok(())
    }
}

fn internal(e: impl std::fmt::Display) -> CoreError {
    CoreError::Internal(e.to_string())
}

/// Name the window after the open project.
pub fn sync_title(app: &tauri::AppHandle, project: Option<&ProjectInfo>) {
    let title = project.map_or_else(
        || "purdungeon".to_string(),
        |p| format!("{} - purdungeon", p.name),
    );
    for window in app.webview_windows().values() {
        let _ = window.set_title(&title);
    }
}

pub fn run() {
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            let session: projects::SessionSlot = Arc::new(Mutex::new(None));
            let home: projects::HomeSlot = Arc::new(Mutex::new(None));
            let capture: projects::CaptureSlot = Arc::new(Mutex::new(None));
            let places = Arc::new(Places::new(app.handle())?);
            places.prune_unsaved(None);
            let saver = Saver::start(
                projects::to_window(app.handle().clone()),
                Arc::clone(&session),
                Arc::clone(&home),
                Arc::clone(&capture),
                Arc::clone(&places),
            );
            app.manage(AppState {
                session,
                home,
                places,
                saver,
                opens: Mutex::new(commands::open::PendingOpens::default()),
                capture,
                lifecycle: tokio::sync::Mutex::new(()),
            });
            // What belongs to the person rather than to a project, in a
            // state of its own: it is there whether or not one is open.
            app.manage(preferences::PreferencesFile::new(app.handle())?);
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::import::import_file,
            commands::import::add_file,
            commands::import::inspect_paths,
            commands::import::known_extensions,
            commands::open::initial_captures,
            commands::open::sample_captures,
            commands::query::get_hosts,
            commands::query::get_connections,
            commands::query::get_time_range,
            commands::query::get_traffic_histogram,
            commands::query::save_node_position,
            commands::query::get_node_positions,
            commands::query::get_host_detail,
            commands::query::get_finding_detail,
            commands::query::set_role_override,
            commands::query::set_level_override,
            commands::query::get_modbus_host_activity,
            commands::query::get_modbus_conversation,
            commands::query::get_findings,
            commands::query::get_sources,
            commands::query::get_route_links,
            commands::query::get_questions,
            commands::query::answer_question,
            commands::query::get_networks,
            commands::query::save_node_positions,
            commands::query::get_bubble_positions,
            commands::query::save_bubble_positions,
            commands::query::set_host_mark,
            commands::query::set_source_display,
            commands::query::rename_source,
            commands::query::get_highlights,
            commands::query::save_highlight,
            commands::query::delete_highlight,
            commands::query::reorder_highlights,
            commands::project::get_project,
            commands::project::new_project,
            commands::project::open_project,
            commands::project::save_project_as,
            commands::project::update_settings,
            commands::project::recent_projects,
            commands::project::forget_project,
            commands::project::remove_source,
            commands::project::reorder_sources,
            commands::capture::list_interfaces,
            commands::capture::start_capture,
            commands::capture::stop_capture,
            commands::capture::capture_status,
            commands::capture::get_packets,
            commands::capture::get_packet_detail,
            commands::capture::save_capture,
            commands::capture::close_session,
            commands::preferences::get_preferences,
            commands::preferences::set_preferences,
        ])
        .build(tauri::generate_context!())
        .expect("failed to build purdungeon");

    app.run(|app, event| {
        match event {
            // macOS hands double-clicked and "Open with" files over as an
            // event rather than on the command line.
            #[cfg(any(target_os = "macos", target_os = "ios"))]
            tauri::RunEvent::Opened { urls } => commands::open::opened(app, &urls),
            // A capture must not outlive the window: stop it (which commits
            // what it read) and remove its spool before the process goes,
            // then write the last changes to the project. Nothing can be
            // shown any more, so a save that fails here is lost; every
            // earlier change was saved as it was made.
            tauri::RunEvent::ExitRequested { .. } => {
                let _ = app.state::<AppState>().leave(true, true);
            }
            _ => {}
        }
    });
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    fn window(config: &str) -> Value {
        let config: Value = serde_json::from_str(config).unwrap();
        let windows = config["app"]["windows"].as_array().unwrap();
        assert_eq!(windows.len(), 1);
        windows[0].clone()
    }

    /// On Windows the webview hands a touchpad pinch to the page only when
    /// its own zooming is switched on, which the Windows config does. A
    /// platform config is merged over the base one with arrays replaced
    /// whole, so it has to restate the window: this keeps the two alike.
    #[test]
    fn the_window_on_windows_is_the_same_window_with_pinch_handed_to_the_page() {
        let base = window(include_str!("../tauri.conf.json"));
        let mut on_windows = window(include_str!("../tauri.windows.conf.json"));
        // Read the way Tauri reads it, which refuses a name it does not
        // know: a misspelt switch would otherwise only show on Windows.
        let parsed: tauri::utils::config::WindowConfig =
            serde_json::from_value(on_windows.clone()).unwrap();
        assert!(parsed.zoom_hotkeys_enabled);
        let entries = on_windows.as_object_mut().unwrap();
        assert_eq!(
            entries.remove("zoomHotkeysEnabled"),
            Some(Value::Bool(true))
        );
        assert_eq!(on_windows, base);
        // Nowhere else: on macOS and Linux the same switch installs page
        // zoom shortcuts of Tauri's own.
        assert!(base.get("zoomHotkeysEnabled").is_none());
        let on_macos: Value =
            serde_json::from_str(include_str!("../tauri.macos.conf.json")).unwrap();
        assert!(on_macos.get("app").is_none());
    }
}
