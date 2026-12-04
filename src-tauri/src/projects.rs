//! Where projects live and how they are kept saved.
//!
//! Every session has a home: the project file it is saved to. A session the
//! user never gave a place lives in purdungeon's own folder as an unsaved
//! session, so closing the window loses nothing, and the newest few are
//! offered again on the start screen. Either way the user never saves by
//! hand: a change is written to the home a moment after it is made.
//!
//! Locks are taken in one order wherever more than one is held: home, then
//! session. A save holds the home for its whole duration, so a project
//! cannot be moved or replaced while it is being written.

use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use purdungeon_core::live::CaptureHandle;
use purdungeon_core::types::{ProjectSummary, Settings};
use purdungeon_core::{project, CoreError, Session};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager};

pub type SessionSlot = Arc<Mutex<Option<Session>>>;
pub type HomeSlot = Arc<Mutex<Option<Home>>>;
pub type CaptureSlot = Arc<Mutex<Option<CaptureHandle>>>;

/// How long after the last change a save starts, so a burst of changes (a
/// folder of files landing, a device being dragged) is one save.
const QUIET: Duration = Duration::from_millis(1500);
/// The longest a change waits while more keep coming.
const AT_MOST: Duration = Duration::from_secs(20);
/// How often a running capture is saved: its traffic arrives without any
/// command saying so.
const WHILE_CAPTURING: Duration = Duration::from_secs(60);
/// How many sessions the user never saved are kept for the start screen.
const UNSAVED_KEPT: usize = 5;
/// How many projects the start screen remembers.
const RECENT_KEPT: usize = 12;

fn internal(e: impl std::fmt::Display) -> CoreError {
    CoreError::Internal(e.to_string())
}

fn epoch(time: SystemTime) -> f64 {
    time.duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

/// Where the open project is kept.
#[derive(Debug, Clone)]
pub struct Home {
    pub path: PathBuf,
    /// Still in purdungeon's own folder: the user has not given it a place.
    pub unsaved: bool,
}

/// The open project as the window shows it.
#[derive(Debug, Clone, Serialize)]
pub struct ProjectInfo {
    /// Where it is saved; `None` for a session the user has not saved.
    pub path: Option<String>,
    /// What to call it: the name the user gave, else the file's.
    pub name: String,
    pub unsaved: bool,
    pub settings: Settings,
}

/// What a project is called when the user has not named it.
fn display_name(given: &str, path: &Path, unsaved: bool) -> String {
    if !given.is_empty() {
        return given.to_string();
    }
    if unsaved {
        return "Unsaved session".to_string();
    }
    path.file_stem().map_or_else(
        || "Project".to_string(),
        |s| s.to_string_lossy().into_owned(),
    )
}

impl ProjectInfo {
    pub fn of(home: &Home, settings: Settings) -> Self {
        Self {
            path: (!home.unsaved).then(|| home.path.to_string_lossy().into_owned()),
            name: display_name(&settings.name, &home.path, home.unsaved),
            unsaved: home.unsaved,
            settings,
        }
    }
}

// ── Places: the app's own folders ───────────────────────────────────────────

/// One line of the start screen's list.
#[derive(Debug, Clone, Serialize)]
pub struct RecentProject {
    pub path: String,
    pub name: String,
    /// The first file in it, to tell unnamed sessions apart.
    pub first_file: Option<String>,
    /// When the file was last written; `None` when it is not there.
    pub modified: Option<f64>,
    pub files: i64,
    pub devices: i64,
    pub unsaved: bool,
    /// The file has been moved or deleted, or its drive is not connected.
    pub missing: bool,
}

/// What `recent.json` remembers of a project the user saved somewhere.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Recent {
    path: String,
    name: String,
    opened: f64,
    files: i64,
    devices: i64,
}

/// The folders purdungeon keeps for itself: unsaved sessions, and the list
/// of projects opened lately.
pub struct Places {
    unsaved_dir: PathBuf,
    recent_file: PathBuf,
    /// One writer of `recent.json` at a time.
    recent_lock: Mutex<()>,
}

impl Places {
    pub fn new(app: &AppHandle) -> Result<Self, CoreError> {
        let unsaved_dir = app
            .path()
            .app_local_data_dir()
            .map_err(internal)?
            .join("unsaved");
        let config_dir = app.path().app_config_dir().map_err(internal)?;
        Self::at(unsaved_dir, &config_dir)
    }

    /// The same, in folders of the caller's choosing.
    pub fn at(unsaved_dir: PathBuf, config_dir: &Path) -> Result<Self, CoreError> {
        std::fs::create_dir_all(&unsaved_dir)?;
        std::fs::create_dir_all(config_dir)?;
        Ok(Self {
            unsaved_dir,
            recent_file: config_dir.join("recent.json"),
            recent_lock: Mutex::new(()),
        })
    }

    /// A home for a session the user has not given a place yet.
    pub fn unsaved_home(&self) -> Home {
        let id = uuid::Uuid::new_v4().simple().to_string();
        Home {
            path: self
                .unsaved_dir
                .join(format!("session-{}.{}", &id[..12], project::EXTENSION)),
            unsaved: true,
        }
    }

    /// Whether `path` is one of purdungeon's own unsaved sessions, which
    /// are the only project files it ever deletes.
    pub fn is_unsaved(&self, path: &Path) -> bool {
        path.parent() == Some(self.unsaved_dir.as_path())
    }

    /// The home of the project file at `path`.
    pub fn home_of(&self, path: &Path) -> Home {
        Home {
            path: path.to_path_buf(),
            unsaved: self.is_unsaved(path),
        }
    }

    /// The unsaved sessions on disk, newest first.
    fn unsaved_files(&self) -> Vec<(PathBuf, SystemTime)> {
        let Ok(entries) = std::fs::read_dir(&self.unsaved_dir) else {
            return Vec::new();
        };
        let mut files: Vec<(PathBuf, SystemTime)> = entries
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| path.extension().is_some_and(|e| e == project::EXTENSION))
            .filter_map(|path| {
                let modified = std::fs::metadata(&path).ok()?.modified().ok()?;
                Some((path, modified))
            })
            .collect();
        files.sort_by_key(|file| std::cmp::Reverse(file.1));
        files
    }

    /// Keep the newest unsaved sessions and let the older ones go. `open`
    /// is the one in use, which always stays.
    pub fn prune_unsaved(&self, open: Option<&Path>) {
        for (path, _) in self.unsaved_files().into_iter().skip(UNSAVED_KEPT) {
            if Some(path.as_path()) != open {
                let _ = std::fs::remove_file(path);
            }
        }
    }

    fn read_recent(&self) -> Vec<Recent> {
        std::fs::read(&self.recent_file)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default()
    }

    /// Written beside itself and renamed into place, like a project.
    fn write_recent(&self, recent: &[Recent]) {
        let staged = self.recent_file.with_extension("json.saving");
        let written = serde_json::to_vec_pretty(recent)
            .map_err(internal)
            .and_then(|bytes| Ok(std::fs::write(&staged, bytes)?))
            .and_then(|()| Ok(std::fs::rename(&staged, &self.recent_file)?));
        if written.is_err() {
            let _ = std::fs::remove_file(&staged);
        }
    }

    /// Put a project the user saved somewhere at the top of the list.
    pub fn remember(&self, home: &Home, name: &str, summary: ProjectSummary) {
        if home.unsaved {
            return;
        }
        let Ok(_guard) = self.recent_lock.lock() else {
            return;
        };
        let path = home.path.to_string_lossy().into_owned();
        let mut recent = self.read_recent();
        recent.retain(|r| r.path != path);
        recent.insert(
            0,
            Recent {
                path,
                name: display_name(name, &home.path, false),
                opened: epoch(SystemTime::now()),
                files: summary.files,
                devices: summary.devices,
            },
        );
        recent.truncate(RECENT_KEPT);
        self.write_recent(&recent);
    }

    /// Take a project off the list. An unsaved session is deleted, since
    /// the list is the only way to it; a project the user saved somewhere
    /// is theirs and is never touched.
    pub fn forget(&self, path: &Path) {
        if self.is_unsaved(path) {
            let _ = std::fs::remove_file(path);
            return;
        }
        let Ok(_guard) = self.recent_lock.lock() else {
            return;
        };
        let text = path.to_string_lossy();
        let mut recent = self.read_recent();
        recent.retain(|r| r.path != text);
        self.write_recent(&recent);
    }

    /// The start screen's list: the projects opened lately, then the
    /// sessions that were never saved. `open` is left out: it is on screen.
    pub fn list(&self, open: Option<&Path>) -> Vec<RecentProject> {
        let mut projects: Vec<RecentProject> = self
            .read_recent()
            .into_iter()
            .filter(|r| Some(Path::new(&r.path)) != open)
            .map(|r| {
                let modified = std::fs::metadata(&r.path)
                    .and_then(|m| m.modified())
                    .ok()
                    .map(epoch);
                RecentProject {
                    missing: modified.is_none(),
                    path: r.path,
                    name: r.name,
                    first_file: None,
                    modified,
                    files: r.files,
                    devices: r.devices,
                    unsaved: false,
                }
            })
            .collect();
        for (path, modified) in self.unsaved_files() {
            if Some(path.as_path()) == open {
                continue;
            }
            // One that cannot be read is not offered; it is pruned in time.
            let Ok(peek) = project::peek(&path) else {
                continue;
            };
            projects.push(RecentProject {
                name: display_name(&peek.name, &path, true),
                path: path.to_string_lossy().into_owned(),
                first_file: peek.first_file,
                modified: Some(epoch(modified)),
                files: peek.summary.files,
                devices: peek.summary.devices,
                unsaved: true,
                missing: false,
            });
        }
        projects
    }
}

// ── Saver: changes reach the project file without the user saving ───────────

/// What the window is told after every save.
#[derive(Debug, Clone, Serialize)]
pub struct Saved {
    pub ok: bool,
    /// Why not, in the backend's words.
    pub message: Option<String>,
}

/// How a save is announced: an event to the window, in the app.
pub type Announce = Box<dyn Fn(Saved) + Send>;

/// Announce saves to the window as `project-saved` events.
pub fn to_window(app: AppHandle) -> Announce {
    Box::new(move |saved| {
        let _ = app.emit("project-saved", saved);
    })
}

enum Signal {
    Changed,
    /// Save now if anything changed, and say how it went. `quiet` skips the
    /// event to the window, for when the window is going away.
    Flush {
        quiet: bool,
        done: mpsc::SyncSender<Result<(), CoreError>>,
    },
}

/// What the saving thread works with.
struct Saving {
    announce: Announce,
    session: SessionSlot,
    home: HomeSlot,
    capture: CaptureSlot,
    places: Arc<Places>,
}

impl Saving {
    fn capturing(&self) -> bool {
        self.capture
            .lock()
            .is_ok_and(|slot| slot.as_ref().is_some_and(CaptureHandle::is_running))
    }

    /// Write the session to its home. Nothing to do when there is no
    /// session or it has no home yet.
    fn save(&self, quiet: bool) -> Result<(), CoreError> {
        let home = self.home.lock().map_err(internal)?;
        let Some(home) = home.as_ref() else {
            return Ok(());
        };
        let result = save_session(&self.session, home, &self.places);
        if !quiet {
            (self.announce)(Saved {
                ok: result.is_ok(),
                message: result.as_ref().err().map(ToString::to_string),
            });
        }
        result
    }
}

/// Save the session in `slot` to `home` and note it in the recent list.
/// The caller holds the home.
pub fn save_session(slot: &SessionSlot, home: &Home, places: &Places) -> Result<(), CoreError> {
    let session = slot.lock().map_err(internal)?;
    let Some(session) = session.as_ref() else {
        return Ok(());
    };
    let summary = session.summary()?;
    if home.unsaved && summary.devices == 0 {
        // Nothing worth offering again: a session that never held a device,
        // or one emptied of its files, leaves no unsaved session behind.
        let _ = std::fs::remove_file(&home.path);
        return Ok(());
    }
    if let Some(folder) = home.path.parent() {
        std::fs::create_dir_all(folder)?;
    }
    session.save_to(&home.path)?;
    places.remember(home, &session.settings()?.name, summary);
    Ok(())
}

/// The handle commands use to say something changed.
#[derive(Clone)]
pub struct Saver {
    signals: mpsc::Sender<Signal>,
}

impl Saver {
    pub fn start(
        announce: Announce,
        session: SessionSlot,
        home: HomeSlot,
        capture: CaptureSlot,
        places: Arc<Places>,
    ) -> Self {
        let (signals, inbox) = mpsc::channel();
        let saving = Saving {
            announce,
            session,
            home,
            capture,
            places,
        };
        std::thread::Builder::new()
            .name("project-saver".into())
            .spawn(move || run(&inbox, &saving))
            .expect("the saver thread starts");
        Self { signals }
    }

    /// The session changed: save it once things have been quiet a moment.
    pub fn changed(&self) {
        let _ = self.signals.send(Signal::Changed);
    }

    /// Save now whatever has changed, and wait for it. Used before the
    /// session is closed or replaced, and before the app goes.
    pub fn flush(&self, quiet: bool) -> Result<(), CoreError> {
        let (done, outcome) = mpsc::sync_channel(1);
        self.signals
            .send(Signal::Flush { quiet, done })
            .map_err(internal)?;
        outcome.recv().map_err(internal)?
    }
}

fn run(inbox: &mpsc::Receiver<Signal>, saving: &Saving) {
    // When the oldest change not yet saved was made.
    let mut pending: Option<Instant> = None;
    loop {
        let wait = if pending.is_some() {
            QUIET
        } else {
            WHILE_CAPTURING
        };
        match inbox.recv_timeout(wait) {
            Ok(Signal::Changed) => {
                let since = *pending.get_or_insert_with(Instant::now);
                if since.elapsed() < AT_MOST {
                    continue;
                }
            }
            Ok(Signal::Flush { quiet, done }) => {
                let outcome = if pending.take().is_some() || saving.capturing() {
                    saving.save(quiet)
                } else {
                    Ok(())
                };
                let _ = done.send(outcome);
                continue;
            }
            Err(RecvTimeoutError::Timeout) => {
                if pending.is_none() && !saving.capturing() {
                    continue;
                }
            }
            Err(RecvTimeoutError::Disconnected) => return,
        }
        pending = None;
        // A save that fails is reported to the window by `save`; the next
        // change tries again.
        let _ = saving.save(false);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicU64;

    use super::*;

    /// A folder of this test's own, removed when the test is done.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let dir =
                std::env::temp_dir().join(format!("purdungeon-shell-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn places(&self) -> Arc<Places> {
            Arc::new(Places::at(self.0.join("unsaved"), &self.0.join("config")).unwrap())
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A session with the sample Modbus capture in it.
    fn session_with_devices() -> Session {
        let sample = Path::new(env!("CARGO_MANIFEST_DIR")).join("../examples/icsnpp-modbus.pcap");
        Session::open(&sample, &AtomicU64::new(0), &|_| {})
            .unwrap()
            .0
    }

    fn slot(session: Session) -> SessionSlot {
        Arc::new(Mutex::new(Some(session)))
    }

    fn saver(session: &SessionSlot, home: &HomeSlot, places: &Arc<Places>) -> Saver {
        Saver::start(
            Box::new(|_| {}),
            Arc::clone(session),
            Arc::clone(home),
            Arc::new(Mutex::new(None)),
            Arc::clone(places),
        )
    }

    #[test]
    fn a_change_reaches_the_project_file_without_being_asked() {
        let dir = TempDir::new();
        let places = dir.places();
        let session = slot(session_with_devices());
        let target = dir.0.join("plant.purdungeon");
        let home: HomeSlot = Arc::new(Mutex::new(Some(places.home_of(&target))));
        let saver = saver(&session, &home, &places);

        // Nothing changed, so nothing is written: opening a project to look
        // at it must not touch its file.
        saver.flush(true).unwrap();
        assert!(!target.exists());

        saver.changed();
        let deadline = Instant::now() + QUIET * 6;
        while !target.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(
            project::is_project_file(&target),
            "the change was not saved"
        );

        // And it is on the start screen's list, with what is in it.
        let listed = places.list(None);
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, "plant");
        assert!(listed[0].devices > 0 && !listed[0].unsaved && !listed[0].missing);
        // The open project itself is left off.
        assert!(places.list(Some(&target)).is_empty());
    }

    #[test]
    fn a_flush_saves_at_once_and_reports_a_place_that_cannot_be_written() {
        let dir = TempDir::new();
        let places = dir.places();
        let session = slot(session_with_devices());
        let target = dir.0.join("plant.purdungeon");
        let home: HomeSlot = Arc::new(Mutex::new(Some(places.home_of(&target))));
        let saver = saver(&session, &home, &places);

        saver.changed();
        saver.flush(true).unwrap();
        assert!(project::is_project_file(&target));

        // A folder where the file should be: the save fails and says so.
        let blocked = dir.0.join("taken.purdungeon");
        std::fs::create_dir_all(blocked.join("in the way")).unwrap();
        *home.lock().unwrap() = Some(places.home_of(&blocked));
        saver.changed();
        assert!(saver.flush(true).is_err());
    }

    #[test]
    fn unsaved_sessions_are_kept_offered_and_pruned() {
        let dir = TempDir::new();
        let places = dir.places();
        let session = slot(session_with_devices());

        // More than are kept: the oldest go.
        let mut homes = Vec::new();
        for _ in 0..UNSAVED_KEPT + 2 {
            let home = places.unsaved_home();
            assert!(home.unsaved && places.is_unsaved(&home.path));
            save_session(&session, &home, &places).unwrap();
            homes.push(home);
            std::thread::sleep(Duration::from_millis(20));
        }
        places.prune_unsaved(None);
        let listed = places.list(None);
        assert_eq!(listed.len(), UNSAVED_KEPT);
        assert!(listed
            .iter()
            .all(|p| p.unsaved && p.name == "Unsaved session"));
        assert_eq!(listed[0].first_file.as_deref(), Some("icsnpp-modbus.pcap"));
        assert!(!homes[0].path.exists() && homes.last().unwrap().path.exists());

        // Forgetting one deletes it: the list is the only way to it.
        let newest = &homes.last().unwrap().path;
        places.forget(newest);
        assert!(!newest.exists());

        // A session with no devices in it is not worth offering again.
        let empty = slot(Session::empty().unwrap());
        let home = places.unsaved_home();
        save_session(&empty, &home, &places).unwrap();
        assert!(!home.path.exists());
    }

    #[test]
    fn forgetting_a_saved_project_never_touches_its_file() {
        let dir = TempDir::new();
        let places = dir.places();
        let session = slot(session_with_devices());
        let target = dir.0.join("plant.purdungeon");
        save_session(&session, &places.home_of(&target), &places).unwrap();
        assert_eq!(places.list(None).len(), 1);

        places.forget(&target);
        assert!(places.list(None).is_empty());
        assert!(target.exists());

        // One whose file has gone is still listed, marked as missing.
        save_session(&session, &places.home_of(&target), &places).unwrap();
        std::fs::remove_file(&target).unwrap();
        let listed = places.list(None);
        assert!(listed[0].missing && listed[0].modified.is_none());
    }
}
