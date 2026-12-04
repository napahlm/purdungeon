//! Headless analysis core: pcap ingest, protocol parsing, scan and table
//! import, asset discovery, and projects. No UI dependencies - the Tauri
//! shell (or a CLI) drives it through `Session`.

pub mod analysis;
pub mod error;
pub mod formats;
pub mod ingest;
pub mod live;
pub mod net;
pub mod oui;
pub mod project;
pub mod protocols;
pub mod store;
pub mod types;

use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};

pub use error::CoreError;
use types::{
    Connection, Display, Finding, FindingDetail, Highlight, HighlightDraft, Host, HostDetail,
    ImportResult, ImportStage, Imported, Mark, ModbusConversation, ModbusHostActivity, NetworkInfo,
    ProjectSummary, Question, RouteLink, Settings, SourceInfo, ViewMode,
};

/// Everything stitched together from the files and captures given to it: a
/// working `SQLite` database plus query access. The working database is a
/// temp file that goes when the session is dropped; what lasts is the
/// project file [`Session::save_to`] writes and [`Session::open_project`]
/// reads (see [`project`]).
pub struct Session {
    conn: Arc<Mutex<rusqlite::Connection>>,
    path: PathBuf,
}

impl Session {
    /// Parse a pcap/pcapng file into a fresh session database, then run the
    /// analysis pass (protocol naming, role and Purdue level inference).
    /// `progress` is advanced by bytes consumed during the reading stage;
    /// callers may poll it from another thread. `on_stage` fires as each
    /// stage begins.
    pub fn import(
        pcap_path: &Path,
        progress: &AtomicU64,
        on_stage: &(dyn Fn(ImportStage) + Send + Sync),
    ) -> Result<(Self, ImportResult), CoreError> {
        let (mut conn, db_path) = store::schema::init_db()?;
        let imported = (|| {
            on_stage(ImportStage::ReadingPackets);
            let result = ingest::pcap::parse_pcap(pcap_path, &mut conn, progress)?;
            analysis::run(&conn, on_stage)?;
            Ok(result)
        })();
        match imported {
            Ok(result) => Ok((
                Self {
                    conn: Arc::new(Mutex::new(conn)),
                    path: db_path,
                },
                result,
            )),
            // No Session was constructed, so its Drop won't run - remove the
            // temp database here instead of leaking it.
            Err(e) => {
                drop(conn);
                store::schema::cleanup_db(&db_path);
                Err(e)
            }
        }
    }

    /// Open a file of any kind purdungeon reads as a fresh session: a
    /// capture, a scan result, a neighbour table or an inventory. What the
    /// file is comes from its content (see [`formats::detect`]).
    pub fn open(
        path: &Path,
        progress: &AtomicU64,
        on_stage: &(dyn Fn(ImportStage) + Send + Sync),
    ) -> Result<(Self, Imported), CoreError> {
        // Detect first: a file that is not understood must not cost a
        // database.
        formats::detect(path)?;
        let session = Self::empty()?;
        let imported = session.add(path, progress, on_stage)?;
        Ok((session, imported))
    }

    /// Stitch a file of any kind purdungeon reads into this session, then
    /// re-run the analysis over the whole. A capture adds traffic; anything
    /// else adds what it knows about devices, matched to the ones already
    /// here, and never a conversation.
    pub fn add(
        &self,
        path: &Path,
        progress: &AtomicU64,
        on_stage: &(dyn Fn(ImportStage) + Send + Sync),
    ) -> Result<Imported, CoreError> {
        let format = formats::detect(path)?;
        let mut conn = self
            .conn
            .lock()
            .map_err(|e| CoreError::Internal(e.to_string()))?;
        on_stage(ImportStage::ReadingPackets);
        let imported = if format.kind() == formats::SourceKind::Capture {
            ingest::pcap::append_capture(path, &mut conn, progress)?
        } else {
            ingest::survey::import(path, format, &mut conn, progress)?
        };
        Self::analyse(&mut conn, on_stage)?;
        Ok(imported)
    }

    /// The analysis in one transaction, so a query between its steps never
    /// sees the findings or questions half rebuilt.
    fn analyse(
        conn: &mut rusqlite::Connection,
        on_stage: &(dyn Fn(ImportStage) + Send + Sync),
    ) -> Result<(), CoreError> {
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        analysis::run(&tx, on_stage)?;
        tx.commit()?;
        Ok(())
    }

    /// A session with nothing in it yet: a new project, or one for traffic
    /// that arrives live.
    pub fn empty() -> Result<Self, CoreError> {
        let (conn, db_path) = store::schema::init_db()?;
        let created = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        store::settings::set(&conn, store::settings::CREATED, &created.to_string())?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            path: db_path,
        })
    }

    /// Open a project file. The session works on a copy: the file itself is
    /// only ever replaced whole, by [`save_to`](Self::save_to).
    pub fn open_project(path: &Path) -> Result<Self, CoreError> {
        let (conn, db_path) = project::open(path)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            path: db_path,
        })
    }

    /// Write the session to `path` as a project file: everything needed to
    /// open it again as it is now, on this machine or another. A file
    /// already there is replaced in one step, so it is never left half
    /// written.
    pub fn save_to(&self, path: &Path) -> Result<(), CoreError> {
        self.with_conn(|c| project::save(c, path))
    }

    pub fn settings(&self) -> Result<Settings, CoreError> {
        self.with_conn(store::settings::load)
    }

    /// Store the project's settings, tidied, and return them as stored.
    /// Declaring a range, or taking a declaration away, changes where
    /// devices are placed and which count as outside, so the analysis runs
    /// again then. A name or a colour changes neither.
    pub fn set_settings(&self, settings: Settings) -> Result<Settings, CoreError> {
        let settings = store::settings::normalize(settings)?;
        let mut conn = self
            .conn
            .lock()
            .map_err(|e| CoreError::Internal(e.to_string()))?;
        let regroups = store::settings::regroups(&conn, &settings)?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        store::settings::save(&tx, &settings)?;
        if regroups {
            analysis::run(&tx, &|_| {})?;
        }
        tx.commit()?;
        Ok(settings)
    }

    /// Whether storing these settings would place devices anew. Something
    /// that holds its own picture of the devices (a running capture) has to
    /// stop before that; a name or a colour for a network that is already
    /// there can be given at any time.
    pub fn would_regroup(&self, settings: &Settings) -> Result<bool, CoreError> {
        let settings = store::settings::normalize(settings.clone())?;
        self.with_conn(|conn| store::settings::regroups(conn, &settings))
    }

    /// How much is in the project.
    pub fn summary(&self) -> Result<ProjectSummary, CoreError> {
        self.with_conn(store::queries::get_summary)
    }

    /// The networks devices sit in, in address order.
    pub fn networks(&self) -> Result<Vec<NetworkInfo>, CoreError> {
        self.with_conn(analysis::networks::list)
    }

    /// Take a file or a finished live run out of the project, with
    /// everything only it contributed, and re-derive the rest.
    pub fn remove_source(
        &self,
        id: i64,
        on_stage: &(dyn Fn(ImportStage) + Send + Sync),
    ) -> Result<(), CoreError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|e| CoreError::Internal(e.to_string()))?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        store::sources::remove(&tx, id)?;
        analysis::run(&tx, on_stage)?;
        tx.commit()?;
        Ok(())
    }

    /// Put the project's files in the order given (source ids). The order
    /// is the user's own: it is how the list reads, and it is kept.
    pub fn reorder_sources(&self, ids: &[i64]) -> Result<(), CoreError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|e| CoreError::Internal(e.to_string()))?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        store::sources::reorder(&tx, ids)?;
        tx.commit()?;
        Ok(())
    }

    /// A writer that folds batches of live frames into this session. The
    /// writer shares the session's connection and locks it only while it
    /// commits a batch, so queries keep working during a capture.
    pub fn live_writer(&self, grace_secs: f64) -> Result<live::LiveWriter, CoreError> {
        live::LiveWriter::new(Arc::clone(&self.conn), grace_secs)
    }

    /// Merge another capture into this session: parse it into the existing
    /// database without clearing, then re-run the analysis pass over the whole
    /// merged dataset so roles, levels, and findings reflect every file. User
    /// role/level overrides are preserved - re-inference only writes the
    /// inferred columns.
    pub fn add_capture(
        &self,
        pcap_path: &Path,
        progress: &AtomicU64,
        on_stage: &(dyn Fn(ImportStage) + Send + Sync),
    ) -> Result<ImportResult, CoreError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|e| CoreError::Internal(e.to_string()))?;
        on_stage(ImportStage::ReadingPackets);
        let result = ingest::pcap::append_pcap(pcap_path, &mut conn, progress)?;
        analysis::run(&conn, on_stage)?;
        Ok(result)
    }

    fn with_conn<T>(
        &self,
        f: impl FnOnce(&rusqlite::Connection) -> Result<T, CoreError>,
    ) -> Result<T, CoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| CoreError::Internal(e.to_string()))?;
        f(&conn)
    }

    /// Run `f` in one transaction: it takes effect whole or not at all.
    fn in_transaction<T>(
        &self,
        f: impl FnOnce(&rusqlite::Connection) -> Result<T, CoreError>,
    ) -> Result<T, CoreError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|e| CoreError::Internal(e.to_string()))?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let value = f(&tx)?;
        tx.commit()?;
        Ok(value)
    }

    pub fn hosts(&self) -> Result<Vec<Host>, CoreError> {
        self.with_conn(store::queries::get_all_hosts)
    }

    pub fn connections(&self) -> Result<Vec<Connection>, CoreError> {
        self.with_conn(store::queries::get_all_connections)
    }

    pub fn time_range(&self) -> Result<(f64, f64), CoreError> {
        self.with_conn(store::queries::get_time_range)
    }

    /// Traffic volume over time, in `buckets` equal slices of the capture.
    pub fn traffic_histogram(
        &self,
        buckets: usize,
    ) -> Result<Vec<types::HistogramBucket>, CoreError> {
        self.with_conn(|c| store::queries::get_traffic_histogram(c, buckets))
    }

    pub fn host_detail(&self, host_id: i64) -> Result<HostDetail, CoreError> {
        self.with_conn(|c| store::queries::get_host_detail(c, host_id))
    }

    /// Remember where the user put a device in one view of the canvas.
    pub fn save_node_position(
        &self,
        host_id: i64,
        layout: ViewMode,
        x: f64,
        y: f64,
    ) -> Result<(), CoreError> {
        self.with_conn(|c| store::queries::save_node_position(c, host_id, layout, x, y))
    }

    /// The same for many devices at once, all or none.
    pub fn save_node_positions(
        &self,
        layout: ViewMode,
        positions: &[(i64, f64, f64)],
    ) -> Result<(), CoreError> {
        self.in_transaction(|tx| store::queries::save_node_positions(tx, layout, positions))
    }

    /// Where the user put each bubble of the network view, by its key.
    pub fn bubble_positions(&self) -> Result<Vec<(String, f64, f64)>, CoreError> {
        self.with_conn(store::queries::get_bubble_positions)
    }

    pub fn save_bubble_positions(&self, positions: &[(String, f64, f64)]) -> Result<(), CoreError> {
        self.in_transaction(|tx| store::queries::save_bubble_positions(tx, positions))
    }

    /// Grey out or hide devices on the canvas, or with `None` show them as
    /// usual again. A choice about the picture: the devices stay in the
    /// project.
    pub fn set_host_mark(&self, host_ids: &[i64], mark: Option<Mark>) -> Result<(), CoreError> {
        self.in_transaction(|tx| store::marks::set_host_mark(tx, host_ids, mark))
    }

    /// Show, grey out or hide a file on the canvas, with what only it
    /// knows. The file stays in the project and its facts in the panels.
    /// The findings are worked out again: the ones that sum up what
    /// vulnerability scans found leave a hidden file's out.
    pub fn set_source_display(&self, id: i64, display: Display) -> Result<(), CoreError> {
        self.in_transaction(|tx| {
            store::sources::set_display(tx, id, display)?;
            analysis::refresh_findings(tx)
        })
    }

    /// Everything one finding of a vulnerability scan says: its plugin's
    /// texts, scores and references, and what it printed for the device.
    /// `id` is a [`types::FindingRow::id`] from a device's detail.
    pub fn finding_detail(&self, id: i64) -> Result<FindingDetail, CoreError> {
        self.with_conn(|c| store::scans::finding_detail(c, id))
    }

    /// Give a file a name of the user's own; `None` goes back to its own.
    pub fn rename_source(&self, id: i64, name: Option<&str>) -> Result<(), CoreError> {
        self.with_conn(|c| store::sources::rename(c, id, name))
    }

    /// The saved highlights, in the user's order.
    pub fn highlights(&self) -> Result<Vec<Highlight>, CoreError> {
        self.with_conn(store::marks::highlights)
    }

    /// Store a highlight: a new one, or the one of the draft's id replaced
    /// whole.
    pub fn save_highlight(&self, draft: &HighlightDraft) -> Result<Highlight, CoreError> {
        self.in_transaction(|tx| store::marks::save_highlight(tx, draft))
    }

    pub fn delete_highlight(&self, id: i64) -> Result<(), CoreError> {
        self.in_transaction(|tx| store::marks::delete_highlight(tx, id))
    }

    pub fn reorder_highlights(&self, ids: &[i64]) -> Result<(), CoreError> {
        self.in_transaction(|tx| store::marks::reorder_highlights(tx, ids))
    }

    /// Saved `(host_id, x, y)` canvas positions for nodes the user has
    /// moved in one view.
    pub fn node_positions(&self, layout: ViewMode) -> Result<Vec<(i64, f64, f64)>, CoreError> {
        self.with_conn(|c| store::queries::get_node_positions(c, layout))
    }

    pub fn findings(&self) -> Result<Vec<Finding>, CoreError> {
        self.with_conn(store::queries::get_findings)
    }

    pub fn modbus_host_activity(&self, host_id: i64) -> Result<ModbusHostActivity, CoreError> {
        self.with_conn(|c| store::modbus::host_activity(c, host_id))
    }

    pub fn modbus_conversation(&self, connection_id: i64) -> Result<ModbusConversation, CoreError> {
        self.with_conn(|c| store::modbus::conversation(c, connection_id))
    }

    pub fn set_role_override(&self, host_id: i64, role: Option<&str>) -> Result<(), CoreError> {
        self.with_conn(|c| store::queries::set_role_override(c, host_id, role))
    }

    pub fn set_level_override(&self, host_id: i64, level: Option<i64>) -> Result<(), CoreError> {
        self.with_conn(|c| store::queries::set_level_override(c, host_id, level))
    }

    /// Every file and live run stitched into the session, in the user's
    /// order.
    pub fn sources(&self) -> Result<Vec<SourceInfo>, CoreError> {
        self.with_conn(store::sources::list)
    }

    /// Links between devices that are neighbours on a route a scan traced.
    /// Topology, not traffic.
    pub fn route_links(&self) -> Result<Vec<RouteLink>, CoreError> {
        self.with_conn(store::queries::get_route_links)
    }

    /// The choices the files leave open, each with its default in force.
    pub fn questions(&self) -> Result<Vec<Question>, CoreError> {
        self.with_conn(store::queries::get_questions)
    }

    /// Answer a question by its key with one of its option ids, apply the
    /// answer, and re-run the analysis. One transaction: an answer either
    /// takes effect whole or not at all.
    pub fn answer_question(&self, key: &str, choice: &str) -> Result<(), CoreError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|e| CoreError::Internal(e.to_string()))?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        analysis::questions::answer(&tx, key, choice)?;
        analysis::run(&tx, &|_| {})?;
        tx.commit()?;
        Ok(())
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        store::schema::cleanup_db(&self.path);
    }
}
