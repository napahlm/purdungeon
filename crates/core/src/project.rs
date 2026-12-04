//! Projects: a session kept as one file.
//!
//! A project file is the session's database, whole: the network as it was
//! worked out, the list of files it came from, the user's answers,
//! overrides, arrangement and settings. It does not hold the files
//! themselves, so it is small enough to send, and opening it needs nothing
//! else: not the files, not the folder they were in, not the machine it
//! was made on. The format is `SQLite`, which reads the same on Windows,
//! Linux and macOS.
//!
//! The file on disk is never worked on in place. Opening copies it to a
//! working database in the temp folder; saving writes a compact copy of
//! the working database beside the project and renames it over the old
//! one. So the project file is always one complete save or the one before
//! it, never something in between, which is what makes it safe in a
//! synced folder (`OneDrive`, Dropbox), on a network share or on a stick
//! that is pulled out: nothing holds it open, and no journal sits next to
//! it.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use rusqlite::{Connection, OpenFlags};
use serde::Serialize;

use crate::store::schema::{self, APPLICATION_ID, SCHEMA_VERSION};
use crate::store::{queries, settings};
use crate::types::ProjectSummary;
use crate::CoreError;

/// The extension of a project file, without the dot.
pub const EXTENSION: &str = "purdungeon";

/// What a project is called where formats are listed.
pub const LABEL: &str = "purdungeon project";

const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";
/// The header fields that tell a project from any other database, and how
/// large the database says it is.
const PAGE_SIZE_AT: usize = 16;
const PAGE_COUNT_AT: usize = 28;
const USER_VERSION_AT: usize = 60;
const APPLICATION_ID_AT: usize = 68;
const HEADER_LEN: usize = 100;

const DAMAGED: &str = "This project file is damaged and could not be opened. It may have been \
                       cut short while it was copied or sent.";

fn be_i32(header: &[u8], at: usize) -> Option<i32> {
    let bytes: [u8; 4] = header.get(at..at + 4)?.try_into().ok()?;
    Some(i32::from_be_bytes(bytes))
}

/// Whether a file's first bytes are an `SQLite` database at all.
#[must_use]
pub fn is_sqlite(head: &[u8]) -> bool {
    head.starts_with(SQLITE_MAGIC)
}

/// Whether a file's first bytes are a purdungeon project, of any version.
#[must_use]
pub fn is_project(head: &[u8]) -> bool {
    is_sqlite(head) && be_i32(head, APPLICATION_ID_AT) == Some(APPLICATION_ID)
}

fn read_header(path: &Path) -> Result<Vec<u8>, CoreError> {
    let mut header = Vec::with_capacity(HEADER_LEN);
    File::open(path)?
        .take(HEADER_LEN as u64)
        .read_to_end(&mut header)?;
    Ok(header)
}

/// Whether the file at `path` is a purdungeon project. A file that cannot
/// be read is not one.
#[must_use]
pub fn is_project_file(path: &Path) -> bool {
    read_header(path).is_ok_and(|header| is_project(&header))
}

/// Check that `path` is a project this build can open, and say why not in
/// words the user can act on.
pub fn check(path: &Path) -> Result<(), CoreError> {
    let header = read_header(path)?;
    if !is_project(&header) {
        return Err(CoreError::Invalid(
            "This file is not a purdungeon project.".into(),
        ));
    }
    let version = be_i32(&header, USER_VERSION_AT).unwrap_or(0);
    if version > SCHEMA_VERSION {
        return Err(CoreError::Invalid(
            "This project was saved by a newer purdungeon. Update purdungeon to open it.".into(),
        ));
    }
    if version < 1 || std::fs::metadata(path)?.len() < stated_size(&header) {
        return Err(CoreError::Invalid(DAMAGED.into()));
    }
    Ok(())
}

/// How many bytes the database's own header says it has. A file shorter
/// than that lost its end on the way here.
fn stated_size(header: &[u8]) -> u64 {
    let page_size = match header.get(PAGE_SIZE_AT..PAGE_SIZE_AT + 2) {
        // 1 stands for 65536, which does not fit the field.
        Some([0, 1]) => 65_536,
        Some([high, low]) => u64::from(u16::from_be_bytes([*high, *low])),
        _ => 0,
    };
    let pages = be_i32(header, PAGE_COUNT_AT).map_or(0, |count| u64::from(count.unsigned_abs()));
    page_size * pages
}

/// Open the project at `path` as a working copy.
pub(crate) fn open(path: &Path) -> Result<(Connection, PathBuf), CoreError> {
    check(path)?;
    // A file can pass the header checks and still not be a database the
    // engine will read; that is damage too, not a database error to show.
    let (conn, working, migrated) = schema::open_copy(path).map_err(|error| match error {
        CoreError::Db(_) => CoreError::Invalid(DAMAGED.into()),
        other => other,
    })?;
    if migrated {
        // What the newer layout derives (which devices sit between
        // networks, say) does not exist in an older project yet.
        if let Err(error) = crate::analysis::run(&conn, &|_| {}) {
            drop(conn);
            schema::cleanup_db(&working);
            return Err(error);
        }
    }
    Ok((conn, working))
}

/// A project at a glance, read without opening it: what a list of recent
/// projects shows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Peek {
    /// The name the user gave it; empty when they gave none.
    pub name: String,
    pub summary: ProjectSummary,
    /// The first file in the user's order, to tell unnamed projects apart.
    pub first_file: Option<String>,
}

/// Look into the project at `path` without making a working copy. The
/// file is opened read-only and nothing is written beside it.
pub fn peek(path: &Path) -> Result<Peek, CoreError> {
    check(path)?;
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let first_file = conn
        .query_row(
            // An older project has no `name` column yet; its label will do.
            "SELECT label FROM sources ORDER BY position, id LIMIT 1",
            [],
            |row| row.get(0),
        )
        .ok();
    Ok(Peek {
        name: settings::load(&conn)?.name,
        summary: queries::get_summary(&conn)?,
        first_file,
    })
}

/// A name beside `target` that nothing else uses, for the save in progress.
fn staging_path(target: &Path) -> PathBuf {
    let name = target
        .file_name()
        .map_or_else(|| EXTENSION.into(), |n| n.to_string_lossy().into_owned());
    let id = uuid::Uuid::new_v4().simple().to_string();
    target.with_file_name(format!(".{name}.{}.saving", &id[..8]))
}

/// Put `staged` in `target`'s place. A rename replaces the old file in one
/// step on every platform; on Windows it fails while another program has
/// the target open (a sync client, a virus scanner), which passes, so it
/// is tried a few times before giving up.
fn replace(staged: &Path, target: &Path) -> std::io::Result<()> {
    const ATTEMPTS: u32 = 5;
    let mut attempt = 0;
    loop {
        match std::fs::rename(staged, target) {
            Ok(()) => return Ok(()),
            Err(e) => {
                attempt += 1;
                if attempt >= ATTEMPTS {
                    return Err(e);
                }
                std::thread::sleep(std::time::Duration::from_millis(100 * u64::from(attempt)));
            }
        }
    }
}

/// Write the session behind `conn` to `target` as a project file. The old
/// file, if there is one, stays whole until the new one has replaced it.
pub(crate) fn save(conn: &Connection, target: &Path) -> Result<(), CoreError> {
    settings::set(conn, settings::SAVED_WITH, env!("CARGO_PKG_VERSION"))?;
    let staged = staging_path(target);
    let Some(staged_text) = staged.to_str() else {
        return Err(CoreError::Invalid(
            "The project cannot be saved there: the folder's name is not valid text.".into(),
        ));
    };
    let written = (|| {
        // A compact, consistent copy of everything, made by the database
        // itself. It refuses to overwrite, which the fresh name avoids.
        conn.execute("VACUUM INTO ?1", [staged_text])?;
        // On disk before it takes the old file's place. Opened for
        // writing: Windows refuses to flush a handle that is read-only.
        std::fs::OpenOptions::new()
            .write(true)
            .open(&staged)?
            .sync_all()?;
        replace(&staged, target)?;
        Ok(())
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&staged);
    }
    written
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_project_is_recognised_by_its_header() {
        let (conn, working) = schema::init_db().unwrap();
        let dir = std::env::temp_dir().join(format!("purdungeon-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("plant.purdungeon");
        save(&conn, &target).unwrap();
        assert!(is_project_file(&target));
        check(&target).unwrap();
        // Nothing is left beside it.
        let beside: Vec<_> = std::fs::read_dir(&dir).unwrap().flatten().collect();
        assert_eq!(beside.len(), 1);

        // Any other database is not a project.
        let other = dir.join("other.db");
        Connection::open(&other)
            .unwrap()
            .execute_batch("CREATE TABLE t (x);")
            .unwrap();
        assert!(!is_project_file(&other));
        assert!(check(&other)
            .unwrap_err()
            .to_string()
            .contains("not a purdungeon project"));

        // One from a newer build is refused, and says what to do.
        let newer = dir.join("newer.purdungeon");
        std::fs::copy(&target, &newer).unwrap();
        Connection::open(&newer)
            .unwrap()
            .pragma_update(None, "user_version", SCHEMA_VERSION + 1)
            .unwrap();
        assert!(check(&newer)
            .unwrap_err()
            .to_string()
            .contains("newer purdungeon"));

        drop(conn);
        schema::cleanup_db(&working);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_save_replaces_the_file_it_finds() {
        let (conn, working) = schema::init_db().unwrap();
        let dir = std::env::temp_dir().join(format!("purdungeon-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("plant.purdungeon");
        std::fs::write(&target, b"what was there before").unwrap();
        save(&conn, &target).unwrap();
        save(&conn, &target).unwrap();
        assert!(is_project_file(&target));
        drop(conn);
        schema::cleanup_db(&working);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
