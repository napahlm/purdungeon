//! What the user marked for the picture's sake: devices greyed out or
//! hidden, and saved highlights. None of it changes what the project
//! knows; all of it is kept with the project.

use rusqlite::{params, Connection};

use crate::types::{Highlight, HighlightDraft, Mark};
use crate::CoreError;

/// Grey out or hide devices, or with `None` show them as usual again.
pub fn set_host_mark(
    conn: &Connection,
    host_ids: &[i64],
    mark: Option<Mark>,
) -> Result<(), CoreError> {
    let mut clear = conn.prepare_cached("DELETE FROM host_marks WHERE host_id = ?1")?;
    let mut set = conn.prepare_cached(
        "INSERT INTO host_marks (host_id, display)
         SELECT id, ?2 FROM hosts WHERE id = ?1
         ON CONFLICT(host_id) DO UPDATE SET display = excluded.display",
    )?;
    for host_id in host_ids {
        match mark {
            Some(mark) => set.execute(params![host_id, mark.id()])?,
            None => clear.execute(params![host_id])?,
        };
    }
    Ok(())
}

/// The devices of a highlight, and its connections as pairs of devices.
type Members = (Vec<i64>, Vec<(i64, i64)>);

fn members(conn: &Connection, id: i64) -> Result<Members, CoreError> {
    let host_ids = conn
        .prepare_cached(
            "SELECT host_id FROM highlight_hosts WHERE highlight_id = ?1 ORDER BY host_id",
        )?
        .query_map(params![id], |row| row.get(0))?
        .collect::<Result<_, _>>()?;
    let links = conn
        .prepare_cached(
            "SELECT a_host_id, b_host_id FROM highlight_links
             WHERE highlight_id = ?1 ORDER BY a_host_id, b_host_id",
        )?
        .query_map(params![id], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<Result<_, _>>()?;
    Ok((host_ids, links))
}

/// Every highlight of the project, in the user's order.
pub fn highlights(conn: &Connection) -> Result<Vec<Highlight>, CoreError> {
    let named: Vec<(i64, String, String)> = conn
        .prepare("SELECT id, name, note FROM highlights ORDER BY position, id")?
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
        .collect::<Result<_, _>>()?;
    named
        .into_iter()
        .map(|(id, name, note)| {
            let (host_ids, links) = members(conn, id)?;
            Ok(Highlight {
                id,
                name,
                note,
                host_ids,
                links,
            })
        })
        .collect()
}

/// Store a highlight: a new one at the end of the list, or the one of the
/// draft's id replaced whole. Members that are not devices of the project
/// are left out, and a link is stored lower id first whichever way round
/// it was given.
pub fn save_highlight(conn: &Connection, draft: &HighlightDraft) -> Result<Highlight, CoreError> {
    let name = draft.name.trim();
    if name.is_empty() {
        return Err(CoreError::Invalid("A highlight needs a name.".into()));
    }
    let id = if let Some(id) = draft.id {
        let changed = conn.execute(
            "UPDATE highlights SET name = ?1, note = ?2 WHERE id = ?3",
            params![name, draft.note, id],
        )?;
        if changed == 0 {
            return Err(CoreError::Internal(format!("no highlight {id}")));
        }
        id
    } else {
        conn.execute(
            "INSERT INTO highlights (name, note, position)
             VALUES (?1, ?2, (SELECT COALESCE(MAX(position), 0) + 1 FROM highlights))",
            params![name, draft.note],
        )?;
        conn.last_insert_rowid()
    };
    conn.execute(
        "DELETE FROM highlight_hosts WHERE highlight_id = ?1",
        params![id],
    )?;
    conn.execute(
        "DELETE FROM highlight_links WHERE highlight_id = ?1",
        params![id],
    )?;
    let mut add_host = conn.prepare_cached(
        "INSERT OR IGNORE INTO highlight_hosts (highlight_id, host_id)
         SELECT ?1, id FROM hosts WHERE id = ?2",
    )?;
    for host_id in &draft.host_ids {
        add_host.execute(params![id, host_id])?;
    }
    let mut add_link = conn.prepare_cached(
        "INSERT OR IGNORE INTO highlight_links (highlight_id, a_host_id, b_host_id)
         SELECT ?1, ?2, ?3
         WHERE EXISTS(SELECT 1 FROM hosts WHERE id = ?2)
           AND EXISTS(SELECT 1 FROM hosts WHERE id = ?3)",
    )?;
    for &(a, b) in &draft.links {
        if a != b {
            add_link.execute(params![id, a.min(b), a.max(b)])?;
        }
    }
    let (host_ids, links) = members(conn, id)?;
    Ok(Highlight {
        id,
        name: name.to_string(),
        note: draft.note.clone(),
        host_ids,
        links,
    })
}

pub fn delete_highlight(conn: &Connection, id: i64) -> Result<(), CoreError> {
    for table in ["highlight_hosts", "highlight_links"] {
        conn.execute(
            &format!("DELETE FROM {table} WHERE highlight_id = ?1"),
            params![id],
        )?;
    }
    conn.execute("DELETE FROM highlights WHERE id = ?1", params![id])?;
    Ok(())
}

/// Put the highlights in the order given. Ids the list leaves out keep
/// their order after the ones it names.
pub fn reorder_highlights(conn: &Connection, ids: &[i64]) -> Result<(), CoreError> {
    let known: Vec<i64> = conn
        .prepare("SELECT id FROM highlights ORDER BY position, id")?
        .query_map([], |row| row.get(0))?
        .collect::<Result<_, _>>()?;
    let mut order: Vec<i64> = Vec::with_capacity(known.len());
    for id in ids.iter().chain(&known) {
        if known.contains(id) && !order.contains(id) {
            order.push(*id);
        }
    }
    let mut update = conn.prepare_cached("UPDATE highlights SET position = ?1 WHERE id = ?2")?;
    for (index, id) in order.iter().enumerate() {
        update.execute(params![index as i64 + 1, id])?;
    }
    Ok(())
}

/// Device `absorb` has become device `keep`: what the user marked on it,
/// and its place in every highlight, goes to `keep`.
pub fn follow_merge(conn: &Connection, keep: i64, absorb: i64) -> Result<(), CoreError> {
    conn.execute(
        "UPDATE OR IGNORE host_marks SET host_id = ?1 WHERE host_id = ?2",
        params![keep, absorb],
    )?;
    conn.execute("DELETE FROM host_marks WHERE host_id = ?1", params![absorb])?;
    conn.execute(
        "UPDATE OR IGNORE highlight_hosts SET host_id = ?1 WHERE host_id = ?2",
        params![keep, absorb],
    )?;
    conn.execute(
        "DELETE FROM highlight_hosts WHERE host_id = ?1",
        params![absorb],
    )?;
    // A link has its ends in order, so one that named `absorb` is written
    // anew rather than patched. A link between the two devices that are now
    // one is gone.
    let touched: Vec<(i64, i64, i64)> = conn
        .prepare(
            "SELECT highlight_id, a_host_id, b_host_id FROM highlight_links
             WHERE a_host_id = ?1 OR b_host_id = ?1",
        )?
        .query_map(params![absorb], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })?
        .collect::<Result<_, _>>()?;
    conn.execute(
        "DELETE FROM highlight_links WHERE a_host_id = ?1 OR b_host_id = ?1",
        params![absorb],
    )?;
    let mut add = conn.prepare_cached(
        "INSERT OR IGNORE INTO highlight_links (highlight_id, a_host_id, b_host_id)
         VALUES (?1, ?2, ?3)",
    )?;
    for (highlight, a, b) in touched {
        let a = if a == absorb { keep } else { a };
        let b = if b == absorb { keep } else { b };
        if a != b {
            add.execute(params![highlight, a.min(b), a.max(b)])?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{queries, schema};

    fn draft(name: &str, host_ids: &[i64], links: &[(i64, i64)]) -> HighlightDraft {
        HighlightDraft {
            id: None,
            name: name.into(),
            note: String::new(),
            host_ids: host_ids.to_vec(),
            links: links.to_vec(),
        }
    }

    /// Three devices, by id: 1, 2 and 3.
    fn three_devices() -> (Connection, std::path::PathBuf) {
        let (conn, path) = schema::init_db().unwrap();
        for last in 1..=3 {
            let ip = format!("10.0.0.{last}");
            queries::insert_host(&conn, "", Some(&ip), None, 1.0).unwrap();
        }
        (conn, path)
    }

    #[test]
    fn a_highlight_keeps_only_real_devices_and_orders_its_links() {
        let (conn, path) = three_devices();
        let saved = save_highlight(
            &conn,
            &draft(" Path ", &[2, 99, 1], &[(3, 1), (1, 3), (2, 2), (1, 99)]),
        )
        .unwrap();
        assert_eq!(saved.name, "Path");
        assert_eq!(saved.host_ids, [1, 2]);
        assert_eq!(saved.links, [(1, 3)]);
        assert!(save_highlight(&conn, &draft("  ", &[], &[])).is_err());

        // Replaced whole by its id.
        let replaced = save_highlight(
            &conn,
            &HighlightDraft {
                id: Some(saved.id),
                note: "why".into(),
                ..draft("Path", &[3], &[])
            },
        )
        .unwrap();
        assert_eq!(
            (replaced.host_ids.as_slice(), replaced.links.len()),
            (&[3][..], 0)
        );
        assert_eq!(highlights(&conn).unwrap(), [replaced]);
        drop(conn);
        schema::cleanup_db(&path);
    }

    #[test]
    fn marks_and_highlights_follow_a_device_that_was_merged_into_another() {
        let (conn, path) = three_devices();
        set_host_mark(&conn, &[2, 99], Some(Mark::Hidden)).unwrap();
        let highlight = save_highlight(&conn, &draft("Walk", &[2, 3], &[(2, 3), (1, 2)])).unwrap();

        // Device 2 turns out to be device 1.
        follow_merge(&conn, 1, 2).unwrap();
        let marked: Vec<(i64, String)> = conn
            .prepare("SELECT host_id, display FROM host_marks")
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        // The mark moved; the one on a device that never existed was not kept.
        assert_eq!(marked, [(1, "hidden".to_string())]);
        let after = highlights(&conn).unwrap();
        assert_eq!(after[0].id, highlight.id);
        assert_eq!(after[0].host_ids, [1, 3]);
        // The link between the two that are now one is gone.
        assert_eq!(after[0].links, [(1, 3)]);
        drop(conn);
        schema::cleanup_db(&path);
    }

    #[test]
    fn highlights_keep_the_order_they_are_put_in() {
        let (conn, path) = three_devices();
        let ids: Vec<i64> = ["a", "b", "c"]
            .iter()
            .map(|name| save_highlight(&conn, &draft(name, &[], &[])).unwrap().id)
            .collect();
        reorder_highlights(&conn, &[ids[2], 99, ids[0]]).unwrap();
        let names: Vec<String> = highlights(&conn)
            .unwrap()
            .into_iter()
            .map(|h| h.name)
            .collect();
        assert_eq!(names, ["c", "a", "b"]);
        delete_highlight(&conn, ids[0]).unwrap();
        assert_eq!(highlights(&conn).unwrap().len(), 2);
        drop(conn);
        schema::cleanup_db(&path);
    }
}
