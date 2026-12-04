//! Project settings: one JSON value per key in the `settings` table. What
//! the user chose travels with the project file, so it opens elsewhere the
//! way it was left.

use rusqlite::{params, Connection, OptionalExtension};

use crate::net::Cidr;
use crate::types::{DeclaredNetwork, Settings};
use crate::CoreError;

/// The key the user's settings live under.
const PROJECT: &str = "project";
/// When the project was started (epoch seconds), and the purdungeon that
/// last saved it.
pub const CREATED: &str = "created";
pub const SAVED_WITH: &str = "saved-with";

pub fn get(conn: &Connection, key: &str) -> Result<Option<String>, CoreError> {
    conn.query_row(
        "SELECT value FROM settings WHERE key = ?1",
        params![key],
        |row| row.get(0),
    )
    .optional()
    .map_err(CoreError::from)
}

pub fn set(conn: &Connection, key: &str, value: &str) -> Result<(), CoreError> {
    conn.execute(
        "INSERT INTO settings (key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![key, value],
    )?;
    Ok(())
}

/// The project's settings. A project that never stored any, or stored
/// something this build cannot read, has the defaults: settings must never
/// keep a project from opening.
pub fn load(conn: &Connection) -> Result<Settings, CoreError> {
    Ok(get(conn, PROJECT)?
        .and_then(|json| serde_json::from_str(&json).ok())
        .unwrap_or_default())
}

/// Tidy what the user typed and refuse what cannot be meant: a network
/// that is not `address/length` is an error that names it.
pub fn normalize(mut settings: Settings) -> Result<Settings, CoreError> {
    settings.name = settings.name.trim().to_string();
    let mut networks: Vec<(Cidr, String)> = Vec::new();
    for network in &settings.networks {
        let text = network.cidr.trim();
        if text.is_empty() {
            continue;
        }
        let Some(cidr) = Cidr::parse(text) else {
            return Err(CoreError::Invalid(format!(
                "\"{text}\" is not a network. Write it as an address and a prefix length, \
                 like 10.0.1.0/24."
            )));
        };
        let name = network.name.trim().to_string();
        // The same range twice is one network; the later name wins.
        match networks.iter_mut().find(|(known, _)| *known == cidr) {
            Some(known) => known.1 = name,
            None => networks.push((cidr, name)),
        }
    }
    networks.sort();
    settings.networks = networks
        .into_iter()
        .map(|(cidr, name)| DeclaredNetwork {
            cidr: cidr.to_string(),
            name,
        })
        .collect();
    Ok(settings)
}

pub fn save(conn: &Connection, settings: &Settings) -> Result<(), CoreError> {
    let json = serde_json::to_string(settings).map_err(|e| CoreError::Internal(e.to_string()))?;
    set(conn, PROJECT, &json)
}

/// The networks the user declared, parsed. Settings are normalised before
/// they are stored, so every entry reads.
pub fn declared_networks(conn: &Connection) -> Result<Vec<(Cidr, String)>, CoreError> {
    Ok(load(conn)?
        .networks
        .iter()
        .filter_map(|n| Cidr::parse(&n.cidr).map(|cidr| (cidr, n.name.clone())))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ViewMode;

    fn network(cidr: &str, name: &str) -> DeclaredNetwork {
        DeclaredNetwork {
            cidr: cidr.into(),
            name: name.into(),
        }
    }

    #[test]
    fn networks_are_tidied_sorted_and_deduplicated() {
        let settings = normalize(Settings {
            name: "  Plant north  ".into(),
            networks: vec![
                network("10.0.2.9/24", " Control "),
                network("", "ignored"),
                network("10.0.1.0/24", "Field"),
                network("10.0.2.0/24", "Control network"),
            ],
            ..Settings::default()
        })
        .unwrap();
        assert_eq!(settings.name, "Plant north");
        assert_eq!(
            settings.networks,
            [
                network("10.0.1.0/24", "Field"),
                network("10.0.2.0/24", "Control network")
            ]
        );
    }

    #[test]
    fn a_network_that_is_not_one_is_named_in_the_error() {
        let error = normalize(Settings {
            networks: vec![network("10.0.1.0", "")],
            ..Settings::default()
        })
        .unwrap_err();
        assert!(error.to_string().contains("\"10.0.1.0\" is not a network"));
    }

    #[test]
    fn unreadable_settings_fall_back_to_defaults() {
        let (conn, path) = crate::store::schema::init_db().unwrap();
        assert_eq!(load(&conn).unwrap(), Settings::default());
        set(&conn, PROJECT, "{\"view\":\"purdue\",\"later\":1}").unwrap();
        assert_eq!(load(&conn).unwrap().view, ViewMode::Purdue);
        set(&conn, PROJECT, "not json").unwrap();
        assert_eq!(load(&conn).unwrap(), Settings::default());
        drop(conn);
        crate::store::schema::cleanup_db(&path);
    }
}
