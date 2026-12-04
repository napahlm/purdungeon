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
    let mut networks: Vec<(Cidr, String, Option<String>)> = Vec::new();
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
        let color = network.color.as_deref().and_then(swatch);
        // The same range twice is one network; the later name and colour win.
        match networks.iter_mut().find(|(known, _, _)| *known == cidr) {
            Some(known) => {
                known.1 = name;
                known.2 = color;
            }
            None => networks.push((cidr, name, color)),
        }
    }
    networks.sort();
    settings.networks = networks
        .into_iter()
        .map(|(cidr, name, color)| DeclaredNetwork {
            cidr: cidr.to_string(),
            name,
            color,
        })
        .collect();
    Ok(settings)
}

/// A colour is the name of a swatch the canvas knows, never a colour value:
/// a short word in lower case. Which names exist is the canvas's business,
/// so a project coloured by a newer build still opens in an older one, with
/// the neutral where it does not know the name.
fn swatch(name: &str) -> Option<String> {
    let name = name.trim();
    let fits =
        (1..=24).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_lowercase() || b == b'-');
    fits.then(|| name.to_string())
}

pub fn save(conn: &Connection, settings: &Settings) -> Result<(), CoreError> {
    let json = serde_json::to_string(settings).map_err(|e| CoreError::Internal(e.to_string()))?;
    set(conn, PROJECT, &json)
}

/// Whether storing `next` would change where devices are placed: a range is
/// declared that is not already a network of its own, or a declaration is
/// taken away. Naming or colouring a network that devices already sit in
/// adds its range to the list and moves nothing, since that range is the one
/// it has; so does changing a name or a colour.
pub fn regroups(conn: &Connection, next: &Settings) -> Result<bool, CoreError> {
    let before: Vec<Cidr> = declared_networks(conn)?.into_iter().map(|n| n.0).collect();
    let after: Vec<Cidr> = next
        .networks
        .iter()
        .filter_map(|n| Cidr::parse(&n.cidr))
        .collect();
    if before.iter().any(|range| !after.contains(range)) {
        return Ok(true);
    }
    let mut is_link =
        conn.prepare_cached("SELECT EXISTS(SELECT 1 FROM network_links WHERE link = ?1)")?;
    for range in after.iter().filter(|range| !before.contains(range)) {
        if !is_link.query_row(params![range.to_string()], |row| row.get::<_, bool>(0))? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The colour the user gave each declared network that has one.
pub fn declared_colors(
    conn: &Connection,
) -> Result<std::collections::HashMap<Cidr, String>, CoreError> {
    Ok(load(conn)?
        .networks
        .iter()
        .filter_map(|n| Some((Cidr::parse(&n.cidr)?, n.color.clone()?)))
        .collect())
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
            color: None,
        }
    }

    #[test]
    fn a_colour_is_a_swatch_name_or_nothing() {
        let colored = |color: &str| DeclaredNetwork {
            color: Some(color.into()),
            ..network("10.0.1.0/24", "Control")
        };
        let kept = |color: &str| {
            normalize(Settings {
                networks: vec![colored(color)],
                ..Settings::default()
            })
            .unwrap()
            .networks[0]
                .color
                .clone()
        };
        assert_eq!(kept(" teal "), Some("teal".into()));
        assert_eq!(kept("deep-blue"), Some("deep-blue".into()));
        // A colour value, a sentence, nothing: the neutral.
        assert_eq!(kept("#ff0000"), None);
        assert_eq!(kept("Teal"), None);
        assert_eq!(kept(""), None);
        assert_eq!(kept("a-name-far-too-long-to-be-a-swatch"), None);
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
